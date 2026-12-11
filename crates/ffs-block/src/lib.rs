#![forbid(unsafe_code)]
//! Block I/O layer with pluggable cache policy.
//!
//! Provides the `BlockDevice` trait, cached block reads/writes with
//! `&Cx` capability context for cooperative cancellation, dirty page
//! tracking, and background flush coordination.
//!
//! See [`io_engine`] for the pluggable I/O engine abstraction
//! (pread/pwrite, future io_uring/SPDK backends).

pub mod io_engine;

use asupersync::Cx;
use ffs_error::{FfsError, Result};
use ffs_types::{
    BTRFS_SUPER_INFO_OFFSET, BTRFS_SUPER_INFO_SIZE, BlockNumber, ByteOffset, CommitSeq,
    EXT4_SUPERBLOCK_OFFSET, EXT4_SUPERBLOCK_SIZE, Snapshot, TxnId,
};
#[cfg(feature = "s3fifo")]
use parking_lot::RwLock;
use parking_lot::{Condvar, Mutex};
use serde::{Deserialize, Serialize};
#[cfg(feature = "s3fifo")]
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::fs::OpenOptions;
use std::io::{IoSliceMut, Seek, SeekFrom};
use std::os::unix::fs::{FileExt, FileTypeExt};
use std::path::Path;
use std::sync::Arc;
#[cfg(feature = "s3fifo")]
use std::sync::atomic::{AtomicBool, AtomicU8};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{debug, error, info, trace, warn};

#[inline]
fn cx_checkpoint(cx: &Cx) -> Result<()> {
    cx.checkpoint().map_err(|_| FfsError::Cancelled)
}

struct ThreadParkWaker(std::thread::Thread);

impl std::task::Wake for ThreadParkWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

/// Drive a region-control or completion future synchronously from a non-worker
/// thread without constructing a private `Runtime`.
#[doc(hidden)]
pub fn block_on_park<F: std::future::Future>(fut: F) -> F::Output {
    let waker = std::task::Waker::from(Arc::new(ThreadParkWaker(std::thread::current())));
    let mut task_cx = std::task::Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        match fut.as_mut().poll(&mut task_cx) {
            std::task::Poll::Ready(output) => return output,
            std::task::Poll::Pending => std::thread::park(),
        }
    }
}

/// Timeout marker returned when [`block_on_park_timeout`] reaches its deadline
/// before the inner future completes.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParkTimeoutElapsed;

/// Drive `fut` synchronously from a non-worker thread for up to `duration` on
/// `cx`'s clock without relying on an idle scheduler worker to pump its timer
/// wheel (`Ok(output)` on completion, `Err(ParkTimeoutElapsed)` on timeout).
#[doc(hidden)]
pub fn block_on_park_timeout<F: std::future::Future>(
    cx: &Cx,
    duration: std::time::Duration,
    fut: F,
) -> std::result::Result<F::Output, ParkTimeoutElapsed> {
    let _ambient = Cx::set_current(Some(cx.clone()));
    let cx_start = cx.now();
    let wall_deadline = std::time::Instant::now().checked_add(duration);
    let waker = std::task::Waker::from(Arc::new(ThreadParkWaker(std::thread::current())));
    let mut task_cx = std::task::Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        if let std::task::Poll::Ready(output) = fut.as_mut().poll(&mut task_cx) {
            return Ok(output);
        }
        if duration.is_zero() {
            return Err(ParkTimeoutElapsed);
        }
        if let Some(driver) = cx.timer_driver() {
            let _ = driver.process_timers();
            let elapsed = std::time::Duration::from_nanos(cx.now().duration_since(cx_start));
            if elapsed >= duration {
                if let std::task::Poll::Ready(output) = fut.as_mut().poll(&mut task_cx) {
                    return Ok(output);
                }
                return Err(ParkTimeoutElapsed);
            }
            let remaining = duration.saturating_sub(elapsed);
            std::thread::park_timeout(remaining.min(std::time::Duration::from_millis(100)));
        } else {
            let remaining = wall_deadline.map_or(std::time::Duration::MAX, |deadline| {
                deadline.saturating_duration_since(std::time::Instant::now())
            });
            if remaining.is_zero() {
                return Err(ParkTimeoutElapsed);
            }
            std::thread::park_timeout(remaining.min(std::time::Duration::from_millis(100)));
        }
    }
}

/// Sleep up to `duration` on `cx`'s clock from a synchronous or blocking worker
/// thread while waking immediately if `cx` is cancelled.
#[doc(hidden)]
pub fn sleep_with_cx(cx: &Cx, duration: std::time::Duration) {
    if duration.is_zero() || cx.checkpoint().is_err() {
        return;
    }
    let (_keep_tx, mut cancel_rx) = asupersync::channel::oneshot::channel::<()>();
    let _ = block_on_park_timeout(cx, duration, cancel_rx.recv(cx));
}

/// Future adapter returned by [`poll_masked`].
#[doc(hidden)]
pub struct MaskedFuture<'a, F> {
    cx: &'a Cx,
    fut: std::pin::Pin<Box<F>>,
}

impl<F: std::future::Future> std::future::Future for MaskedFuture<'_, F> {
    type Output = F::Output;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        task_cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.get_mut();
        let cx = this.cx;
        let fut = &mut this.fut;
        cx.masked(|| fut.as_mut().poll(task_cx))
    }
}

/// Poll `fut` to completion while masking cancellation on `cx` during each poll.
///
/// Used strictly for bounded completion-receipt drains and cleanup handshakes so
/// an already-cancelled worker or mount `Cx` can still observe actual I/O retirement
/// without fabricating a detached or test-only `Cx`.
#[doc(hidden)]
#[must_use]
pub fn poll_masked<F: std::future::Future>(cx: &Cx, fut: F) -> MaskedFuture<'_, F> {
    MaskedFuture {
        cx,
        fut: Box::pin(fut),
    }
}

/// Future adapter returned by [`join_task_uninterruptible`].
#[doc(hidden)]
pub struct UninterruptibleJoin<'a, T>(&'a mut asupersync::runtime::TaskHandle<T>);

impl<T> std::future::Future for UninterruptibleJoin<'_, T> {
    type Output = std::result::Result<T, asupersync::runtime::JoinError>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        task_cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        self.get_mut().0.poll_join(task_cx)
    }
}

/// Join a spawned `TaskHandle` to terminal completion without requiring an
/// uncancelled `Cx`.
#[doc(hidden)]
#[must_use]
pub const fn join_task_uninterruptible<T>(
    task: &mut asupersync::runtime::TaskHandle<T>,
) -> UninterruptibleJoin<'_, T> {
    UninterruptibleJoin(task)
}

struct ParentCancelRelayWaker<F> {
    parent_watch: Cx,
    principal_cx: Cx,
    weak_region: std::sync::Weak<Mutex<Option<asupersync::cx::ChildRegion>>>,
    live_task_cxs: Arc<Mutex<Vec<Cx>>>,
    disarmed: Arc<std::sync::atomic::AtomicBool>,
    on_parent_cancel: Mutex<Option<F>>,
    task_waker: Mutex<Option<std::task::Waker>>,
}

impl<F> ParentCancelRelayWaker<F>
where
    F: FnOnce(&asupersync::types::CancelReason) + Send + 'static,
{
    fn relay_if_cancelled(&self) {
        if self.disarmed.load(Ordering::Acquire) || !self.parent_watch.is_cancel_requested() {
            return;
        }
        let hook = self.on_parent_cancel.lock().take();
        if let Some(on_cancel) = hook {
            let reason = self
                .parent_watch
                .cancel_reason()
                .unwrap_or_else(asupersync::types::CancelReason::parent_cancelled);
            on_cancel(&reason);
            self.principal_cx.cancel_fast(reason.kind);
            let tasks = self.live_task_cxs.lock().clone();
            for task_cx in &tasks {
                task_cx.cancel_fast(reason.kind);
            }
            if let Some(slot) = self.weak_region.upgrade()
                && let Some(region_ref) = slot.lock().as_ref()
            {
                let _ = region_ref.cancel(reason);
            }
        }
    }
}

impl<F> std::task::Wake for ParentCancelRelayWaker<F>
where
    F: FnOnce(&asupersync::types::CancelReason) + Send + 'static,
{
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.relay_if_cancelled();
        let waker = self.task_waker.lock().take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

trait OwnedChildRegionBackend: Send + Sync {
    fn is_open(&self) -> bool;
    fn cx(&self) -> &Cx;
    fn runtime_handle(&self) -> Option<&asupersync::runtime::RuntimeHandle>;
    fn live_task_cxs(&self) -> Arc<Mutex<Vec<Cx>>>;
    fn disarm_parent_bridge(&self);
    fn try_cancel(&self, reason: asupersync::types::CancelReason) -> Result<()>;
    fn close_boxed(
        self: Box<Self>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>>;
}

struct OwnedChildRegionState {
    region: Arc<Mutex<Option<asupersync::cx::ChildRegion>>>,
    principal_cx: Cx,
    live_task_cxs: Arc<Mutex<Vec<Cx>>>,
    disarmed: Arc<std::sync::atomic::AtomicBool>,
    runtime_handle: Option<asupersync::runtime::RuntimeHandle>,
    parent_bridge_tx: Mutex<Option<asupersync::channel::oneshot::Sender<()>>>,
}

impl OwnedChildRegionBackend for OwnedChildRegionState {
    fn is_open(&self) -> bool {
        self.region.lock().is_some()
    }

    fn cx(&self) -> &Cx {
        &self.principal_cx
    }

    fn runtime_handle(&self) -> Option<&asupersync::runtime::RuntimeHandle> {
        self.runtime_handle.as_ref()
    }

    fn live_task_cxs(&self) -> Arc<Mutex<Vec<Cx>>> {
        Arc::clone(&self.live_task_cxs)
    }

    fn disarm_parent_bridge(&self) {
        self.disarmed.store(true, Ordering::Release);
        let _ = self.parent_bridge_tx.lock().take();
    }

    fn try_cancel(&self, reason: asupersync::types::CancelReason) -> Result<()> {
        self.disarm_parent_bridge();
        let kind = reason.kind;
        self.principal_cx.cancel_fast(kind);
        let tasks = self.live_task_cxs.lock().clone();
        for task_cx in &tasks {
            task_cx.cancel_fast(kind);
        }
        if let Some(region_ref) = self.region.lock().as_ref() {
            region_ref
                .cancel(reason)
                .map_err(|err| FfsError::Format(format!("child region cancel failed: {err}")))?;
        }
        Ok(())
    }

    fn close_boxed(
        self: Box<Self>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>> {
        Box::pin(async move {
            self.disarm_parent_bridge();
            let child = self.region.lock().take();
            if let Some(region) = child {
                let _ = region.close().await;
            }
            self.live_task_cxs.lock().clear();
        })
    }
}

impl Drop for OwnedChildRegionState {
    fn drop(&mut self) {
        self.disarm_parent_bridge();
        if let Some(region_ref) = self.region.lock().as_ref() {
            self.principal_cx
                .cancel_fast(asupersync::types::CancelKind::Shutdown);
            let tasks = self.live_task_cxs.lock().clone();
            for task_cx in &tasks {
                task_cx.cancel_fast(asupersync::types::CancelKind::Shutdown);
            }
            let _ = region_ref.cancel(asupersync::types::CancelReason::shutdown());
        }
    }
}

/// Caller-owned child region wrapper that propagates both structured parent-region
/// cancellation and direct `parent_cx.cancel_with(...)` cancellation without
/// constructing any library-internal `Runtime`.
///
/// Internal handles sit behind `dyn OwnedChildRegionBackend` so auto-trait (`Send`
/// / `Sync`) proofs on downstream structs like `OpenFs` stop in `O(1)` depth.
#[doc(hidden)]
pub struct OwnedChildRegion {
    inner: Box<dyn OwnedChildRegionBackend>,
}

impl std::fmt::Debug for OwnedChildRegion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedChildRegion")
            .field("open", &self.inner.is_open())
            .field("has_runtime_handle", &self.inner.runtime_handle().is_some())
            .finish_non_exhaustive()
    }
}

impl OwnedChildRegion {
    /// Open a child region on `parent_cx`'s runtime and arm an immediate cancel
    /// waker bridge on `parent_cx`.
    pub fn open_async(
        parent_cx: &Cx,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Self>> + Send + '_>> {
        Self::open_with_cancel_hook_async(parent_cx, |_| {})
    }

    /// Open a child region on `parent_cx`'s runtime and invoke `on_parent_cancel`
    /// immediately if `parent_cx` is cancelled while the region is open.
    pub fn open_with_cancel_hook_async<F>(
        parent_cx: &Cx,
        on_parent_cancel: F,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Self>> + Send + '_>>
    where
        F: FnOnce(&asupersync::types::CancelReason) + Send + 'static,
    {
        Box::pin(async move {
            cx_checkpoint(parent_cx)?;
            let child = parent_cx
                .open_child_region(
                    asupersync::cx::ChildRegionSpec::inherit()
                        .with_priority(asupersync::runtime::resource_monitor::RegionPriority::High),
                )
                .await
                .map_err(|err| FfsError::Format(format!("child region init failed: {err}")))?;
            let principal_cx = child.cx().clone();
            let region = Arc::new(Mutex::new(Some(child)));
            let live_task_cxs = Arc::new(Mutex::new(Vec::new()));
            let disarmed = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (bridge_tx, mut bridge_rx) = asupersync::channel::oneshot::channel::<()>();
            let (ready_tx, mut ready_rx) = asupersync::channel::oneshot::channel::<
                Option<asupersync::runtime::RuntimeHandle>,
            >();
            let parent_watch = parent_cx.clone();
            let relay = Arc::new(ParentCancelRelayWaker {
                parent_watch: parent_watch.clone(),
                principal_cx: principal_cx.clone(),
                weak_region: Arc::downgrade(&region),
                live_task_cxs: Arc::clone(&live_task_cxs),
                disarmed: Arc::clone(&disarmed),
                on_parent_cancel: Mutex::new(Some(on_parent_cancel)),
                task_waker: Mutex::new(None),
            });
            let relay_for_task = Arc::clone(&relay);
            let _bridge_task = principal_cx
                .spawn(move |bridge_cx| async move {
                    let mut ready_tx = Some(ready_tx);
                    let mut recv_fut = std::pin::pin!(bridge_rx.recv(&parent_watch));
                    let outcome = std::future::poll_fn(|task_cx| {
                        *relay_for_task.task_waker.lock() = Some(task_cx.waker().clone());
                        let waker = std::task::Waker::from(Arc::clone(&relay_for_task));
                        let mut relay_cx = std::task::Context::from_waker(&waker);
                        let polled = recv_fut.as_mut().poll(&mut relay_cx);
                        if let Some(tx) = ready_tx.take()
                            && let Ok(permit) = bridge_cx.masked(|| tx.reserve(&bridge_cx))
                        {
                            let _ = permit.send(asupersync::runtime::Runtime::current_handle());
                        }
                        polled
                    })
                    .await;
                    *relay_for_task.task_waker.lock() = None;
                    if matches!(
                        outcome,
                        Err(asupersync::channel::oneshot::RecvError::Cancelled)
                    ) {
                        relay_for_task.relay_if_cancelled();
                    }
                })
                .map_err(|err| {
                    FfsError::Format(format!("parent cancel bridge spawn failed: {err}"))
                })?;
            let runtime_handle = poll_masked(&principal_cx, ready_rx.recv(&principal_cx))
                .await
                .unwrap_or(None);
            if parent_cx.checkpoint().is_err() {
                relay.relay_if_cancelled();
                let child = region.lock().take();
                if let Some(child) = child {
                    let _ = child.close().await;
                }
                return Err(FfsError::Cancelled);
            }
            Ok(Self {
                inner: Box::new(OwnedChildRegionState {
                    region,
                    principal_cx,
                    live_task_cxs,
                    disarmed,
                    runtime_handle,
                    parent_bridge_tx: Mutex::new(Some(bridge_tx)),
                }),
            })
        })
    }

    /// Synchronously open a child region on `parent_cx`'s runtime.
    pub fn open_sync(parent_cx: &Cx) -> Result<Self> {
        block_on_park(Self::open_async(parent_cx))
    }

    /// Synchronously open a child region on `parent_cx`'s runtime with a
    /// parent-cancellation callback.
    pub fn open_with_cancel_hook_sync<F>(parent_cx: &Cx, on_parent_cancel: F) -> Result<Self>
    where
        F: FnOnce(&asupersync::types::CancelReason) + Send + 'static,
    {
        block_on_park(Self::open_with_cancel_hook_async(
            parent_cx,
            on_parent_cancel,
        ))
    }

    /// Principal context for spawning tasks into this child region.
    #[must_use]
    pub fn cx(&self) -> &Cx {
        self.inner.cx()
    }

    /// Spawn a task into this child region whose `Cx` also receives immediate
    /// synchronous cancellation when this region or its `parent_cx` cancels.
    pub fn spawn<F, Fut, T>(&self, f: F) -> Result<asupersync::runtime::TaskHandle<T>>
    where
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let live = self.inner.live_task_cxs();
        let principal = self.inner.cx().clone();
        self.inner
            .cx()
            .spawn(move |task_cx| {
                if principal.is_cancel_requested() {
                    let kind = principal
                        .cancel_reason()
                        .map_or(asupersync::types::CancelKind::ParentCancelled, |r| r.kind);
                    task_cx.cancel_fast(kind);
                }
                live.lock().push(task_cx.clone());
                f(task_cx)
            })
            .map_err(|err| FfsError::Format(format!("child region task spawn failed: {err}")))
    }

    /// Runtime handle captured from the caller's runtime (`None` under `LabRuntime`).
    #[must_use]
    pub fn runtime_handle(&self) -> Option<&asupersync::runtime::RuntimeHandle> {
        self.inner.runtime_handle()
    }

    /// Disarm the `parent_cx` cancel waker bridge before normal shutdown.
    pub fn disarm_parent_bridge(&self) {
        self.inner.disarm_parent_bridge();
    }

    /// Request cancellation of this child region subtree, returning any region error.
    pub fn try_cancel(&self, reason: asupersync::types::CancelReason) -> Result<()> {
        self.inner.try_cancel(reason)
    }

    /// Request cancellation of this child region subtree on a best-effort basis.
    pub fn cancel(&self, reason: asupersync::types::CancelReason) {
        let _ = self.try_cancel(reason);
    }

    /// Disarm the parent bridge, enqueue region close, and await full quiescence.
    pub fn close_async(
        self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>> {
        self.inner.close_boxed()
    }

    /// Synchronously close this child region and await full quiescence.
    pub fn close_sync(self) {
        block_on_park(self.close_async());
    }
}

#[inline]
fn saturating_fetch_increment(counter: &std::sync::atomic::AtomicU64) -> u64 {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let next = current.saturating_add(1);
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(previous) => return previous,
            Err(actual) => current = actual,
        }
    }
}

fn sleep_for_flush_budget_yield(cx: &Cx, duration: Duration) {
    if duration.is_zero() || cx_checkpoint(cx).is_err() {
        return;
    }

    let mut remaining = duration;
    let cancel_check_interval = Duration::from_millis(10);
    while !remaining.is_zero() {
        let slice = remaining.min(cancel_check_interval);
        let budget = cx.budget();
        let now = cx.now();
        if budget.is_past_deadline(now)
            || budget
                .remaining_time(now)
                .is_some_and(|remaining_time| remaining_time <= slice)
        {
            return;
        }

        thread::sleep(slice);
        remaining = remaining.saturating_sub(slice);
        if cx_checkpoint(cx).is_err() {
            return;
        }
    }
}

pub const DEFAULT_BLOCK_ALIGNMENT: usize = 4096;
// AlignedVec over-allocates by alignment - 1, so the public alignment input
// must stay bounded even when callers pass extreme usize values.
const MAX_SUPPORTED_ALIGNMENT: usize = 1 << 20;

#[inline]
fn normalized_alignment(requested: usize) -> usize {
    let rounded = if requested <= 1 {
        1
    } else if requested.is_power_of_two() {
        requested
    } else {
        requested
            .checked_next_power_of_two()
            .unwrap_or(MAX_SUPPORTED_ALIGNMENT)
    };
    rounded.min(MAX_SUPPORTED_ALIGNMENT)
}

/// Owned byte buffer whose exposed slice starts at a requested alignment.
///
/// This type remains fully safe by keeping the original backing allocation and
/// exposing an aligned subslice.
#[derive(Debug)]
pub struct AlignedVec {
    storage: Vec<u8>,
    start: usize,
    len: usize,
    alignment: usize,
}

impl Clone for AlignedVec {
    fn clone(&self) -> Self {
        let mut new = Self::new(self.len, self.alignment);
        new.as_mut_slice().copy_from_slice(self.as_slice());
        new
    }
}

impl AlignedVec {
    #[must_use]
    pub fn new(size: usize, alignment: usize) -> Self {
        let alignment = normalized_alignment(alignment);
        if size == 0 {
            trace!(
                target: "ffs::block::io",
                event = "buffer_alloc",
                size = 0,
                alignment = alignment
            );
            return Self {
                storage: Vec::new(),
                start: 0,
                len: 0,
                alignment,
            };
        }

        let padding = alignment.saturating_sub(1);
        let storage_len = size.saturating_add(padding);
        let storage = vec![0_u8; storage_len];
        let base = storage.as_ptr() as usize;
        let misalignment = base & (alignment - 1);
        let start = if misalignment == 0 {
            0
        } else {
            alignment - misalignment
        };
        debug_assert!(start + size <= storage.len());
        trace!(
            target: "ffs::block::io",
            event = "buffer_alloc",
            size = size,
            alignment = alignment
        );
        Self {
            storage,
            start,
            len: size,
            alignment,
        }
    }

    #[must_use]
    pub fn from_vec(bytes: Vec<u8>, alignment: usize) -> Self {
        let alignment = normalized_alignment(alignment);
        if bytes.is_empty() {
            return Self::new(0, alignment);
        }

        let len = bytes.len();
        if (bytes.as_ptr() as usize).is_multiple_of(alignment) {
            return Self {
                storage: bytes,
                start: 0,
                len,
                alignment,
            };
        }

        trace!(
            target: "ffs::block::io",
            event = "copy_detected",
            source = "vec",
            dest = "aligned_vec",
            size = len
        );
        let mut aligned = Self::new(len, alignment);
        aligned.as_mut_slice().copy_from_slice(&bytes);
        aligned
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.storage[self.start..self.start + self.len]
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let start = self.start;
        let end = start + self.len;
        &mut self.storage[start..end]
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn alignment(&self) -> usize {
        self.alignment
    }

    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        let Self {
            storage,
            start,
            len,
            alignment: _,
        } = self;
        if len == 0 {
            return Vec::new();
        }
        if start == 0 && len == storage.len() {
            return storage;
        }
        storage[start..start + len].to_vec()
    }
}

impl PartialEq for AlignedVec {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for AlignedVec {}

/// Owned block buffer.
///
/// Invariant: length == device block size for the originating device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockBuf {
    bytes: Arc<AlignedVec>,
}

impl BlockBuf {
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes: Arc::new(AlignedVec::from_vec(bytes, DEFAULT_BLOCK_ALIGNMENT)),
        }
    }

    #[must_use]
    pub fn from_shared_aligned(bytes: Arc<AlignedVec>) -> Self {
        Self { bytes }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[must_use]
    pub fn clone_ref(&self) -> Self {
        Self {
            bytes: Arc::clone(&self.bytes),
        }
    }

    #[must_use]
    pub fn shares_storage_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.bytes, &other.bytes)
    }

    #[must_use]
    pub fn zeroed(len: usize) -> Self {
        Self {
            bytes: Arc::new(AlignedVec::new(len, DEFAULT_BLOCK_ALIGNMENT)),
        }
    }

    #[must_use]
    pub fn alignment(&self) -> usize {
        self.bytes.alignment()
    }

    pub fn make_mut(&mut self) -> &mut [u8] {
        Arc::make_mut(&mut self.bytes).as_mut_slice()
    }

    #[must_use]
    pub fn into_inner(self) -> Vec<u8> {
        match Arc::try_unwrap(self.bytes) {
            Ok(bytes) => bytes.into_vec(),
            Err(shared) => shared.as_slice().to_vec(),
        }
    }
}

impl AsRef<[u8]> for BlockBuf {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

/// Byte-addressed device for fixed-offset I/O (pread/pwrite semantics).
pub trait ByteDevice: Send + Sync {
    /// Total length in bytes.
    fn len_bytes(&self) -> u64;

    /// Returns true when `read_vectored_exact_at` can collapse contiguous
    /// buffers into fewer device I/O operations than scalar reads.
    fn supports_vectored_reads(&self) -> bool {
        false
    }

    /// Returns true when `read_exact_at` leaves `buf` byte-for-byte unchanged
    /// whenever it returns `Err`.
    ///
    /// Callers that must preserve their destination on read failure can skip an
    /// outer staging buffer only when the concrete device advertises this
    /// all-or-nothing contract.
    fn preserves_read_exact_at_destination_on_error(&self) -> bool {
        false
    }

    /// Returns true when `read_vectored_exact_at` leaves every destination
    /// buffer byte-for-byte unchanged whenever it returns `Err`.
    fn preserves_read_vectored_destinations_on_error(&self) -> bool {
        false
    }

    /// Read exactly `buf.len()` bytes from `offset` into `buf`.
    fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()>;

    /// Like [`read_exact_at`](Self::read_exact_at), but the caller does NOT
    /// require the destination to be preserved on error — `buf` may be partially
    /// written when this returns `Err`. Devices that stage small reads solely to
    /// honour the all-or-nothing destination contract can skip that staging (and
    /// its copy) here. Callers use this only when `buf` is a throwaway buffer
    /// that is discarded on failure (e.g. a fresh block buffer read into and then
    /// dropped if the read fails). The default delegates to `read_exact_at`, so
    /// the bytes are identical on success.
    fn read_exact_at_volatile(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
        self.read_exact_at(cx, offset, buf)
    }

    /// Read a contiguous byte range into multiple buffers.
    ///
    /// The default preserves scalar `read_exact_at` semantics. File-backed
    /// implementations can override this with `preadv`-style I/O.
    fn read_vectored_exact_at(
        &self,
        cx: &Cx,
        offset: ByteOffset,
        bufs: &mut [IoSliceMut<'_>],
    ) -> Result<()> {
        cx_checkpoint(cx)?;
        let total_len = bufs.iter().try_fold(0_u64, |total, buf| {
            let len = u64::try_from(buf.len())
                .map_err(|_| FfsError::Format("read length overflows u64".to_owned()))?;
            total
                .checked_add(len)
                .ok_or_else(|| FfsError::Format("read length overflows u64".to_owned()))
        })?;
        let end = offset
            .0
            .checked_add(total_len)
            .ok_or_else(|| FfsError::Format("read range overflows u64".to_owned()))?;
        if total_len == 0 {
            cx_checkpoint(cx)?;
            return Ok(());
        }
        let len_bytes = self.len_bytes();
        if end > len_bytes {
            return Err(FfsError::Format(format!(
                "read out of bounds: offset={offset} len={total_len} device_len={len_bytes}"
            )));
        }
        let scratch_len = usize::try_from(total_len)
            .map_err(|_| FfsError::Format("read length overflows usize".to_owned()))?;
        let mut read_buf = vec![0_u8; scratch_len];
        let mut next_offset = offset.0;
        let mut copied = 0_usize;
        for buf in bufs.iter() {
            if buf.is_empty() {
                continue;
            }
            let len = u64::try_from(buf.len())
                .map_err(|_| FfsError::Format("read length overflows u64".to_owned()))?;
            let next_copied = copied
                .checked_add(buf.len())
                .ok_or_else(|| FfsError::Format("read length overflows usize".to_owned()))?;
            self.read_exact_at(
                cx,
                ByteOffset(next_offset),
                &mut read_buf[copied..next_copied],
            )?;
            copied = next_copied;
            next_offset = next_offset
                .checked_add(len)
                .ok_or_else(|| FfsError::Format("read range overflows u64".to_owned()))?;
        }
        // Nothing may fail after the first destination is published. In
        // particular, a backing read can complete while requesting cancellation.
        cx_checkpoint(cx)?;
        copied = 0;
        for buf in bufs.iter_mut() {
            let len = buf.len();
            if len == 0 {
                continue;
            }
            let next_copied = copied + len;
            (**buf).copy_from_slice(&read_buf[copied..next_copied]);
            copied = next_copied;
        }
        Ok(())
    }

    /// Write all bytes in `buf` to `offset`.
    fn write_all_at(&self, cx: &Cx, offset: ByteOffset, buf: &[u8]) -> Result<()>;

    /// Write a contiguous byte range GATHERED from multiple buffers.
    ///
    /// The mirror of [`Self::read_vectored_exact_at`], and it exists for the same
    /// reason: the caller already holds the bytes in separate allocations, and
    /// concatenating them to satisfy a scalar API is a copy that buys nothing.
    /// The MVCC flush holds one `Arc<AlignedVec>` per block and coalesces runs of
    /// them; measured 2026-08-27, that copy is **~10.5 percentage points of daemon
    /// CPU** on the bulk-durable-write row, and a `pwritev` of the same run beat
    /// `memcpy`+`pwrite` by **~1.28x** at the syscall layer
    /// (`scripts/perf/bulk_durable_write_ab/iovprobe.c`).
    ///
    /// The default CONCATENATES and calls [`Self::write_all_at`], so every existing
    /// implementation keeps byte-identical behaviour and only loses the saving.
    /// ⚠ That also means a blanket forwarding impl which does not list this method
    /// silently keeps the copy — see the `Arc<D>` forwarder note on `BlockDevice`.
    fn write_vectored_all_at(&self, cx: &Cx, offset: ByteOffset, bufs: &[&[u8]]) -> Result<()> {
        cx_checkpoint(cx)?;
        let total_len = bufs.iter().try_fold(0_usize, |total, buf| {
            total
                .checked_add(buf.len())
                .ok_or_else(|| FfsError::Format("write length overflows usize".to_owned()))
        })?;
        if total_len == 0 {
            cx_checkpoint(cx)?;
            return Ok(());
        }
        if let [single] = bufs {
            return self.write_all_at(cx, offset, single);
        }
        let mut flat = Vec::with_capacity(total_len);
        for buf in bufs {
            flat.extend_from_slice(buf);
        }
        self.write_all_at(cx, offset, &flat)
    }

    /// Flush pending writes to stable storage.
    fn sync(&self, cx: &Cx) -> Result<()>;

    /// Enter a multi-barrier native commit epoch where intermediate [`Self::sync`]
    /// calls flush physical backing storage WITHOUT prematurely sealing external
    /// repair parity or manifest generations over intermediate dirty format states.
    fn begin_durability_commit(&self, cx: &Cx) -> Result<()> {
        cx_checkpoint(cx)
    }

    /// Release one deferred-seal hold acquired by [`Self::begin_durability_commit`]
    /// after (or immediately before the final barrier of) a committed native
    /// format transaction, permitting the next outer [`Self::sync`] to seal parity.
    fn complete_durability_commit(&self) {}

    /// Release one deferred-seal hold when a native format transaction aborts
    /// or drops before committing; any source writes already issued during the
    /// aborted epoch must never be sealed as valid protection.
    fn abort_durability_commit(&self) {}

    /// Whether [`discard`](Self::discard) releases storage (FITRIM).
    fn supports_discard(&self) -> bool {
        false
    }

    /// Release the storage behind `[offset, offset + len)`; the range then
    /// reads as zeros. Only called when [`supports_discard`](Self::supports_discard).
    fn discard(&self, _cx: &Cx, _offset: ByteOffset, _len: u64) -> Result<()> {
        Err(FfsError::Io(std::io::Error::from_raw_os_error(
            nix::errno::Errno::EOPNOTSUPP as i32,
        )))
    }
}

/// RAII guard holding a [`ByteDevice`] in deferred-seal mode across a
/// multi-barrier native commit until [`Self::complete`] marks the native
/// transaction committed (or `Drop` calls [`ByteDevice::abort_durability_commit`]).
pub struct DurabilityCommitDeferral<'a> {
    device: &'a dyn ByteDevice,
    armed: bool,
}

impl<'a> DurabilityCommitDeferral<'a> {
    /// Enter deferred-seal mode on `device`.
    pub fn enter(cx: &Cx, device: &'a dyn ByteDevice) -> Result<Self> {
        device.begin_durability_commit(cx)?;
        Ok(Self {
            device,
            armed: true,
        })
    }

    /// Mark the native commit complete and release the deferred-seal hold.
    pub fn complete(&mut self) {
        if self.armed {
            self.armed = false;
            self.device.complete_durability_commit();
        }
    }
}

impl Drop for DurabilityCommitDeferral<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.device.abort_durability_commit();
        }
    }
}

/// File-backed byte device using Linux `pread`/`pwrite` style I/O.
///
/// This uses `std::os::unix::fs::FileExt`, which is thread-safe and does not
/// require a shared seek position.
#[derive(Debug, Clone)]
pub struct FileByteDevice {
    file: Arc<File>,
    len: u64,
    writable: bool,
    /// True when the backing object is a block special (bd-5rxz0).
    ///
    /// Its length cannot come from
    /// `metadata().len()` — `st_size` is 0 for a block device, which is why
    /// `ffs-cli` used to reject `/dev/loopN` as "not a recognized ext4 or btrfs
    /// filesystem" on bytes the kernel mounts happily. This also determines
    /// whether device discard is available.
    block_device: bool,
    sync_state: Arc<FileDeviceSyncState>,
}

/// Length of the object behind `file`, correct for regular files AND block
/// specials (bd-5rxz0).
///
/// `metadata().len()` reports `st_size`, which is 0 for a block device, so a
/// block-backed image measured that way looks empty and is refused by the
/// format probe. Seeking to the end reports the real size for both kinds, which
/// is why this is preferred over a `BLKGETSIZE64` ioctl: one code path, no new
/// dependency, and nothing to keep in sync between the two file kinds.
///
/// Safe against the positioned-read path — `pread`/`preadv` ignore the file
/// cursor, so moving it here cannot perturb a concurrent or subsequent read.
fn backing_len(file: &File) -> Result<u64> {
    let meta = file.metadata()?;
    if meta.file_type().is_block_device() {
        // `impl Seek for &File`, so this needs no `mut` binding.
        Ok((&*file).seek(SeekFrom::End(0))?)
    } else {
        Ok(meta.len())
    }
}

/// Write/sync epoch pair backing `FileByteDevice`'s clean-sync skip.
///
/// Invariant: `synced_epoch` only ever stores a `write_epoch` value that was
/// read *before* a `sync_all` that then succeeded. Epoch equality in `sync`
/// therefore proves no write syscall has been attempted on this backing file
/// (through any clone of this device) since durability was last established,
/// making the fsync a no-op that can be skipped exactly — the same reasoning
/// kernel ext4 uses to skip the journal commit for an already-clean inode.
/// `write_epoch` starts ahead of `synced_epoch` so the first `sync` after open
/// always issues the syscall, covering writes made through other handles to
/// the same path before or during open (e.g. mount-time journal replay).
///
/// Shared behind `Arc` so `Clone`d devices (which share the `File`) also share
/// the dirty state.
#[derive(Debug)]
struct FileDeviceSyncState {
    /// Advanced after every attempted write syscall (success or failure — a
    /// failed `write_all_at` may have partially written).
    write_epoch: AtomicU64,
    /// The `write_epoch` observed immediately before the last successful
    /// `sync_all`.
    synced_epoch: AtomicU64,
    /// Device flushes actually ISSUED — `sync_data` calls that reached the kernel
    /// (bd-7nr8p).
    ///
    /// fsync/journal commit measures `1.976308x` against kernel btrfs: 25.06 ms per
    /// write+fsync against 12.69 ms. A ratio that close to 2.0 on a workload that is
    /// nothing but write-and-flush is consistent with issuing TWO device barriers where
    /// the incumbent issues one — but nobody has COUNTED, and two attempts to size it by
    /// arithmetic went wrong in opposite directions by borrowing a flush cost from the
    /// wrong regime (the ~400 us figure in this file is a CLEAN flush, not a
    /// data-carrying one).
    ///
    /// A count settles what a timing cannot: regime-independent, deterministic, and
    /// needing no quiet window — which matters because this campaign has lost most of a
    /// day to placement refusals. Same reasoning that made bd-ha71t's probe counts
    /// stronger evidence than any wall-clock null.
    flushes_issued: AtomicU64,
    /// Flushes ELIDED by the clean-sync skip: calls where nothing was dirty.
    ///
    /// Reported beside `flushes_issued` so "we flush twice per op" is distinguishable
    /// from "we were ASKED twice and skipped one". Without both, a low issued-count
    /// reads as efficiency when it may be elision.
    flushes_elided: AtomicU64,
}

/// Whether `FileByteDevice::sync` may skip the `fsync` syscall when no write
/// has been attempted since the last successful sync. Default on; set
/// `FFS_CLEAN_SYNC_SKIP=0` (or `off`/`false`) to force the old unconditional
/// fsync (used to A/B the lever in a single binary). Parsed once.
fn file_device_clean_sync_skip() -> bool {
    use std::sync::OnceLock;
    static SKIP: OnceLock<bool> = OnceLock::new();
    *SKIP.get_or_init(|| {
        !matches!(
            std::env::var("FFS_CLEAN_SYNC_SKIP")
                .ok()
                .as_deref()
                .map(str::trim)
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("0" | "off" | "false")
        )
    })
}

/// Retain only metadata-sized read scratch between requests. Larger preserving
/// reads use temporary storage; disposable reads use `read_exact_at_volatile`.
const FILE_DEVICE_READ_STAGING_LIMIT: usize = 64 * 1024;

/// Maximum number of vectors in one positioned write syscall.
const FILE_DEVICE_PREADV_IOV_MAX: usize = 1024;

/// Read-ahead advice applied to a `FileByteDevice`'s fd at open via
/// `posix_fadvise`, controlled by `FFS_READ_FADVISE` (parsed once).
///
/// The default (`sequential`) declares the dominant access pattern of a
/// bulk-read filesystem so the kernel widens its read-ahead window — a single
/// advisory syscall at open, byte-neutral and inert when the data is already
/// page-cache-resident (the warm tmpfs bench case). It only changes I/O on a
/// COLD read from a real disk, where the kernel's larger prefetch window closes
/// the gap to its own `cat`/readahead path. Settable values:
///   * `sequential` (default) — `POSIX_FADV_SEQUENTIAL` (2x kernel readahead).
///   * `willneed` — eagerly prefetch the whole file at open.
///   * `random` — `POSIX_FADV_RANDOM` (suppress readahead; A/B floor).
///   * `none`/`off` — no advice (pre-lever behavior, for A/B isolation).
fn file_device_open_fadvise() -> Option<nix::fcntl::PosixFadviseAdvice> {
    use nix::fcntl::PosixFadviseAdvice;
    use std::sync::OnceLock;
    static MODE: OnceLock<Option<PosixFadviseAdvice>> = OnceLock::new();
    *MODE.get_or_init(|| {
        match std::env::var("FFS_READ_FADVISE")
            .ok()
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("none" | "off" | "") => None,
            Some("willneed") => Some(PosixFadviseAdvice::POSIX_FADV_WILLNEED),
            Some("random") => Some(PosixFadviseAdvice::POSIX_FADV_RANDOM),
            // Default (unset or "sequential"): declare sequential access.
            _ => Some(PosixFadviseAdvice::POSIX_FADV_SEQUENTIAL),
        }
    })
}

thread_local! {
    /// Bounded per-thread scratch for preserving metadata reads.
    static FILE_READ_STAGING: std::cell::RefCell<Vec<u8>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Complete I/O and observe cancellation before publishing any caller bytes.
/// A length preflight cannot guarantee an atomic read: a concurrent truncate,
/// a partial I/O error, or cancellation can occur after that preflight.
fn staged_file_read(
    cx: &Cx,
    len: usize,
    fill: impl FnOnce(&mut [u8]) -> std::io::Result<()>,
    publish: impl FnOnce(&[u8]),
) -> Result<()> {
    let read = |staging: &mut [u8]| {
        fill(staging)?;
        cx_checkpoint(cx)?;
        publish(staging);
        Ok(())
    };
    if len > FILE_DEVICE_READ_STAGING_LIMIT {
        let mut staging = Vec::new();
        staging.try_reserve_exact(len).map_err(|error| {
            FfsError::Io(std::io::Error::new(std::io::ErrorKind::OutOfMemory, error))
        })?;
        staging.resize(len, 0);
        return read(&mut staging);
    }
    FILE_READ_STAGING.with(|cell| {
        let mut staging = cell.borrow_mut();
        if staging.len() < len {
            let additional = len - staging.len();
            staging.try_reserve_exact(additional).map_err(|error| {
                FfsError::Io(std::io::Error::new(std::io::ErrorKind::OutOfMemory, error))
            })?;
            staging.resize(len, 0);
        }
        read(&mut staging[..len])
    })
}

impl FileByteDevice {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let (file, writable) = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.as_ref())
            .map(|file| (file, true))
            .or_else(|_| {
                OpenOptions::new()
                    .read(true)
                    .open(path.as_ref())
                    .map(|file| (file, false))
            })?;
        Self::from_file(file, writable)
    }

    /// Open without requesting write access, even when the caller could write
    /// the backing file. Used for immutable attached filesystem devices.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self> {
        let file = OpenOptions::new().read(true).open(path)?;
        Self::from_file(file, false)
    }

    /// Open an offline regular image without requesting write access.
    ///
    /// Nonblocking open prevents a FIFO substituted for an image from waiting
    /// for a writer before its descriptor can be checked. Type admission uses
    /// that same retained descriptor, before device sizing or read advice.
    pub fn open_regular_read_only(path: impl AsRef<Path>) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(FfsError::UnsupportedFeature(
                "image opening requires an offline regular file".to_owned(),
            ));
        }
        Self::from_file(file, false)
    }

    /// Open with write access, failing instead of falling back to read-only.
    ///
    /// Callers that are about to mutate the image use this so a missing write
    /// permission surfaces at open time rather than at the first write.
    pub fn open_read_write(path: impl AsRef<Path>) -> Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        Self::from_file(file, true)
    }

    /// Open one offline regular image for mutation and retain an exclusive lock.
    ///
    /// Admission, locking and all subsequent I/O use the same descriptor.
    /// Symlinks and nonregular files are refused; nonblocking open prevents a
    /// substituted FIFO from hanging before its type can be checked. Advisory
    /// locking does not establish that a kernel mount or an uncooperative
    /// writer is absent; the caller must establish exclusive offline ownership.
    pub fn open_regular_read_write(path: impl AsRef<Path>) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(FfsError::UnsupportedFeature(
                "writable image opening requires an offline regular file".to_owned(),
            ));
        }
        file.try_lock()
            .map_err(|error| FfsError::Io(std::io::Error::other(error)))?;
        Self::from_file(file, true)
    }

    fn from_file(file: File, writable: bool) -> Result<Self> {
        let block_device = file.metadata()?.file_type().is_block_device();
        let len = backing_len(&file)?;
        // Declare the access pattern so the kernel sizes its read-ahead window
        // for our bulk reads (cold-read lever; inert when warm). Advisory: any
        // error is ignored — it never affects correctness.
        if let Some(advice) = file_device_open_fadvise() {
            use std::os::unix::io::AsRawFd;
            let _ = nix::fcntl::posix_fadvise(file.as_raw_fd(), 0, 0, advice);
        }
        Ok(Self {
            file: Arc::new(file),
            len,
            writable,
            block_device,
            sync_state: Arc::new(FileDeviceSyncState {
                write_epoch: AtomicU64::new(1),
                synced_epoch: AtomicU64::new(0),
                flushes_issued: AtomicU64::new(0),
                flushes_elided: AtomicU64::new(0),
            }),
        })
    }

    #[must_use]
    pub fn file(&self) -> &Arc<File> {
        &self.file
    }

    /// Test-only view of `(write_epoch, synced_epoch)` for the clean-sync
    /// skip invariant.
    #[cfg(test)]
    fn sync_epochs(&self) -> (u64, u64) {
        (
            self.sync_state.write_epoch.load(Ordering::Acquire),
            self.sync_state.synced_epoch.load(Ordering::Acquire),
        )
    }
}

impl ByteDevice for FileByteDevice {
    fn len_bytes(&self) -> u64 {
        self.len
    }

    fn supports_vectored_reads(&self) -> bool {
        true
    }

    fn preserves_read_exact_at_destination_on_error(&self) -> bool {
        true
    }

    fn preserves_read_vectored_destinations_on_error(&self) -> bool {
        true
    }

    fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
        cx_checkpoint(cx)?;
        if buf.is_empty() {
            cx_checkpoint(cx)?;
            return Ok(());
        }
        let end = offset
            .0
            .checked_add(
                u64::try_from(buf.len())
                    .map_err(|_| FfsError::Format("read length overflows u64".to_owned()))?,
            )
            .ok_or_else(|| FfsError::Format("read range overflows u64".to_owned()))?;
        if end > self.len {
            return Err(FfsError::Format(format!(
                "read out of bounds: offset={offset} len={} file_len={}",
                buf.len(),
                self.len
            )));
        }

        staged_file_read(
            cx,
            buf.len(),
            |staging| self.file.read_exact_at(staging, offset.0),
            |staging| buf.copy_from_slice(staging),
        )
    }

    fn read_exact_at_volatile(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
        cx_checkpoint(cx)?;
        if buf.is_empty() {
            cx_checkpoint(cx)?;
            return Ok(());
        }
        let end = offset
            .0
            .checked_add(
                u64::try_from(buf.len())
                    .map_err(|_| FfsError::Format("read length overflows u64".to_owned()))?,
            )
            .ok_or_else(|| FfsError::Format("read range overflows u64".to_owned()))?;
        if end > self.len {
            return Err(FfsError::Format(format!(
                "read out of bounds: offset={offset} len={} file_len={}",
                buf.len(),
                self.len
            )));
        }
        // The caller discards `buf` on error, so there is no destination to
        // preserve: read straight into it — no staging buffer, no post-read copy,
        // and no length-recheck fstat. On success the bytes are identical to
        // `read_exact_at`; on a short backing read `buf` may be partially written,
        // which the caller drops.
        self.file.read_exact_at(buf, offset.0)?;
        cx_checkpoint(cx)?;
        Ok(())
    }

    fn read_vectored_exact_at(
        &self,
        cx: &Cx,
        offset: ByteOffset,
        bufs: &mut [IoSliceMut<'_>],
    ) -> Result<()> {
        cx_checkpoint(cx)?;
        let total_len = bufs.iter().try_fold(0_usize, |total, buf| {
            total
                .checked_add(buf.len())
                .ok_or_else(|| FfsError::Format("read length overflows usize".to_owned()))
        })?;
        if total_len == 0 {
            cx_checkpoint(cx)?;
            return Ok(());
        }
        let end = offset
            .0
            .checked_add(
                u64::try_from(total_len)
                    .map_err(|_| FfsError::Format("read length overflows u64".to_owned()))?,
            )
            .ok_or_else(|| FfsError::Format("read range overflows u64".to_owned()))?;
        if end > self.len {
            return Err(FfsError::Format(format!(
                "read out of bounds: offset={offset} len={total_len} file_len={}",
                self.len
            )));
        }

        staged_file_read(
            cx,
            total_len,
            |staging| self.file.read_exact_at(staging, offset.0),
            |staging| {
                let mut copied = 0;
                for buf in bufs {
                    // The total was checked before I/O. Publication is now
                    // infallible, including empty and more-than-IOV_MAX vectors.
                    let end = copied + buf.len();
                    buf.copy_from_slice(&staging[copied..end]);
                    copied = end;
                }
            },
        )
    }

    fn write_all_at(&self, cx: &Cx, offset: ByteOffset, buf: &[u8]) -> Result<()> {
        cx_checkpoint(cx)?;
        if buf.is_empty() {
            cx_checkpoint(cx)?;
            return Ok(());
        }
        if !self.writable {
            return Err(FfsError::PermissionDenied);
        }
        let end = offset
            .0
            .checked_add(
                u64::try_from(buf.len())
                    .map_err(|_| FfsError::Format("write length overflows u64".to_owned()))?,
            )
            .ok_or_else(|| FfsError::Format("write range overflows u64".to_owned()))?;
        if end > self.len {
            return Err(FfsError::Format(format!(
                "write out of bounds: offset={offset} len={} file_len={}",
                buf.len(),
                self.len
            )));
        }

        let write_result = self.file.write_all_at(buf, offset.0);
        // Advance the write epoch before surfacing any error: a failed
        // `write_all_at` may have partially written, so it must dirty the
        // device exactly like a success — `sync` can then never treat a
        // partial write as clean. Once the write succeeds, bytes are already
        // published to the backing file; do not turn late cancellation into a
        // false failure (cancellation remains pending for the next request).
        self.sync_state.write_epoch.fetch_add(1, Ordering::Release);
        write_result?;
        Ok(())
    }

    fn write_vectored_all_at(&self, cx: &Cx, offset: ByteOffset, bufs: &[&[u8]]) -> Result<()> {
        cx_checkpoint(cx)?;
        let total_len = bufs.iter().try_fold(0_usize, |total, buf| {
            total
                .checked_add(buf.len())
                .ok_or_else(|| FfsError::Format("write length overflows usize".to_owned()))
        })?;
        if total_len == 0 {
            cx_checkpoint(cx)?;
            return Ok(());
        }
        if !self.writable {
            return Err(FfsError::PermissionDenied);
        }
        let end = offset
            .0
            .checked_add(
                u64::try_from(total_len)
                    .map_err(|_| FfsError::Format("write length overflows u64".to_owned()))?,
            )
            .ok_or_else(|| FfsError::Format("write range overflows u64".to_owned()))?;
        if end > self.len {
            return Err(FfsError::Format(format!(
                "write out of bounds: offset={offset} len={total_len} file_len={}",
                self.len
            )));
        }

        // Gather straight from the caller's buffers with positioned `pwritev`,
        // batched at IOV_MAX because a 64 MiB flush run is 16,384 blocks and the
        // kernel accepts 1024 iovecs per call (measured; `iovprobe.c`). Sixteen
        // syscalls still beat one `memcpy` of 64 MiB by ~1.28x.
        //
        // The epoch is advanced ONCE, before any error is surfaced, exactly as the
        // scalar path does and for the same reason: a partial gather has dirtied
        // the device and `sync` must never treat it as clean.
        let mut written = 0_usize;
        let mut index = 0_usize;
        let mut result = Ok(());
        while index < bufs.len() {
            let batch_end = (index + FILE_DEVICE_PREADV_IOV_MAX).min(bufs.len());
            let slices: Vec<std::io::IoSlice<'_>> = bufs[index..batch_end]
                .iter()
                .map(|buf| std::io::IoSlice::new(buf))
                .collect();
            let batch_len: usize = bufs[index..batch_end].iter().map(|buf| buf.len()).sum();
            let Ok(off) = i64::try_from(offset.0 + written as u64) else {
                result = Err(FfsError::Format("write offset overflows i64".to_owned()));
                break;
            };
            match nix::sys::uio::pwritev(self.file.as_ref(), &slices, off)
                .map_err(std::io::Error::from)
            {
                Ok(n) if n == batch_len => {
                    written += n;
                    index = batch_end;
                }
                Ok(n) => {
                    // A short gather has still dirtied the device; the epoch bump
                    // below covers it, and `written` is not needed past this point.
                    result = Err(FfsError::Io(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        format!("short vectored write: got {n} of {batch_len} bytes"),
                    )));
                    break;
                }
                Err(e) => {
                    result = Err(FfsError::Io(e));
                    break;
                }
            }
        }
        self.sync_state.write_epoch.fetch_add(1, Ordering::Release);
        result?;
        Ok(())
    }

    /// A writable regular file: discard punches holes, so a trimmed image
    /// gives its free space back to the host. A block special would need
    /// BLKDISCARD, which has no safe binding here.
    fn supports_discard(&self) -> bool {
        self.writable && !self.block_device
    }

    fn discard(&self, cx: &Cx, offset: ByteOffset, len: u64) -> Result<()> {
        use std::os::unix::io::AsRawFd;
        cx_checkpoint(cx)?;
        let end = offset
            .0
            .checked_add(len)
            .filter(|&end| end <= self.len)
            .ok_or_else(|| FfsError::Format("discard range past the device end".into()))?;
        let off = i64::try_from(offset.0)
            .map_err(|_| FfsError::Format("discard offset exceeds off_t".into()))?;
        let length = i64::try_from(end - offset.0)
            .map_err(|_| FfsError::Format("discard length exceeds off_t".into()))?;
        nix::fcntl::fallocate(
            self.file.as_raw_fd(),
            nix::fcntl::FallocateFlags::FALLOC_FL_PUNCH_HOLE
                | nix::fcntl::FallocateFlags::FALLOC_FL_KEEP_SIZE,
            off,
            length,
        )
        .map_err(|errno| FfsError::Io(std::io::Error::from_raw_os_error(errno as i32)))?;
        // A punched range changes what the file holds, like a write.
        self.sync_state.write_epoch.fetch_add(1, Ordering::Release);
        Ok(())
    }

    fn sync(&self, cx: &Cx) -> Result<()> {
        cx_checkpoint(cx)?;
        let observed = self.sync_state.write_epoch.load(Ordering::Acquire);
        if file_device_clean_sync_skip()
            && observed == self.sync_state.synced_epoch.load(Ordering::Acquire)
        {
            // No write syscall has been attempted through this device (or any
            // clone) since the last successful `sync_all`, so there is nothing
            // new to make durable: POSIX fsync only covers writes completed
            // before the call, and every completed write advanced the epoch
            // before its caller could observe completion. Skipping the syscall
            // saves the storage cache-flush (~400us on this class of host)
            // that dominates no-op durability boundaries (unchanged-directory
            // fsyncdir storms).
            self.sync_state
                .flushes_elided
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        // `sync_data` (fdatasync), NOT `sync_all` (fsync): this device CANNOT
        // extend the backing file, so there is no host-inode metadata the data
        // depends on.
        //
        // `fsync` persists the file's data AND its inode metadata — size, mtime,
        // ctime. `fdatasync` persists the data plus only the metadata required to
        // READ that data back, which is the file size. The difference matters
        // because on a journalling host filesystem the extra inode update is a
        // separate journal transaction and a second cache flush, and this row is
        // dominated by exactly that: fsync/journal commit measures 8 x 4 KiB
        // write+fsync at 200.5 ms against the kernel's 101.5 ms — `1.976308x`,
        // suspiciously close to paying two flushes where the incumbent pays one.
        //
        // WHY IT IS SOUND HERE, which is a property of this device and not a
        // general claim about fdatasync. `write_at` bounds every write against
        // `self.len` and returns `Format("write out of bounds")` past it, and
        // `self.len` is assigned once at construction and never reassigned. So
        // the file's SIZE cannot change through this device: the one piece of
        // metadata `fdatasync` is obliged to persist is already stable, and the
        // pieces it omits (mtime, ctime) are not required to retrieve the data.
        // If a future change ever lets this device grow the file, this must go
        // back to `sync_all` — the test below pins the invariant so that change
        // fails loudly rather than silently losing a size update.
        self.file.sync_data()?;
        self.sync_state
            .flushes_issued
            .fetch_add(1, Ordering::Relaxed);
        // Publish at most the pre-sync observation; `fetch_max` keeps a
        // concurrent sync that observed a newer epoch from being regressed.
        // The durability barrier has already completed; leave any late
        // cancellation pending for the next request instead of falsifying the
        // committed sync outcome.
        self.sync_state
            .synced_epoch
            .fetch_max(observed, Ordering::AcqRel);
        Ok(())
    }
}

impl<D: ByteDevice + ?Sized> ByteDevice for Arc<D> {
    fn len_bytes(&self) -> u64 {
        (**self).len_bytes()
    }

    fn supports_vectored_reads(&self) -> bool {
        (**self).supports_vectored_reads()
    }

    fn preserves_read_exact_at_destination_on_error(&self) -> bool {
        (**self).preserves_read_exact_at_destination_on_error()
    }

    fn preserves_read_vectored_destinations_on_error(&self) -> bool {
        (**self).preserves_read_vectored_destinations_on_error()
    }

    fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
        (**self).read_exact_at(cx, offset, buf)
    }

    fn read_exact_at_volatile(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
        (**self).read_exact_at_volatile(cx, offset, buf)
    }

    fn read_vectored_exact_at(
        &self,
        cx: &Cx,
        offset: ByteOffset,
        bufs: &mut [IoSliceMut<'_>],
    ) -> Result<()> {
        (**self).read_vectored_exact_at(cx, offset, bufs)
    }

    fn write_all_at(&self, cx: &Cx, offset: ByteOffset, buf: &[u8]) -> Result<()> {
        (**self).write_all_at(cx, offset, buf)
    }

    fn write_vectored_all_at(&self, cx: &Cx, offset: ByteOffset, bufs: &[&[u8]]) -> Result<()> {
        (**self).write_vectored_all_at(cx, offset, bufs)
    }

    fn sync(&self, cx: &Cx) -> Result<()> {
        (**self).sync(cx)
    }

    fn begin_durability_commit(&self, cx: &Cx) -> Result<()> {
        (**self).begin_durability_commit(cx)
    }

    fn complete_durability_commit(&self) {
        (**self).complete_durability_commit();
    }

    fn abort_durability_commit(&self) {
        (**self).abort_durability_commit();
    }

    fn supports_discard(&self) -> bool {
        (**self).supports_discard()
    }

    fn discard(&self, cx: &Cx, offset: ByteOffset, len: u64) -> Result<()> {
        (**self).discard(cx, offset, len)
    }
}

impl<D: ByteDevice + ?Sized> ByteDevice for Box<D> {
    fn len_bytes(&self) -> u64 {
        (**self).len_bytes()
    }

    fn supports_vectored_reads(&self) -> bool {
        (**self).supports_vectored_reads()
    }

    fn preserves_read_exact_at_destination_on_error(&self) -> bool {
        (**self).preserves_read_exact_at_destination_on_error()
    }

    fn preserves_read_vectored_destinations_on_error(&self) -> bool {
        (**self).preserves_read_vectored_destinations_on_error()
    }

    fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
        (**self).read_exact_at(cx, offset, buf)
    }

    fn read_exact_at_volatile(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
        (**self).read_exact_at_volatile(cx, offset, buf)
    }

    fn read_vectored_exact_at(
        &self,
        cx: &Cx,
        offset: ByteOffset,
        bufs: &mut [IoSliceMut<'_>],
    ) -> Result<()> {
        (**self).read_vectored_exact_at(cx, offset, bufs)
    }

    fn write_all_at(&self, cx: &Cx, offset: ByteOffset, buf: &[u8]) -> Result<()> {
        (**self).write_all_at(cx, offset, buf)
    }

    fn write_vectored_all_at(&self, cx: &Cx, offset: ByteOffset, bufs: &[&[u8]]) -> Result<()> {
        (**self).write_vectored_all_at(cx, offset, bufs)
    }

    fn sync(&self, cx: &Cx) -> Result<()> {
        (**self).sync(cx)
    }

    fn begin_durability_commit(&self, cx: &Cx) -> Result<()> {
        (**self).begin_durability_commit(cx)
    }

    fn complete_durability_commit(&self) {
        (**self).complete_durability_commit();
    }

    fn abort_durability_commit(&self) {
        (**self).abort_durability_commit();
    }

    fn supports_discard(&self) -> bool {
        (**self).supports_discard()
    }

    fn discard(&self, cx: &Cx, offset: ByteOffset, len: u64) -> Result<()> {
        (**self).discard(cx, offset, len)
    }
}

/// Number of striped locks used by [`VolumeDevice`] to serialize sub-sector
/// read-modify-write updates without a global volume lock (`CORE-01`).
pub const VOLUME_DEVICE_RMW_STRIPES: usize = 64;

/// Default logical and physical sector size for [`VolumeDevice`].
pub const DEFAULT_VOLUME_SECTOR_SIZE: u32 = 512;

fn is_supported_sector_size(size: u32) -> bool {
    (512..=65_536).contains(&size) && size.is_power_of_two()
}

fn validate_volume_sector_sizes(logical_sector_size: u32, physical_sector_size: u32) -> Result<()> {
    if !is_supported_sector_size(logical_sector_size) {
        return Err(FfsError::Format(format!(
            "invalid logical sector size {logical_sector_size}: expected power of two in 512..=65536"
        )));
    }
    if !is_supported_sector_size(physical_sector_size) || physical_sector_size < logical_sector_size
    {
        return Err(FfsError::Format(format!(
            "invalid physical sector size {physical_sector_size}: expected power of two in {logical_sector_size}..=65536"
        )));
    }
    Ok(())
}

/// Bounded volume slice over a [`ByteDevice`] with sector geometry and
/// striped sub-sector Read-Modify-Write serialization (`CORE-01`).
///
/// Every read and write is bounds-checked against `self.length` **before**
/// translating `self.base + offset`, preventing adjacent-partition reads or
/// writes on multi-partition disk images. Unaligned sub-sector writes (such as
/// 2-byte FAT16 entry updates or 32-byte directory slot writes) are serialized
/// across 64 striped sector locks while sector-aligned writes pass directly
/// through without extra copying.
#[derive(Debug)]
pub struct VolumeDevice<D> {
    device: D,
    base: u64,
    length: u64,
    logical_sector_size: u32,
    physical_sector_size: u32,
    read_only: bool,
    rmw_stripes: Arc<[Mutex<()>; VOLUME_DEVICE_RMW_STRIPES]>,
    rmw_operations: Arc<AtomicU64>,
    passthrough_writes: Arc<AtomicU64>,
}

impl<D: Clone> Clone for VolumeDevice<D> {
    fn clone(&self) -> Self {
        Self {
            device: self.device.clone(),
            base: self.base,
            length: self.length,
            logical_sector_size: self.logical_sector_size,
            physical_sector_size: self.physical_sector_size,
            read_only: self.read_only,
            rmw_stripes: Arc::clone(&self.rmw_stripes),
            rmw_operations: Arc::clone(&self.rmw_operations),
            passthrough_writes: Arc::clone(&self.passthrough_writes),
        }
    }
}

impl<D: ByteDevice> VolumeDevice<D> {
    /// Construct a writable bounded volume over `device`.
    pub fn new(
        device: D,
        base: u64,
        length: u64,
        logical_sector_size: u32,
        physical_sector_size: u32,
    ) -> Result<Self> {
        Self::with_mode(
            device,
            base,
            length,
            logical_sector_size,
            physical_sector_size,
            false,
        )
    }

    /// Construct a read-only bounded volume over `device`.
    pub fn new_read_only(
        device: D,
        base: u64,
        length: u64,
        logical_sector_size: u32,
        physical_sector_size: u32,
    ) -> Result<Self> {
        Self::with_mode(
            device,
            base,
            length,
            logical_sector_size,
            physical_sector_size,
            true,
        )
    }

    /// Construct a bounded volume from `(base, optional_length)` with 512-byte
    /// default sector geometry. When `length` is `None`, the volume spans the
    /// remainder of `device`.
    pub fn from_range(device: D, base: u64, length: Option<u64>, read_only: bool) -> Result<Self> {
        let backing_len = device.len_bytes();
        let resolved_len = match length {
            Some(explicit) => explicit,
            None => backing_len.checked_sub(base).ok_or_else(|| {
                FfsError::Format(format!(
                    "volume base {base} exceeds backing length {backing_len}"
                ))
            })?,
        };
        Self::with_mode(
            device,
            base,
            resolved_len,
            DEFAULT_VOLUME_SECTOR_SIZE,
            DEFAULT_VOLUME_SECTOR_SIZE,
            read_only,
        )
    }

    fn with_mode(
        device: D,
        base: u64,
        length: u64,
        logical_sector_size: u32,
        physical_sector_size: u32,
        read_only: bool,
    ) -> Result<Self> {
        validate_volume_sector_sizes(logical_sector_size, physical_sector_size)?;
        let backing_len = device.len_bytes();
        let end = base
            .checked_add(length)
            .ok_or_else(|| FfsError::Format("volume range overflows u64".to_owned()))?;
        if end > backing_len {
            return Err(FfsError::Format(format!(
                "volume range [{base}, {end}) exceeds backing length {backing_len}"
            )));
        }
        Ok(Self {
            device,
            base,
            length,
            logical_sector_size,
            physical_sector_size,
            read_only,
            rmw_stripes: Arc::new(std::array::from_fn(|_| Mutex::new(()))),
            rmw_operations: Arc::new(AtomicU64::new(0)),
            passthrough_writes: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Physical byte offset of the volume start on the underlying device.
    #[must_use]
    pub const fn base(&self) -> u64 {
        self.base
    }

    /// Logical sector size in bytes.
    #[must_use]
    pub const fn logical_sector_size(&self) -> u32 {
        self.logical_sector_size
    }

    /// Physical sector size in bytes.
    #[must_use]
    pub const fn physical_sector_size(&self) -> u32 {
        self.physical_sector_size
    }

    /// Whether write operations are refused with [`FfsError::ReadOnly`].
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Reference to the underlying [`ByteDevice`].
    #[must_use]
    pub const fn inner(&self) -> &D {
        &self.device
    }

    /// Consume the volume wrapper and return the underlying [`ByteDevice`].
    #[must_use]
    pub fn into_inner(self) -> D {
        self.device
    }

    /// Number of unaligned sub-sector read-modify-write operations executed.
    #[must_use]
    pub fn rmw_operations(&self) -> u64 {
        self.rmw_operations.load(Ordering::Relaxed)
    }

    /// Number of sector-aligned passthrough writes executed without RMW staging.
    #[must_use]
    pub fn passthrough_writes(&self) -> u64 {
        self.passthrough_writes.load(Ordering::Relaxed)
    }

    fn stripe_indices_for_sectors(first_sector: u64, last_sector: u64) -> Vec<usize> {
        let span = last_sector.saturating_sub(first_sector).saturating_add(1);
        if span >= VOLUME_DEVICE_RMW_STRIPES as u64 {
            return (0..VOLUME_DEVICE_RMW_STRIPES).collect();
        }
        let mut indices = Vec::with_capacity(span as usize);
        for sector in first_sector..=last_sector {
            #[expect(clippy::cast_possible_truncation)]
            let stripe = (sector % (VOLUME_DEVICE_RMW_STRIPES as u64)) as usize;
            indices.push(stripe);
        }
        indices.sort_unstable();
        indices.dedup();
        indices
    }
}

impl<D: ByteDevice> ByteDevice for VolumeDevice<D> {
    fn len_bytes(&self) -> u64 {
        self.length
    }

    fn preserves_read_exact_at_destination_on_error(&self) -> bool {
        self.device.preserves_read_exact_at_destination_on_error()
    }

    fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
        cx_checkpoint(cx)?;
        let len_u64 = u64::try_from(buf.len())
            .map_err(|_| FfsError::Format("volume read length overflows u64".to_owned()))?;
        let rel_end = offset
            .0
            .checked_add(len_u64)
            .ok_or_else(|| FfsError::Format("volume read range overflows u64".to_owned()))?;
        if rel_end > self.length {
            return Err(FfsError::Format(format!(
                "volume read out of bounds: offset={offset} len={len_u64} volume_len={}",
                self.length
            )));
        }
        if buf.is_empty() {
            cx_checkpoint(cx)?;
            return Ok(());
        }
        let phys_offset = self.base.checked_add(offset.0).ok_or_else(|| {
            FfsError::Format("volume physical read offset overflows u64".to_owned())
        })?;
        // The underlying device owns the publication boundary; do not turn a
        // completed read into `Cancelled` after `buf` has already been filled.
        self.device.read_exact_at(cx, ByteOffset(phys_offset), buf)
    }

    fn write_all_at(&self, cx: &Cx, offset: ByteOffset, buf: &[u8]) -> Result<()> {
        cx_checkpoint(cx)?;
        if self.read_only {
            return Err(FfsError::ReadOnly);
        }
        let len_u64 = u64::try_from(buf.len())
            .map_err(|_| FfsError::Format("volume write length overflows u64".to_owned()))?;
        let rel_end = offset
            .0
            .checked_add(len_u64)
            .ok_or_else(|| FfsError::Format("volume write range overflows u64".to_owned()))?;
        if rel_end > self.length {
            return Err(FfsError::Format(format!(
                "volume write out of bounds: offset={offset} len={len_u64} volume_len={}",
                self.length
            )));
        }
        if buf.is_empty() {
            cx_checkpoint(cx)?;
            return Ok(());
        }

        let sector_bytes = u64::from(self.logical_sector_size);
        let first_sector = offset.0 / sector_bytes;
        let last_sector = (rel_end - 1) / sector_bytes;
        let stripe_indices = Self::stripe_indices_for_sectors(first_sector, last_sector);
        let mut guards = Vec::with_capacity(stripe_indices.len());
        for stripe in stripe_indices {
            guards.push(self.rmw_stripes[stripe].lock());
        }

        let phys_offset = self.base.checked_add(offset.0).ok_or_else(|| {
            FfsError::Format("volume physical write offset overflows u64".to_owned())
        })?;

        // Zero-copy passthrough when the write is aligned to `logical_sector_size`.
        if offset.0.is_multiple_of(sector_bytes) && len_u64.is_multiple_of(sector_bytes) {
            self.device.write_all_at(cx, ByteOffset(phys_offset), buf)?;
            self.passthrough_writes.fetch_add(1, Ordering::Relaxed);
            drop(guards);
            return Ok(());
        }

        // Sub-sector or unaligned write: stage Read-Modify-Write clamped strictly
        // to `[0, self.length)` so adjacent partitions are never read or written.
        let window_start = first_sector * sector_bytes;
        let window_end = ((last_sector + 1) * sector_bytes).min(self.length);
        let window_len = usize::try_from(window_end - window_start)
            .map_err(|_| FfsError::Format("volume RMW window overflows usize".to_owned()))?;
        let head_pad = usize::try_from(offset.0 - window_start)
            .map_err(|_| FfsError::Format("volume RMW head offset overflows usize".to_owned()))?;
        let phys_window_start = self.base.checked_add(window_start).ok_or_else(|| {
            FfsError::Format("volume physical RMW offset overflows u64".to_owned())
        })?;

        let mut stage = vec![0_u8; window_len];
        if first_sector == last_sector {
            self.device
                .read_exact_at(cx, ByteOffset(phys_window_start), &mut stage)?;
        } else {
            let sector_usize = self.logical_sector_size as usize;
            if head_pad > 0 {
                let head_read_len = sector_usize.min(window_len);
                self.device.read_exact_at(
                    cx,
                    ByteOffset(phys_window_start),
                    &mut stage[..head_read_len],
                )?;
            }
            if rel_end < window_end {
                let tail_rel_start = last_sector * sector_bytes;
                let tail_offset_in_stage =
                    usize::try_from(tail_rel_start - window_start).map_err(|_| {
                        FfsError::Format("volume RMW tail offset overflows usize".to_owned())
                    })?;
                let phys_tail_start = self.base.checked_add(tail_rel_start).ok_or_else(|| {
                    FfsError::Format("volume physical tail RMW offset overflows u64".to_owned())
                })?;
                self.device.read_exact_at(
                    cx,
                    ByteOffset(phys_tail_start),
                    &mut stage[tail_offset_in_stage..],
                )?;
            }
        }

        stage[head_pad..head_pad + buf.len()].copy_from_slice(buf);
        // Observe any cancellation requested during the pre-write RMW reads
        // before mutating the backing device; once `write_all_at` succeeds,
        // keep the completed write outcome and leave late cancellation pending.
        cx_checkpoint(cx)?;
        self.device
            .write_all_at(cx, ByteOffset(phys_window_start), &stage)?;
        self.rmw_operations.fetch_add(1, Ordering::Relaxed);
        drop(guards);
        Ok(())
    }

    fn sync(&self, cx: &Cx) -> Result<()> {
        cx_checkpoint(cx)?;
        if self.read_only {
            return Ok(());
        }
        self.device.sync(cx)
    }

    fn begin_durability_commit(&self, cx: &Cx) -> Result<()> {
        cx_checkpoint(cx)?;
        if self.read_only {
            return Err(FfsError::ReadOnly);
        }
        self.device.begin_durability_commit(cx)
    }

    fn complete_durability_commit(&self) {
        if !self.read_only {
            self.device.complete_durability_commit();
        }
    }

    fn abort_durability_commit(&self) {
        if !self.read_only {
            self.device.abort_durability_commit();
        }
    }
}

/// Operation kind targeted by a [`SectorFaultRule`] (`CORE-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectorFaultOp {
    Read,
    Write,
    Sync,
}

/// Fault action injected by [`SectorFaultDevice`] (`CORE-05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SectorFaultAction {
    /// Fail the operation with `io::ErrorKind::Other` without applying new writes.
    FailIo,
    /// Transfer only the first `bytes` bytes and return a short read/write error.
    ShortTransfer { bytes: usize },
    /// Tear a write or sync after `keep_sectors` sectors and return an I/O error.
    TornWrite { keep_sectors: u64 },
    /// Corrupt a read buffer by XORing `buf[byte_offset]` with `xor_mask`.
    BitRot { byte_offset: usize, xor_mask: u8 },
}

/// Deterministic fault rule evaluated by [`SectorFaultDevice`] (`CORE-05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectorFaultRule {
    pub op: SectorFaultOp,
    /// Optional `[start_sector, end_sector)` filter. `None` matches any sector.
    pub sector_range: Option<(u64, u64)>,
    /// Optional 0-based match ordinal on this rule (`Some(0)` fires on first match
    /// and consumes the rule; `None` fires on every matching operation).
    pub trigger_on_match: Option<u64>,
    pub action: SectorFaultAction,
}

#[derive(Debug, Default)]
struct SectorFaultState {
    pending_sectors: std::collections::BTreeMap<u64, Vec<u8>>,
    bit_rot: std::collections::BTreeMap<u64, u8>,
    rules: Vec<(SectorFaultRule, u64)>,
}

/// Shared deterministic fault-injecting [`ByteDevice`] with separate volatile
/// (`pending`) and durable (`inner`) state (`CORE-05`).
///
/// Writes are staged in `pending_sectors` until [`ByteDevice::sync`] flushes them
/// to `inner`. Calling [`SectorFaultDevice::crash`] discards all unflushed
/// sectors since the last successful `sync()`, modeling power loss / crash
/// recovery deterministically across FAT, NTFS, ZFS, ext4, and btrfs tests.
#[derive(Debug)]
pub struct SectorFaultDevice<D> {
    inner: D,
    sector_size: u32,
    state: Arc<Mutex<SectorFaultState>>,
    read_count: Arc<AtomicU64>,
    write_count: Arc<AtomicU64>,
    sync_count: Arc<AtomicU64>,
}

impl<D: Clone> Clone for SectorFaultDevice<D> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            sector_size: self.sector_size,
            state: Arc::clone(&self.state),
            read_count: Arc::clone(&self.read_count),
            write_count: Arc::clone(&self.write_count),
            sync_count: Arc::clone(&self.sync_count),
        }
    }
}

impl<D: ByteDevice> SectorFaultDevice<D> {
    /// Wrap `inner` in a deterministic fault-injecting device with `sector_size`
    /// sector granularity.
    pub fn new(inner: D, sector_size: u32) -> Result<Self> {
        validate_volume_sector_sizes(sector_size, sector_size)?;
        Ok(Self {
            inner,
            sector_size,
            state: Arc::new(Mutex::new(SectorFaultState::default())),
            read_count: Arc::new(AtomicU64::new(0)),
            write_count: Arc::new(AtomicU64::new(0)),
            sync_count: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Reference to the durable backing device.
    #[must_use]
    pub const fn inner(&self) -> &D {
        &self.inner
    }

    /// Consume the fault wrapper and return the durable backing device.
    #[must_use]
    pub fn into_inner(self) -> D {
        self.inner
    }

    /// Add a deterministic fault rule.
    pub fn add_rule(&self, rule: SectorFaultRule) {
        self.state.lock().rules.push((rule, 0));
    }

    /// Clear all scheduled fault rules.
    pub fn clear_rules(&self) {
        self.state.lock().rules.clear();
    }

    /// Inject persistent bit-rot at `byte_offset` by XORing subsequent reads with `xor_mask`.
    pub fn inject_bit_rot(&self, byte_offset: ByteOffset, xor_mask: u8) {
        let mut state = self.state.lock();
        if xor_mask == 0 {
            state.bit_rot.remove(&byte_offset.0);
        } else {
            *state.bit_rot.entry(byte_offset.0).or_insert(0) ^= xor_mask;
        }
    }

    /// Clear all persistent bit-rot injections.
    pub fn clear_bit_rot(&self) {
        self.state.lock().bit_rot.clear();
    }

    /// Simulate a power loss / crash: discard all unflushed writes since the
    /// last successful `sync()`, returning the number of discarded sectors.
    pub fn crash(&self) -> usize {
        let mut state = self.state.lock();
        let count = state.pending_sectors.len();
        state.pending_sectors.clear();
        count
    }

    /// Number of dirty sectors currently waiting in volatile cache before `sync()`.
    #[must_use]
    pub fn unflushed_sector_count(&self) -> usize {
        self.state.lock().pending_sectors.len()
    }

    /// Total number of `read_exact_at` calls attempted.
    #[must_use]
    pub fn read_count(&self) -> u64 {
        self.read_count.load(Ordering::Relaxed)
    }

    /// Total number of `write_all_at` calls attempted.
    #[must_use]
    pub fn write_count(&self) -> u64 {
        self.write_count.load(Ordering::Relaxed)
    }

    /// Total number of `sync` calls attempted.
    #[must_use]
    pub fn sync_count(&self) -> u64 {
        self.sync_count.load(Ordering::Relaxed)
    }

    fn match_action(
        state: &mut SectorFaultState,
        op: SectorFaultOp,
        span_sectors: Option<(u64, u64)>,
    ) -> Option<SectorFaultAction> {
        let mut matched_idx = None;
        let mut consume = false;
        let mut action = None;
        for (idx, (rule, seen)) in state.rules.iter_mut().enumerate() {
            if rule.op != op {
                continue;
            }
            if let (Some((rule_start, rule_end)), Some((op_start, op_end))) =
                (rule.sector_range, span_sectors)
                && (op_end <= rule_start || op_start >= rule_end)
            {
                continue;
            }
            let current_match = *seen;
            *seen = seen.saturating_add(1);
            match rule.trigger_on_match {
                Some(target) if target == current_match => {
                    matched_idx = Some(idx);
                    consume = true;
                    action = Some(rule.action.clone());
                    break;
                }
                None => {
                    matched_idx = Some(idx);
                    action = Some(rule.action.clone());
                    break;
                }
                Some(_) => {}
            }
        }
        if consume && let Some(idx) = matched_idx {
            state.rules.remove(idx);
        }
        action
    }

    fn read_with_overlay(
        &self,
        cx: &Cx,
        state: &SectorFaultState,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        self.inner.read_exact_at(cx, ByteOffset(offset), buf)?;
        let sector_bytes = u64::from(self.sector_size);
        let end = offset + buf.len() as u64;
        let first_sector = offset / sector_bytes;
        let last_sector = (end - 1) / sector_bytes;
        for (&sector, data) in state.pending_sectors.range(first_sector..=last_sector) {
            let sec_start = sector * sector_bytes;
            let sec_end = sec_start + data.len() as u64;
            let copy_start = offset.max(sec_start);
            let copy_end = end.min(sec_end);
            if copy_start < copy_end {
                #[expect(clippy::cast_possible_truncation)]
                let dst_off = (copy_start - offset) as usize;
                #[expect(clippy::cast_possible_truncation)]
                let src_off = (copy_start - sec_start) as usize;
                #[expect(clippy::cast_possible_truncation)]
                let copy_len = (copy_end - copy_start) as usize;
                buf[dst_off..dst_off + copy_len]
                    .copy_from_slice(&data[src_off..src_off + copy_len]);
            }
        }
        for (&rot_offset, &mask) in state.bit_rot.range(offset..end) {
            #[expect(clippy::cast_possible_truncation)]
            let idx = (rot_offset - offset) as usize;
            buf[idx] ^= mask;
        }
        Ok(())
    }

    fn stage_pending_bytes(
        &self,
        cx: &Cx,
        state: &mut SectorFaultState,
        offset: u64,
        buf: &[u8],
    ) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let sector_bytes = u64::from(self.sector_size);
        let dev_len = self.inner.len_bytes();
        let end = offset + buf.len() as u64;
        let first_sector = offset / sector_bytes;
        let last_sector = (end - 1) / sector_bytes;
        for sector in first_sector..=last_sector {
            let sec_start = sector * sector_bytes;
            let sec_end = (sec_start + sector_bytes).min(dev_len);
            #[expect(clippy::cast_possible_truncation)]
            let sec_len = (sec_end - sec_start) as usize;
            let copy_start = offset.max(sec_start);
            let copy_end = end.min(sec_end);
            #[expect(clippy::cast_possible_truncation)]
            let dst_off = (copy_start - sec_start) as usize;
            #[expect(clippy::cast_possible_truncation)]
            let src_off = (copy_start - offset) as usize;
            #[expect(clippy::cast_possible_truncation)]
            let copy_len = (copy_end - copy_start) as usize;

            if let std::collections::btree_map::Entry::Vacant(vacant) =
                state.pending_sectors.entry(sector)
            {
                let mut sector_buf = vec![0_u8; sec_len];
                if dst_off > 0 || copy_len < sec_len {
                    self.inner
                        .read_exact_at(cx, ByteOffset(sec_start), &mut sector_buf)?;
                }
                sector_buf[dst_off..dst_off + copy_len]
                    .copy_from_slice(&buf[src_off..src_off + copy_len]);
                vacant.insert(sector_buf);
            } else if let Some(sector_buf) = state.pending_sectors.get_mut(&sector) {
                sector_buf[dst_off..dst_off + copy_len]
                    .copy_from_slice(&buf[src_off..src_off + copy_len]);
            }
        }
        Ok(())
    }
}

impl<D: ByteDevice> ByteDevice for SectorFaultDevice<D> {
    fn len_bytes(&self) -> u64 {
        self.inner.len_bytes()
    }

    fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
        cx_checkpoint(cx)?;
        let len_u64 = u64::try_from(buf.len())
            .map_err(|_| FfsError::Format("read length overflows u64".to_owned()))?;
        let end = offset
            .0
            .checked_add(len_u64)
            .ok_or_else(|| FfsError::Format("read range overflows u64".to_owned()))?;
        let dev_len = self.inner.len_bytes();
        if end > dev_len {
            return Err(FfsError::Format(format!(
                "read out of bounds: offset={offset} len={len_u64} device_len={dev_len}"
            )));
        }
        self.read_count.fetch_add(1, Ordering::Relaxed);
        if buf.is_empty() {
            cx_checkpoint(cx)?;
            return Ok(());
        }
        let sector_bytes = u64::from(self.sector_size);
        let span = Some((offset.0 / sector_bytes, end.div_ceil(sector_bytes)));
        let mut state = self.state.lock();
        if let Some(action) = Self::match_action(&mut state, SectorFaultOp::Read, span) {
            match action {
                SectorFaultAction::FailIo | SectorFaultAction::TornWrite { .. } => {
                    return Err(FfsError::Io(std::io::Error::other(
                        "injected sector read fault",
                    )));
                }
                SectorFaultAction::ShortTransfer { bytes } => {
                    let actual = bytes.min(buf.len());
                    self.read_with_overlay(cx, &state, offset.0, &mut buf[..actual])?;
                    return Err(FfsError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        format!("injected short read: got {actual} of {} bytes", buf.len()),
                    )));
                }
                SectorFaultAction::BitRot {
                    byte_offset,
                    xor_mask,
                } => {
                    self.read_with_overlay(cx, &state, offset.0, buf)?;
                    if let Some(slot) = buf.get_mut(byte_offset) {
                        *slot ^= xor_mask;
                    }
                    drop(state);
                    cx_checkpoint(cx)?;
                    return Ok(());
                }
            }
        }
        self.read_with_overlay(cx, &state, offset.0, buf)?;
        drop(state);
        cx_checkpoint(cx)?;
        Ok(())
    }

    fn write_all_at(&self, cx: &Cx, offset: ByteOffset, buf: &[u8]) -> Result<()> {
        cx_checkpoint(cx)?;
        let len_u64 = u64::try_from(buf.len())
            .map_err(|_| FfsError::Format("write length overflows u64".to_owned()))?;
        let end = offset
            .0
            .checked_add(len_u64)
            .ok_or_else(|| FfsError::Format("write range overflows u64".to_owned()))?;
        let dev_len = self.inner.len_bytes();
        if end > dev_len {
            return Err(FfsError::Format(format!(
                "write out of bounds: offset={offset} len={len_u64} device_len={dev_len}"
            )));
        }
        self.write_count.fetch_add(1, Ordering::Relaxed);
        if buf.is_empty() {
            cx_checkpoint(cx)?;
            return Ok(());
        }
        let sector_bytes = u64::from(self.sector_size);
        let span = Some((offset.0 / sector_bytes, end.div_ceil(sector_bytes)));
        let mut state = self.state.lock();
        if let Some(action) = Self::match_action(&mut state, SectorFaultOp::Write, span) {
            match action {
                SectorFaultAction::FailIo | SectorFaultAction::BitRot { .. } => {
                    return Err(FfsError::Io(std::io::Error::other(
                        "injected sector write fault",
                    )));
                }
                SectorFaultAction::ShortTransfer { bytes } => {
                    let actual = bytes.min(buf.len());
                    self.stage_pending_bytes(cx, &mut state, offset.0, &buf[..actual])?;
                    return Err(FfsError::Io(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        format!(
                            "injected short write: wrote {actual} of {} bytes",
                            buf.len()
                        ),
                    )));
                }
                SectorFaultAction::TornWrite { keep_sectors } => {
                    let keep_bytes = usize::try_from(
                        keep_sectors
                            .saturating_mul(sector_bytes)
                            .min(buf.len() as u64),
                    )
                    .unwrap_or(buf.len());
                    self.stage_pending_bytes(cx, &mut state, offset.0, &buf[..keep_bytes])?;
                    return Err(FfsError::Io(std::io::Error::other(format!(
                        "injected torn write after {keep_sectors} sectors ({keep_bytes} bytes)"
                    ))));
                }
            }
        }
        self.stage_pending_bytes(cx, &mut state, offset.0, buf)?;
        drop(state);
        cx_checkpoint(cx)?;
        Ok(())
    }

    fn sync(&self, cx: &Cx) -> Result<()> {
        cx_checkpoint(cx)?;
        self.sync_count.fetch_add(1, Ordering::Relaxed);
        let mut state = self.state.lock();
        if let Some(action) = Self::match_action(&mut state, SectorFaultOp::Sync, None) {
            match action {
                SectorFaultAction::FailIo | SectorFaultAction::BitRot { .. } => {
                    return Err(FfsError::Io(std::io::Error::other(
                        "injected sector sync fault",
                    )));
                }
                SectorFaultAction::TornWrite { keep_sectors } => {
                    let sector_bytes = u64::from(self.sector_size);
                    #[expect(clippy::cast_possible_truncation)]
                    let limit = keep_sectors as usize;
                    let keys: Vec<u64> =
                        state.pending_sectors.keys().take(limit).copied().collect();
                    for sector in keys {
                        if let Some(bytes) = state.pending_sectors.remove(&sector) {
                            self.inner.write_all_at(
                                cx,
                                ByteOffset(sector * sector_bytes),
                                &bytes,
                            )?;
                        }
                    }
                    self.inner.sync(cx)?;
                    return Err(FfsError::Io(std::io::Error::other(format!(
                        "injected partial sync fault after {keep_sectors} sectors"
                    ))));
                }
                SectorFaultAction::ShortTransfer { bytes } => {
                    let sector_bytes = u64::from(self.sector_size);
                    let keep_sectors = (bytes as u64) / sector_bytes;
                    #[expect(clippy::cast_possible_truncation)]
                    let limit = keep_sectors as usize;
                    let keys: Vec<u64> =
                        state.pending_sectors.keys().take(limit).copied().collect();
                    for sector in keys {
                        if let Some(sector_buf) = state.pending_sectors.remove(&sector) {
                            self.inner.write_all_at(
                                cx,
                                ByteOffset(sector * sector_bytes),
                                &sector_buf,
                            )?;
                        }
                    }
                    self.inner.sync(cx)?;
                    return Err(FfsError::Io(std::io::Error::other(
                        "injected partial sync transfer fault",
                    )));
                }
            }
        }
        let sector_bytes = u64::from(self.sector_size);
        let pending = std::mem::take(&mut state.pending_sectors);
        for (sector, bytes) in pending {
            self.inner
                .write_all_at(cx, ByteOffset(sector * sector_bytes), &bytes)?;
        }
        drop(state);
        self.inner.sync(cx)?;
        cx_checkpoint(cx)?;
        Ok(())
    }

    fn begin_durability_commit(&self, cx: &Cx) -> Result<()> {
        self.inner.begin_durability_commit(cx)
    }

    fn complete_durability_commit(&self) {
        self.inner.complete_durability_commit();
    }

    fn abort_durability_commit(&self) {
        self.inner.abort_durability_commit();
    }
}

/// Block-addressed I/O interface.
pub trait BlockDevice: Send + Sync {
    /// Read a block by number.
    fn read_block(&self, cx: &Cx, block: BlockNumber) -> Result<BlockBuf>;

    /// Returns true when `read_contiguous_blocks` is expected to reduce device
    /// I/O operations compared with scalar `read_block` calls.
    fn supports_contiguous_reads(&self) -> bool {
        false
    }

    /// Read a contiguous block range starting at `start` into `bufs`.
    ///
    /// Implementations may override this to collapse adjacent block reads into
    /// one device I/O. The default preserves scalar `read_block` semantics.
    fn read_contiguous_blocks(
        &self,
        cx: &Cx,
        start: BlockNumber,
        bufs: &mut [BlockBuf],
    ) -> Result<()> {
        cx_checkpoint(cx)?;
        let bs = self.block_size() as usize;
        if bs == 0 && !bufs.is_empty() {
            return Err(FfsError::Format(
                "read_contiguous_blocks: block size must be nonzero".to_owned(),
            ));
        }
        let count = u64::try_from(bufs.len())
            .map_err(|_| FfsError::Format("block count does not fit u64".to_owned()))?;
        if let Some(last_delta) = count.checked_sub(1) {
            let last_block = start.0.checked_add(last_delta).ok_or_else(|| {
                FfsError::Format("contiguous read block range overflow".to_owned())
            })?;
            let block_count = self.block_count();
            if last_block >= block_count {
                return Err(FfsError::Format(format!(
                    "block out of range: block={last_block} block_count={block_count}"
                )));
            }
        }
        for (idx, buf) in bufs.iter_mut().enumerate() {
            let delta = u64::try_from(idx)
                .map_err(|_| FfsError::Format("block index does not fit u64".to_owned()))?;
            let block = BlockNumber(start.0.checked_add(delta).ok_or_else(|| {
                FfsError::Format("contiguous read block range overflow".to_owned())
            })?);
            let read = self.read_block(cx, block)?;
            let actual_len = read.as_slice().len();
            if actual_len != bs {
                return Err(FfsError::Format(format!(
                    "read_block returned wrong size: got={actual_len} expected={bs}"
                )));
            }
            *buf = read;
        }
        cx_checkpoint(cx)?;
        Ok(())
    }

    /// Read a contiguous run of `dst.len() / block_size()` blocks starting at
    /// `start` directly into the caller's contiguous `dst` buffer. `dst.len()`
    /// MUST be a multiple of `block_size()`.
    ///
    /// This is the zero-copy counterpart to [`read_contiguous_blocks`]: where
    /// that scatters a run into one `BlockBuf` per block (an allocation per
    /// block) and forces the caller to copy each buffer into its destination,
    /// byte-backed implementations override this to issue ONE ranged device
    /// read straight into `dst` — no per-block buffer allocation and no copy.
    /// The default preserves scalar `read_block` semantics (one read + one copy
    /// per block), so the bytes written into `dst` are identical either way.
    ///
    /// [`read_contiguous_blocks`]: BlockDevice::read_contiguous_blocks
    fn read_contiguous_into(&self, cx: &Cx, start: BlockNumber, dst: &mut [u8]) -> Result<()> {
        cx_checkpoint(cx)?;
        let bs = self.block_size() as usize;
        if bs == 0 || !dst.len().is_multiple_of(bs) {
            return Err(FfsError::Format(
                "read_contiguous_into: dst length must be a multiple of block size".to_owned(),
            ));
        }
        let count = u64::try_from(dst.len() / bs)
            .map_err(|_| FfsError::Format("block count does not fit u64".to_owned()))?;
        if let Some(last_delta) = count.checked_sub(1) {
            let last_block = start.0.checked_add(last_delta).ok_or_else(|| {
                FfsError::Format("contiguous read block range overflow".to_owned())
            })?;
            let block_count = self.block_count();
            if last_block >= block_count {
                return Err(FfsError::Format(format!(
                    "block out of range: block={last_block} block_count={block_count}"
                )));
            }
        }
        for (idx, chunk) in dst.chunks_mut(bs).enumerate() {
            let delta = u64::try_from(idx)
                .map_err(|_| FfsError::Format("block index does not fit u64".to_owned()))?;
            let block = BlockNumber(start.0.checked_add(delta).ok_or_else(|| {
                FfsError::Format("contiguous read block range overflow".to_owned())
            })?);
            let buf = self.read_block(cx, block)?;
            let actual_len = buf.as_slice().len();
            if actual_len != bs {
                return Err(FfsError::Format(format!(
                    "read_block returned wrong size: got={actual_len} expected={bs}"
                )));
            }
            chunk.copy_from_slice(buf.as_slice());
        }
        cx_checkpoint(cx)?;
        Ok(())
    }

    /// Like [`read_contiguous_into`](Self::read_contiguous_into), but the caller
    /// discards `dst` on error and does NOT require destination preservation on
    /// partial read failure. Byte-backed implementations override this to bypass
    /// error-preservation staging buffers and read directly into `dst`.
    fn read_contiguous_into_volatile(
        &self,
        cx: &Cx,
        start: BlockNumber,
        dst: &mut [u8],
    ) -> Result<()> {
        self.read_contiguous_into(cx, start, dst)
    }

    /// Write a block by number. `data.len()` MUST equal `block_size()`.
    fn write_block(&self, cx: &Cx, block: BlockNumber, data: &[u8]) -> Result<()>;

    /// Read-modify-write one block: read it, hand the mutable block buffer to
    /// `patch`, then write it back. `disjoint_ranges` are the `(offset, len)` byte
    /// ranges `patch` is expected to touch — a hint that the write differs from the
    /// current block ONLY within those ranges (the rest is an unchanged copy of
    /// what was read). An MVCC-backed device uses the hint to read the base AT ITS
    /// TRANSACTION SNAPSHOT and stage the write under a range-scoped merge proof, so
    /// two writers touching DISJOINT ranges of the same block MERGE instead of
    /// first-committer-wins conflicting. The default performs a plain
    /// read-modify-write and ignores the hint — correct for every non-MVCC or
    /// externally-serialized device (the bytes written are identical; the hint is a
    /// pure concurrency optimization). Reading the base and staging the write in one
    /// call is what lets an MVCC device keep them snapshot-consistent, which a
    /// separate `read_block` then `write_block` cannot guarantee under concurrency.
    ///
    /// The default also SKIPS the write entirely when `patch` left the block
    /// byte-identical to what was read (bd-ygznx). A durability boundary that changed
    /// nothing should not cost a device write: measured on ext4, the group-descriptor
    /// flush rewrote its block on every client fsync even for a pure overwrite that
    /// allocates nothing and therefore changes no descriptor. Skipping a write of bytes
    /// already on disk cannot lose an update — it is a no-op by construction — and it
    /// leaves the write/sync epochs unbumped, which is correct because there is then
    /// nothing to sync.
    ///
    /// ⚠️ THE COMPARISON IS OVER THE WHOLE BLOCK, DELIBERATELY, AND NOT OVER
    /// `disjoint_ranges`. Comparing only the hinted ranges looks like a free
    /// optimization and is a data-loss bug: the hint is the CALLER's promise about what
    /// it touches, and this default previously ignored the hint entirely and wrote
    /// unconditionally, so a caller whose patch strayed outside its declared ranges
    /// still got a correct write here. Trusting the hint for the comparison would turn
    /// every such contract violation into a silently dropped write. A full-block
    /// compare costs one copy; a wrong skip costs data.
    ///
    /// ⚠️ Overrides must NOT inherit this skip blindly. An MVCC-backed device stages a
    /// merge proof rather than a plain write, and suppressing that staging would change
    /// concurrency semantics rather than just saving I/O.
    fn rmw_block(
        &self,
        cx: &Cx,
        block: BlockNumber,
        disjoint_ranges: &[(usize, usize)],
        patch: &mut dyn FnMut(&mut Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        let _ = disjoint_ranges;
        let mut data = self.read_block(cx, block)?.into_inner();
        let before = data.clone();
        patch(&mut data)?;
        if data == before {
            return Ok(());
        }
        self.write_block(cx, block, &data)
    }

    /// Read-modify-write one block under a bit-level OR-merge proof, for a
    /// monotone (set-only) allocation bitmap block.
    ///
    /// Like [`Self::rmw_block`] but the staged write is a whole-block bit OR
    /// (`MergeProof::BitmapOr`) rather than a range-scoped overlay: two
    /// concurrent allocators that SET the bits of disjoint blocks in the same
    /// group bitmap block MERGE (`latest | staged`) even though adjacent free
    /// blocks share a bitmap byte, which a byte-range hint cannot express. An
    /// MVCC-backed device reads the base AT ITS TRANSACTION SNAPSHOT and stages
    /// the OR proof; the default performs a plain read-modify-write and is
    /// byte-identical for non-MVCC / externally-serialized devices.
    ///
    /// `patch` MUST only SET bits (allocation). A bit-clear (free) makes the OR
    /// proof invalid and falls back to first-committer-wins, so this must never
    /// be used on the free path.
    fn rmw_block_bitmap_or(
        &self,
        cx: &Cx,
        block: BlockNumber,
        patch: &mut dyn FnMut(&mut Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        let mut data = self.read_block(cx, block)?.into_inner();
        patch(&mut data)?;
        self.write_block(cx, block, &data)
    }

    /// Read-modify-write one block under a bit-level DELTA merge proof, for a
    /// bitmap block whose concurrent writers both allocate and free.
    ///
    /// The general form of [`Self::rmw_block_bitmap_or`]: it drops that method's
    /// set-only requirement, so `patch` may set bits, clear bits, or both. Two
    /// concurrent writers MERGE (`latest ^ staged ^ base`) as long as they
    /// changed disjoint BITS; changing the same bit still first-committer-wins,
    /// because relative to one shared base that can only be a double-allocation
    /// or a double-free.
    ///
    /// Use this — not `rmw_block_bitmap_or` — for any bitmap whose alloc and free
    /// paths can run concurrently against one block. The ext4 INODE bitmap is
    /// exactly that under the sharded allocator (`create` sets a bit while a
    /// concurrent `unlink` clears another in the same block), and an OR proof
    /// cannot express it in either direction (bd-y2t0r).
    ///
    /// An MVCC-backed device reads the base AT ITS TRANSACTION SNAPSHOT and stages
    /// the delta proof; the default performs a plain read-modify-write and is
    /// byte-identical for non-MVCC / externally-serialized devices.
    fn rmw_block_bitmap_delta(
        &self,
        cx: &Cx,
        block: BlockNumber,
        patch: &mut dyn FnMut(&mut Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        let mut data = self.read_block(cx, block)?.into_inner();
        patch(&mut data)?;
        self.write_block(cx, block, &data)
    }

    /// The merge common-ancestor for `block` at `snapshot`: the block content as
    /// of `snapshot`, plus the bytes to record as `staged_base` for a
    /// proof-carrying stage into an EXTERNAL, already-begun transaction.
    ///
    /// The base MUST be resolved at THAT transaction's snapshot, not at this
    /// device's own (possibly newer, read-your-writes) view — else a concurrent
    /// writer's bits fold into the staged block and the OR-merge spuriously fails
    /// its disjoint-new check. Returns `(content, base)` where `base` is `Some`
    /// only when the store cannot re-derive the ancestor from its version chain
    /// (i.e. the block has no version at `snapshot` and lives on the raw base
    /// device). The default reads the current block and records no base — a
    /// device with no MVCC overlay is snapshot-invariant and never participates
    /// in a merge.
    fn read_merge_ancestor_at_snapshot(
        &self,
        cx: &Cx,
        block: BlockNumber,
        snapshot: Snapshot,
    ) -> Result<(BlockBuf, Option<Vec<u8>>)> {
        let _ = snapshot;
        Ok((self.read_block(cx, block)?, None))
    }

    /// Returns true when `write_contiguous_blocks` collapses a run into fewer
    /// device I/O operations than scalar `write_block` calls.
    fn supports_contiguous_writes(&self) -> bool {
        false
    }

    /// Write a contiguous run of blocks starting at `start`. `data` holds the
    /// concatenated block contents (`data.len()` MUST be a multiple of
    /// `block_size()`); block `start + i` receives `data[i*bs .. (i+1)*bs]`.
    ///
    /// Implementations backed by a byte device may override this to collapse
    /// the run into a single ranged write (one `pwrite`/`write_all_at` instead
    /// of one per block). The default preserves scalar `write_block` semantics,
    /// so the final on-disk state is identical either way.
    /// Write a contiguous run of blocks GATHERED from per-block buffers.
    ///
    /// Same on-disk result as [`Self::write_contiguous_blocks`] over the
    /// concatenation of `chunks`, without the concatenation. The MVCC flush holds
    /// one `Arc<AlignedVec>` per block, so building the flat buffer is a pure copy
    /// — measured 2026-08-27 at **~10.5 percentage points of daemon CPU** on the
    /// bulk-durable-write row.
    ///
    /// The default concatenates and delegates, so an implementation that does not
    /// override this is byte-identical and merely keeps the copy.
    ///
    /// ⚠⚠ **A blanket forwarding impl MUST list this method.**
    /// `impl<D: BlockDevice + ?Sized> BlockDevice for Arc<D>` below forwards
    /// fourteen methods by hand; anything it omits resolves to the DEFAULT above,
    /// so a production mount holding an `Arc<D>` would silently keep concatenating
    /// and the lever would measure as a perfect null.
    fn write_contiguous_blocks_vectored(
        &self,
        cx: &Cx,
        start: BlockNumber,
        chunks: &[&[u8]],
    ) -> Result<()> {
        cx_checkpoint(cx)?;
        if let [single] = chunks {
            return self.write_contiguous_blocks(cx, start, single);
        }
        let total: usize = chunks.iter().map(|chunk| chunk.len()).sum();
        let mut flat = Vec::with_capacity(total);
        for chunk in chunks {
            flat.extend_from_slice(chunk);
        }
        self.write_contiguous_blocks(cx, start, &flat)
    }

    fn write_contiguous_blocks(&self, cx: &Cx, start: BlockNumber, data: &[u8]) -> Result<()> {
        cx_checkpoint(cx)?;
        let bs = self.block_size() as usize;
        if bs == 0 || !data.len().is_multiple_of(bs) {
            return Err(FfsError::Format(
                "write_contiguous_blocks: data length must be a multiple of block size".to_owned(),
            ));
        }
        let count = u64::try_from(data.len() / bs)
            .map_err(|_| FfsError::Format("block count does not fit u64".to_owned()))?;
        if let Some(last_delta) = count.checked_sub(1) {
            let last_block = start.0.checked_add(last_delta).ok_or_else(|| {
                FfsError::Format("contiguous write block range overflow".to_owned())
            })?;
            let block_count = self.block_count();
            if last_block >= block_count {
                return Err(FfsError::Format(format!(
                    "block out of range: block={last_block} block_count={block_count}"
                )));
            }
        }
        for (idx, chunk) in data.chunks(bs).enumerate() {
            let delta = u64::try_from(idx)
                .map_err(|_| FfsError::Format("block index does not fit u64".to_owned()))?;
            let block = BlockNumber(start.0.checked_add(delta).ok_or_else(|| {
                FfsError::Format("contiguous write block range overflow".to_owned())
            })?);
            self.write_block(cx, block, chunk)?;
        }
        cx_checkpoint(cx)?;
        Ok(())
    }

    /// Device block size in bytes.
    fn block_size(&self) -> u32;

    /// Total number of blocks.
    fn block_count(&self) -> u64;

    /// Flush pending writes to stable storage.
    fn sync(&self, cx: &Cx) -> Result<()>;
}

impl<D: BlockDevice + ?Sized> BlockDevice for Arc<D> {
    fn read_block(&self, cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
        (**self).read_block(cx, block)
    }

    fn supports_contiguous_reads(&self) -> bool {
        (**self).supports_contiguous_reads()
    }

    fn read_contiguous_blocks(
        &self,
        cx: &Cx,
        start: BlockNumber,
        bufs: &mut [BlockBuf],
    ) -> Result<()> {
        (**self).read_contiguous_blocks(cx, start, bufs)
    }

    fn read_contiguous_into(&self, cx: &Cx, start: BlockNumber, dst: &mut [u8]) -> Result<()> {
        (**self).read_contiguous_into(cx, start, dst)
    }

    fn read_contiguous_into_volatile(
        &self,
        cx: &Cx,
        start: BlockNumber,
        dst: &mut [u8],
    ) -> Result<()> {
        (**self).read_contiguous_into_volatile(cx, start, dst)
    }

    fn write_block(&self, cx: &Cx, block: BlockNumber, data: &[u8]) -> Result<()> {
        (**self).write_block(cx, block, data)
    }

    // The four merge-proof-carrying methods below MUST be forwarded explicitly.
    // Each has a default body that performs a plain read-modify-write, so an
    // `Arc<D>` that inherited those defaults would silently DOWNGRADE every proof
    // to `MergeProof::Unsafe` — the wrapped device's merge implementation is never
    // reached, no error is raised, and the only symptom is first-committer-wins
    // conflicts under concurrency that the proof was added to prevent. That is
    // precisely the failure bd-y2t0r spent a cycle diagnosing, so forwarding is
    // load-bearing rather than tidiness.
    fn rmw_block(
        &self,
        cx: &Cx,
        block: BlockNumber,
        disjoint_ranges: &[(usize, usize)],
        patch: &mut dyn FnMut(&mut Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        (**self).rmw_block(cx, block, disjoint_ranges, patch)
    }

    fn rmw_block_bitmap_or(
        &self,
        cx: &Cx,
        block: BlockNumber,
        patch: &mut dyn FnMut(&mut Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        (**self).rmw_block_bitmap_or(cx, block, patch)
    }

    fn rmw_block_bitmap_delta(
        &self,
        cx: &Cx,
        block: BlockNumber,
        patch: &mut dyn FnMut(&mut Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        (**self).rmw_block_bitmap_delta(cx, block, patch)
    }

    fn read_merge_ancestor_at_snapshot(
        &self,
        cx: &Cx,
        block: BlockNumber,
        snapshot: Snapshot,
    ) -> Result<(BlockBuf, Option<Vec<u8>>)> {
        (**self).read_merge_ancestor_at_snapshot(cx, block, snapshot)
    }

    fn supports_contiguous_writes(&self) -> bool {
        (**self).supports_contiguous_writes()
    }

    fn write_contiguous_blocks(&self, cx: &Cx, start: BlockNumber, data: &[u8]) -> Result<()> {
        (**self).write_contiguous_blocks(cx, start, data)
    }

    // Listed explicitly: a DEFAULTED trait method inherited here would concatenate,
    // which is exactly the copy the override exists to remove, and the production
    // mount holds an `Arc<D>`.
    fn write_contiguous_blocks_vectored(
        &self,
        cx: &Cx,
        start: BlockNumber,
        chunks: &[&[u8]],
    ) -> Result<()> {
        (**self).write_contiguous_blocks_vectored(cx, start, chunks)
    }

    fn block_size(&self) -> u32 {
        (**self).block_size()
    }

    fn block_count(&self) -> u64 {
        (**self).block_count()
    }

    fn sync(&self, cx: &Cx) -> Result<()> {
        (**self).sync(cx)
    }
}

/// Multi-block I/O helpers.
///
/// Default implementations preserve correctness by delegating to scalar
/// operations, while allowing implementations to override for true vectored
/// syscalls in the future.
pub trait VectoredBlockDevice: BlockDevice {
    fn read_vectored(&self, blocks: &[BlockNumber], bufs: &mut [BlockBuf], cx: &Cx) -> Result<()> {
        cx_checkpoint(cx)?;
        if blocks.len() != bufs.len() {
            return Err(FfsError::Format(format!(
                "read_vectored length mismatch: blocks={} bufs={}",
                blocks.len(),
                bufs.len()
            )));
        }
        let block_count = self.block_count();
        if let Some(block) = blocks.iter().copied().find(|block| block.0 >= block_count) {
            return Err(FfsError::Format(format!(
                "block out of range: block={} block_count={block_count}",
                block.0
            )));
        }
        let block_size = self.block_size() as usize;
        if block_size == 0 && !blocks.is_empty() {
            return Err(FfsError::Format(
                "read_vectored: block size must be nonzero".to_owned(),
            ));
        }
        trace!(
            target: "ffs::block::io",
            event = "read_vectored",
            block_count = blocks.len()
        );
        for (block, buf) in blocks.iter().copied().zip(bufs.iter_mut()) {
            let read = self.read_block(cx, block)?;
            let actual_len = read.as_slice().len();
            if actual_len != block_size {
                return Err(FfsError::Format(format!(
                    "read_block returned wrong size: got={actual_len} expected={block_size}"
                )));
            }
            *buf = read;
        }
        cx_checkpoint(cx)?;
        Ok(())
    }

    fn write_vectored(&self, blocks: &[BlockNumber], bufs: &[BlockBuf], cx: &Cx) -> Result<()> {
        cx_checkpoint(cx)?;
        if blocks.len() != bufs.len() {
            return Err(FfsError::Format(format!(
                "write_vectored length mismatch: blocks={} bufs={}",
                blocks.len(),
                bufs.len()
            )));
        }
        let block_count = self.block_count();
        if let Some(block) = blocks.iter().copied().find(|block| block.0 >= block_count) {
            return Err(FfsError::Format(format!(
                "block out of range: block={} block_count={block_count}",
                block.0
            )));
        }
        let block_size = self.block_size() as usize;
        if block_size == 0 && !blocks.is_empty() {
            return Err(FfsError::Format(
                "write_vectored: block size must be nonzero".to_owned(),
            ));
        }
        if let Some(buf) = bufs.iter().find(|buf| buf.len() != block_size) {
            return Err(FfsError::Format(format!(
                "write_vectored block size mismatch: got={} expected={block_size}",
                buf.len()
            )));
        }
        trace!(
            target: "ffs::block::io",
            event = "write_vectored",
            block_count = blocks.len()
        );
        for (block, buf) in blocks.iter().copied().zip(bufs.iter()) {
            self.write_block(cx, block, buf.as_slice())?;
        }
        cx_checkpoint(cx)?;
        Ok(())
    }
}

impl<T: BlockDevice + ?Sized> VectoredBlockDevice for T {}

/// Cache-specific operations used by write-back control paths.
pub trait BlockCache: BlockDevice {
    /// Mark a block clean after it has been durably flushed.
    fn mark_clean(&self, block: BlockNumber);

    /// Return dirty blocks ordered from oldest to newest dirty mark.
    fn dirty_blocks_oldest_first(&self) -> Vec<BlockNumber>;

    /// Evict a block from the cache.
    ///
    /// Implementations must panic if the target block is dirty.
    fn evict(&self, block: BlockNumber);
}

/// Opaque flush pin token used to hold MVCC/GC protection across flush I/O.
#[derive(Default)]
pub struct FlushPinToken(Option<Box<dyn Send + Sync>>);

impl std::fmt::Debug for FlushPinToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("FlushPinToken")
            .field(&self.0.is_some())
            .finish()
    }
}

impl FlushPinToken {
    #[must_use]
    pub fn noop() -> Self {
        Self(None)
    }

    #[must_use]
    pub fn new<T>(token: T) -> Self
    where
        T: Send + Sync + 'static,
    {
        Self(Some(Box::new(token)))
    }

    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.0.is_none()
    }
}

/// MVCC coordination hook for write-back flush lifecycle.
///
/// Implementations pin version chains through the backing-device durability
/// barrier and mark versions persisted only after that barrier succeeds.
/// A failed write or sync must leave the batch retryable without notification.
pub trait MvccFlushLifecycle: Send + Sync + std::fmt::Debug {
    fn pin_for_flush(&self, block: BlockNumber, commit_seq: CommitSeq) -> Result<FlushPinToken>;
    fn mark_persisted(&self, block: BlockNumber, commit_seq: CommitSeq) -> Result<()>;
}

#[derive(Debug, Default)]
struct NoopMvccFlushLifecycle;

impl MvccFlushLifecycle for NoopMvccFlushLifecycle {
    fn pin_for_flush(&self, _block: BlockNumber, _commit_seq: CommitSeq) -> Result<FlushPinToken> {
        Ok(FlushPinToken::noop())
    }

    fn mark_persisted(&self, _block: BlockNumber, _commit_seq: CommitSeq) -> Result<()> {
        Ok(())
    }
}

/// Repair refresh coordination hook for write-back flush lifecycle.
///
/// Implementations receive the set of blocks durably flushed in one batch and
/// can queue downstream symbol refresh work.
pub trait RepairFlushLifecycle: Send + Sync + std::fmt::Debug {
    fn on_flush_committed(&self, cx: &Cx, blocks: &[BlockNumber]) -> Result<()>;
}

#[derive(Debug, Default)]
struct NoopRepairFlushLifecycle;

impl RepairFlushLifecycle for NoopRepairFlushLifecycle {
    fn on_flush_committed(&self, _cx: &Cx, _blocks: &[BlockNumber]) -> Result<()> {
        Ok(())
    }
}

#[derive(Debug)]
pub struct ByteBlockDevice<D: ByteDevice> {
    inner: D,
    block_size: u32,
    block_count: u64,
}

impl<D: ByteDevice> ByteBlockDevice<D> {
    pub fn new(inner: D, block_size: u32) -> Result<Self> {
        if block_size == 0 || !block_size.is_power_of_two() {
            return Err(FfsError::Format(format!(
                "invalid block_size={block_size} (must be power of two)"
            )));
        }

        let len = inner.len_bytes();
        let block_size_u64 = u64::from(block_size);
        let remainder = len % block_size_u64;
        if remainder != 0 {
            return Err(FfsError::Format(format!(
                "image length is not block-aligned: len_bytes={len} block_size={block_size} remainder={remainder}"
            )));
        }
        let block_count = len / block_size_u64;
        Ok(Self {
            inner,
            block_size,
            block_count,
        })
    }

    #[must_use]
    pub fn inner(&self) -> &D {
        &self.inner
    }
}

impl<D: ByteDevice> BlockDevice for ByteBlockDevice<D> {
    fn read_block(&self, cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
        cx_checkpoint(cx)?;
        if block.0 >= self.block_count {
            return Err(FfsError::Format(format!(
                "block out of range: block={} block_count={}",
                block.0, self.block_count
            )));
        }

        let offset = block
            .0
            .checked_mul(u64::from(self.block_size))
            .ok_or_else(|| FfsError::Format("block offset overflow".to_owned()))?;
        let block_size = usize::try_from(self.block_size)
            .map_err(|_| FfsError::Format("block_size does not fit usize".to_owned()))?;
        let mut buf = BlockBuf::zeroed(block_size);
        // `buf` is freshly allocated here and dropped if the read fails, so it
        // needs no destination-preservation. The volatile read lets a device that
        // otherwise stages small reads (FileByteDevice) read straight into `buf`,
        // dropping the per-block staging copy on the metadata cache-miss path.
        self.inner
            .read_exact_at_volatile(cx, ByteOffset(offset), buf.make_mut())?;
        cx_checkpoint(cx)?;
        Ok(buf)
    }

    fn supports_contiguous_reads(&self) -> bool {
        self.inner.supports_vectored_reads()
    }

    fn read_contiguous_blocks(
        &self,
        cx: &Cx,
        start: BlockNumber,
        bufs: &mut [BlockBuf],
    ) -> Result<()> {
        cx_checkpoint(cx)?;
        if bufs.is_empty() {
            cx_checkpoint(cx)?;
            return Ok(());
        }

        let count = u64::try_from(bufs.len())
            .map_err(|_| FfsError::Format("block count does not fit u64".to_owned()))?;
        let end = start
            .0
            .checked_add(count)
            .ok_or_else(|| FfsError::Format("block range overflow".to_owned()))?;
        if end > self.block_count {
            return Err(FfsError::Format(format!(
                "block range out of range: start={} count={} block_count={}",
                start.0, count, self.block_count
            )));
        }

        let block_size = usize::try_from(self.block_size)
            .map_err(|_| FfsError::Format("block_size does not fit usize".to_owned()))?;
        let offset = start
            .0
            .checked_mul(u64::from(self.block_size))
            .ok_or_else(|| FfsError::Format("block offset overflow".to_owned()))?;

        let total_len = bufs
            .len()
            .checked_mul(block_size)
            .ok_or_else(|| FfsError::Format("contiguous read length overflow".to_owned()))?;
        if self.inner.preserves_read_vectored_destinations_on_error()
            && bufs.iter().all(|buf| buf.len() == block_size)
        {
            let mut slices: Vec<IoSliceMut<'_>> = bufs
                .iter_mut()
                .map(|buf| IoSliceMut::new(buf.make_mut()))
                .collect();
            // The trusted backing owns the publication boundary. A further
            // cancellation check could report failure after it changed bufs.
            return self
                .inner
                .read_vectored_exact_at(cx, ByteOffset(offset), &mut slices);
        }

        let mut read_buf = vec![0_u8; total_len];
        self.inner
            .read_exact_at(cx, ByteOffset(offset), read_buf.as_mut_slice())?;
        cx_checkpoint(cx)?;
        for (buf, chunk) in bufs.iter_mut().zip(read_buf.chunks_exact(block_size)) {
            if buf.len() == block_size {
                buf.make_mut().copy_from_slice(chunk);
            } else {
                *buf = BlockBuf::new(chunk.to_vec());
            }
        }
        Ok(())
    }

    fn read_contiguous_into(&self, cx: &Cx, start: BlockNumber, dst: &mut [u8]) -> Result<()> {
        cx_checkpoint(cx)?;
        let block_size = usize::try_from(self.block_size)
            .map_err(|_| FfsError::Format("block_size does not fit usize".to_owned()))?;
        if block_size == 0 || !dst.len().is_multiple_of(block_size) {
            return Err(FfsError::Format(
                "read_contiguous_into: dst length must be a multiple of block size".to_owned(),
            ));
        }
        if dst.is_empty() {
            cx_checkpoint(cx)?;
            return Ok(());
        }
        let count = (dst.len() / block_size) as u64;
        let end = start
            .0
            .checked_add(count)
            .ok_or_else(|| FfsError::Format("block range overflow".to_owned()))?;
        if end > self.block_count {
            return Err(FfsError::Format(format!(
                "block range out of range: start={} count={} block_count={}",
                start.0, count, self.block_count
            )));
        }
        let offset = start
            .0
            .checked_mul(u64::from(self.block_size))
            .ok_or_else(|| FfsError::Format("block offset overflow".to_owned()))?;
        if self.inner.preserves_read_exact_at_destination_on_error() {
            return self.inner.read_exact_at(cx, ByteOffset(offset), dst);
        }

        let mut read_buf = vec![0_u8; dst.len()];
        self.inner
            .read_exact_at(cx, ByteOffset(offset), read_buf.as_mut_slice())?;
        cx_checkpoint(cx)?;
        dst.copy_from_slice(read_buf.as_slice());
        Ok(())
    }

    fn read_contiguous_into_volatile(
        &self,
        cx: &Cx,
        start: BlockNumber,
        dst: &mut [u8],
    ) -> Result<()> {
        cx_checkpoint(cx)?;
        let block_size = usize::try_from(self.block_size)
            .map_err(|_| FfsError::Format("block_size does not fit usize".to_owned()))?;
        if block_size == 0 || !dst.len().is_multiple_of(block_size) {
            return Err(FfsError::Format(
                "read_contiguous_into_volatile: dst length must be a multiple of block size"
                    .to_owned(),
            ));
        }
        if dst.is_empty() {
            cx_checkpoint(cx)?;
            return Ok(());
        }
        let count = (dst.len() / block_size) as u64;
        let end = start
            .0
            .checked_add(count)
            .ok_or_else(|| FfsError::Format("block range overflow".to_owned()))?;
        if end > self.block_count {
            return Err(FfsError::Format(format!(
                "block range out of range: start={} count={} block_count={}",
                start.0, count, self.block_count
            )));
        }
        let offset = start
            .0
            .checked_mul(u64::from(self.block_size))
            .ok_or_else(|| FfsError::Format("block offset overflow".to_owned()))?;
        self.inner
            .read_exact_at_volatile(cx, ByteOffset(offset), dst)
    }

    fn write_block(&self, cx: &Cx, block: BlockNumber, data: &[u8]) -> Result<()> {
        cx_checkpoint(cx)?;
        let expected = usize::try_from(self.block_size)
            .map_err(|_| FfsError::Format("block_size does not fit usize".to_owned()))?;
        if data.len() != expected {
            return Err(FfsError::Format(format!(
                "write_block data size mismatch: got={} expected={expected}",
                data.len()
            )));
        }
        if block.0 >= self.block_count {
            return Err(FfsError::Format(format!(
                "block out of range: block={} block_count={}",
                block.0, self.block_count
            )));
        }

        let offset = block
            .0
            .checked_mul(u64::from(self.block_size))
            .ok_or_else(|| FfsError::Format("block offset overflow".to_owned()))?;
        self.inner.write_all_at(cx, ByteOffset(offset), data)
    }

    fn supports_contiguous_writes(&self) -> bool {
        true
    }

    fn write_contiguous_blocks(&self, cx: &Cx, start: BlockNumber, data: &[u8]) -> Result<()> {
        cx_checkpoint(cx)?;
        let block_size = usize::try_from(self.block_size)
            .map_err(|_| FfsError::Format("block_size does not fit usize".to_owned()))?;
        if block_size == 0 || !data.len().is_multiple_of(block_size) {
            return Err(FfsError::Format(
                "write_contiguous_blocks: data length must be a multiple of block size".to_owned(),
            ));
        }
        if data.is_empty() {
            cx_checkpoint(cx)?;
            return Ok(());
        }
        let count = (data.len() / block_size) as u64;
        let end = start
            .0
            .checked_add(count)
            .ok_or_else(|| FfsError::Format("block range overflow".to_owned()))?;
        if end > self.block_count {
            return Err(FfsError::Format(format!(
                "block range out of range: start={} count={} block_count={}",
                start.0, count, self.block_count
            )));
        }
        let offset = start
            .0
            .checked_mul(u64::from(self.block_size))
            .ok_or_else(|| FfsError::Format("block offset overflow".to_owned()))?;
        // One ranged write of the whole contiguous run (one `write_all_at` /
        // `pwrite` instead of one per block). Byte-for-byte identical to the
        // scalar default's per-block writes — block `start + i` lands at byte
        // offset `(start + i) * block_size` either way — but the MVCC flush
        // (bd-ryqep) coalesces dirty runs and relied on this override to avoid
        // N syscalls; without it the byte device silently fell back to scalar.
        // Mirrors `read_contiguous_into`.
        self.inner.write_all_at(cx, ByteOffset(offset), data)
    }

    /// Gather the run straight to the byte device, skipping the concatenation the
    /// default would do. Validation is the scalar path's, applied to the summed
    /// length, so an invalid run is rejected identically.
    fn write_contiguous_blocks_vectored(
        &self,
        cx: &Cx,
        start: BlockNumber,
        chunks: &[&[u8]],
    ) -> Result<()> {
        cx_checkpoint(cx)?;
        let block_size = usize::try_from(self.block_size)
            .map_err(|_| FfsError::Format("block_size does not fit usize".to_owned()))?;
        let total: usize = chunks.iter().map(|chunk| chunk.len()).sum();
        if block_size == 0 || !total.is_multiple_of(block_size) {
            return Err(FfsError::Format(
                "write_contiguous_blocks: data length must be a multiple of block size".to_owned(),
            ));
        }
        if total == 0 {
            cx_checkpoint(cx)?;
            return Ok(());
        }
        let count = (total / block_size) as u64;
        let end = start
            .0
            .checked_add(count)
            .ok_or_else(|| FfsError::Format("block range overflow".to_owned()))?;
        if end > self.block_count {
            return Err(FfsError::Format(format!(
                "block range out of range: start={} count={} block_count={}",
                start.0, count, self.block_count
            )));
        }
        let offset = start
            .0
            .checked_mul(u64::from(self.block_size))
            .ok_or_else(|| FfsError::Format("block offset overflow".to_owned()))?;
        self.inner
            .write_vectored_all_at(cx, ByteOffset(offset), chunks)
    }

    fn block_size(&self) -> u32 {
        self.block_size
    }

    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn sync(&self, cx: &Cx) -> Result<()> {
        self.inner.sync(cx)
    }
}

/// Read the ext4 superblock region (1024 bytes at offset 1024).
pub fn read_ext4_superblock_region(
    cx: &Cx,
    dev: &dyn ByteDevice,
) -> Result<[u8; EXT4_SUPERBLOCK_SIZE]> {
    let mut buf = [0_u8; EXT4_SUPERBLOCK_SIZE];
    let offset = u64::try_from(EXT4_SUPERBLOCK_OFFSET)
        .map_err(|_| FfsError::Format("ext4 superblock offset does not fit u64".to_owned()))?;
    dev.read_exact_at(cx, ByteOffset(offset), &mut buf)?;
    Ok(buf)
}

/// Read the btrfs superblock region (4096 bytes at offset 64 KiB).
pub fn read_btrfs_superblock_region(
    cx: &Cx,
    dev: &dyn ByteDevice,
) -> Result<[u8; BTRFS_SUPER_INFO_SIZE]> {
    let mut buf = [0_u8; BTRFS_SUPER_INFO_SIZE];
    let offset = u64::try_from(BTRFS_SUPER_INFO_OFFSET)
        .map_err(|_| FfsError::Format("btrfs superblock offset does not fit u64".to_owned()))?;
    dev.read_exact_at(cx, ByteOffset(offset), &mut buf)?;
    Ok(buf)
}

/// Snapshot of ARC cache statistics.
///
/// Obtained via [`ArcCache::metrics()`] with a single lock acquisition.
/// All counters are monotonically increasing for the lifetime of the cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheMetrics {
    /// Number of read requests satisfied from the cache.
    pub hits: u64,
    /// Number of read requests that required a device read.
    pub misses: u64,
    /// Number of resident blocks evicted to make room for new entries.
    pub evictions: u64,
    /// Number of dirty flushes (dirty blocks written during sync/retry paths).
    pub dirty_flushes: u64,
    /// Current number of blocks in the T1 (recently accessed) list.
    pub t1_len: usize,
    /// Current number of blocks in the T2 (frequently accessed) list.
    pub t2_len: usize,
    /// Current number of ghost entries in B1 (evicted from T1).
    pub b1_len: usize,
    /// Current number of ghost entries in B2 (evicted from T2).
    pub b2_len: usize,
    /// Total number of resident (cached) blocks.
    pub resident: usize,
    /// Current number of dirty (modified but not yet flushed) blocks.
    pub dirty_blocks: usize,
    /// Total bytes represented by dirty blocks.
    pub dirty_bytes: usize,
    /// Current number of committed dirty blocks waiting for writeback.
    pub writeback_queue_depth: usize,
    /// Age of the oldest dirty block in write-order ticks.
    ///
    /// This is a logical clock (not wall time), incremented per dirty-mark.
    pub oldest_dirty_age_ticks: Option<u64>,
    /// Maximum cache capacity in blocks.
    pub capacity: usize,
    /// Current adaptive target size for T1.
    pub p: usize,
    /// Number of ghost hits in B1 (blocks re-admitted from T1 ghost list).
    ///
    /// A high B1 ghost hit rate indicates T1 was undersized — the adaptive
    /// policy will have already increased `p` in response.
    pub b1_ghost_hits: u64,
    /// Number of ghost hits in B2 (blocks re-admitted from T2 ghost list).
    ///
    /// A high B2 ghost hit rate indicates T2 was undersized — the adaptive
    /// policy will have already decreased `p` in response.
    pub b2_ghost_hits: u64,
}

impl CacheMetrics {
    /// Aggregate shard-local cache metrics into one cache-wide snapshot.
    ///
    /// Shards keep independent recency queues and dirty clocks, so queue
    /// lengths and monotonic counters are additive. The oldest dirty age uses
    /// the maximum shard-local age as the conservative cache-wide age.
    #[must_use]
    pub fn aggregate(shards: impl IntoIterator<Item = Self>) -> Self {
        let mut total = Self {
            hits: 0,
            misses: 0,
            evictions: 0,
            dirty_flushes: 0,
            t1_len: 0,
            t2_len: 0,
            b1_len: 0,
            b2_len: 0,
            resident: 0,
            dirty_blocks: 0,
            dirty_bytes: 0,
            writeback_queue_depth: 0,
            oldest_dirty_age_ticks: None,
            capacity: 0,
            p: 0,
            b1_ghost_hits: 0,
            b2_ghost_hits: 0,
        };

        for shard in shards {
            total.hits = total.hits.saturating_add(shard.hits);
            total.misses = total.misses.saturating_add(shard.misses);
            total.evictions = total.evictions.saturating_add(shard.evictions);
            total.dirty_flushes = total.dirty_flushes.saturating_add(shard.dirty_flushes);
            total.t1_len = total.t1_len.saturating_add(shard.t1_len);
            total.t2_len = total.t2_len.saturating_add(shard.t2_len);
            total.b1_len = total.b1_len.saturating_add(shard.b1_len);
            total.b2_len = total.b2_len.saturating_add(shard.b2_len);
            total.resident = total.resident.saturating_add(shard.resident);
            total.dirty_blocks = total.dirty_blocks.saturating_add(shard.dirty_blocks);
            total.dirty_bytes = total.dirty_bytes.saturating_add(shard.dirty_bytes);
            total.writeback_queue_depth = total
                .writeback_queue_depth
                .saturating_add(shard.writeback_queue_depth);
            total.oldest_dirty_age_ticks =
                match (total.oldest_dirty_age_ticks, shard.oldest_dirty_age_ticks) {
                    (Some(lhs), Some(rhs)) => Some(lhs.max(rhs)),
                    (None, Some(rhs)) => Some(rhs),
                    (Some(lhs), None) => Some(lhs),
                    (None, None) => None,
                };
            total.capacity = total.capacity.saturating_add(shard.capacity);
            total.p = total.p.saturating_add(shard.p);
            total.b1_ghost_hits = total.b1_ghost_hits.saturating_add(shard.b1_ghost_hits);
            total.b2_ghost_hits = total.b2_ghost_hits.saturating_add(shard.b2_ghost_hits);
        }

        total
    }

    /// Cache hit ratio in the range [0.0, 1.0].
    ///
    /// Returns 0.0 if no accesses have been made.
    #[must_use]
    pub fn hit_ratio(&self) -> f64 {
        let total = self.hits as f64 + self.misses as f64;
        if total == 0.0 {
            0.0
        } else {
            self.hits as f64 / total
        }
    }

    /// Dirty block ratio in the range [0.0, 1.0].
    #[must_use]
    pub fn dirty_ratio(&self) -> f64 {
        if self.capacity == 0 {
            0.0
        } else {
            self.dirty_blocks as f64 / self.capacity as f64
        }
    }

    /// Convert the internal cache counters into the shared runtime export shape.
    #[must_use]
    pub fn runtime_metrics_snapshot(&self) -> CacheRuntimeMetricsSnapshot {
        CacheRuntimeMetricsSnapshot {
            cache_hits: self.hits,
            cache_misses: self.misses,
            cache_evictions: self.evictions,
            cache_dirty_count: u64::try_from(self.dirty_blocks).unwrap_or(u64::MAX),
            writeback_queue_depth: u64::try_from(self.writeback_queue_depth).unwrap_or(u64::MAX),
            hit_rate: self.hit_ratio(),
        }
    }
}

/// JSON-friendly cache metrics export used by runtime/e2e reporting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct CacheRuntimeMetricsSnapshot {
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_evictions: u64,
    pub cache_dirty_count: u64,
    pub writeback_queue_depth: u64,
    pub hit_rate: f64,
}

/// Minimum host RAM required before a cache result can be described as a
/// large-RAM swarm-host proof.
pub const LARGE_RAM_CACHE_PROOF_FLOOR_BYTES: u64 = 256 * 1024 * 1024 * 1024;

/// Cache admission policy represented in large-RAM proof artifacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CacheAdmissionPolicy {
    /// Existing ARC implementation and the required fallback path.
    CurrentArc,
    /// Segmented FIFO/S3-FIFO-style admission candidate.
    SegmentedS3Fifo,
}

/// Explicit artifact gates required before cache tuning can be accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CacheAdmissionEvidenceGate {
    ReproductionCommand,
    RawLogs,
    ReleaseClaimState,
    BackpressurePolicy,
    FlushPolicy,
}

impl CacheAdmissionEvidenceGate {
    const ALL: [Self; 5] = [
        Self::ReproductionCommand,
        Self::RawLogs,
        Self::ReleaseClaimState,
        Self::BackpressurePolicy,
        Self::FlushPolicy,
    ];
}

/// JSON-friendly proof gates attached to a cache-admission artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheAdmissionArtifactEvidence {
    pub gates: Vec<CacheAdmissionEvidenceGate>,
}

impl CacheAdmissionArtifactEvidence {
    /// Evidence packet with every required artifact gate present.
    #[must_use]
    pub fn complete() -> Self {
        Self {
            gates: CacheAdmissionEvidenceGate::ALL.to_vec(),
        }
    }

    /// Evidence packet with no required gates present.
    #[must_use]
    pub const fn empty() -> Self {
        Self { gates: Vec::new() }
    }

    /// Return a copy with `gate` removed.
    #[must_use]
    pub fn without(mut self, gate: CacheAdmissionEvidenceGate) -> Self {
        self.gates.retain(|candidate| *candidate != gate);
        self
    }

    /// Return true when `gate` is present.
    #[must_use]
    pub fn contains(&self, gate: CacheAdmissionEvidenceGate) -> bool {
        self.gates.contains(&gate)
    }

    /// First missing gate in stable policy order.
    #[must_use]
    pub fn first_missing(&self) -> Option<CacheAdmissionEvidenceGate> {
        CacheAdmissionEvidenceGate::ALL
            .into_iter()
            .find(|gate| !self.contains(*gate))
    }
}

impl Default for CacheAdmissionArtifactEvidence {
    fn default() -> Self {
        Self::empty()
    }
}

/// Observed host memory fields used to classify large-RAM proof claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheHostMemoryObservation {
    pub total_ram_bytes: Option<u64>,
    pub available_ram_bytes: Option<u64>,
    pub numa_nodes: Option<u32>,
}

/// Expected-loss weights for comparing cache admission policies.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CacheAdmissionLossWeights {
    pub miss_penalty_weight: f64,
    pub p99_latency_weight: f64,
    pub dirty_pressure_weight: f64,
    pub writeback_queue_weight: f64,
    pub eviction_pressure_weight: f64,
    pub memory_overhead_weight: f64,
}

impl Default for CacheAdmissionLossWeights {
    fn default() -> Self {
        Self {
            miss_penalty_weight: 100.0,
            p99_latency_weight: 0.01,
            dirty_pressure_weight: 60.0,
            writeback_queue_weight: 0.25,
            eviction_pressure_weight: 40.0,
            memory_overhead_weight: 50.0,
        }
    }
}

/// Budget and safety thresholds for the large-RAM cache admission contract.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LargeRamCacheBudgetConfig {
    pub min_host_ram_bytes: u64,
    pub cache_budget_bytes: u64,
    pub max_dirty_ratio: f64,
    pub max_eviction_pressure: f64,
    pub max_memory_overhead_ratio: f64,
    pub max_writeback_queue_depth: u64,
    pub min_hit_rate_gain: f64,
    pub max_p99_latency_regression_ratio: f64,
    pub loss_weights: CacheAdmissionLossWeights,
}

impl Default for LargeRamCacheBudgetConfig {
    fn default() -> Self {
        Self {
            min_host_ram_bytes: LARGE_RAM_CACHE_PROOF_FLOOR_BYTES,
            cache_budget_bytes: 16 * 1024 * 1024 * 1024,
            max_dirty_ratio: 0.40,
            max_eviction_pressure: 0.20,
            max_memory_overhead_ratio: 0.10,
            max_writeback_queue_depth: 1_000_000,
            min_hit_rate_gain: 0.03,
            max_p99_latency_regression_ratio: 0.05,
            loss_weights: CacheAdmissionLossWeights::default(),
        }
    }
}

/// Observed policy sample for ARC versus a candidate admission policy.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CacheAdmissionPolicySample {
    pub policy: CacheAdmissionPolicy,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_evictions: u64,
    pub p99_latency_micros: u64,
    pub memory_overhead_bytes: u64,
    pub dirty_ratio: f64,
    pub writeback_queue_depth: u64,
}

impl CacheAdmissionPolicySample {
    /// Hit rate in [0.0, 1.0], or 0.0 when no accesses were observed.
    #[must_use]
    pub fn hit_rate(self) -> f64 {
        let total = self.cache_hits.saturating_add(self.cache_misses);
        if total == 0 {
            return 0.0;
        }
        self.cache_hits as f64 / total as f64
    }

    /// Evictions per observed access.
    #[must_use]
    pub fn eviction_pressure(self) -> f64 {
        let total = self.cache_hits.saturating_add(self.cache_misses);
        if total == 0 {
            return 0.0;
        }
        self.cache_evictions as f64 / total as f64
    }

    fn memory_overhead_ratio(self, config: LargeRamCacheBudgetConfig) -> f64 {
        if config.cache_budget_bytes == 0 {
            return f64::INFINITY;
        }
        self.memory_overhead_bytes as f64 / config.cache_budget_bytes as f64
    }

    fn expected_loss(self, config: LargeRamCacheBudgetConfig) -> f64 {
        let weights = config.loss_weights;
        let miss_ratio = 1.0 - self.hit_rate();
        let memory_ratio = self.memory_overhead_ratio(config);
        let loss = weights.miss_penalty_weight.mul_add(miss_ratio, 0.0);
        let loss = weights
            .p99_latency_weight
            .mul_add(self.p99_latency_micros as f64, loss);
        let loss = weights
            .dirty_pressure_weight
            .mul_add(self.dirty_ratio, loss);
        let loss = weights
            .writeback_queue_weight
            .mul_add(self.writeback_queue_depth as f64, loss);
        let loss = weights
            .eviction_pressure_weight
            .mul_add(self.eviction_pressure(), loss);
        weights.memory_overhead_weight.mul_add(memory_ratio, loss)
    }
}

/// Input artifact for the large-RAM cache admission evaluator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LargeRamCacheAdmissionInput {
    pub config: LargeRamCacheBudgetConfig,
    pub host_memory: CacheHostMemoryObservation,
    pub artifact_evidence: CacheAdmissionArtifactEvidence,
    pub current_arc: CacheAdmissionPolicySample,
    pub candidate: CacheAdmissionPolicySample,
}

/// Public claim state emitted by the cache contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CacheAdmissionClaimState {
    MissingReference,
    SmallHostSmoke,
    Experimental,
}

/// Contract decision for the candidate cache admission policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CacheAdmissionMode {
    KeepCurrentArc,
    CandidateDesignOnly,
    CapabilitySkip,
}

/// Stable reason code for cache admission decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CacheAdmissionReason {
    MissingHostMemory,
    HostBelowLargeRamFloor,
    MissingArtifactGate(CacheAdmissionEvidenceGate),
    CandidateDirtyPressureTooHigh,
    CandidateWritebackQueueTooDeep,
    CandidateEvictionPressureTooHigh,
    CandidateMemoryOverheadTooHigh,
    CandidateP99LatencyRegressed,
    CandidateHitRateGainTooSmall,
    CandidateExpectedLossNotLower,
    CandidateLowerExpectedLoss,
}

/// Evaluated cache admission report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheAdmissionDecisionReport {
    pub mode: CacheAdmissionMode,
    pub reason: CacheAdmissionReason,
    pub selected_policy: CacheAdmissionPolicy,
    pub fallback_policy: CacheAdmissionPolicy,
    pub claim_state: CacheAdmissionClaimState,
    pub hit_rate_gain: f64,
    pub p99_latency_regression_ratio: f64,
    pub candidate_memory_overhead_ratio: f64,
    pub candidate_eviction_pressure: f64,
    pub candidate_dirty_ratio: f64,
    pub current_expected_loss: f64,
    pub candidate_expected_loss: f64,
}

/// Evaluate the large-RAM cache admission contract without changing runtime
/// policy selection.
#[must_use]
pub fn evaluate_large_ram_cache_admission(
    input: &LargeRamCacheAdmissionInput,
) -> CacheAdmissionDecisionReport {
    if let Some((reason, claim_state)) = cache_host_capability_skip(input) {
        return cache_admission_report(
            input,
            CacheAdmissionMode::CapabilitySkip,
            reason,
            CacheAdmissionPolicy::CurrentArc,
            claim_state,
        );
    }
    if let Some(gate) = input.artifact_evidence.first_missing() {
        return cache_admission_report(
            input,
            CacheAdmissionMode::KeepCurrentArc,
            CacheAdmissionReason::MissingArtifactGate(gate),
            CacheAdmissionPolicy::CurrentArc,
            CacheAdmissionClaimState::MissingReference,
        );
    }
    if let Some(reason) = cache_candidate_limit_rejection(input) {
        return cache_admission_report(
            input,
            CacheAdmissionMode::KeepCurrentArc,
            reason,
            CacheAdmissionPolicy::CurrentArc,
            CacheAdmissionClaimState::Experimental,
        );
    }
    let candidate_expected_loss = input.candidate.expected_loss(input.config);
    let current_expected_loss = input.current_arc.expected_loss(input.config);
    if candidate_expected_loss >= current_expected_loss {
        return cache_admission_report(
            input,
            CacheAdmissionMode::KeepCurrentArc,
            CacheAdmissionReason::CandidateExpectedLossNotLower,
            CacheAdmissionPolicy::CurrentArc,
            CacheAdmissionClaimState::Experimental,
        );
    }

    cache_admission_report(
        input,
        CacheAdmissionMode::CandidateDesignOnly,
        CacheAdmissionReason::CandidateLowerExpectedLoss,
        input.candidate.policy,
        CacheAdmissionClaimState::Experimental,
    )
}

fn cache_host_capability_skip(
    input: &LargeRamCacheAdmissionInput,
) -> Option<(CacheAdmissionReason, CacheAdmissionClaimState)> {
    let Some(total_ram_bytes) = input.host_memory.total_ram_bytes else {
        return Some((
            CacheAdmissionReason::MissingHostMemory,
            CacheAdmissionClaimState::MissingReference,
        ));
    };
    if input.host_memory.available_ram_bytes.is_none() {
        return Some((
            CacheAdmissionReason::MissingHostMemory,
            CacheAdmissionClaimState::MissingReference,
        ));
    }
    if total_ram_bytes < input.config.min_host_ram_bytes {
        return Some((
            CacheAdmissionReason::HostBelowLargeRamFloor,
            CacheAdmissionClaimState::SmallHostSmoke,
        ));
    }
    None
}

fn cache_candidate_limit_rejection(
    input: &LargeRamCacheAdmissionInput,
) -> Option<CacheAdmissionReason> {
    if input.candidate.dirty_ratio > input.config.max_dirty_ratio {
        return Some(CacheAdmissionReason::CandidateDirtyPressureTooHigh);
    }
    if input.candidate.writeback_queue_depth > input.config.max_writeback_queue_depth {
        return Some(CacheAdmissionReason::CandidateWritebackQueueTooDeep);
    }
    if input.candidate.eviction_pressure() > input.config.max_eviction_pressure {
        return Some(CacheAdmissionReason::CandidateEvictionPressureTooHigh);
    }
    if input.candidate.memory_overhead_ratio(input.config) > input.config.max_memory_overhead_ratio
    {
        return Some(CacheAdmissionReason::CandidateMemoryOverheadTooHigh);
    }
    let p99_latency_regression_ratio = p99_regression_ratio(
        input.current_arc.p99_latency_micros,
        input.candidate.p99_latency_micros,
    );
    if p99_latency_regression_ratio > input.config.max_p99_latency_regression_ratio {
        return Some(CacheAdmissionReason::CandidateP99LatencyRegressed);
    }
    let hit_rate_gain = input.candidate.hit_rate() - input.current_arc.hit_rate();
    if hit_rate_gain < input.config.min_hit_rate_gain {
        return Some(CacheAdmissionReason::CandidateHitRateGainTooSmall);
    }
    None
}

fn cache_admission_report(
    input: &LargeRamCacheAdmissionInput,
    mode: CacheAdmissionMode,
    reason: CacheAdmissionReason,
    selected_policy: CacheAdmissionPolicy,
    claim_state: CacheAdmissionClaimState,
) -> CacheAdmissionDecisionReport {
    CacheAdmissionDecisionReport {
        mode,
        reason,
        selected_policy,
        fallback_policy: CacheAdmissionPolicy::CurrentArc,
        claim_state,
        hit_rate_gain: input.candidate.hit_rate() - input.current_arc.hit_rate(),
        p99_latency_regression_ratio: p99_regression_ratio(
            input.current_arc.p99_latency_micros,
            input.candidate.p99_latency_micros,
        ),
        candidate_memory_overhead_ratio: input.candidate.memory_overhead_ratio(input.config),
        candidate_eviction_pressure: input.candidate.eviction_pressure(),
        candidate_dirty_ratio: input.candidate.dirty_ratio,
        current_expected_loss: input.current_arc.expected_loss(input.config),
        candidate_expected_loss: input.candidate.expected_loss(input.config),
    }
}

fn p99_regression_ratio(current_p99_micros: u64, candidate_p99_micros: u64) -> f64 {
    if candidate_p99_micros <= current_p99_micros {
        return 0.0;
    }
    if current_p99_micros == 0 {
        return f64::INFINITY;
    }
    candidate_p99_micros.saturating_sub(current_p99_micros) as f64 / current_p99_micros as f64
}

/// Memory pressure levels used to adapt cache target size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryPressure {
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl MemoryPressure {
    #[must_use]
    const fn target_fraction(self) -> (usize, usize) {
        match self {
            Self::None => (10, 10),
            Self::Low => (9, 10),
            Self::Medium => (7, 10),
            Self::High => (5, 10),
            Self::Critical => (2, 10),
        }
    }

    #[must_use]
    fn target_capacity(self, max_capacity: usize) -> usize {
        let (numerator, denominator) = self.target_fraction();
        let rounded = max_capacity
            .saturating_mul(numerator)
            .saturating_add(denominator / 2)
            / denominator;
        rounded.clamp(1, max_capacity)
    }
}

/// Snapshot of cache pressure state.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CachePressureReport {
    pub current_size: usize,
    pub target_size: usize,
    pub dirty_count: usize,
    pub eviction_rate: f64,
}

include!("cache.rs");

// ── Fault injection framework ──────────────────────────────────────────────

/// Fault trigger mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultMode {
    /// Fire once, then clear.
    OneShot,
    /// Fire on every matching access.
    Persistent,
    /// Fire exactly N times, then clear.
    CountLimited(u32),
}

/// What kind of operation a fault targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultTarget {
    Read(BlockNumber),
    Write(BlockNumber),
}

/// Record of a fault that was triggered.
#[derive(Debug, Clone)]
pub struct FaultRecord {
    pub target: FaultTarget,
    pub sequence: u64,
}

struct FaultRule {
    target: FaultTarget,
    mode: FaultMode,
    fired: bool,
    fire_count: u32,
}

/// A `BlockDevice` wrapper that injects configurable faults for testing.
///
/// In passthrough mode (no rules) it delegates transparently. Rules can
/// target specific block reads or writes, and operate in one-shot or
/// persistent mode. A deterministic seed controls fault sequencing for
/// reproducibility.
///
/// # Lock-ordering invariant: never-hold-both (bd-6owbg)
///
/// The struct holds two `parking_lot::Mutex`es (`rules` + `log`).
/// Production code paths NEVER hold both simultaneously:
///
///   * `check_fault` acquires `rules`, mutates it, **drops** the
///     guard (explicit `drop(rules)` after the inspection loop),
///     and only THEN acquires `log` to push a fault record.
///   * `fail_on_read` / `fail_on_write` / `reset` acquire `rules`
///     alone or sequentially with `log`.
///   * `fault_log` acquires `log` alone.
///
/// **Any new method that needs both must follow the same
/// sequential pattern: read out of one lock into a local, drop
/// that lock, then take the other.** A nested acquisition (e.g.,
/// holding `rules` while pushing into `log`) would silently
/// introduce a deadlock against any concurrent caller that took
/// the locks in the opposite order.
///
/// This is a stricter contract than the documented order on
/// PersistentMvccStore (bd-7zd94) / ShardedMvccStore (bd-bky2f) /
/// FuseInodeLocks (bd-pfv55), where both locks ARE held but in a
/// fixed order. Here, neither lock is held while the other is
/// acquired. The
/// `fault_injector_concurrent_inject_and_reset_no_hang` regression
/// test exercises this contract under contention.
pub struct FaultInjector<D: BlockDevice> {
    inner: D,
    /// Active fault rules. **Never held simultaneously with `log`.**
    /// `check_fault` MUST `drop(rules)` before acquiring `log`.
    rules: Mutex<Vec<FaultRule>>,
    /// Recorded fault firings. **Never held simultaneously with
    /// `rules`.**
    log: Mutex<Vec<FaultRecord>>,
    sequence: std::sync::atomic::AtomicU64,
    seed: u64,
}

impl<D: BlockDevice> FaultInjector<D> {
    /// Wrap a device with no faults configured (pure passthrough).
    #[must_use]
    pub fn new(inner: D, seed: u64) -> Self {
        Self {
            inner,
            rules: Mutex::new(Vec::new()),
            log: Mutex::new(Vec::new()),
            sequence: std::sync::atomic::AtomicU64::new(0),
            seed,
        }
    }

    /// Register a fault on a specific read target.
    pub fn fail_on_read(&self, block: BlockNumber, mode: FaultMode) {
        self.rules.lock().push(FaultRule {
            target: FaultTarget::Read(block),
            mode,
            fired: false,
            fire_count: 0,
        });
    }

    /// Register a fault on a specific write target.
    pub fn fail_on_write(&self, block: BlockNumber, mode: FaultMode) {
        self.rules.lock().push(FaultRule {
            target: FaultTarget::Write(block),
            mode,
            fired: false,
            fire_count: 0,
        });
    }

    /// Return the fault log (all triggered faults in order).
    pub fn fault_log(&self) -> Vec<FaultRecord> {
        self.log.lock().clone()
    }

    /// The seed used for deterministic replay.
    #[must_use]
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Clear all rules and reset the log.
    pub fn reset(&self) {
        self.rules.lock().clear();
        self.log.lock().clear();
        self.sequence.store(0, Ordering::Relaxed);
    }

    /// Check if any rule matches and should fire, returning an error if so.
    fn check_fault(&self, target: FaultTarget) -> Option<FfsError> {
        let matched = {
            let mut rules = self.rules.lock();
            let mut found = false;
            for rule in rules.iter_mut() {
                if rule.target == target {
                    match rule.mode {
                        FaultMode::OneShot => {
                            if !rule.fired {
                                rule.fired = true;
                                found = true;
                                break;
                            }
                        }
                        FaultMode::Persistent => {
                            found = true;
                            break;
                        }
                        FaultMode::CountLimited(n) => {
                            if rule.fire_count < n {
                                rule.fire_count += 1;
                                if rule.fire_count >= n {
                                    rule.fired = true;
                                }
                                found = true;
                                break;
                            }
                        }
                    }
                }
            }
            drop(rules);
            found
        };

        if matched {
            let seq = saturating_fetch_increment(&self.sequence);
            self.log.lock().push(FaultRecord {
                target,
                sequence: seq,
            });
            Some(FfsError::Corruption {
                block: 0,
                detail: format!(
                    "injected fault on {target:?} (seq={seq}, seed={})",
                    self.seed
                ),
            })
        } else {
            None
        }
    }
}

impl<D: BlockDevice> BlockDevice for FaultInjector<D> {
    fn read_block(&self, cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
        if let Some(err) = self.check_fault(FaultTarget::Read(block)) {
            return Err(err);
        }
        self.inner.read_block(cx, block)
    }

    fn write_block(&self, cx: &Cx, block: BlockNumber, data: &[u8]) -> Result<()> {
        if let Some(err) = self.check_fault(FaultTarget::Write(block)) {
            return Err(err);
        }
        self.inner.write_block(cx, block, data)
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }

    fn block_count(&self) -> u64 {
        self.inner.block_count()
    }

    fn sync(&self, cx: &Cx) -> Result<()> {
        self.inner.sync(cx)
    }
}

// ── I/O throttle injection framework (bd-32yn.4) ──────────────────────────

/// Configuration for I/O throttle injection.
///
/// Wraps a `BlockDevice` and adds configurable latency to read/write
/// operations for testing behavior under degraded I/O performance.
#[derive(Debug, Clone)]
pub struct ThrottleConfig {
    /// Fixed latency added to every read.
    pub read_latency: Duration,
    /// Fixed latency added to every write.
    pub write_latency: Duration,
    /// If > 0, simulates bandwidth limiting: delay = data_len / bps.
    /// Value is in bytes per second.
    pub bandwidth_bps: u64,
    /// Probability (0.0–1.0) that an individual operation stalls for
    /// `stall_duration` instead of the normal latency.
    pub stall_probability: f64,
    /// Duration of a random stall when triggered.
    pub stall_duration: Duration,
    /// If true, I/O operations that exceed the Cx deadline return
    /// `FfsError::Cancelled` instead of sleeping the full duration.
    pub respect_deadline: bool,
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        Self {
            read_latency: Duration::ZERO,
            write_latency: Duration::ZERO,
            bandwidth_bps: 0,
            stall_probability: 0.0,
            stall_duration: Duration::ZERO,
            respect_deadline: true,
        }
    }
}

/// Record of a throttle event that was applied.
#[derive(Debug, Clone)]
pub struct ThrottleRecord {
    /// Whether this was a read or write.
    pub is_read: bool,
    /// Block number targeted.
    pub block: BlockNumber,
    /// Actual delay applied.
    pub delay: Duration,
    /// Whether a stall was triggered.
    pub stalled: bool,
    /// Monotonic sequence number.
    pub sequence: u64,
}

/// A `BlockDevice` wrapper that injects configurable I/O latency.
///
/// Designed to test filesystem behavior under degraded I/O:
/// - Uniform latency (every op delayed)
/// - Random stalls (probabilistic, deterministic via seed)
/// - Bandwidth throttling (per-byte delay)
/// - Cx deadline integration (respects cancellation)
///
/// The configuration can be updated at runtime via `update_config`.
/// # Lock-ordering invariant: never-hold-both (bd-6owbg)
///
/// Same contract as [`FaultInjector`]: this struct holds two
/// `parking_lot::Mutex`es (`config` + `log`) and production code
/// paths NEVER hold both simultaneously:
///
///   * `apply_delay` clones `config` from a brief `config.lock()`
///     (released at the end of the cloning expression), sleeps,
///     then acquires `log.lock()` to push a record.
///   * `update_config` acquires `config` alone.
///   * `throttle_log` / `reset` acquire `log` alone.
///   * The `Debug` impl acquires one Mutex per `.field(...)` call;
///     successive calls release their guards between calls.
///
/// **Any new method that needs both must follow the same
/// sequential pattern: read out of one lock into a local, drop
/// that lock, then take the other.** A nested acquisition would
/// silently introduce a deadlock against any concurrent caller
/// that took the locks in the opposite order. The
/// `throttle_injector_concurrent_apply_and_reset_no_hang`
/// regression test exercises this under contention.
pub struct ThrottleInjector<D: BlockDevice> {
    inner: D,
    /// Active throttle policy. **Never held simultaneously with
    /// `log`.** `apply_delay` clones the config and drops the
    /// guard before any `log` access.
    config: Mutex<ThrottleConfig>,
    /// Recorded throttle events. **Never held simultaneously with
    /// `config`.**
    log: Mutex<Vec<ThrottleRecord>>,
    sequence: std::sync::atomic::AtomicU64,
    seed: u64,
    rng_state: std::sync::atomic::AtomicU64,
}

const DEFAULT_THROTTLE_RNG_SEED: u64 = 0x9E37_79B9_7F4A_7C15;

impl<D: BlockDevice> ThrottleInjector<D> {
    fn sleep_with_cx_deadline(cx: &Cx, duration: Duration) -> Result<()> {
        if duration.is_zero() {
            return Ok(());
        }

        let mut remaining = duration;
        let cancel_check_interval = Duration::from_millis(10);
        while !remaining.is_zero() {
            let slice = remaining.min(cancel_check_interval);
            cx_checkpoint(cx)?;
            let budget = cx.budget();
            let now = cx.now();
            if budget.is_past_deadline(now)
                || budget
                    .remaining_time(now)
                    .is_some_and(|remaining_time| remaining_time <= slice)
            {
                return Err(FfsError::Cancelled);
            }

            std::thread::sleep(slice);
            remaining = remaining.saturating_sub(slice);
        }

        cx_checkpoint(cx)
    }

    /// Wrap a device with the given throttle configuration.
    #[must_use]
    pub fn new(inner: D, config: ThrottleConfig, seed: u64) -> Self {
        let seed = Self::normalize_seed(seed);
        Self {
            inner,
            config: Mutex::new(config),
            log: Mutex::new(Vec::new()),
            sequence: std::sync::atomic::AtomicU64::new(0),
            seed,
            rng_state: std::sync::atomic::AtomicU64::new(seed),
        }
    }

    const fn normalize_seed(seed: u64) -> u64 {
        if seed == 0 {
            DEFAULT_THROTTLE_RNG_SEED
        } else {
            seed
        }
    }

    /// Update the throttle configuration at runtime.
    ///
    /// This enables progressive degradation scenarios where latency
    /// increases over time.
    pub fn update_config(&self, config: ThrottleConfig) {
        *self.config.lock() = config;
    }

    /// Return the throttle log (all recorded delays).
    pub fn throttle_log(&self) -> Vec<ThrottleRecord> {
        self.log.lock().clone()
    }

    /// The seed used for deterministic stall scheduling.
    #[must_use]
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Clear the log and reset sequence counter.
    pub fn reset(&self) {
        self.log.lock().clear();
        self.sequence.store(0, Ordering::Relaxed);
        self.rng_state.store(self.seed, Ordering::Relaxed);
    }

    /// Deterministic pseudo-random: returns value in [0.0, 1.0).
    fn next_random(&self) -> f64 {
        let mut state = self.rng_state.load(Ordering::Relaxed);
        loop {
            let next = Self::advance_rng_state(state);
            match self.rng_state.compare_exchange_weak(
                state,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Self::rng_state_to_unit_interval(next),
                Err(current) => state = current,
            }
        }
    }

    fn advance_rng_state(mut state: u64) -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    }

    fn rng_state_to_unit_interval(state: u64) -> f64 {
        (state >> 11) as f64 / ((1_u64 << 53) as f64)
    }

    /// Compute and apply the delay for an operation.
    fn apply_delay(&self, cx: &Cx, is_read: bool, block: BlockNumber, data_len: u32) -> Result<()> {
        let config = self.config.lock().clone();

        let base_latency = if is_read {
            config.read_latency
        } else {
            config.write_latency
        };

        // Bandwidth throttle: delay = data_len / bps
        let bw_delay = if config.bandwidth_bps > 0 {
            Duration::from_secs_f64(f64::from(data_len) / config.bandwidth_bps as f64)
        } else {
            Duration::ZERO
        };

        // Random stall check
        let stalled =
            config.stall_probability > 0.0 && self.next_random() < config.stall_probability;
        let stall_delay = if stalled {
            config.stall_duration
        } else {
            Duration::ZERO
        };

        let total_delay = base_latency
            .saturating_add(bw_delay)
            .saturating_add(stall_delay);

        if total_delay > Duration::ZERO {
            if config.respect_deadline {
                Self::sleep_with_cx_deadline(cx, total_delay)?;
            } else {
                std::thread::sleep(total_delay);
            }
        }

        let seq = saturating_fetch_increment(&self.sequence);
        self.log.lock().push(ThrottleRecord {
            is_read,
            block,
            delay: total_delay,
            stalled,
            sequence: seq,
        });
        Ok(())
    }
}

impl<D: BlockDevice> BlockDevice for ThrottleInjector<D> {
    fn read_block(&self, cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
        self.apply_delay(cx, true, block, self.inner.block_size())?;
        self.inner.read_block(cx, block)
    }

    fn write_block(&self, cx: &Cx, block: BlockNumber, data: &[u8]) -> Result<()> {
        let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        self.apply_delay(cx, false, block, len)?;
        self.inner.write_block(cx, block, data)
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }

    fn block_count(&self) -> u64 {
        self.inner.block_count()
    }

    fn sync(&self, cx: &Cx) -> Result<()> {
        self.inner.sync(cx)
    }
}

impl<D: BlockDevice> std::fmt::Debug for ThrottleInjector<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThrottleInjector")
            .field("config", &*self.config.lock())
            .field("seed", &self.seed)
            .field("events", &self.sequence.load(Ordering::Relaxed))
            .field("log_len", &self.log.lock().len())
            .field("rng_state", &self.rng_state.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "s3fifo")]
    use sha2::{Digest, Sha256};
    use std::sync::Arc as StdArc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn arc_access(state: &mut ArcState, key: BlockNumber) {
        if state.resident.contains_key(&key) {
            state.on_hit(key);
        } else {
            state.on_miss_or_ghost_hit(key);
            state.resident.insert(key, BlockBuf::new(vec![0_u8]));
        }

        // Invariants: loc is the source of truth for membership; resident contains
        // only T1/T2 entries.
        assert_eq!(state.resident.len(), state.t1.len() + state.t2.len());
        assert!(state.resident.len() <= state.capacity);
        #[cfg(not(feature = "s3fifo"))]
        {
            assert!(state.total_len() <= state.capacity.saturating_mul(2));
            assert_eq!(state.loc.len(), state.total_len());
            assert_eq!(state.resident_recency.len(), state.resident.len());
        }

        for &k in &state.t1 {
            assert!(matches!(state.loc.get(&k), Some(ArcList::T1)));
            assert!(state.resident.contains_key(&k));
            #[cfg(not(feature = "s3fifo"))]
            assert!(matches!(
                state.resident_recency.get(&k),
                Some(ResidentRecency {
                    list: ArcList::T1,
                    ..
                })
            ));
        }
        for &k in &state.t2 {
            assert!(matches!(state.loc.get(&k), Some(ArcList::T2)));
            assert!(state.resident.contains_key(&k));
            #[cfg(not(feature = "s3fifo"))]
            assert!(matches!(
                state.resident_recency.get(&k),
                Some(ResidentRecency {
                    list: ArcList::T2,
                    ..
                })
            ));
        }
        #[cfg(feature = "s3fifo")]
        {
            let b1_live: Vec<_> = state.b1_live_keys().collect();
            let b2_live: Vec<_> = state.b2_live_keys().collect();
            assert_eq!(b1_live.len(), state.b1_len());
            assert_eq!(b2_live.len(), state.b2_len());
            for k in b1_live {
                assert!(matches!(state.loc.get(&k), Some(ArcList::B1)));
                assert!(!state.resident.contains_key(&k));
            }
            for k in b2_live {
                assert!(matches!(state.loc.get(&k), Some(ArcList::B2)));
                assert!(!state.resident.contains_key(&k));
            }
        }
        #[cfg(not(feature = "s3fifo"))]
        {
            for &k in &state.b1 {
                assert!(matches!(state.loc.get(&k), Some(ArcList::B1)));
                assert!(!state.resident.contains_key(&k));
            }
            for &k in &state.b2 {
                assert!(matches!(state.loc.get(&k), Some(ArcList::B2)));
                assert!(!state.resident.contains_key(&k));
            }
            let expected_t1_clean: Vec<BlockNumber> = state
                .t1
                .iter()
                .copied()
                .filter(|block| !state.is_dirty(*block))
                .collect();
            let expected_t2_clean: Vec<BlockNumber> = state
                .t2
                .iter()
                .copied()
                .filter(|block| !state.is_dirty(*block))
                .collect();
            let indexed_t1_clean: Vec<BlockNumber> =
                state.clean_t1.iter().map(|entry| entry.block).collect();
            let indexed_t2_clean: Vec<BlockNumber> =
                state.clean_t2.iter().map(|entry| entry.block).collect();
            assert_eq!(indexed_t1_clean, expected_t1_clean);
            assert_eq!(indexed_t2_clean, expected_t2_clean);
            assert_eq!(
                state.oldest_clean_resident(ArcList::T1),
                expected_t1_clean.first().copied()
            );
            assert_eq!(
                state.oldest_clean_resident(ArcList::T2),
                expected_t2_clean.first().copied()
            );
        }
    }

    fn wait_until_dirty_count<D: BlockDevice>(
        cache: &ArcCache<D>,
        expected: usize,
        timeout: Duration,
    ) -> usize {
        let deadline = Instant::now() + timeout;
        loop {
            let current = cache.dirty_count();
            if current == expected || Instant::now() >= deadline {
                return current;
            }
            std::thread::yield_now();
        }
    }

    const PAGE_LOCK_WAITER_TIMEOUT: Duration = Duration::from_secs(2);
    const PAGE_LOCK_WAITER_POLL: Duration = Duration::from_millis(2);

    fn wait_until_page_lock_waiters(
        table: &PageLockTable,
        block: BlockNumber,
        expected: usize,
        timeout: Duration,
    ) -> usize {
        let deadline = Instant::now() + timeout;
        let shard = &table.shards[table.shard_index(block)];
        loop {
            let current = shard.waiters.load(Ordering::Acquire);
            if current >= expected || Instant::now() >= deadline {
                return current;
            }
            std::thread::sleep(PAGE_LOCK_WAITER_POLL);
        }
    }

    #[cfg(feature = "s3fifo")]
    fn s3_access(state: &mut ArcState, key: BlockNumber) {
        arc_access(state, key);
    }

    #[cfg(feature = "s3fifo")]
    fn s3_access_count(state: &ArcState, key: BlockNumber) -> Option<u8> {
        state
            .access_count
            .get(&key)
            .map(|handle| handle.load_count())
    }

    #[cfg(feature = "s3fifo")]
    fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
        let digest = Sha256::digest(bytes.as_ref());
        let mut hex = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            write!(&mut hex, "{byte:02x}").expect("format sha256");
        }
        hex
    }

    #[derive(Debug)]
    struct MemoryByteDevice {
        bytes: Mutex<Vec<u8>>,
        read_count: AtomicUsize,
        write_count: AtomicUsize,
    }

    impl MemoryByteDevice {
        fn new(len: usize) -> Self {
            Self {
                bytes: Mutex::new(vec![0_u8; len]),
                read_count: AtomicUsize::new(0),
                write_count: AtomicUsize::new(0),
            }
        }

        fn read_count(&self) -> usize {
            self.read_count.load(Ordering::Relaxed)
        }

        fn write_count(&self) -> usize {
            self.write_count.load(Ordering::Relaxed)
        }
    }

    impl ByteDevice for MemoryByteDevice {
        fn len_bytes(&self) -> u64 {
            u64::try_from(self.bytes.lock().len()).unwrap_or(0)
        }

        fn read_exact_at(&self, _cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
            self.read_count.fetch_add(1, Ordering::Relaxed);
            let offset = usize::try_from(offset.0)
                .map_err(|_| FfsError::Format("offset overflow".into()))?;
            let end = offset
                .checked_add(buf.len())
                .ok_or_else(|| FfsError::Format("range overflow".into()))?;
            let bytes = self.bytes.lock();
            if end > bytes.len() {
                return Err(FfsError::Format("oob".into()));
            }
            buf.copy_from_slice(&bytes[offset..end]);
            drop(bytes);
            Ok(())
        }

        fn read_vectored_exact_at(
            &self,
            _cx: &Cx,
            offset: ByteOffset,
            bufs: &mut [IoSliceMut<'_>],
        ) -> Result<()> {
            self.read_count.fetch_add(1, Ordering::Relaxed);
            let mut offset = usize::try_from(offset.0)
                .map_err(|_| FfsError::Format("offset overflow".into()))?;
            let bytes = self.bytes.lock();
            for buf in bufs {
                let end = offset
                    .checked_add(buf.len())
                    .ok_or_else(|| FfsError::Format("range overflow".into()))?;
                if end > bytes.len() {
                    return Err(FfsError::Format("oob".into()));
                }
                (**buf).copy_from_slice(&bytes[offset..end]);
                offset = end;
            }
            drop(bytes);
            Ok(())
        }

        fn write_all_at(&self, _cx: &Cx, offset: ByteOffset, buf: &[u8]) -> Result<()> {
            self.write_count.fetch_add(1, Ordering::Relaxed);
            let offset = usize::try_from(offset.0)
                .map_err(|_| FfsError::Format("offset overflow".into()))?;
            let end = offset
                .checked_add(buf.len())
                .ok_or_else(|| FfsError::Format("range overflow".into()))?;
            let mut bytes = self.bytes.lock();
            if end > bytes.len() {
                return Err(FfsError::Format("oob".into()));
            }
            bytes[offset..end].copy_from_slice(buf);
            drop(bytes);
            Ok(())
        }

        fn sync(&self, _cx: &Cx) -> Result<()> {
            Ok(())
        }
    }

    /// bd-ygznx. The default `rmw_block` must not issue a device write when the patch
    /// left the block byte-identical to what was read.
    ///
    /// Motivation is measured, not stylistic: on ext4 the group-descriptor flush
    /// rewrote its block on every client fsync, including for a pure overwrite that
    /// allocates nothing and therefore changes no descriptor.
    ///
    /// The assertions are on the WRITE COUNT, never on content. A content assertion
    /// passes against the old unconditional implementation, which wrote exactly the
    /// same bytes — the number of writes reaching the device is the entire property.
    #[test]
    fn rmw_block_skips_a_write_the_patch_did_not_change_bd_ygznx() {
        struct CountingDevice {
            inner: MemBlockDevice,
            writes: AtomicUsize,
        }

        impl BlockDevice for CountingDevice {
            fn read_block(&self, cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
                self.inner.read_block(cx, block)
            }

            fn write_block(&self, cx: &Cx, block: BlockNumber, data: &[u8]) -> Result<()> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                self.inner.write_block(cx, block, data)
            }

            fn block_size(&self) -> u32 {
                self.inner.block_size()
            }

            fn block_count(&self) -> u64 {
                self.inner.block_count()
            }

            fn sync(&self, cx: &Cx) -> Result<()> {
                self.inner.sync(cx)
            }
        }

        let cx = Cx::for_testing();
        let dev = CountingDevice {
            inner: MemBlockDevice::new(4096, 16),
            writes: AtomicUsize::new(0),
        };
        let block = BlockNumber(3);
        let hint = [(64_usize, 8_usize)];
        let writes = || dev.writes.load(Ordering::SeqCst);

        // A patch that changes nothing must not reach the device.
        dev.rmw_block(&cx, block, &hint, &mut |_buf| Ok(()))
            .expect("no-op rmw");
        assert_eq!(
            writes(),
            0,
            "a patch that changed nothing must not be written"
        );

        // A real change must still be written.
        dev.rmw_block(&cx, block, &hint, &mut |buf| {
            buf[64] = 0xAB;
            Ok(())
        })
        .expect("changing rmw");
        assert_eq!(writes(), 1, "a real change must be written");

        // Storing the value that is already there is not a change.
        dev.rmw_block(&cx, block, &hint, &mut |buf| {
            buf[64] = 0xAB;
            Ok(())
        })
        .expect("idempotent rmw");
        assert_eq!(
            writes(),
            1,
            "re-storing an identical value must not reach the device"
        );

        // The skip does not depend on the hint being supplied.
        dev.rmw_block(&cx, block, &[], &mut |_buf| Ok(()))
            .expect("no-hint no-op");
        assert_eq!(
            writes(),
            1,
            "an unchanged patch with no hint is also skipped"
        );

        // ⚠️ THE LOAD-BEARING CASE. A patch that strays OUTSIDE its declared ranges
        // must still be written. `disjoint_ranges` is the caller's promise about what
        // it touches, and this default previously ignored the hint and wrote
        // unconditionally — so a caller that broke the promise still got a correct
        // write here. Comparing only the hinted ranges would look like a free
        // optimization and would turn every such violation into a silently dropped
        // write. This assertion is what forbids that comparison.
        dev.rmw_block(&cx, block, &hint, &mut |buf| {
            buf[2048] = 0xCD;
            Ok(())
        })
        .expect("out-of-hint rmw");
        assert_eq!(
            writes(),
            2,
            "a change outside the declared ranges must still be written"
        );

        // And the bytes that did reach the device are the patched ones, so the skip
        // never left the device holding a stale block.
        let stored = dev.read_block(&cx, block).expect("readback");
        assert_eq!(stored.as_slice()[64], 0xAB);
        assert_eq!(stored.as_slice()[2048], 0xCD);
    }

    #[derive(Debug)]
    struct FailingReadByteDevice {
        len: u64,
    }

    impl FailingReadByteDevice {
        fn new(len: u64) -> Self {
            Self { len }
        }
    }

    impl ByteDevice for FailingReadByteDevice {
        fn len_bytes(&self) -> u64 {
            self.len
        }

        fn read_exact_at(&self, _cx: &Cx, _offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
            if let Some(first) = buf.first_mut() {
                *first = 0xEE;
            }
            Err(FfsError::Format("injected byte read failure".to_owned()))
        }

        fn write_all_at(&self, _cx: &Cx, _offset: ByteOffset, _buf: &[u8]) -> Result<()> {
            Ok(())
        }

        fn sync(&self, _cx: &Cx) -> Result<()> {
            Ok(())
        }
    }

    #[derive(Debug)]
    struct AllOrNothingFailingReadByteDevice {
        len: u64,
        last_read_ptr: Mutex<Option<usize>>,
    }

    impl AllOrNothingFailingReadByteDevice {
        fn new(len: u64) -> Self {
            Self {
                len,
                last_read_ptr: Mutex::new(None),
            }
        }

        fn last_read_ptr(&self) -> Option<usize> {
            *self.last_read_ptr.lock()
        }
    }

    impl ByteDevice for AllOrNothingFailingReadByteDevice {
        fn len_bytes(&self) -> u64 {
            self.len
        }

        fn preserves_read_exact_at_destination_on_error(&self) -> bool {
            true
        }

        fn read_exact_at(&self, _cx: &Cx, _offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
            *self.last_read_ptr.lock() = Some(buf.as_ptr() as usize);
            Err(FfsError::Format(
                "injected all-or-nothing byte read failure".to_owned(),
            ))
        }

        fn write_all_at(&self, _cx: &Cx, _offset: ByteOffset, _buf: &[u8]) -> Result<()> {
            Ok(())
        }

        fn sync(&self, _cx: &Cx) -> Result<()> {
            Ok(())
        }
    }

    #[derive(Debug)]
    struct TrustedVectoredByteDevice {
        bytes: Mutex<Vec<u8>>,
        fail_read: bool,
        read_exact_count: AtomicUsize,
        read_vectored_count: AtomicUsize,
        last_iovec_ptrs: Mutex<Vec<usize>>,
    }

    impl TrustedVectoredByteDevice {
        fn new(bytes: Vec<u8>, fail_read: bool) -> Self {
            Self {
                bytes: Mutex::new(bytes),
                fail_read,
                read_exact_count: AtomicUsize::new(0),
                read_vectored_count: AtomicUsize::new(0),
                last_iovec_ptrs: Mutex::new(Vec::new()),
            }
        }

        fn read_exact_count(&self) -> usize {
            self.read_exact_count.load(Ordering::Relaxed)
        }

        fn read_vectored_count(&self) -> usize {
            self.read_vectored_count.load(Ordering::Relaxed)
        }

        fn last_iovec_ptrs(&self) -> Vec<usize> {
            self.last_iovec_ptrs.lock().clone()
        }
    }

    impl ByteDevice for TrustedVectoredByteDevice {
        fn len_bytes(&self) -> u64 {
            self.bytes.lock().len() as u64
        }

        fn supports_vectored_reads(&self) -> bool {
            true
        }

        fn preserves_read_vectored_destinations_on_error(&self) -> bool {
            true
        }

        fn read_exact_at(&self, _cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
            self.read_exact_count.fetch_add(1, Ordering::Relaxed);
            let offset = usize::try_from(offset.0)
                .map_err(|_| FfsError::Format("offset overflow".into()))?;
            let end = offset
                .checked_add(buf.len())
                .ok_or_else(|| FfsError::Format("range overflow".into()))?;
            let bytes = self.bytes.lock();
            if end > bytes.len() {
                return Err(FfsError::Format("oob".into()));
            }
            buf.copy_from_slice(&bytes[offset..end]);
            drop(bytes);
            Ok(())
        }

        fn read_vectored_exact_at(
            &self,
            _cx: &Cx,
            offset: ByteOffset,
            bufs: &mut [IoSliceMut<'_>],
        ) -> Result<()> {
            self.read_vectored_count.fetch_add(1, Ordering::Relaxed);
            *self.last_iovec_ptrs.lock() = bufs.iter().map(|buf| buf.as_ptr() as usize).collect();
            if self.fail_read {
                return Err(FfsError::Format(
                    "injected trusted vectored read failure".to_owned(),
                ));
            }

            let mut offset = usize::try_from(offset.0)
                .map_err(|_| FfsError::Format("offset overflow".into()))?;
            let bytes = self.bytes.lock();
            for buf in bufs {
                let end = offset
                    .checked_add(buf.len())
                    .ok_or_else(|| FfsError::Format("range overflow".into()))?;
                if end > bytes.len() {
                    return Err(FfsError::Format("oob".into()));
                }
                (**buf).copy_from_slice(&bytes[offset..end]);
                offset = end;
            }
            drop(bytes);
            Ok(())
        }

        fn write_all_at(&self, _cx: &Cx, _offset: ByteOffset, _buf: &[u8]) -> Result<()> {
            Ok(())
        }

        fn sync(&self, _cx: &Cx) -> Result<()> {
            Ok(())
        }
    }

    #[derive(Debug)]
    struct ScalarOnlyByteDevice {
        bytes: Mutex<Vec<u8>>,
        read_calls: Mutex<Vec<(ByteOffset, usize)>>,
    }

    impl ScalarOnlyByteDevice {
        fn new(bytes: Vec<u8>) -> Self {
            Self {
                bytes: Mutex::new(bytes),
                read_calls: Mutex::new(Vec::new()),
            }
        }

        fn read_calls(&self) -> Vec<(ByteOffset, usize)> {
            self.read_calls.lock().clone()
        }
    }

    impl ByteDevice for ScalarOnlyByteDevice {
        fn len_bytes(&self) -> u64 {
            u64::try_from(self.bytes.lock().len()).unwrap_or(0)
        }

        fn read_exact_at(&self, _cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
            self.read_calls.lock().push((offset, buf.len()));
            let offset = usize::try_from(offset.0)
                .map_err(|_| FfsError::Format("offset overflow".into()))?;
            let end = offset
                .checked_add(buf.len())
                .ok_or_else(|| FfsError::Format("range overflow".into()))?;
            let bytes = self.bytes.lock();
            if end > bytes.len() {
                return Err(FfsError::Format("oob".into()));
            }
            buf.copy_from_slice(&bytes[offset..end]);
            drop(bytes);
            Ok(())
        }

        fn write_all_at(&self, _cx: &Cx, offset: ByteOffset, buf: &[u8]) -> Result<()> {
            let offset = usize::try_from(offset.0)
                .map_err(|_| FfsError::Format("offset overflow".into()))?;
            let end = offset
                .checked_add(buf.len())
                .ok_or_else(|| FfsError::Format("range overflow".into()))?;
            let mut bytes = self.bytes.lock();
            if end > bytes.len() {
                return Err(FfsError::Format("oob".into()));
            }
            bytes[offset..end].copy_from_slice(buf);
            drop(bytes);
            Ok(())
        }

        fn sync(&self, _cx: &Cx) -> Result<()> {
            Ok(())
        }
    }

    #[derive(Debug)]
    struct FailOnSecondScalarReadByteDevice {
        read_calls: Mutex<Vec<(ByteOffset, usize)>>,
    }

    impl FailOnSecondScalarReadByteDevice {
        fn new() -> Self {
            Self {
                read_calls: Mutex::new(Vec::new()),
            }
        }

        fn read_calls(&self) -> Vec<(ByteOffset, usize)> {
            self.read_calls.lock().clone()
        }
    }

    impl ByteDevice for FailOnSecondScalarReadByteDevice {
        fn len_bytes(&self) -> u64 {
            u64::MAX
        }

        fn read_exact_at(&self, _cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
            let is_first_read = {
                let mut read_calls = self.read_calls.lock();
                read_calls.push((offset, buf.len()));
                read_calls.len() == 1
            };
            if is_first_read {
                buf.fill(0x5A);
                return Ok(());
            }
            if let Some(first) = buf.first_mut() {
                *first = 0xEE;
            }
            Err(FfsError::Format(
                "injected second scalar read failure".to_owned(),
            ))
        }

        fn write_all_at(&self, _cx: &Cx, _offset: ByteOffset, _buf: &[u8]) -> Result<()> {
            Ok(())
        }

        fn sync(&self, _cx: &Cx) -> Result<()> {
            Ok(())
        }
    }

    #[derive(Debug)]
    struct PermissiveReadByteDevice {
        read_calls: Mutex<Vec<(ByteOffset, usize)>>,
    }

    impl PermissiveReadByteDevice {
        fn new() -> Self {
            Self {
                read_calls: Mutex::new(Vec::new()),
            }
        }

        fn read_calls(&self) -> Vec<(ByteOffset, usize)> {
            self.read_calls.lock().clone()
        }
    }

    impl ByteDevice for PermissiveReadByteDevice {
        fn len_bytes(&self) -> u64 {
            u64::MAX
        }

        fn read_exact_at(&self, _cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
            self.read_calls.lock().push((offset, buf.len()));
            buf.fill(0x5A);
            Ok(())
        }

        fn write_all_at(&self, _cx: &Cx, _offset: ByteOffset, _buf: &[u8]) -> Result<()> {
            Ok(())
        }

        fn sync(&self, _cx: &Cx) -> Result<()> {
            Ok(())
        }
    }

    #[derive(Debug)]
    struct PermissiveBlockDevice {
        reads: Mutex<Vec<BlockNumber>>,
        writes: Mutex<Vec<BlockNumber>>,
    }

    impl PermissiveBlockDevice {
        fn new() -> Self {
            Self {
                reads: Mutex::new(Vec::new()),
                writes: Mutex::new(Vec::new()),
            }
        }

        fn read_sequence(&self) -> Vec<BlockNumber> {
            self.reads.lock().clone()
        }

        fn write_sequence(&self) -> Vec<BlockNumber> {
            self.writes.lock().clone()
        }
    }

    impl BlockDevice for PermissiveBlockDevice {
        fn read_block(&self, _cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
            self.reads.lock().push(block);
            Ok(BlockBuf::new(vec![0x5A; 4]))
        }

        fn write_block(&self, _cx: &Cx, block: BlockNumber, _data: &[u8]) -> Result<()> {
            self.writes.lock().push(block);
            Ok(())
        }

        fn block_size(&self) -> u32 {
            4
        }

        fn block_count(&self) -> u64 {
            u64::MAX
        }

        fn sync(&self, _cx: &Cx) -> Result<()> {
            Ok(())
        }
    }

    #[derive(Debug)]
    struct CountingBlockDevice<D: BlockDevice> {
        inner: D,
        reads: AtomicUsize,
        writes: Mutex<Vec<BlockNumber>>,
        sync_calls: AtomicUsize,
    }

    impl<D: BlockDevice> CountingBlockDevice<D> {
        fn new(inner: D) -> Self {
            Self {
                inner,
                reads: AtomicUsize::new(0),
                writes: Mutex::new(Vec::new()),
                sync_calls: AtomicUsize::new(0),
            }
        }

        fn read_count(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }

        fn write_count(&self) -> usize {
            self.writes.lock().len()
        }

        fn write_sequence(&self) -> Vec<BlockNumber> {
            self.writes.lock().clone()
        }

        fn sync_count(&self) -> usize {
            self.sync_calls.load(Ordering::SeqCst)
        }
    }

    #[derive(Debug, Default)]
    struct RecordingFlushLifecycle {
        pins: AtomicUsize,
        persisted: AtomicUsize,
        active_pins: StdArc<AtomicUsize>,
    }

    #[derive(Debug)]
    struct RecordingFlushPin(StdArc<AtomicUsize>);

    impl Drop for RecordingFlushPin {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl RecordingFlushLifecycle {
        fn pin_count(&self) -> usize {
            self.pins.load(Ordering::SeqCst)
        }

        fn persisted_count(&self) -> usize {
            self.persisted.load(Ordering::SeqCst)
        }

        fn active_pin_count(&self) -> usize {
            self.active_pins.load(Ordering::SeqCst)
        }
    }

    impl MvccFlushLifecycle for RecordingFlushLifecycle {
        fn pin_for_flush(
            &self,
            _block: BlockNumber,
            _commit_seq: CommitSeq,
        ) -> Result<FlushPinToken> {
            self.pins.fetch_add(1, Ordering::SeqCst);
            self.active_pins.fetch_add(1, Ordering::SeqCst);
            Ok(FlushPinToken::new(RecordingFlushPin(StdArc::clone(
                &self.active_pins,
            ))))
        }

        fn mark_persisted(&self, _block: BlockNumber, _commit_seq: CommitSeq) -> Result<()> {
            self.persisted.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[derive(Debug, Default)]
    struct RecordingRepairFlushLifecycle {
        calls: Mutex<Vec<Vec<BlockNumber>>>,
    }

    impl RecordingRepairFlushLifecycle {
        fn call_count(&self) -> usize {
            self.calls.lock().len()
        }

        fn flushed_blocks(&self) -> Vec<Vec<BlockNumber>> {
            self.calls.lock().clone()
        }
    }

    impl RepairFlushLifecycle for RecordingRepairFlushLifecycle {
        fn on_flush_committed(&self, _cx: &Cx, blocks: &[BlockNumber]) -> Result<()> {
            self.calls.lock().push(blocks.to_vec());
            Ok(())
        }
    }

    impl<D: BlockDevice> BlockDevice for CountingBlockDevice<D> {
        fn read_block(&self, cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.inner.read_block(cx, block)
        }

        fn write_block(&self, cx: &Cx, block: BlockNumber, data: &[u8]) -> Result<()> {
            self.writes.lock().push(block);
            self.inner.write_block(cx, block, data)
        }

        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }

        fn block_count(&self) -> u64 {
            self.inner.block_count()
        }

        fn sync(&self, cx: &Cx) -> Result<()> {
            self.sync_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.sync(cx)
        }
    }

    #[derive(Debug)]
    struct PausingFirstReadBlockDevice<D: BlockDevice> {
        inner: D,
        target: BlockNumber,
        reads: AtomicUsize,
        first_read_started: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        first_read_release: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl<D: BlockDevice> PausingFirstReadBlockDevice<D> {
        fn new(
            inner: D,
            target: BlockNumber,
            first_read_started: std::sync::mpsc::Sender<()>,
            first_read_release: std::sync::mpsc::Receiver<()>,
        ) -> Self {
            Self {
                inner,
                target,
                reads: AtomicUsize::new(0),
                first_read_started: Mutex::new(Some(first_read_started)),
                first_read_release: Mutex::new(first_read_release),
            }
        }

        fn read_count(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }
    }

    impl<D: BlockDevice> BlockDevice for PausingFirstReadBlockDevice<D> {
        fn read_block(&self, cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if block == self.target {
                let notify = self.first_read_started.lock().take();
                if let Some(notify) = notify {
                    notify.send(()).expect("notify first read started");
                    self.first_read_release
                        .lock()
                        .recv_timeout(PAGE_LOCK_WAITER_TIMEOUT)
                        .expect("release first read before timeout");
                }
            }

            self.inner.read_block(cx, block)
        }

        fn write_block(&self, cx: &Cx, block: BlockNumber, data: &[u8]) -> Result<()> {
            self.inner.write_block(cx, block, data)
        }

        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }

        fn block_count(&self) -> u64 {
            self.inner.block_count()
        }

        fn sync(&self, cx: &Cx) -> Result<()> {
            self.inner.sync(cx)
        }
    }

    #[derive(Debug)]
    struct PausingFirstWriteBlockDevice<D: BlockDevice> {
        inner: D,
        first_write_started: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        first_write_release: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl<D: BlockDevice> BlockDevice for PausingFirstWriteBlockDevice<D> {
        fn read_block(&self, cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
            self.inner.read_block(cx, block)
        }

        fn write_block(&self, cx: &Cx, block: BlockNumber, data: &[u8]) -> Result<()> {
            let notify = self.first_write_started.lock().take();
            if let Some(notify) = notify {
                notify.send(()).expect("notify first write started");
                self.first_write_release
                    .lock()
                    .recv_timeout(Duration::from_secs(10))
                    .expect("release first write before timeout");
            }
            self.inner.write_block(cx, block, data)
        }

        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }

        fn block_count(&self) -> u64 {
            self.inner.block_count()
        }

        fn sync(&self, cx: &Cx) -> Result<()> {
            self.inner.sync(cx)
        }
    }

    /// `backing_len` must agree with `metadata().len()` for a REGULAR file, so
    /// the block-special branch (bd-5rxz0) cannot change behaviour for the
    /// overwhelmingly common case. The block-device branch itself needs a loop
    /// device and root; see `backing_len_on_a_block_special_is_the_device_size`.
    #[test]
    fn backing_len_matches_metadata_for_a_regular_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("regular.img");
        std::fs::write(&path, vec![7_u8; 8192]).expect("seed");
        let file = OpenOptions::new().read(true).open(&path).expect("open");
        assert_eq!(
            backing_len(&file).expect("backing_len"),
            8192,
            "a regular file's length must still come from metadata().len()"
        );
    }

    /// The bd-5rxz0 regression, end to end. IGNORED because it needs a loop
    /// device and passwordless sudo, neither of which a unit-test runner has.
    ///
    /// The defect had THREE sites and this exercises all of them: `open` sized
    /// the image with `metadata().len()` (0 for a block special, so the image
    /// looked empty and was refused), and the two large-read guards re-`stat`ed
    /// the backing file and compared against that same 0, failing every read at
    /// or above the old direct-read threshold. A fix to `open` alone passed an
    /// open-only test and still fails the large read, which is why the read here
    /// is deliberately far above the 64 KiB threshold.
    ///
    ///   img=/tmp/blk.img; cp <ext4 image> $img
    ///   loop=$(sudo losetup --find --show $img)
    ///   cargo test -p ffs-block -- --ignored backing_len_on_a_block_special \
    ///       # with FFS_TEST_BLOCK_DEVICE=$loop
    ///   sudo losetup -d $loop
    #[test]
    #[ignore = "needs a loop device and sudo; set FFS_TEST_BLOCK_DEVICE"]
    fn backing_len_on_a_block_special_is_the_device_size() {
        let Ok(dev) = std::env::var("FFS_TEST_BLOCK_DEVICE") else {
            panic!("set FFS_TEST_BLOCK_DEVICE=/dev/loopN (see the doc comment)");
        };
        let file = OpenOptions::new()
            .read(true)
            .open(&dev)
            .expect("open device");
        let meta_len = file.metadata().expect("metadata").len();
        let real_len = backing_len(&file).expect("backing_len");
        assert_eq!(
            meta_len, 0,
            "st_size is 0 for a block special — the premise"
        );
        assert!(
            real_len > 0,
            "backing_len must report the DEVICE size, not st_size; got {real_len}"
        );
        let dev = FileByteDevice::open(&dev).expect("FileByteDevice::open");
        assert_eq!(dev.len, real_len, "open must size the device the same way");
        // The guard regression: a read at or above the large-read threshold must
        // succeed rather than trip the live-length check against a stale 0.
        let big = FILE_DEVICE_READ_STAGING_LIMIT * 2;
        let mut buf = vec![0_u8; big];
        dev.read_exact_at(&Cx::for_testing(), ByteOffset(0), &mut buf)
            .expect("a large read through a block device must succeed");
    }

    #[test]
    fn byte_block_device_round_trips() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");

        dev.write_block(&cx, BlockNumber(2), &[7_u8; 4096])
            .expect("write");
        let read = dev.read_block(&cx, BlockNumber(2)).expect("read");
        assert_eq!(read.as_slice(), &[7_u8; 4096]);
    }

    #[test]
    fn byte_block_device_reads_contiguous_blocks_with_one_byte_read() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(16);
        let dev = ByteBlockDevice::new(mem, 4).expect("device");

        dev.write_block(&cx, BlockNumber(0), &[0, 1, 2, 3])
            .expect("write block 0");
        dev.write_block(&cx, BlockNumber(1), &[4, 5, 6, 7])
            .expect("write block 1");
        dev.write_block(&cx, BlockNumber(2), &[8, 9, 10, 11])
            .expect("write block 2");

        let mut bufs = vec![BlockBuf::new(Vec::new()), BlockBuf::new(Vec::new())];
        dev.read_contiguous_blocks(&cx, BlockNumber(1), &mut bufs)
            .expect("contiguous read");

        assert_eq!(bufs[0].as_slice(), &[4, 5, 6, 7]);
        assert_eq!(bufs[1].as_slice(), &[8, 9, 10, 11]);
        assert_eq!(dev.inner().read_count(), 1);
    }

    #[test]
    fn byte_block_device_reuses_sized_contiguous_buffers() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(16);
        let dev = ByteBlockDevice::new(mem, 4).expect("device");

        dev.write_block(&cx, BlockNumber(1), &[4, 5, 6, 7])
            .expect("write block 1");
        dev.write_block(&cx, BlockNumber(2), &[8, 9, 10, 11])
            .expect("write block 2");

        let mut bufs = vec![BlockBuf::new(vec![0xAA; 4]), BlockBuf::new(vec![0xBB; 4])];
        dev.read_contiguous_blocks(&cx, BlockNumber(1), &mut bufs)
            .expect("contiguous read");

        assert_eq!(bufs[0].as_slice(), &[4, 5, 6, 7]);
        assert_eq!(bufs[1].as_slice(), &[8, 9, 10, 11]);
        assert_eq!(dev.inner().read_count(), 1);
    }

    #[test]
    fn byte_block_device_contiguous_blocks_preserves_buffers_on_read_error() {
        let cx = Cx::for_testing();
        let dev = ByteBlockDevice::new(FailingReadByteDevice::new(8), 4).expect("device");
        let mut bufs = [BlockBuf::new(Vec::new()), BlockBuf::new(vec![0xBB; 4])];

        let err = dev
            .read_contiguous_blocks(&cx, BlockNumber(0), &mut bufs)
            .expect_err("backing byte read failure should not mutate caller buffers");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("injected byte read failure")),
            "expected injected byte read Format error, got {err:?}"
        );
        assert_eq!(bufs[0].as_slice(), [] as [u8; 0]);
        assert_eq!(bufs[1].as_slice(), &[0xBB; 4]);
    }

    #[test]
    fn byte_block_device_contiguous_into_preserves_dst_on_read_error() {
        let cx = Cx::for_testing();
        let dev = ByteBlockDevice::new(FailingReadByteDevice::new(8), 4).expect("device");
        let mut dst = [0xAA_u8; 8];

        let err = dev
            .read_contiguous_into(&cx, BlockNumber(0), &mut dst)
            .expect_err("backing byte read failure should not mutate destination");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("injected byte read failure")),
            "expected injected byte read Format error, got {err:?}"
        );
        assert_eq!(dst, [0xAA; 8]);
    }

    #[test]
    fn byte_block_device_trusted_contiguous_into_skips_outer_staging_on_error() {
        let cx = Cx::for_testing();
        let dev =
            ByteBlockDevice::new(AllOrNothingFailingReadByteDevice::new(8), 4).expect("device");
        let mut dst = [0xAA_u8; 8];
        let dst_ptr = dst.as_ptr() as usize;

        let err = dev
            .read_contiguous_into(&cx, BlockNumber(0), &mut dst)
            .expect_err("trusted backing read failure should still preserve destination");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("injected all-or-nothing byte read failure")),
            "expected injected all-or-nothing Format error, got {err:?}"
        );
        assert_eq!(dev.inner().last_read_ptr(), Some(dst_ptr));
        assert_eq!(dst, [0xAA; 8]);
    }

    #[test]
    fn byte_block_device_trusted_vectored_contiguous_blocks_reuses_sized_buffers() {
        let cx = Cx::for_testing();
        let mem = TrustedVectoredByteDevice::new(vec![0, 1, 2, 3, 4, 5, 6, 7], false);
        let dev = ByteBlockDevice::new(mem, 4).expect("device");
        let mut bufs = vec![BlockBuf::new(vec![0xAA; 4]), BlockBuf::new(vec![0xBB; 4])];
        let ptrs_before: Vec<usize> = bufs
            .iter()
            .map(|buf| buf.as_slice().as_ptr() as usize)
            .collect();

        dev.read_contiguous_blocks(&cx, BlockNumber(0), &mut bufs)
            .expect("trusted vectored contiguous read");

        assert_eq!(bufs[0].as_slice(), &[0, 1, 2, 3]);
        assert_eq!(bufs[1].as_slice(), &[4, 5, 6, 7]);
        assert_eq!(dev.inner().read_exact_count(), 0);
        assert_eq!(dev.inner().read_vectored_count(), 1);
        assert_eq!(dev.inner().last_iovec_ptrs(), ptrs_before);
        let ptrs_after: Vec<usize> = bufs
            .iter()
            .map(|buf| buf.as_slice().as_ptr() as usize)
            .collect();
        assert_eq!(ptrs_after, ptrs_before);
    }

    #[test]
    fn byte_block_device_trusted_vectored_contiguous_blocks_preserves_buffers_on_error() {
        let cx = Cx::for_testing();
        let mem = TrustedVectoredByteDevice::new(vec![0, 1, 2, 3, 4, 5, 6, 7], true);
        let dev = ByteBlockDevice::new(mem, 4).expect("device");
        let mut bufs = vec![BlockBuf::new(vec![0xAA; 4]), BlockBuf::new(vec![0xBB; 4])];
        let ptrs_before: Vec<usize> = bufs
            .iter()
            .map(|buf| buf.as_slice().as_ptr() as usize)
            .collect();

        let err = dev
            .read_contiguous_blocks(&cx, BlockNumber(0), &mut bufs)
            .expect_err("trusted vectored read failure should preserve buffers");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("injected trusted vectored read failure")),
            "expected trusted vectored Format error, got {err:?}"
        );
        assert_eq!(bufs[0].as_slice(), &[0xAA; 4]);
        assert_eq!(bufs[1].as_slice(), &[0xBB; 4]);
        assert_eq!(dev.inner().read_exact_count(), 0);
        assert_eq!(dev.inner().read_vectored_count(), 1);
        assert_eq!(dev.inner().last_iovec_ptrs(), ptrs_before);
    }

    #[test]
    fn byte_block_device_empty_contiguous_ops_are_noops_at_invalid_start() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(16);
        let dev = ByteBlockDevice::new(mem, 4).expect("device");

        let mut bufs: [BlockBuf; 0] = [];
        dev.read_contiguous_blocks(&cx, BlockNumber(u64::MAX), &mut bufs)
            .expect("empty block-vector read should not bounds-check start");

        let mut dst = [];
        dev.read_contiguous_into(&cx, BlockNumber(u64::MAX), &mut dst)
            .expect("empty contiguous read should not bounds-check start");

        dev.write_contiguous_blocks(&cx, BlockNumber(u64::MAX), &[])
            .expect("empty contiguous write should not bounds-check start");

        assert_eq!(dev.inner().read_count(), 0);
        assert_eq!(dev.inner().write_count(), 0);
    }

    #[test]
    fn default_contiguous_read_rejects_overflow_before_partial_reads() {
        let cx = Cx::for_testing();
        let dev = PermissiveBlockDevice::new();
        let mut bufs = vec![BlockBuf::new(vec![0xAA; 4]), BlockBuf::new(vec![0xBB; 4])];

        let err = dev
            .read_contiguous_blocks(&cx, BlockNumber(u64::MAX), &mut bufs)
            .expect_err("overflowing contiguous read should fail before scalar reads");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("contiguous read block range overflow")),
            "expected contiguous-read overflow Format error, got {err:?}"
        );
        assert_eq!(dev.read_sequence(), [] as [BlockNumber; 0]);
        assert_eq!(bufs[0].as_slice(), &[0xAA; 4]);
        assert_eq!(bufs[1].as_slice(), &[0xBB; 4]);
    }

    #[test]
    fn default_contiguous_into_rejects_overflow_before_partial_reads() {
        let cx = Cx::for_testing();
        let dev = PermissiveBlockDevice::new();
        let mut dst = [0xAA_u8; 8];

        let err = dev
            .read_contiguous_into(&cx, BlockNumber(u64::MAX), &mut dst)
            .expect_err("overflowing contiguous read should fail before scalar reads");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("contiguous read block range overflow")),
            "expected contiguous-read overflow Format error, got {err:?}"
        );
        assert_eq!(dev.read_sequence(), [] as [BlockNumber; 0]);
        assert_eq!(dst, [0xAA; 8]);
    }

    #[test]
    fn default_contiguous_write_rejects_overflow_before_partial_writes() {
        let cx = Cx::for_testing();
        let dev = PermissiveBlockDevice::new();

        let err = dev
            .write_contiguous_blocks(&cx, BlockNumber(u64::MAX), &[0xAA; 8])
            .expect_err("overflowing contiguous write should fail before scalar writes");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("contiguous write block range overflow")),
            "expected contiguous-write overflow Format error, got {err:?}"
        );
        assert_eq!(dev.write_sequence(), [] as [BlockNumber; 0]);
    }

    /// The invariant that makes `sync` safe to do with `fdatasync`.
    ///
    /// `FileByteDevice::sync` calls `sync_data` (fdatasync) rather than
    /// `sync_all` (fsync) because this device cannot extend its backing file, so
    /// the only inode metadata `fdatasync` is obliged to persist — the size — is
    /// already stable. That reasoning is only as good as the bounds check, so
    /// this pins it directly: a write past `len` must be REFUSED, and the file on
    /// disk must be unchanged in both content and length afterwards.
    ///
    /// If someone later lets this device grow the file, this test fails and
    /// `sync` must go back to `sync_all` — otherwise a size update could be lost
    /// on power failure while the data it describes was persisted, which is a
    /// silent short-read after recovery rather than a visible error.
    /// bd-7nr8p: COUNT the device flushes, because a count settles what a timing cannot.
    ///
    /// fsync/journal commit measures 1.976308x against kernel btrfs — 25.06 ms per
    /// write+fsync against 12.69 ms. A ratio that close to 2.0 on a workload that is
    /// nothing but write-and-flush is consistent with issuing TWO device barriers where
    /// the incumbent issues one. Two attempts to size that by arithmetic went wrong in
    /// OPPOSITE directions, both by borrowing a flush cost from the wrong regime: the
    /// ~400 us figure in this file describes a CLEAN flush, not a data-carrying one.
    ///
    /// A count is regime-independent, deterministic, and needs no quiet window — which
    /// is decisive here, because this campaign has lost most of a day to placement
    /// refusals and cannot rely on getting one.
    ///
    /// Both counters matter. `issued` alone cannot distinguish "we flush twice per op"
    /// from "we were asked twice and elided one", and reading a low issued-count as
    /// efficiency when it is really elision is exactly the mistake the pair prevents.
    #[test]
    fn device_flushes_are_counted_issued_and_elided_separately_bd_7nr8p() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("flush-count.img");
        std::fs::write(&path, [0_u8; 64]).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");

        // A dirty device must ISSUE a flush.
        dev.write_all_at(&cx, ByteOffset(0), &[1_u8, 2, 3, 4])
            .expect("write");
        dev.sync(&cx).expect("sync");
        let issued_after_first = dev.sync_state.flushes_issued.load(Ordering::Relaxed);
        assert_eq!(
            issued_after_first, 1,
            "one dirty sync issues exactly one flush"
        );

        // A second sync with nothing written since must ELIDE, not issue. That is the
        // clean-sync-skip lever, and counting it separately is what keeps it from being
        // credited as a cheaper flush rather than as an avoided one.
        dev.sync(&cx).expect("clean sync");
        assert_eq!(
            dev.sync_state.flushes_issued.load(Ordering::Relaxed),
            1,
            "a clean sync must not issue a second flush"
        );
        assert_eq!(
            dev.sync_state.flushes_elided.load(Ordering::Relaxed),
            1,
            "and the skip must be COUNTED, or a low issued-count reads as efficiency \
             when it is really elision"
        );

        // Dirty again -> issues again, so the counter tracks work rather than calls.
        dev.write_all_at(&cx, ByteOffset(8), &[9_u8])
            .expect("write");
        dev.sync(&cx).expect("sync");
        assert_eq!(dev.sync_state.flushes_issued.load(Ordering::Relaxed), 2);
        assert_eq!(dev.sync_state.flushes_elided.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn file_byte_device_preserves_runtime_context_and_cancellation() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .expect("native runtime");
        let budget = asupersync::Budget::INFINITE.with_poll_quota(64);
        let owner = runtime.request_cx_with_budget(budget);
        assert!(Cx::current().is_none());
        assert!(owner.timer_driver().is_some());
        let full_guard = Cx::set_current(Some(owner.clone()));
        let restricted = {
            let _guard = owner
                .restrict::<asupersync::cx::cap::None>()
                .set_current_restricted();
            Cx::current().expect("restricted caller")
        };
        let capabilities = restricted.capabilities();
        assert_eq!(
            [
                capabilities.spawn,
                capabilities.time,
                capabilities.entropy,
                capabilities.io,
                capabilities.remote,
            ],
            [false; 5]
        );
        assert_eq!(restricted.task_id(), owner.task_id());
        assert_eq!(restricted.region_id(), owner.region_id());
        assert_eq!(restricted.budget(), budget);

        // Reinstall after the original restriction guard has gone away. This
        // must preserve the caller's mask even though the owning task is full.
        let restricted_guard = Cx::set_current(Some(restricted));
        let cx = Cx::current().expect("reinstalled caller");
        assert_eq!(cx.capabilities(), capabilities);
        assert!(cx.timer_driver().is_none());
        let factories = StdArc::new(AtomicUsize::new(0));
        let entered = factories.clone();
        let spawn = cx.spawn(move |_| {
            entered.fetch_add(1, Ordering::SeqCst);
            async {}
        });
        assert!(matches!(
            spawn,
            Err(asupersync::runtime::SpawnError::RuntimeUnavailable)
        ));
        assert_eq!(factories.load(Ordering::SeqCst), 0);

        let directory = tempfile::tempdir().expect("retained fixture").keep();
        let path = directory.join("runtime-context.img");
        eprintln!("retained native block fixture: {}", path.display());
        std::fs::write(&path, [0_u8; 64]).expect("seed image");
        let device = FileByteDevice::open(&path).expect("open owned file");
        // The explicitly supplied file remains usable. Cx checkpoints enforce
        // cancellation here; its IO mask does not fence std::fs operations.
        device
            .write_all_at(&cx, ByteOffset(8), &[42_u8; 8])
            .expect("write live caller");
        device.sync(&cx).expect("sync live caller");
        let mut read = [0_u8; 8];
        device
            .read_exact_at(&cx, ByteOffset(8), &mut read)
            .expect("read live caller");
        assert_eq!(read, [42_u8; 8]);
        let before = std::fs::read(&path).expect("persisted bytes");
        let epochs = device.sync_epochs();

        owner.cancel_with(asupersync::CancelKind::User, Some("cancel file caller"));
        assert!(matches!(
            device.write_all_at(&cx, ByteOffset(8), &[99_u8; 8]),
            Err(FfsError::Cancelled)
        ));
        read.fill(17);
        assert!(matches!(
            device.read_exact_at(&cx, ByteOffset(8), &mut read),
            Err(FfsError::Cancelled)
        ));
        assert!(matches!(device.sync(&cx), Err(FfsError::Cancelled)));
        assert_eq!(read, [17_u8; 8]);
        assert_eq!(std::fs::read(&path).expect("unchanged image"), before);
        assert_eq!(device.sync_epochs(), epochs);
        assert_eq!(cx.capabilities(), capabilities);
        assert_eq!(cx.budget(), budget);

        drop(restricted_guard);
        let restored = Cx::current().expect("restored owner");
        assert_eq!(restored.task_id(), owner.task_id());
        assert_eq!(restored.capabilities(), owner.capabilities());
        drop(full_guard);
        assert!(Cx::current().is_none());
    }

    #[test]
    fn file_byte_device_cannot_extend_its_file_so_fdatasync_suffices() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("no-extend.img");
        std::fs::write(&path, [1_u8, 2, 3, 4]).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");

        // Straddling the end, and wholly past the end.
        let straddle = dev.write_all_at(&cx, ByteOffset(2), &[9_u8, 9, 9, 9]);
        assert!(
            straddle.is_err(),
            "a write straddling EOF must be refused; if it were allowed the file \
             would grow and fdatasync could lose the new size"
        );
        let past = dev.write_all_at(&cx, ByteOffset(8), &[9_u8]);
        assert!(past.is_err(), "a write wholly past EOF must be refused");

        // A refused write must not have partially applied, and must not have
        // extended the file: both halves matter, because fdatasync's sufficiency
        // rests on the LENGTH being immutable, not merely on the write failing.
        assert_eq!(
            std::fs::metadata(&path).expect("metadata").len(),
            4,
            "the backing file must not have grown"
        );
        assert_eq!(
            std::fs::read(&path).expect("read file"),
            [1_u8, 2, 3, 4],
            "a refused out-of-bounds write must not partially apply"
        );

        // An in-bounds write plus sync still works, so the lever has not broken
        // the ordinary durability path.
        dev.write_all_at(&cx, ByteOffset(0), &[7_u8, 7])
            .expect("in-bounds write");
        dev.sync(&cx)
            .expect("fdatasync must still make the data durable");
        assert_eq!(std::fs::read(&path).expect("read file"), [7_u8, 7, 3, 4]);
        assert_eq!(
            std::fs::metadata(&path).expect("metadata").len(),
            4,
            "length is still stable after a successful sync"
        );
    }

    #[test]
    fn file_byte_device_discard_punches_and_keeps_the_length() {
        use std::os::unix::fs::MetadataExt;
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("discard.img");
        std::fs::write(&path, vec![0xAB_u8; 1 << 20]).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");
        assert!(dev.supports_discard());
        let allocated = |p: &Path| std::fs::metadata(p).expect("metadata").blocks() * 512;
        let before = allocated(&path);

        dev.discard(&cx, ByteOffset(256 << 10), 512 << 10)
            .expect("discard the middle half");
        let data = std::fs::read(&path).expect("read");
        assert_eq!(data.len(), 1 << 20, "the length is kept");
        assert!(data[..256 << 10].iter().all(|&b| b == 0xAB));
        assert!(data[256 << 10..768 << 10].iter().all(|&b| b == 0));
        assert!(data[768 << 10..].iter().all(|&b| b == 0xAB));
        assert!(
            before - allocated(&path) >= 256 << 10,
            "the host gets the space back ({before} -> {})",
            allocated(&path)
        );
        // A range past the end is refused, not silently clipped.
        assert!(dev.discard(&cx, ByteOffset(1 << 20), 1).is_err());

        // A read-only device does not discard.
        let mut perms = std::fs::metadata(&path).expect("metadata").permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&path, perms).expect("chmod");
        let ro = FileByteDevice::open(&path).expect("read-only device");
        if !ro.writable {
            assert!(!ro.supports_discard());
        }
    }

    #[test]
    fn file_byte_device_explicit_read_only_handle_refuses_os_writes() {
        use std::os::unix::fs::FileExt;

        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir").keep();
        let path = dir.join("read-only-device.img");
        std::fs::write(&path, b"immutable seed").expect("seed file");
        for dev in [
            FileByteDevice::open_read_only(&path).expect("read-only device"),
            FileByteDevice::open_regular_read_only(&path).expect("read-only regular image"),
        ] {
            let mut data = [0; 14];
            dev.read_exact_at(&cx, ByteOffset(0), &mut data).unwrap();
            assert_eq!(&data, b"immutable seed");
            assert!(!dev.writable);
            assert!(dev.write_all_at(&cx, ByteOffset(0), b"changed").is_err());
            // Test the actual descriptor, independently of ByteDevice's guard,
            // on a writable file (also meaningful when the tests run as root).
            assert_eq!(
                dev.file()
                    .write_at(b"changed", 0)
                    .unwrap_err()
                    .raw_os_error(),
                Some(nix::libc::EBADF)
            );
        }
        assert_eq!(std::fs::read(path).unwrap(), b"immutable seed");
    }

    #[test]
    fn file_byte_device_regular_image_admission_refuses_fifo_and_other_special_files() {
        let dir = tempfile::tempdir().expect("tempdir").keep();
        let fifo = dir.join("not-an-image.fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR).expect("create FIFO");
        // No writer exists. Opening without O_NONBLOCK would hang before the
        // descriptor-type check rather than return this admission error.
        for path in [fifo.as_path(), dir.as_path(), Path::new("/dev/null")] {
            assert!(matches!(
                FileByteDevice::open_regular_read_only(path),
                Err(FfsError::UnsupportedFeature(_))
            ));
        }
        let image = dir.join("regular.img");
        std::fs::write(&image, b"regular image").unwrap();
        let alias = dir.join("regular-alias.img");
        std::os::unix::fs::symlink(&image, &alias).unwrap();
        let dev = FileByteDevice::open_regular_read_only(&alias).unwrap();
        let mut bytes = [0; 13];
        dev.read_exact_at(&Cx::for_testing(), ByteOffset(0), &mut bytes)
            .unwrap();
        assert_eq!(&bytes, b"regular image");
        assert_eq!(std::fs::read(&image).unwrap(), bytes);
    }

    #[test]
    fn file_byte_device_empty_scalar_read_is_noop() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("empty-scalar-read.img");
        std::fs::write(&path, [1_u8, 2, 3, 4]).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");

        let mut empty = [];
        dev.read_exact_at(&cx, ByteOffset(4), &mut empty)
            .expect("empty read at EOF is a no-op");
        dev.read_exact_at(&cx, ByteOffset(9), &mut empty)
            .expect("empty read past EOF is a no-op");
    }

    #[test]
    fn file_byte_device_empty_scalar_write_is_noop() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("empty-scalar-write.img");
        std::fs::write(&path, [1_u8, 2, 3, 4]).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");

        dev.write_all_at(&cx, ByteOffset(4), &[])
            .expect("empty write at EOF is a no-op");
        dev.write_all_at(&cx, ByteOffset(9), &[])
            .expect("empty write past EOF is a no-op");

        assert_eq!(std::fs::read(&path).expect("read file"), [1_u8, 2, 3, 4]);
        assert_eq!(std::fs::metadata(&path).expect("metadata").len(), 4);
    }

    #[test]
    fn file_byte_device_empty_scalar_write_on_read_only_file_is_noop() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("empty-read-only-write.img");
        std::fs::write(&path, [1_u8, 2, 3, 4]).expect("seed file");
        let file = OpenOptions::new()
            .read(true)
            .open(&path)
            .expect("read-only file handle");
        let dev = FileByteDevice {
            file: Arc::new(file),
            len: std::fs::metadata(&path).expect("metadata").len(),
            writable: false,
            block_device: false,
            sync_state: Arc::new(FileDeviceSyncState {
                write_epoch: AtomicU64::new(1),
                synced_epoch: AtomicU64::new(0),
                flushes_issued: AtomicU64::new(0),
                flushes_elided: AtomicU64::new(0),
            }),
        };

        dev.write_all_at(&cx, ByteOffset(9), &[])
            .expect("empty write past EOF on read-only file is a no-op");

        assert_eq!(std::fs::read(&path).expect("read file"), [1_u8, 2, 3, 4]);
        assert_eq!(std::fs::metadata(&path).expect("metadata").len(), 4);
    }

    #[test]
    fn file_byte_device_first_sync_always_syncs_then_clean_syncs_skip() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("clean-sync-skip.img");
        std::fs::write(&path, [0_u8; 4096]).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");

        // Fresh device: write epoch starts ahead of synced epoch so the first
        // sync must issue the syscall (covers writes made through other
        // handles to the same path, e.g. mount-time journal replay).
        assert_eq!(dev.sync_epochs(), (1, 0));
        dev.sync(&cx).expect("first sync");
        assert_eq!(dev.sync_epochs(), (1, 1));

        // Clean repeat: epochs already equal, sync stays Ok and publishes no
        // new epoch (the syscall-skip branch).
        dev.sync(&cx).expect("clean sync");
        dev.sync(&cx).expect("clean sync again");
        assert_eq!(dev.sync_epochs(), (1, 1));

        // A write dirties the device; the next sync re-establishes equality.
        dev.write_all_at(&cx, ByteOffset(0), &[7_u8; 512])
            .expect("write");
        assert_eq!(dev.sync_epochs(), (2, 1));
        dev.sync(&cx).expect("post-write sync");
        assert_eq!(dev.sync_epochs(), (2, 2));

        // An empty write returns before the syscall and must not dirty.
        dev.write_all_at(&cx, ByteOffset(0), &[])
            .expect("empty write");
        assert_eq!(dev.sync_epochs(), (2, 2));
    }

    #[test]
    fn file_byte_device_clone_shares_sync_dirty_state() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("clone-sync-state.img");
        std::fs::write(&path, [0_u8; 4096]).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");
        let clone = dev.clone();

        dev.sync(&cx).expect("first sync");
        assert_eq!(clone.sync_epochs(), (1, 1));

        // A write through the clone dirties the original too (shared state):
        // its next sync must observe the new epoch.
        clone
            .write_all_at(&cx, ByteOffset(1024), &[3_u8; 128])
            .expect("clone write");
        assert_eq!(dev.sync_epochs(), (2, 1));
        dev.sync(&cx).expect("sync after clone write");
        assert_eq!(clone.sync_epochs(), (2, 2));
    }

    #[test]
    fn file_byte_device_empty_vectored_read_is_noop() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("empty-vectored-read.img");
        std::fs::write(&path, [1_u8, 2, 3, 4]).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");

        let mut empty_slices: [IoSliceMut<'_>; 0] = [];
        dev.read_vectored_exact_at(&cx, ByteOffset(0), &mut empty_slices)
            .expect("empty iovec read is a no-op");

        let mut zero_len = [];
        let mut zero_len_slices = [IoSliceMut::new(&mut zero_len)];
        dev.read_vectored_exact_at(&cx, ByteOffset(2), &mut zero_len_slices)
            .expect("zero-length iovec read is a no-op");

        let mut past_eof_empty_slices: [IoSliceMut<'_>; 0] = [];
        dev.read_vectored_exact_at(&cx, ByteOffset(9), &mut past_eof_empty_slices)
            .expect("empty iovec read past EOF is a no-op");

        let mut past_eof_zero_len = [];
        let mut past_eof_zero_len_slices = [IoSliceMut::new(&mut past_eof_zero_len)];
        dev.read_vectored_exact_at(&cx, ByteOffset(9), &mut past_eof_zero_len_slices)
            .expect("zero-length iovec read past EOF is a no-op");
    }

    #[test]
    fn file_byte_device_vectored_read_skips_interleaved_zero_length_iovecs() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("mixed-vectored-read.img");
        std::fs::write(&path, [10_u8, 11, 12, 13, 14, 15, 16]).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");

        let mut leading = [];
        let mut first = [0_u8; 2];
        let mut middle = [];
        let mut second = [0_u8; 3];
        let mut trailing = [];
        let mut bufs = [
            IoSliceMut::new(&mut leading),
            IoSliceMut::new(&mut first),
            IoSliceMut::new(&mut middle),
            IoSliceMut::new(&mut second),
            IoSliceMut::new(&mut trailing),
        ];

        dev.read_vectored_exact_at(&cx, ByteOffset(1), &mut bufs)
            .expect("mixed zero-length vectored read");

        assert_eq!(first, [11, 12]);
        assert_eq!(second, [13, 14, 15]);
    }

    #[test]
    fn file_byte_device_bounds_errors_have_no_side_effects() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bounds.img");
        std::fs::write(&path, [1_u8, 2, 3, 4]).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");

        let mut scalar = [0xAA_u8; 2];
        let err = dev
            .read_exact_at(&cx, ByteOffset(3), &mut scalar)
            .expect_err("scalar read should reject range before I/O");
        assert!(matches!(err, FfsError::Format(_)));
        assert_eq!(scalar, [0xAA; 2]);

        let mut first = [0xBB_u8; 1];
        let mut second = [0xCC_u8; 2];
        let mut bufs = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)];
        let err = dev
            .read_vectored_exact_at(&cx, ByteOffset(2), &mut bufs)
            .expect_err("vectored read should reject range before I/O");
        assert!(matches!(err, FfsError::Format(_)));
        assert_eq!(first, [0xBB]);
        assert_eq!(second, [0xCC; 2]);

        let err = dev
            .write_all_at(&cx, ByteOffset(3), &[9, 9])
            .expect_err("write should reject range before I/O");
        assert!(matches!(err, FfsError::Format(_)));
        assert_eq!(std::fs::read(&path).expect("read file"), [1_u8, 2, 3, 4]);
    }

    #[test]
    fn file_byte_device_scalar_read_preserves_buffer_on_short_read() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("short-scalar-read.img");
        std::fs::write(&path, [1_u8, 2, 3, 4, 5, 6, 7, 8]).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");

        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open for truncate")
            .set_len(4)
            .expect("truncate after device open");

        let mut dst = [0xAA_u8; 8];
        let err = dev
            .read_exact_at(&cx, ByteOffset(0), &mut dst)
            .expect_err("short backing read should fail without mutating caller buffer");

        assert!(
            matches!(err, FfsError::Io(ref io_err)
                if io_err.kind() == std::io::ErrorKind::UnexpectedEof),
            "expected short-read UnexpectedEof, got {err:?}"
        );
        assert_eq!(dst, [0xAA; 8]);
    }

    #[test]
    fn file_byte_device_large_read_preserves_buffer_on_short_read() {
        // The backing read consumes a prefix before EOF. That partial data
        // must remain private even for reads larger than the retained scratch.
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("short-large-read.img");
        let len = 256 * 1024_usize;
        std::fs::write(&path, vec![0x5A_u8; len]).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");

        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open for truncate")
            .set_len(8 * 1024)
            .expect("truncate after device open");

        let mut dst = vec![0xAA_u8; len];
        let err = dev
            .read_exact_at(&cx, ByteOffset(0), &mut dst)
            .expect_err("short backing read should fail without mutating caller buffer");

        assert!(
            matches!(err, FfsError::Io(ref io_err)
                if io_err.kind() == std::io::ErrorKind::UnexpectedEof),
            "expected short-read UnexpectedEof, got {err:?}"
        );
        assert!(
            dst.iter().all(|&b| b == 0xAA),
            "destination must be preserved"
        );
    }

    #[test]
    fn file_byte_device_large_read_round_trips() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("large-read.img");
        let len = 256 * 1024_usize;
        let data: Vec<u8> = (0..len)
            .map(|i| u8::try_from((i * 31 + 7) % 256).expect("byte"))
            .collect();
        std::fs::write(&path, &data).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");

        let mut dst = vec![0_u8; len];
        dev.read_exact_at(&cx, ByteOffset(0), &mut dst)
            .expect("large read");
        assert_eq!(dst, data);
    }

    #[test]
    fn file_read_publication_observes_late_cancellation_without_mutating_destination() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("cancelled-file-read.img");
        let large = FILE_DEVICE_READ_STAGING_LIMIT * 2 + 17;
        std::fs::write(&path, vec![0x5A; large]).expect("seed file");
        let file = File::open(&path).expect("open file");

        for len in [8, large] {
            let cx = Cx::for_testing();
            let mut dst = vec![0xAA; len];
            let retained_capacity = FILE_READ_STAGING.with(|cell| cell.borrow().capacity());
            let err = staged_file_read(
                &cx,
                len,
                |staging| {
                    file.read_exact_at(staging, 0)?;
                    // Deterministically cancel after successful backing I/O,
                    // at the same publication boundary used by both APIs.
                    cx.set_cancel_requested(true);
                    Ok(())
                },
                |staging| dst.copy_from_slice(staging),
            )
            .expect_err("cancellation before publication must preserve caller bytes");
            assert!(matches!(err, FfsError::Cancelled));
            assert!(dst.iter().all(|&byte| byte == 0xAA));
            if len > FILE_DEVICE_READ_STAGING_LIMIT {
                assert_eq!(
                    FILE_READ_STAGING.with(|cell| cell.borrow().capacity()),
                    retained_capacity,
                    "large requests must not inflate per-thread retained scratch"
                );
            }
        }
    }

    #[test]
    fn file_byte_device_large_vectored_short_read_preserves_every_destination() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("short-large-vectored-read.img");
        let part = FILE_DEVICE_READ_STAGING_LIMIT;
        std::fs::write(&path, vec![0x5A; part * 2]).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");
        OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open for truncate")
            .set_len(u64::try_from(part + 16).expect("length"))
            .expect("truncate after device open");

        let mut first = vec![0xAA; part];
        let mut second = vec![0xBB; part];
        let mut bufs = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)];
        let err = dev
            .read_vectored_exact_at(&cx, ByteOffset(0), &mut bufs)
            .expect_err("a later short read must preserve earlier destinations too");
        assert!(matches!(err, FfsError::Io(ref error)
            if error.kind() == std::io::ErrorKind::UnexpectedEof));
        assert!(first.iter().all(|&byte| byte == 0xAA));
        assert!(second.iter().all(|&byte| byte == 0xBB));
    }

    #[test]
    fn file_byte_device_vectored_read_preserves_buffers_on_short_read() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("short-vectored-read.img");
        std::fs::write(&path, [1_u8, 2, 3, 4, 5, 6, 7, 8]).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");

        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open for truncate")
            .set_len(4)
            .expect("truncate after device open");

        let mut first = [0xAA_u8; 3];
        let mut second = [0xBB_u8; 5];
        let mut bufs = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)];
        let err = dev
            .read_vectored_exact_at(&cx, ByteOffset(0), &mut bufs)
            .expect_err("short backing read should fail without mutating caller iovecs");

        assert!(
            matches!(err, FfsError::Io(ref io_err)
                if io_err.kind() == std::io::ErrorKind::UnexpectedEof),
            "expected short-read UnexpectedEof, got {err:?}"
        );
        assert_eq!(first, [0xAA; 3]);
        assert_eq!(second, [0xBB; 5]);
    }

    #[test]
    fn file_byte_device_rejects_u64_range_overflow_before_io() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("range-overflow.img");
        std::fs::write(&path, [1_u8, 2, 3, 4]).expect("seed file");
        let dev = FileByteDevice::open(&path).expect("device");

        let mut scalar = [0xAA_u8; 1];
        let err = dev
            .read_exact_at(&cx, ByteOffset(u64::MAX), &mut scalar)
            .expect_err("scalar read should reject offset+len overflow before I/O");
        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("read range overflows u64")),
            "expected read-range overflow Format error, got {err:?}"
        );
        assert_eq!(scalar, [0xAA]);

        let mut first = [0xBB_u8; 1];
        let mut second = [0xCC_u8; 1];
        let mut bufs = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)];
        let err = dev
            .read_vectored_exact_at(&cx, ByteOffset(u64::MAX - 1), &mut bufs)
            .expect_err("vectored read should reject offset+total_len overflow before I/O");
        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("read range overflows u64")),
            "expected read-range overflow Format error, got {err:?}"
        );
        assert_eq!(first, [0xBB]);
        assert_eq!(second, [0xCC]);

        let err = dev
            .write_all_at(&cx, ByteOffset(u64::MAX), &[9])
            .expect_err("write should reject offset+len overflow before I/O");
        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("write range overflows u64")),
            "expected write-range overflow Format error, got {err:?}"
        );
        assert_eq!(std::fs::read(&path).expect("read file"), [1_u8, 2, 3, 4]);
    }

    #[test]
    fn default_vectored_read_skips_zero_length_iovecs() {
        let cx = Cx::for_testing();
        let dev = ScalarOnlyByteDevice::new(vec![10, 11, 12, 13, 14, 15]);

        let mut leading = [];
        let mut middle = [0_u8; 2];
        let mut empty_between = [];
        let mut tail = [0_u8; 1];
        let mut bufs = [
            IoSliceMut::new(&mut leading),
            IoSliceMut::new(&mut middle),
            IoSliceMut::new(&mut empty_between),
            IoSliceMut::new(&mut tail),
        ];

        dev.read_vectored_exact_at(&cx, ByteOffset(1), &mut bufs)
            .expect("default vectored read");

        assert_eq!(middle, [11, 12]);
        assert_eq!(tail, [13]);
        assert_eq!(
            dev.read_calls(),
            vec![(ByteOffset(1), 2), (ByteOffset(3), 1)]
        );
    }

    #[test]
    fn default_vectored_read_preserves_iovecs_when_later_scalar_read_fails() {
        let cx = Cx::for_testing();
        let dev = FailOnSecondScalarReadByteDevice::new();
        let mut first = [0xAA_u8; 2];
        let mut second = [0xBB_u8; 3];
        let mut bufs = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)];

        let err = dev
            .read_vectored_exact_at(&cx, ByteOffset(0), &mut bufs)
            .expect_err("later scalar read failure should not mutate caller iovecs");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("injected second scalar read failure")),
            "expected injected scalar-read Format error, got {err:?}"
        );
        assert_eq!(
            dev.read_calls(),
            vec![(ByteOffset(0), 2), (ByteOffset(2), 3)]
        );
        assert_eq!(first, [0xAA; 2]);
        assert_eq!(second, [0xBB; 3]);
    }

    struct CancellingReadByteDevice {
        trusted: bool,
    }

    impl ByteDevice for CancellingReadByteDevice {
        fn len_bytes(&self) -> u64 {
            8
        }

        fn preserves_read_exact_at_destination_on_error(&self) -> bool {
            self.trusted
        }

        fn read_exact_at(&self, cx: &Cx, _offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
            cx_checkpoint(cx)?;
            buf.fill(0x5A);
            cx.set_cancel_requested(true);
            Ok(())
        }

        fn write_all_at(&self, _cx: &Cx, _offset: ByteOffset, _buf: &[u8]) -> Result<()> {
            Err(FfsError::ReadOnly)
        }

        fn sync(&self, cx: &Cx) -> Result<()> {
            cx_checkpoint(cx)
        }
    }

    #[test]
    fn default_vectored_read_cancellation_preserves_destinations() {
        let cx = Cx::for_testing();
        let dev = CancellingReadByteDevice { trusted: false };
        let mut empty = [];
        let mut dst = [0xAA; 8];
        let mut bufs = [IoSliceMut::new(&mut empty), IoSliceMut::new(&mut dst)];
        assert!(matches!(
            dev.read_vectored_exact_at(&cx, ByteOffset(0), &mut bufs),
            Err(FfsError::Cancelled)
        ));
        assert_eq!(dst, [0xAA; 8]);
    }

    #[test]
    fn byte_block_device_staged_read_cancellation_preserves_destinations() {
        let dev = ByteBlockDevice::new(CancellingReadByteDevice { trusted: false }, 4)
            .expect("block device");
        let mut dst = [0xAA; 8];
        assert!(matches!(
            dev.read_contiguous_into(&Cx::for_testing(), BlockNumber(0), &mut dst),
            Err(FfsError::Cancelled)
        ));
        assert_eq!(dst, [0xAA; 8]);

        // Exercise both reuse and replacement of caller-owned BlockBufs.
        let mut bufs = [BlockBuf::new(vec![0xAA; 4]), BlockBuf::new(vec![0xBB; 2])];
        assert!(matches!(
            dev.read_contiguous_blocks(&Cx::for_testing(), BlockNumber(0), &mut bufs),
            Err(FfsError::Cancelled)
        ));
        assert_eq!(bufs[0].as_slice(), &[0xAA; 4]);
        assert_eq!(bufs[1].as_slice(), &[0xBB; 2]);
    }

    #[test]
    fn byte_block_device_trusted_read_keeps_completed_publication_successful() {
        let cx = Cx::for_testing();
        let dev = ByteBlockDevice::new(CancellingReadByteDevice { trusted: true }, 4)
            .expect("block device");
        let mut dst = [0xAA; 8];
        dev.read_contiguous_into(&cx, BlockNumber(0), &mut dst)
            .expect("the trusted backing already published a complete successful read");
        assert_eq!(dst, [0x5A; 8]);
        assert!(matches!(cx_checkpoint(&cx), Err(FfsError::Cancelled)));

        let mut next = [0xBB; 8];
        assert!(matches!(
            dev.read_contiguous_into(&cx, BlockNumber(0), &mut next),
            Err(FfsError::Cancelled)
        ));
        assert_eq!(next, [0xBB; 8]);
    }

    struct CancellingVectoredReadByteDevice;

    impl ByteDevice for CancellingVectoredReadByteDevice {
        fn len_bytes(&self) -> u64 {
            8
        }

        fn preserves_read_vectored_destinations_on_error(&self) -> bool {
            true
        }

        fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
            CancellingReadByteDevice { trusted: true }.read_exact_at(cx, offset, buf)
        }

        fn read_vectored_exact_at(
            &self,
            cx: &Cx,
            _offset: ByteOffset,
            bufs: &mut [IoSliceMut<'_>],
        ) -> Result<()> {
            cx_checkpoint(cx)?;
            for buf in bufs {
                buf.fill(0x5A);
            }
            cx.set_cancel_requested(true);
            Ok(())
        }

        fn write_all_at(&self, _cx: &Cx, _offset: ByteOffset, _buf: &[u8]) -> Result<()> {
            Err(FfsError::ReadOnly)
        }

        fn sync(&self, cx: &Cx) -> Result<()> {
            cx_checkpoint(cx)
        }
    }

    #[test]
    fn byte_block_device_trusted_vectored_read_keeps_completed_publication_successful() {
        let cx = Cx::for_testing();
        let dev = ByteBlockDevice::new(CancellingVectoredReadByteDevice, 4).expect("block device");
        let mut bufs = [BlockBuf::new(vec![0xAA; 4]), BlockBuf::new(vec![0xBB; 4])];
        dev.read_contiguous_blocks(&cx, BlockNumber(0), &mut bufs)
            .expect("trusted backing has already published every destination");
        assert_eq!(bufs[0].as_slice(), &[0x5A; 4]);
        assert_eq!(bufs[1].as_slice(), &[0x5A; 4]);
        assert!(matches!(cx_checkpoint(&cx), Err(FfsError::Cancelled)));

        let mut next = [BlockBuf::new(vec![0xCC; 4])];
        assert!(matches!(
            dev.read_contiguous_blocks(&cx, BlockNumber(0), &mut next),
            Err(FfsError::Cancelled)
        ));
        assert_eq!(next[0].as_slice(), &[0xCC; 4]);
    }

    struct CancellingWriteAndReadByteDevice {
        bytes: Mutex<Vec<u8>>,
        cancel_on_read: std::sync::atomic::AtomicBool,
        cancel_on_write: std::sync::atomic::AtomicBool,
        cancel_on_sync: std::sync::atomic::AtomicBool,
    }

    impl CancellingWriteAndReadByteDevice {
        fn new(len: usize) -> Self {
            Self {
                bytes: Mutex::new(vec![0_u8; len]),
                cancel_on_read: std::sync::atomic::AtomicBool::new(false),
                cancel_on_write: std::sync::atomic::AtomicBool::new(false),
                cancel_on_sync: std::sync::atomic::AtomicBool::new(false),
            }
        }
    }

    impl ByteDevice for CancellingWriteAndReadByteDevice {
        fn len_bytes(&self) -> u64 {
            self.bytes.lock().len() as u64
        }

        fn preserves_read_exact_at_destination_on_error(&self) -> bool {
            true
        }

        fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
            cx_checkpoint(cx)?;
            let start = usize::try_from(offset.0).expect("offset fits usize");
            buf.copy_from_slice(&self.bytes.lock()[start..start + buf.len()]);
            if self.cancel_on_read.load(Ordering::SeqCst) {
                cx.set_cancel_requested(true);
            }
            Ok(())
        }

        fn write_all_at(&self, cx: &Cx, offset: ByteOffset, buf: &[u8]) -> Result<()> {
            cx_checkpoint(cx)?;
            let start = usize::try_from(offset.0).expect("offset fits usize");
            self.bytes.lock()[start..start + buf.len()].copy_from_slice(buf);
            if self.cancel_on_write.load(Ordering::SeqCst) {
                cx.set_cancel_requested(true);
            }
            Ok(())
        }

        fn write_vectored_all_at(&self, cx: &Cx, offset: ByteOffset, bufs: &[&[u8]]) -> Result<()> {
            cx_checkpoint(cx)?;
            let mut cursor = usize::try_from(offset.0).expect("offset fits usize");
            let mut backing = self.bytes.lock();
            for slice in bufs {
                backing[cursor..cursor + slice.len()].copy_from_slice(slice);
                cursor += slice.len();
            }
            drop(backing);
            if self.cancel_on_write.load(Ordering::SeqCst) {
                cx.set_cancel_requested(true);
            }
            Ok(())
        }

        fn sync(&self, cx: &Cx) -> Result<()> {
            cx_checkpoint(cx)?;
            if self.cancel_on_sync.load(Ordering::SeqCst) {
                cx.set_cancel_requested(true);
            }
            Ok(())
        }
    }

    #[test]
    fn byte_block_and_volume_preserve_completed_writes_reads_and_sync_across_late_cancellation() {
        let backing = Arc::new(CancellingWriteAndReadByteDevice::new(4096));
        backing.cancel_on_write.store(true, Ordering::SeqCst);
        let block_dev = ByteBlockDevice::new(Arc::clone(&backing), 512).expect("block device");

        // Single-block write completes and leaves cancellation pending for the next call.
        let cx_single = Cx::for_testing();
        block_dev
            .write_block(&cx_single, BlockNumber(0), &[0x11; 512])
            .expect("completed write_block must not turn late cancellation into failure");
        assert!(matches!(
            cx_checkpoint(&cx_single),
            Err(FfsError::Cancelled)
        ));
        assert_eq!(&backing.bytes.lock()[..512], &[0x11; 512]);
        assert!(matches!(
            block_dev.write_block(&cx_single, BlockNumber(0), &[0x99; 512]),
            Err(FfsError::Cancelled)
        ));
        assert_eq!(&backing.bytes.lock()[..512], &[0x11; 512]);

        // Contiguous and vectored block writes also preserve completed publication.
        let cx_contig = Cx::for_testing();
        block_dev
            .write_contiguous_blocks(&cx_contig, BlockNumber(1), &[0x22; 1024])
            .expect("completed write_contiguous_blocks must survive late cancellation");
        assert!(matches!(
            cx_checkpoint(&cx_contig),
            Err(FfsError::Cancelled)
        ));
        assert_eq!(&backing.bytes.lock()[512..1536], &[0x22; 1024]);

        let cx_vec = Cx::for_testing();
        let first_chunk = [0x33_u8; 512];
        let second_chunk = [0x44_u8; 512];
        block_dev
            .write_contiguous_blocks_vectored(
                &cx_vec,
                BlockNumber(3),
                &[&first_chunk, &second_chunk],
            )
            .expect("completed vectored write must survive late cancellation");
        assert!(matches!(cx_checkpoint(&cx_vec), Err(FfsError::Cancelled)));
        assert_eq!(&backing.bytes.lock()[1536..2048], &[0x33; 512]);
        assert_eq!(&backing.bytes.lock()[2048..2560], &[0x44; 512]);

        // VolumeDevice preserves completed aligned writes, RMW writes, and trusted reads.
        let vol =
            VolumeDevice::new(Arc::clone(&backing), 0, 4096, 512, 512).expect("volume device");
        assert!(vol.preserves_read_exact_at_destination_on_error());

        let cx_vol_aligned = Cx::for_testing();
        vol.write_all_at(&cx_vol_aligned, ByteOffset(0), &[0x55; 512])
            .expect("aligned volume write must survive late cancellation");
        assert!(matches!(
            cx_checkpoint(&cx_vol_aligned),
            Err(FfsError::Cancelled)
        ));
        assert_eq!(&backing.bytes.lock()[..512], &[0x55; 512]);

        let cx_vol_rmw = Cx::for_testing();
        vol.write_all_at(&cx_vol_rmw, ByteOffset(16), &[0x66; 8])
            .expect("completed RMW volume write must survive late cancellation");
        assert!(matches!(
            cx_checkpoint(&cx_vol_rmw),
            Err(FfsError::Cancelled)
        ));
        assert_eq!(&backing.bytes.lock()[16..24], &[0x66; 8]);

        // Cancellation arriving during RMW pre-reads must abort BEFORE mutating the backing.
        backing.cancel_on_write.store(false, Ordering::SeqCst);
        backing.cancel_on_read.store(true, Ordering::SeqCst);
        let cx_rmw_pre_cancel = Cx::for_testing();
        assert!(matches!(
            vol.write_all_at(&cx_rmw_pre_cancel, ByteOffset(16), &[0x77; 8]),
            Err(FfsError::Cancelled)
        ));
        assert_eq!(
            &backing.bytes.lock()[16..24],
            &[0x66; 8],
            "RMW cancelled during pre-read must not overwrite backing bytes"
        );

        // Trusted VolumeDevice read preserves already-published bytes instead of returning Cancelled.
        let cx_vol_read = Cx::for_testing();
        let mut out = [0_u8; 8];
        vol.read_exact_at(&cx_vol_read, ByteOffset(16), &mut out)
            .expect("completed trusted volume read must survive late cancellation");
        assert_eq!(out, [0x66; 8]);
        assert!(matches!(
            cx_checkpoint(&cx_vol_read),
            Err(FfsError::Cancelled)
        ));

        // Completed sync preserves success and leaves cancellation pending.
        backing.cancel_on_read.store(false, Ordering::SeqCst);
        backing.cancel_on_sync.store(true, Ordering::SeqCst);
        let cx_sync = Cx::for_testing();
        vol.sync(&cx_sync)
            .expect("completed sync must survive late cancellation");
        assert!(matches!(cx_checkpoint(&cx_sync), Err(FfsError::Cancelled)));
        assert!(matches!(vol.sync(&cx_sync), Err(FfsError::Cancelled)));
    }

    #[test]
    fn default_vectored_read_rejects_overflow_before_partial_reads() {
        let cx = Cx::for_testing();
        let dev = PermissiveReadByteDevice::new();
        let mut first = [0xAA_u8; 2];
        let mut second = [0xBB_u8; 1];
        let mut bufs = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)];

        let err = dev
            .read_vectored_exact_at(&cx, ByteOffset(u64::MAX - 1), &mut bufs)
            .expect_err("overflowing vectored read should fail before scalar reads");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("read range overflows u64")),
            "expected read-range overflow Format error, got {err:?}"
        );
        assert_eq!(dev.read_calls(), [] as [(ByteOffset, usize); 0]);
        assert_eq!(first, [0xAA; 2]);
        assert_eq!(second, [0xBB; 1]);
    }

    #[test]
    fn default_vectored_read_rejects_bounds_before_partial_reads() {
        let cx = Cx::for_testing();
        let dev = ScalarOnlyByteDevice::new(vec![10, 11, 12, 13]);
        let mut first = [0xAA_u8; 1];
        let mut second = [0xBB_u8; 2];
        let mut bufs = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)];

        let err = dev
            .read_vectored_exact_at(&cx, ByteOffset(2), &mut bufs)
            .expect_err("out-of-bounds vectored read should fail before scalar reads");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("read out of bounds")
                    && message.contains("offset=2")
                    && message.contains("len=3")
                    && message.contains("device_len=4")),
            "expected read-bounds Format error, got {err:?}"
        );
        assert_eq!(dev.read_calls(), [] as [(ByteOffset, usize); 0]);
        assert_eq!(first, [0xAA; 1]);
        assert_eq!(second, [0xBB; 2]);
    }

    #[test]
    fn arc_cache_hits_after_first_read() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 2).expect("cache");

        cache
            .write_block(&cx, BlockNumber(1), &[3_u8; 4096])
            .expect("write");
        let r1 = cache.read_block(&cx, BlockNumber(1)).expect("read1");
        let r2 = cache.read_block(&cx, BlockNumber(1)).expect("read2");
        assert_eq!(r1.as_slice(), &[3_u8; 4096]);
        assert_eq!(r2.as_slice(), &[3_u8; 4096]);
    }

    #[test]
    fn block_buf_clone_ref_is_zero_copy_cow() {
        let mut buf = BlockBuf::new(vec![1, 2, 3, 4]);
        let clone = buf.clone_ref();
        assert_eq!(clone.as_slice(), &[1, 2, 3, 4]);

        // Mutating one shared reference triggers COW and preserves the clone.
        buf.make_mut()[0] = 9;
        assert_eq!(buf.as_slice(), &[9, 2, 3, 4]);
        assert_eq!(clone.as_slice(), &[1, 2, 3, 4]);
    }

    #[test]
    fn block_buf_into_inner_round_trip() {
        let buf = BlockBuf::new(vec![7, 8, 9]);
        assert_eq!(buf.clone_ref().as_slice(), &[7, 8, 9]);
        assert_eq!(buf.into_inner(), vec![7, 8, 9]);
    }

    #[test]
    fn aligned_vec_respects_requested_alignment() {
        let aligned = AlignedVec::new(4096, 4096);
        assert_eq!(aligned.len(), 4096);
        assert_eq!(aligned.alignment(), 4096);
        assert_eq!((aligned.as_slice().as_ptr() as usize) % 4096, 0);
    }

    #[test]
    fn block_buf_uses_page_alignment() {
        let buf = BlockBuf::new(vec![0xAA; 4096]);
        assert_eq!(buf.alignment(), DEFAULT_BLOCK_ALIGNMENT);
        assert_eq!(
            (buf.as_slice().as_ptr() as usize) % DEFAULT_BLOCK_ALIGNMENT,
            0
        );
    }

    #[test]
    fn vectored_io_round_trip_is_correct() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 8);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");

        let blocks = [BlockNumber(1), BlockNumber(3)];
        let writes = [
            BlockBuf::new(vec![0x11; 4096]),
            BlockBuf::new(vec![0x22; 4096]),
        ];
        dev.write_vectored(&blocks, &writes, &cx)
            .expect("vectored write");

        let mut reads = [BlockBuf::new(Vec::new()), BlockBuf::new(Vec::new())];
        dev.read_vectored(&blocks, &mut reads, &cx)
            .expect("vectored read");

        assert_eq!(reads[0].as_slice(), writes[0].as_slice());
        assert_eq!(reads[1].as_slice(), writes[1].as_slice());
    }

    #[test]
    fn vectored_io_rejects_length_mismatch() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let blocks = [BlockNumber(0), BlockNumber(1)];
        let writes = [BlockBuf::new(vec![0x44; 4096])];

        let err = dev
            .write_vectored(&blocks, &writes, &cx)
            .expect_err("length mismatch should fail");
        assert!(matches!(err, FfsError::Format(_)));
    }

    #[test]
    fn vectored_read_rejects_invalid_later_block_before_partial_reads() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 2);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        dev.write_block(&cx, BlockNumber(0), &[0x5A; 4096])
            .expect("seed block");
        let blocks = [BlockNumber(0), BlockNumber(2)];
        let mut reads = [
            BlockBuf::new(vec![0xAA; 4096]),
            BlockBuf::new(vec![0xBB; 4096]),
        ];

        let err = dev
            .read_vectored(&blocks, &mut reads, &cx)
            .expect_err("invalid later block should fail before reads");

        assert!(matches!(err, FfsError::Format(_)));
        assert_eq!(reads[0].as_slice(), &[0xAA; 4096]);
        assert_eq!(reads[1].as_slice(), &[0xBB; 4096]);
    }

    #[test]
    fn vectored_write_rejects_invalid_later_block_before_partial_writes() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 2);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let invalid_block_numbers = [BlockNumber(0), BlockNumber(2)];
        let writes = [
            BlockBuf::new(vec![0xAA; 4096]),
            BlockBuf::new(vec![0xBB; 4096]),
        ];

        let err = dev
            .write_vectored(&invalid_block_numbers, &writes, &cx)
            .expect_err("invalid later block should fail before writes");

        assert!(matches!(err, FfsError::Format(_)));
        let first_block_after_failed_write =
            dev.read_block(&cx, BlockNumber(0)).expect("read block 0");
        assert_eq!(first_block_after_failed_write.as_slice(), &[0_u8; 4096]);
    }

    #[derive(Debug)]
    struct ShortReadBlockDevice;

    impl BlockDevice for ShortReadBlockDevice {
        fn read_block(&self, _cx: &Cx, _block: BlockNumber) -> Result<BlockBuf> {
            Ok(BlockBuf::new(vec![0x5A; 2]))
        }

        fn write_block(&self, _cx: &Cx, _block: BlockNumber, _data: &[u8]) -> Result<()> {
            Ok(())
        }

        fn block_size(&self) -> u32 {
            4
        }

        fn block_count(&self) -> u64 {
            1
        }

        fn sync(&self, _cx: &Cx) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn default_vectored_read_rejects_short_block_without_replacing_buffer() {
        let cx = Cx::for_testing();
        let dev = ShortReadBlockDevice;
        let blocks = [BlockNumber(0)];
        let mut bufs = [BlockBuf::new(vec![0xAA; 4])];

        let err = dev
            .read_vectored(&blocks, &mut bufs, &cx)
            .expect_err("short scalar block should fail closed");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("read_block returned wrong size")
                    && message.contains("got=2")
                    && message.contains("expected=4")),
            "expected block-size Format error, got {err:?}"
        );
        assert_eq!(bufs[0].as_slice(), &[0xAA; 4]);
    }

    #[test]
    fn default_contiguous_blocks_rejects_short_block_without_replacing_buffer() {
        let cx = Cx::for_testing();
        let dev = ShortReadBlockDevice;
        let mut bufs = [BlockBuf::new(vec![0xAA; 4])];

        let err = dev
            .read_contiguous_blocks(&cx, BlockNumber(0), &mut bufs)
            .expect_err("short scalar block should fail closed");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("read_block returned wrong size")
                    && message.contains("got=2")
                    && message.contains("expected=4")),
            "expected block-size Format error, got {err:?}"
        );
        assert_eq!(bufs[0].as_slice(), &[0xAA; 4]);
    }

    #[test]
    fn default_contiguous_into_rejects_short_block_without_panic() {
        let cx = Cx::for_testing();
        let dev = ShortReadBlockDevice;
        let mut dst = [0xAA_u8; 4];

        let err = dev
            .read_contiguous_into(&cx, BlockNumber(0), &mut dst)
            .expect_err("short scalar block should fail closed");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("read_block returned wrong size")
                    && message.contains("got=2")
                    && message.contains("expected=4")),
            "expected block-size Format error, got {err:?}"
        );
        assert_eq!(dst, [0xAA; 4]);
    }

    #[derive(Debug, Default)]
    struct RangeCheckedWriteBlockDevice {
        writes: AtomicUsize,
    }

    impl BlockDevice for RangeCheckedWriteBlockDevice {
        fn read_block(&self, _cx: &Cx, _block: BlockNumber) -> Result<BlockBuf> {
            Ok(BlockBuf::new(vec![0_u8; 4]))
        }

        fn write_block(&self, _cx: &Cx, block: BlockNumber, data: &[u8]) -> Result<()> {
            if data.len() != 4 {
                return Err(FfsError::Format(format!(
                    "write size mismatch: got={} expected=4",
                    data.len()
                )));
            }
            if block.0 >= self.block_count() {
                return Err(FfsError::Format(format!(
                    "block out of range: block={} block_count={}",
                    block.0,
                    self.block_count()
                )));
            }
            self.writes.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn block_size(&self) -> u32 {
            4
        }

        fn block_count(&self) -> u64 {
            2
        }

        fn sync(&self, _cx: &Cx) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn default_contiguous_write_rejects_later_oob_before_partial_write() {
        let cx = Cx::for_testing();
        let dev = RangeCheckedWriteBlockDevice::default();
        let data = [0xA5_u8; 8];

        let err = dev
            .write_contiguous_blocks(&cx, BlockNumber(1), &data)
            .expect_err("out-of-range later block should fail before writes");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("block out of range")
                    && message.contains("block=2")
                    && message.contains("block_count=2")),
            "expected out-of-range Format error, got {err:?}"
        );
        assert_eq!(dev.writes.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn default_vectored_write_rejects_short_buffer_before_partial_write() {
        let cx = Cx::for_testing();
        let dev = RangeCheckedWriteBlockDevice::default();
        let blocks = [BlockNumber(0), BlockNumber(1)];
        let bufs = [BlockBuf::new(vec![0xAA; 4]), BlockBuf::new(vec![0xBB; 2])];

        let err = dev
            .write_vectored(&blocks, &bufs, &cx)
            .expect_err("short later vectored buffer should fail before writes");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("write_vectored block size mismatch")
                    && message.contains("got=2")
                    && message.contains("expected=4")),
            "expected vectored write size Format error, got {err:?}"
        );
        assert_eq!(dev.writes.load(Ordering::Relaxed), 0);
    }

    #[derive(Debug, Default)]
    struct RangeCheckedReadBlockDevice {
        reads: AtomicUsize,
    }

    impl BlockDevice for RangeCheckedReadBlockDevice {
        fn read_block(&self, _cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
            if block.0 >= self.block_count() {
                return Err(FfsError::Format(format!(
                    "block out of range: block={} block_count={}",
                    block.0,
                    self.block_count()
                )));
            }
            self.reads.fetch_add(1, Ordering::Relaxed);
            Ok(BlockBuf::new(vec![0x5C; 4]))
        }

        fn write_block(&self, _cx: &Cx, _block: BlockNumber, _data: &[u8]) -> Result<()> {
            Ok(())
        }

        fn block_size(&self) -> u32 {
            4
        }

        fn block_count(&self) -> u64 {
            2
        }

        fn sync(&self, _cx: &Cx) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn default_contiguous_blocks_rejects_later_oob_before_partial_read() {
        let cx = Cx::for_testing();
        let dev = RangeCheckedReadBlockDevice::default();
        let mut bufs = [BlockBuf::new(vec![0xAA; 4]), BlockBuf::new(vec![0xBB; 4])];

        let err = dev
            .read_contiguous_blocks(&cx, BlockNumber(1), &mut bufs)
            .expect_err("out-of-range later block should fail before reads");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("block out of range")
                    && message.contains("block=2")
                    && message.contains("block_count=2")),
            "expected out-of-range Format error, got {err:?}"
        );
        assert_eq!(dev.reads.load(Ordering::Relaxed), 0);
        assert_eq!(bufs[0].as_slice(), &[0xAA; 4]);
        assert_eq!(bufs[1].as_slice(), &[0xBB; 4]);
    }

    #[test]
    fn default_contiguous_into_rejects_later_oob_before_partial_read() {
        let cx = Cx::for_testing();
        let dev = RangeCheckedReadBlockDevice::default();
        let mut dst = [0xAA_u8; 8];

        let err = dev
            .read_contiguous_into(&cx, BlockNumber(1), &mut dst)
            .expect_err("out-of-range later block should fail before reads");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("block out of range")
                    && message.contains("block=2")
                    && message.contains("block_count=2")),
            "expected out-of-range Format error, got {err:?}"
        );
        assert_eq!(dev.reads.load(Ordering::Relaxed), 0);
        assert_eq!(dst, [0xAA; 8]);
    }

    #[test]
    fn default_vectored_read_rejects_later_oob_before_partial_read() {
        // bd-d1vrr: a [valid, out-of-range] request must reject in the block-
        // bounds preflight before issuing ANY scalar read_block, leaving both
        // caller buffers untouched (no partial overwrite of the first buffer).
        let cx = Cx::for_testing();
        let dev = RangeCheckedReadBlockDevice::default();
        let blocks = [BlockNumber(0), BlockNumber(2)];
        let mut bufs = [BlockBuf::new(vec![0xAA; 4]), BlockBuf::new(vec![0xBB; 4])];

        let err = dev
            .read_vectored(&blocks, &mut bufs, &cx)
            .expect_err("out-of-range later block should fail before reads");

        assert!(
            matches!(err, FfsError::Format(ref message)
                if message.contains("block out of range")
                    && message.contains("block=2")
                    && message.contains("block_count=2")),
            "expected out-of-range Format error, got {err:?}"
        );
        assert_eq!(dev.reads.load(Ordering::Relaxed), 0);
        assert_eq!(bufs[0].as_slice(), &[0xAA; 4]);
        assert_eq!(bufs[1].as_slice(), &[0xBB; 4]);
    }

    #[test]
    fn arc_state_warms_up_without_premature_eviction() {
        let mut state = ArcState::new(2);
        arc_access(&mut state, BlockNumber(1));
        arc_access(&mut state, BlockNumber(2));

        assert_eq!(state.resident.len(), 2);
        assert!(state.resident.contains_key(&BlockNumber(1)));
        assert!(state.resident.contains_key(&BlockNumber(2)));
        assert_eq!(
            state.t1,
            VecDeque::from(vec![BlockNumber(1), BlockNumber(2)])
        );
        assert!(state.t2.is_empty());
        assert!(state.b1.is_empty());
        assert!(state.b2.is_empty());
    }

    #[cfg(not(feature = "s3fifo"))]
    #[test]
    fn arc_state_ghost_hits_adjust_p_and_eviction_policy() {
        let mut state = ArcState::new(2);

        // Warm up + create a mix of recency/frequency:
        // 1 seen twice -> T2, 2/3 seen once -> T1.
        arc_access(&mut state, BlockNumber(1)); // miss -> T1
        arc_access(&mut state, BlockNumber(1)); // hit  -> T2
        arc_access(&mut state, BlockNumber(2)); // miss -> T1
        arc_access(&mut state, BlockNumber(3)); // miss -> replaces -> B1 contains 2

        assert_eq!(state.p, 0);
        assert_eq!(state.t1, VecDeque::from(vec![BlockNumber(3)]));
        assert_eq!(state.t2, VecDeque::from(vec![BlockNumber(1)]));
        assert_eq!(state.b1, VecDeque::from(vec![BlockNumber(2)]));
        assert!(state.b2.is_empty());

        // Ghost hit in B1 should increase p and evict from T2 (since |T1| == p after bump).
        arc_access(&mut state, BlockNumber(2));
        assert_eq!(state.p, 1);
        assert_eq!(state.t1, VecDeque::from(vec![BlockNumber(3)]));
        assert_eq!(state.t2, VecDeque::from(vec![BlockNumber(2)]));
        assert!(state.b1.is_empty());
        assert_eq!(state.b2, VecDeque::from(vec![BlockNumber(1)]));

        // Ghost hit in B2 should decrease p and evict from T1 (since |T1| > p).
        arc_access(&mut state, BlockNumber(1));
        assert_eq!(state.p, 0);
        assert!(state.t1.is_empty());
        assert_eq!(
            state.t2,
            VecDeque::from(vec![BlockNumber(2), BlockNumber(1)])
        );
        assert_eq!(state.b1, VecDeque::from(vec![BlockNumber(3)]));
        assert!(state.b2.is_empty());
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_one_hit_wonders_are_filtered_to_ghost() {
        let mut state = ArcState::new(16);

        for key in 0..12_u64 {
            s3_access(&mut state, BlockNumber(key));
        }

        assert!(
            state.t2.is_empty(),
            "single touches should not stay in main"
        );
        assert!(
            state.b1_len() > 0,
            "single-touch entries should be demoted into ghost queue"
        );
        assert!(state.resident_len() <= state.capacity);
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_ghost_hit_promotes_entry_to_main() {
        let mut state = ArcState::new(12);

        for key in 0..9_u64 {
            s3_access(&mut state, BlockNumber(key));
        }
        let ghost_key = state.b1_front_live().expect("ghost entry");
        s3_access(&mut state, ghost_key);

        assert!(
            state.t2.contains(&ghost_key),
            "ghost-hit entry should be readmitted into main"
        );
        assert_eq!(state.loc.get(&ghost_key), Some(&ArcList::T2));
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_resident_never_exceeds_capacity() {
        let mut state = ArcState::new(10);

        for i in 0..1_000_u64 {
            let key = BlockNumber((i.wrapping_mul(37).wrapping_add(11)) % 23);
            s3_access(&mut state, key);
            assert!(
                state.resident_len() <= state.capacity,
                "resident set exceeded capacity at iteration {i}"
            );
        }
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_new_entry_goes_to_small_queue() {
        let mut state = ArcState::new(20);
        // First access of a new key goes to T1 (small queue).
        s3_access(&mut state, BlockNumber(42));
        assert!(state.t1.contains(&BlockNumber(42)));
        assert_eq!(state.loc.get(&BlockNumber(42)), Some(&ArcList::T1));
        assert!(!state.t2.contains(&BlockNumber(42)));
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_capacity_split_ratios() {
        // Verify 10/90 split for various capacities.
        let (s, m, g) = ArcState::s3_capacity_split(100);
        assert_eq!(s, 10);
        assert_eq!(m, 90);
        assert_eq!(g, 100);

        let (s, m, g) = ArcState::s3_capacity_split(10);
        assert_eq!(s, 1);
        assert_eq!(m, 9);
        assert_eq!(g, 10);

        // Edge case: capacity 1.
        let (s, m, _g) = ArcState::s3_capacity_split(1);
        assert_eq!(s, 1);
        assert_eq!(m, 0);
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_access_count_increments_on_hit() {
        let mut state = ArcState::new(20);
        s3_access(&mut state, BlockNumber(5));
        assert_eq!(s3_access_count(&state, BlockNumber(5)), Some(0));

        // Second access: on_hit increments count.
        s3_access(&mut state, BlockNumber(5));
        assert_eq!(s3_access_count(&state, BlockNumber(5)), Some(1));

        // Third access: increments again.
        s3_access(&mut state, BlockNumber(5));
        assert_eq!(s3_access_count(&state, BlockNumber(5)), Some(2));
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_accessed_entry_promoted_from_small_to_main() {
        // With capacity 10: small_capacity=1, main_capacity=9.
        let mut state = ArcState::new(10);

        // Insert key 0 into small queue.
        s3_access(&mut state, BlockNumber(0));
        assert!(state.t1.contains(&BlockNumber(0)));

        // Touch key 0 again to set access_count=1.
        s3_access(&mut state, BlockNumber(0));

        // Insert key 1 — this will overflow small queue.
        // Since key 0 has access_count > 0, it should be promoted to main.
        s3_access(&mut state, BlockNumber(1));

        assert!(
            state.t2.contains(&BlockNumber(0)),
            "block 0 with access_count>0 should be promoted to main"
        );
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_untouched_entry_evicted_from_small_to_ghost() {
        // With capacity 10: small_capacity=1.
        let mut state = ArcState::new(10);

        s3_access(&mut state, BlockNumber(0)); // small queue
        s3_access(&mut state, BlockNumber(1)); // overflows small, key 0 (access_count=0) -> ghost

        assert!(
            state.b1_contains_live(BlockNumber(0)),
            "block 0 with access_count=0 should be moved to ghost"
        );
        assert!(
            !state.resident.contains_key(&BlockNumber(0)),
            "evicted block should not remain in resident set"
        );
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_small_queue_evicts_in_fifo_order() {
        // With capacity 20: small_capacity=2.
        let mut state = ArcState::new(20);

        for key in 0..5_u64 {
            s3_access(&mut state, BlockNumber(key));
        }

        let expected_ghost = VecDeque::from(vec![BlockNumber(0), BlockNumber(1), BlockNumber(2)]);
        let actual_ghost: VecDeque<_> = state.b1_live_keys().collect();
        assert_eq!(
            actual_ghost, expected_ghost,
            "small-queue victims should enter ghost in FIFO order"
        );
        assert!(
            state.t2.is_empty(),
            "single-touch keys should not be promoted to main during small-queue eviction"
        );
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_second_chance_rotation_in_main() {
        // With capacity 10: small_capacity=1, main_capacity=9.
        let mut state = ArcState::new(10);

        // Fill main queue: insert + touch keys 0..9 to promote them.
        for key in 0..10_u64 {
            s3_access(&mut state, BlockNumber(key));
            s3_access(&mut state, BlockNumber(key)); // touch to set access_count=1
        }

        // Count main queue entries.
        let main_count = state.t2.len();
        assert!(main_count > 0, "main queue should have entries");

        // Push more entries to force main eviction.
        // Blocks with access_count > 0 get second-chance (rotated, count decremented).
        for key in 100..120_u64 {
            s3_access(&mut state, BlockNumber(key));
        }

        // Verify capacity held.
        assert!(state.resident_len() <= state.capacity);
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_ghost_queue_bounded() {
        let mut state = ArcState::new(5);

        // Insert many unique keys to generate ghost entries.
        for key in 0..100_u64 {
            s3_access(&mut state, BlockNumber(key));
        }

        assert!(
            state.b1_len() <= state.ghost_capacity,
            "live ghost queue {} should not exceed ghost_capacity {}",
            state.b1_len(),
            state.ghost_capacity
        );
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_hot_entries_survive_sequential_scan() {
        // With capacity 20: small=2, main=18.
        let mut state = ArcState::new(20);

        // Create 5 "hot" keys with multiple touches.
        // They may end up in T1 or T2 depending on overflow timing.
        for key in 0..5_u64 {
            s3_access(&mut state, BlockNumber(key));
            s3_access(&mut state, BlockNumber(key));
            s3_access(&mut state, BlockNumber(key));
        }

        // Count how many hot keys are resident (T1 or T2).
        let hot_before: usize = (0..5_u64)
            .filter(|k| state.resident.contains_key(&BlockNumber(*k)))
            .count();
        assert!(
            hot_before >= 2,
            "at least 2 hot keys should be resident before scan"
        );

        // Now scan through 30 unique one-touch keys.
        for key in 100..130_u64 {
            s3_access(&mut state, BlockNumber(key));
        }

        // Hot keys with high access counts should survive via second-chance.
        let hot_after: usize = (0..5_u64)
            .filter(|k| state.resident.contains_key(&BlockNumber(*k)))
            .count();
        assert!(
            hot_after >= 2,
            "at least 2 of 5 hot keys should survive the scan, got {hot_after}"
        );
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_sequential_scan_cold_keys_stay_out_of_main() {
        let mut state = ArcState::new(20);
        let hot_keys: Vec<BlockNumber> = (0..8_u64).map(BlockNumber).collect();

        for &key in &hot_keys {
            for _ in 0..3 {
                s3_access(&mut state, key);
            }
        }
        assert!(
            hot_keys.iter().any(|key| state.t2.contains(key)),
            "warming should place at least one hot key into main queue"
        );

        for key in 100..160_u64 {
            s3_access(&mut state, BlockNumber(key));
        }

        for key in 100..160_u64 {
            assert!(
                !state.t2.contains(&BlockNumber(key)),
                "cold scan key {key} should remain filtered from main queue"
            );
        }
        assert!(
            state.t2.iter().all(|key| hot_keys.contains(key)),
            "main queue should only contain hot keys after scan"
        );
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_metrics_track_hits_misses_evictions() {
        // Use capacity 20 (small=2, main=18) so entries stay resident.
        let mut state = ArcState::new(20);

        // 5 misses.
        for key in 0..5_u64 {
            s3_access(&mut state, BlockNumber(key));
        }
        assert_eq!(state.misses, 5);
        assert_eq!(state.hits, 0);

        // Access resident keys again — should be hits.
        // Only keys still in resident will produce hits.
        let hits_before = state.hits;
        for key in 0..5_u64 {
            s3_access(&mut state, BlockNumber(key));
        }
        let new_hits = state.hits - hits_before;
        assert!(new_hits > 0, "some accesses to recent keys should be hits");

        // Force evictions by exceeding capacity.
        for key in 100..130_u64 {
            s3_access(&mut state, BlockNumber(key));
        }
        assert!(state.evictions > 0, "evictions should be tracked");
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_main_eviction_when_small_is_empty() {
        // When small queue is empty, continued insertions should still evict
        // from the main queue. Capacity 10: small=1, main=9.
        let mut state = ArcState::new(10);

        // Fill with keys, touching each to promote to main.
        for key in 0..10_u64 {
            s3_access(&mut state, BlockNumber(key));
            s3_access(&mut state, BlockNumber(key)); // touch -> access_count=1
        }

        // Drain the small queue explicitly: all promoted entries are in main.
        // Now add new keys beyond capacity. Some main entries must be evicted.
        let evictions_before = state.evictions;
        for key in 50..65_u64 {
            s3_access(&mut state, BlockNumber(key));
        }

        assert!(
            state.evictions > evictions_before,
            "evictions should occur from main when small empties"
        );
        assert!(state.resident_len() <= state.capacity);
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_mixed_workload_hot_retained_scan_evicted() {
        // Simulate a realistic mixed workload: 10 hot keys accessed repeatedly,
        // interleaved with 100 unique scan keys. Hot keys should be retained.
        let mut state = ArcState::new(30); // small=3, main=27

        let hot_keys: Vec<BlockNumber> = (0..10_u64).map(BlockNumber).collect();
        let scan_keys: Vec<BlockNumber> = (1000..1100_u64).map(BlockNumber).collect();

        // Warm up hot keys with 5 accesses each.
        for &k in &hot_keys {
            for _ in 0..5 {
                s3_access(&mut state, k);
            }
        }

        // Interleave scan keys with occasional hot key re-access.
        for (i, &sk) in scan_keys.iter().enumerate() {
            s3_access(&mut state, sk);
            if i % 10 == 0 {
                // Re-touch a hot key periodically.
                let hk = hot_keys[i % hot_keys.len()];
                s3_access(&mut state, hk);
            }
        }

        // Count how many hot keys survived.
        let hot_survived: usize = hot_keys
            .iter()
            .filter(|k| state.resident.contains_key(k))
            .count();

        // Count how many scan keys are resident.
        let scan_resident: usize = scan_keys
            .iter()
            .filter(|k| state.resident.contains_key(k))
            .count();

        // Scan resistance: hot keys should dominate.
        assert!(
            hot_survived >= 5,
            "at least half of hot keys should survive, got {hot_survived}/10"
        );
        assert!(
            scan_resident < state.capacity,
            "scan keys should not fill the entire cache"
        );
        assert!(state.resident_len() <= state.capacity);
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_arc_cache_read_path_preserves_written_bytes() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 2_048);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 500).expect("cache");
        let block_len = usize::try_from(cache.block_size()).expect("block size fits usize");

        for block in 0_u64..1_000_u64 {
            let byte = u8::try_from((block.wrapping_mul(31)) % 251).expect("value <= 250");
            cache
                .write_block(&cx, BlockNumber(block), &vec![byte; block_len])
                .expect("write");
        }

        for block in 0_u64..1_000_u64 {
            let expected = u8::try_from((block.wrapping_mul(31)) % 251).expect("value <= 250");
            let buf = cache.read_block(&cx, BlockNumber(block)).expect("read");
            assert!(buf.as_slice().iter().all(|byte| *byte == expected));
        }

        for block in (0_u64..1_000_u64).step_by(3) {
            let updated = u8::try_from((block.wrapping_mul(17).wrapping_add(13)) % 251)
                .expect("value <= 250");
            cache
                .write_block(&cx, BlockNumber(block), &vec![updated; block_len])
                .expect("rewrite");
            let buf = cache.read_block(&cx, BlockNumber(block)).expect("re-read");
            assert!(buf.as_slice().iter().all(|byte| *byte == updated));
        }

        let metrics = cache.metrics();
        assert!(metrics.resident <= metrics.capacity);
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_arc_cache_large_hot_read_golden_report() {
        const BLOCK_SIZE: u32 = 4096;
        const HOT_BLOCKS: u64 = 32;
        const ROUNDS: usize = 4;

        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(BLOCK_SIZE as usize * 128);
        let dev = ByteBlockDevice::new(mem, BLOCK_SIZE).expect("device");
        let block_len = usize::try_from(dev.block_size()).expect("block size fits usize");

        for block in 0_u64..HOT_BLOCKS {
            let fill = u8::try_from(block.wrapping_mul(37).wrapping_add(11) % 251)
                .expect("fill byte fits");
            dev.write_block(&cx, BlockNumber(block), &vec![fill; block_len])
                .expect("seed block");
        }

        let cache = ArcCache::new(dev, 512).expect("cache");
        let mut payload_sha = Sha256::new();
        let mut first_byte_sum = 0_u64;
        for _ in 0..ROUNDS {
            for block in 0_u64..HOT_BLOCKS {
                let buf = cache.read_block(&cx, BlockNumber(block)).expect("hot read");
                payload_sha.update(buf.as_slice());
                first_byte_sum = first_byte_sum.saturating_add(u64::from(buf.as_slice()[0]));
            }
        }

        let payload_sha_hex = {
            let mut hex = String::with_capacity(64);
            for byte in payload_sha.finalize() {
                use std::fmt::Write as _;
                write!(&mut hex, "{byte:02x}").expect("format payload sha256");
            }
            hex
        };
        let metrics = cache.metrics();
        let report = format!(
            "BLOCK_CACHE_HOT_READ_GOLDEN|rounds={ROUNDS}|blocks={HOT_BLOCKS}|hits={}|misses={}|resident={}|capacity={}|first_byte_sum={first_byte_sum}|payload_sha256={payload_sha_hex}",
            metrics.hits, metrics.misses, metrics.resident, metrics.capacity
        );
        let report_sha = sha256_hex(&report);
        println!("{report}|sha256={report_sha}");
        assert_eq!(
            report_sha,
            "63bf85d8f27125241944f9a9b1713367bc7da9992af55e950d3bb009d04e21e5"
        );
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_arc_cache_scan_resistance_on_read_path() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4_096);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 256).expect("cache");

        let hot_set: Vec<BlockNumber> = (0_u64..64_u64).map(BlockNumber).collect();
        for _ in 0..10 {
            for block in &hot_set {
                let _ = cache.read_block(&cx, *block).expect("warm hot");
            }
        }

        for block in 512_u64..2_560_u64 {
            let _ = cache
                .read_block(&cx, BlockNumber(block))
                .expect("scan cold");
        }

        let hits_before_probe = cache.metrics().hits;
        for block in &hot_set {
            let _ = cache.read_block(&cx, *block).expect("probe hot");
        }
        let hits_after_probe = cache.metrics().hits;
        let recovered_hot_hits = hits_after_probe.saturating_sub(hits_before_probe);
        assert!(
            recovered_hot_hits >= 32,
            "expected at least half of hot set to survive scan, got {recovered_hot_hits}/64 hits"
        );

        let metrics = cache.metrics();
        assert!(metrics.resident <= metrics.capacity);
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_arc_cache_scan_bypass_leaves_one_pass_scan_uncached() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 256);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 32).expect("cache");

        for block in 0_u64..128_u64 {
            let buf = cache
                .read_block(&cx, BlockNumber(block))
                .expect("scan read");
            assert_eq!(buf.len(), 4096);
        }

        let metrics = cache.metrics();
        assert_eq!(metrics.hits, 0);
        assert_eq!(metrics.misses, 128);
        assert!(
            metrics.resident <= 2,
            "scan bypass should avoid filling resident queue, got {}",
            metrics.resident
        );
        assert_eq!(
            metrics.b1_len, 32,
            "bypassed scan should keep only bounded ghost history"
        );

        let guard = cache.state.lock();
        assert!(guard.resident.contains_key(&BlockNumber(0)));
        assert!(guard.resident.contains_key(&BlockNumber(1)));
        assert!(!guard.resident.contains_key(&BlockNumber(127)));
        drop(guard);
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_arc_cache_ghost_reaccess_promotes_to_main_queue() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 128);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 12).expect("cache");

        for block in 0_u64..9_u64 {
            let _ = cache.read_block(&cx, BlockNumber(block)).expect("read");
        }
        let ghost_key = {
            let guard = cache.state.lock();
            guard.b1_front_live().expect("ghost entry")
        };

        let _ = cache.read_block(&cx, ghost_key).expect("ghost re-read");
        let guard = cache.state.lock();
        assert!(
            guard.t2.contains(&ghost_key),
            "ghost-hit key should be promoted into main queue"
        );
        assert_eq!(guard.loc.get(&ghost_key), Some(&ArcList::T2));
        drop(guard);
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn s3fifo_arc_cache_capacity_invariant_under_random_access() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 2_048);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 128).expect("cache");
        let mut rng_state = 0xA5A5_5A5A_9E37_79B9_u64;

        for _ in 0..100_000_u64 {
            rng_state = rng_state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let block = BlockNumber(rng_state % 2_048);
            let _ = cache.read_block(&cx, block).expect("random read");
        }

        let metrics = cache.metrics();
        assert!(
            metrics.resident <= metrics.capacity,
            "resident set {} exceeded capacity {}",
            metrics.resident,
            metrics.capacity
        );
    }

    #[test]
    fn arc_cache_does_not_evict_before_capacity_is_full() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 8);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");

        // Populate underlying device; cache starts empty.
        dev.write_block(&cx, BlockNumber(0), &[1_u8; 4096])
            .expect("write0");
        dev.write_block(&cx, BlockNumber(1), &[2_u8; 4096])
            .expect("write1");
        dev.write_block(&cx, BlockNumber(2), &[3_u8; 4096])
            .expect("write2");

        let cache = ArcCache::new(dev, 2).expect("cache");

        let _ = cache.read_block(&cx, BlockNumber(0)).expect("read0");
        let _ = cache.read_block(&cx, BlockNumber(1)).expect("read1");

        let guard = cache.state.lock();
        assert_eq!(guard.resident.len(), 2);
        assert!(guard.resident.contains_key(&BlockNumber(0)));
        assert!(guard.resident.contains_key(&BlockNumber(1)));
        drop(guard);

        let _ = cache.read_block(&cx, BlockNumber(2)).expect("read2");
        let guard = cache.state.lock();
        assert_eq!(guard.resident.len(), 2);
        drop(guard);
    }

    #[test]
    fn arc_cache_sync_flushes_and_clears_dirty_tracking() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache =
            ArcCache::new_with_policy(counted, 2, ArcWritePolicy::WriteBack).expect("cache");

        cache
            .write_block(&cx, BlockNumber(0), &[9_u8; 4096])
            .expect("write");
        assert_eq!(cache.dirty_count(), 1);
        assert_eq!(cache.inner().write_count(), 0);

        cache.sync(&cx).expect("sync");
        assert_eq!(cache.dirty_count(), 0);
        assert_eq!(cache.inner().write_count(), 1);
        assert_eq!(cache.inner().sync_count(), 1);

        // Second sync should not rewrite flushed data.
        cache.sync(&cx).expect("sync again");
        assert_eq!(cache.inner().write_count(), 1);
        assert_eq!(cache.inner().sync_count(), 2);
    }

    #[test]
    fn arc_cache_explicit_evict_skips_dirty_block() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache =
            ArcCache::new_with_policy(counted, 2, ArcWritePolicy::WriteBack).expect("cache");

        cache
            .write_block(&cx, BlockNumber(0), &[1_u8; 4096])
            .expect("write0");
        assert_eq!(cache.dirty_count(), 1);

        cache.evict(BlockNumber(0));
        assert_eq!(cache.dirty_count(), 1);
        let guard = cache.state.lock();
        assert!(guard.resident.contains_key(&BlockNumber(0)));
        drop(guard);
    }

    #[test]
    fn arc_cache_explicit_evict_succeeds_for_clean_block() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 2).expect("cache");

        cache
            .write_block(&cx, BlockNumber(0), &[1_u8; 4096])
            .expect("write0");
        assert_eq!(cache.dirty_count(), 0);

        cache.evict(BlockNumber(0));
        let metrics = cache.metrics();
        assert_eq!(metrics.resident, 0);
    }

    #[cfg(feature = "s3fifo")]
    #[test]
    fn arc_cache_explicit_clean_evict_invalidates_fast_residents() {
        const BLOCK_SIZE: u32 = 4096;
        const TARGET: BlockNumber = BlockNumber(0);
        const CACHED_BYTE: u8 = 0xA1;
        const BACKING_BYTE: u8 = 0xB2;

        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(BLOCK_SIZE as usize * 4);
        let dev = ByteBlockDevice::new(mem, BLOCK_SIZE).expect("device");
        dev.write_block(&cx, TARGET, &[CACHED_BYTE; BLOCK_SIZE as usize])
            .expect("seed backing block");

        let counted = CountingBlockDevice::new(dev);
        let cache = ArcCache::new(counted, 400).expect("fast-path cache");

        let cold = cache.read_block(&cx, TARGET).expect("cold read");
        assert_eq!(cold.as_slice(), &[CACHED_BYTE; BLOCK_SIZE as usize]);
        assert_eq!(cache.inner().read_count(), 1);

        let global_fast = cache.read_block(&cx, TARGET).expect("global fast read");
        assert_eq!(global_fast.as_slice(), &[CACHED_BYTE; BLOCK_SIZE as usize]);
        assert_eq!(
            cache.inner().read_count(),
            1,
            "global fast resident must bypass the backing device"
        );

        cache
            .inner()
            .inner
            .write_block(&cx, TARGET, &[BACKING_BYTE; BLOCK_SIZE as usize])
            .expect("mutate backing block behind cache");

        let thread_fast = cache.read_block(&cx, TARGET).expect("thread fast read");
        assert_eq!(thread_fast.as_slice(), &[CACHED_BYTE; BLOCK_SIZE as usize]);
        assert_eq!(
            cache.inner().read_count(),
            1,
            "thread-local fast resident must bypass the backing device"
        );

        cache.evict(TARGET);

        let refreshed = cache.read_block(&cx, TARGET).expect("read after eviction");
        assert_eq!(refreshed.as_slice(), &[BACKING_BYTE; BLOCK_SIZE as usize]);
        assert_eq!(
            cache.inner().read_count(),
            2,
            "read after explicit eviction must consult the backing device"
        );
    }

    #[test]
    fn arc_cache_default_policy_is_write_through() {
        let mem = MemoryByteDevice::new(4096 * 2);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 1).expect("cache");
        assert_eq!(cache.write_policy(), ArcWritePolicy::WriteThrough);
    }

    #[test]
    fn arc_cache_write_through_keeps_dirty_tracker_clean() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 2);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 1).expect("cache");

        cache
            .write_block(&cx, BlockNumber(0), &[5_u8; 4096])
            .expect("write");
        assert_eq!(cache.dirty_count(), 0);
        assert_eq!(cache.dirty_blocks_oldest_first(), [] as [BlockNumber; 0]);
    }

    #[test]
    fn arc_cache_write_back_defers_direct_write_until_sync() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 2);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache =
            ArcCache::new_with_policy(counted, 2, ArcWritePolicy::WriteBack).expect("cache");

        cache
            .write_block(&cx, BlockNumber(0), &[7_u8; 4096])
            .expect("write");
        assert_eq!(cache.inner().write_count(), 0);
        assert_eq!(cache.dirty_count(), 1);

        // Read must hit cache before sync.
        let read = cache.read_block(&cx, BlockNumber(0)).expect("read");
        assert_eq!(read.as_slice(), &[7_u8; 4096]);
        assert_eq!(cache.inner().write_count(), 0);

        cache.sync(&cx).expect("sync");
        assert_eq!(cache.inner().write_count(), 1);
        assert_eq!(cache.inner().sync_count(), 1);
        assert_eq!(cache.dirty_count(), 0);

        cache.sync(&cx).expect("sync again");
        assert_eq!(cache.inner().write_count(), 1);
    }

    #[test]
    fn arc_cache_failed_flush_retry_does_not_resurrect_stale_payload() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 2);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let faulted = FaultInjector::new(dev, 0xA11CE);
        faulted.fail_on_write(BlockNumber(0), FaultMode::OneShot);
        let cache =
            ArcCache::new_with_policy(faulted, 2, ArcWritePolicy::WriteBack).expect("cache");

        cache
            .write_block(&cx, BlockNumber(0), &[0x11; 4096])
            .expect("initial write");
        cache
            .flush_dirty(&cx)
            .expect_err("one-shot injected write fault should fail first flush");
        assert_eq!(cache.dirty_count(), 1);

        cache
            .write_block(&cx, BlockNumber(0), &[0x22; 4096])
            .expect("overwrite after failed flush");
        cache.sync(&cx).expect("sync latest payload");

        assert_eq!(cache.dirty_count(), 0);
        let persisted = cache
            .inner()
            .inner
            .read_block(&cx, BlockNumber(0))
            .expect("read backing device");
        assert_eq!(persisted.as_slice(), &[0x22; 4096]);
    }

    #[test]
    fn arc_cache_overlapping_flushes_cannot_overwrite_a_newer_durable_version() {
        for policy in [ArcWritePolicy::WriteBack, ArcWritePolicy::WriteThrough] {
            for first_is_batch in [false, true] {
                let cx = Cx::for_testing();
                let faulted = StdArc::new(
                    SectorFaultDevice::new(MemoryByteDevice::new(4096 * 4), 512)
                        .expect("fault device"),
                );
                let (started_tx, started_rx) = std::sync::mpsc::channel();
                let (release_tx, release_rx) = std::sync::mpsc::channel();
                let dev = PausingFirstWriteBlockDevice {
                    inner: ByteBlockDevice::new(StdArc::clone(&faulted), 4096).expect("device"),
                    first_write_started: Mutex::new(Some(started_tx)),
                    first_write_release: Mutex::new(release_rx),
                };
                let cache = StdArc::new(ArcCache::new_with_policy(dev, 4, policy).expect("cache"));
                cache
                    .stage_txn_write(&cx, TxnId(1), BlockNumber(0), &[0x11; 4096])
                    .expect("stage first version");
                cache
                    .commit_staged_txn(&cx, TxnId(1), CommitSeq(1))
                    .expect("commit first version");
                let first_cache = StdArc::clone(&cache);
                let first = std::thread::spawn(move || {
                    let cx = Cx::for_testing();
                    if first_is_batch {
                        first_cache.flush_dirty_batch(&cx, 1).map(|_| ())
                    } else {
                        first_cache.flush_dirty(&cx)
                    }
                });
                started_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("old flush reached its device write");

                let (second_started_tx, second_started_rx) = std::sync::mpsc::channel();
                let (second_done_tx, second_done_rx) = std::sync::mpsc::channel();
                let second_cache = StdArc::clone(&cache);
                let second = std::thread::spawn(move || {
                    second_started_tx.send(()).expect("second writer admitted");
                    let cx = Cx::for_testing();
                    let result = second_cache
                        .write_block(&cx, BlockNumber(0), &[0x22; 4096])
                        .and_then(|()| second_cache.sync(&cx));
                    second_done_tx.send(()).expect("second flush completion");
                    result
                });
                second_started_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("start concurrent writer");
                // The broken implementation finishes the newer flush first.
                // A serialized flusher waits, so release the gate before either
                // join instead of making the correct implementation deadlock.
                let _ = second_done_rx.recv_timeout(Duration::from_millis(500));
                release_tx.send(()).expect("release old flush");
                first.join().expect("first worker").expect("first flush");
                second.join().expect("second worker").expect("second flush");

                assert_eq!(cache.dirty_count(), 0);
                assert_eq!(faulted.crash(), 0, "completed flushes must be durable");
                let mut durable = [0_u8; 4096];
                faulted
                    .inner()
                    .read_exact_at(&cx, ByteOffset(0), &mut durable)
                    .expect("read durable backing independently of cache");
                assert_eq!(
                    durable, [0x22; 4096],
                    "an older flush must not overwrite an acknowledged newer version"
                );
            }
        }
    }

    #[test]
    fn arc_cache_cancelled_pending_flush_wait_keeps_retry_payloads_visible() {
        let cx = Cx::for_testing();
        let faulted = StdArc::new(
            SectorFaultDevice::new(MemoryByteDevice::new(4096 * 4), 512).expect("fault device"),
        );
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let dev = PausingFirstWriteBlockDevice {
            inner: ByteBlockDevice::new(StdArc::clone(&faulted), 4096).expect("device"),
            first_write_started: Mutex::new(Some(started_tx)),
            first_write_release: Mutex::new(release_rx),
        };
        let failing = FaultInjector::new(dev, 0xA11CE);
        failing.fail_on_write(BlockNumber(0), FaultMode::OneShot);
        let cache = StdArc::new(
            ArcCache::new_with_policy(failing, 4, ArcWritePolicy::WriteBack).expect("cache"),
        );
        cache
            .write_block(&cx, BlockNumber(0), &[0x11; 4096])
            .unwrap();
        cache
            .write_block(&cx, BlockNumber(1), &[0x22; 4096])
            .unwrap();
        cache.flush_dirty(&cx).expect_err("seed two retry payloads");
        assert_eq!(cache.state.lock().pending_flush.len(), 2);

        let first_cache = StdArc::clone(&cache);
        let first =
            std::thread::spawn(move || first_cache.flush_dirty_batch(&Cx::for_testing(), 1));
        started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("first retry owns the flush boundary");
        let request_cx = Cx::for_testing();
        let read_cx = request_cx.clone();
        let read_cache = StdArc::clone(&cache);
        let (read_started_tx, read_started_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            read_started_tx.send(()).expect("read request started");
            let result = read_cache.read_block(&read_cx, BlockNumber(2));
            done_tx.send(result).expect("read request completion");
        });
        read_started_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        let early = done_rx.recv_timeout(Duration::from_millis(100));
        request_cx.set_cancel_requested(true);
        let result = early.or_else(|_| done_rx.recv_timeout(Duration::from_secs(2)));
        let pending_before_release = cache.state.lock().pending_flush.len();
        release_tx.send(()).expect("release first retry");
        first.join().expect("first worker").expect("first retry");
        reader.join().expect("read worker");

        assert!(matches!(
            result.expect("cancelled lock waiter must finish before device release"),
            Err(FfsError::Cancelled)
        ));
        assert_eq!(
            pending_before_release, 1,
            "waiting or cancelled eviction flush must not hide another retry payload"
        );
        cache.sync(&cx).expect("retry remaining pending block");
        assert_eq!(cache.dirty_count(), 0);
        assert_eq!(faulted.crash(), 0);
        let mut durable = [0_u8; 8192];
        faulted
            .inner()
            .read_exact_at(&cx, ByteOffset(0), &mut durable)
            .unwrap();
        assert_eq!(&durable[..4096], &[0x11; 4096]);
        assert_eq!(&durable[4096..], &[0x22; 4096]);
    }

    #[test]
    fn arc_cache_repair_notification_can_reenter_after_dirty_retirement() {
        #[derive(Debug, Default)]
        struct ReentrantRepair {
            device: Mutex<Option<std::sync::Weak<dyn BlockDevice>>>,
            entered: AtomicUsize,
            completed: AtomicUsize,
        }

        impl RepairFlushLifecycle for ReentrantRepair {
            fn on_flush_committed(&self, cx: &Cx, _blocks: &[BlockNumber]) -> Result<()> {
                if self.entered.fetch_add(1, Ordering::SeqCst) == 0 {
                    let weak = self.device.lock().as_ref().expect("cache attached").clone();
                    let device = weak.upgrade().expect("cache alive");
                    device.sync(cx)?;
                    self.completed.fetch_add(1, Ordering::SeqCst);
                }
                Ok(())
            }
        }

        let cx = Cx::for_testing();
        let repair = StdArc::new(ReentrantRepair::default());
        let dev = ByteBlockDevice::new(MemoryByteDevice::new(4096 * 4), 4096).unwrap();
        let cache = StdArc::new(
            ArcCache::new_with_policy_and_repair_lifecycle(
                dev,
                4,
                ArcWritePolicy::WriteBack,
                repair.clone(),
            )
            .unwrap(),
        );
        let erased: StdArc<dyn BlockDevice> = cache.clone();
        *repair.device.lock() = Some(StdArc::downgrade(&erased));
        drop(erased);
        cache
            .write_block(&cx, BlockNumber(0), &[0x55; 4096])
            .unwrap();
        let worker_cx = cx.clone();
        let worker_cache = StdArc::clone(&cache);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            done_tx.send(worker_cache.flush_dirty(&worker_cx)).unwrap();
        });
        let outcome = done_rx
            .recv_timeout(Duration::from_millis(500))
            .or_else(|_| {
                // Bound a broken self-deadlock without leaving a live test
                // worker or depending on the whole test process timing out.
                cx.set_cancel_requested(true);
                done_rx.recv_timeout(Duration::from_secs(2))
            });
        worker.join().expect("flush worker");
        let result = outcome.expect("reentrant notification must terminate");
        result.unwrap();
        assert_eq!(repair.completed.load(Ordering::SeqCst), 1);
        assert_eq!(cache.dirty_count(), 0);
    }

    #[test]
    fn arc_cache_write_back_replacement_succeeds_after_critical_backpressure_flush() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache =
            ArcCache::new_with_policy(counted, 1, ArcWritePolicy::WriteBack).expect("cache");

        cache
            .write_block(&cx, BlockNumber(0), &[1_u8; 4096])
            .expect("write0");
        // Capacity=1, so ratio is 1.0 and critical backpressure flushes immediately.
        assert_eq!(cache.inner().write_count(), 1);
        assert_eq!(cache.dirty_count(), 0);

        // Replacement is now safe because previous dirty block is already clean.
        cache
            .write_block(&cx, BlockNumber(1), &[2_u8; 4096])
            .expect("write1");
        assert_eq!(cache.inner().write_count(), 2);
        assert_eq!(cache.dirty_count(), 0);
    }

    #[test]
    fn arc_cache_dirty_blocks_order_oldest_first_and_rewrite_moves_to_tail() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 8);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache =
            ArcCache::new_with_policy(counted, 3, ArcWritePolicy::WriteBack).expect("cache");

        cache
            .write_block(&cx, BlockNumber(0), &[1_u8; 4096])
            .expect("write0");
        cache
            .write_block(&cx, BlockNumber(1), &[2_u8; 4096])
            .expect("write1");
        assert_eq!(
            cache.dirty_blocks_oldest_first(),
            vec![BlockNumber(0), BlockNumber(1)]
        );

        // Re-writing block 0 should move it to the newest position.
        cache
            .write_block(&cx, BlockNumber(0), &[3_u8; 4096])
            .expect("rewrite0");
        assert_eq!(
            cache.dirty_blocks_oldest_first(),
            vec![BlockNumber(1), BlockNumber(0)]
        );

        let metrics = cache.metrics();
        assert_eq!(metrics.dirty_blocks, 2);
        assert_eq!(metrics.dirty_bytes, 4096 * 2);
        assert!(metrics.oldest_dirty_age_ticks.is_some());
        assert!((metrics.dirty_ratio() - (2.0 / 3.0)).abs() < 1e-12);
    }

    #[test]
    fn arc_cache_write_back_critical_ratio_triggers_backpressure_flush() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 8);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache =
            ArcCache::new_with_policy(counted, 2, ArcWritePolicy::WriteBack).expect("cache");

        cache
            .write_block(&cx, BlockNumber(0), &[1_u8; 4096])
            .expect("write0");
        assert_eq!(cache.dirty_count(), 1);
        assert_eq!(cache.inner().write_count(), 0);

        // Capacity=2 and write-back: second write drives dirty_ratio to 1.0,
        // which should trigger critical backpressure + synchronous flush.
        cache
            .write_block(&cx, BlockNumber(1), &[2_u8; 4096])
            .expect("write1");
        assert_eq!(cache.dirty_count(), 0);
        assert_eq!(cache.inner().write_count(), 2);

        // Further writes continue after backpressure relief.
        cache
            .write_block(&cx, BlockNumber(2), &[3_u8; 4096])
            .expect("write2");
    }

    fn test_daemon_runtime() -> (asupersync::runtime::Runtime, Cx) {
        let runtime = asupersync::runtime::RuntimeBuilder::multi_thread()
            .worker_threads(1)
            .blocking_threads(0, 2)
            .build()
            .expect("test daemon runtime");
        let cx = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        (runtime, cx)
    }

    #[test]
    fn flush_daemon_batch_flushes_oldest_first() {
        use std::sync::Arc as StdArc;

        let (_rt, daemon_cx) = test_daemon_runtime();
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 16);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache = StdArc::new(
            ArcCache::new_with_policy(counted, 8, ArcWritePolicy::WriteBack).expect("cache"),
        );

        cache
            .write_block(&cx, BlockNumber(1), &[1_u8; 4096])
            .expect("write1");
        cache
            .write_block(&cx, BlockNumber(2), &[2_u8; 4096])
            .expect("write2");
        cache
            .write_block(&cx, BlockNumber(3), &[3_u8; 4096])
            .expect("write3");
        assert_eq!(
            cache.dirty_blocks_oldest_first(),
            vec![BlockNumber(1), BlockNumber(2), BlockNumber(3)]
        );

        let daemon = cache
            .start_flush_daemon(
                &daemon_cx,
                FlushDaemonConfig {
                    interval: Duration::from_millis(10),
                    batch_size: 1,
                    high_watermark: 0.99,
                    critical_watermark: 1.0,
                    ..FlushDaemonConfig::default()
                },
            )
            .expect("start daemon");

        let final_dirty_count = wait_until_dirty_count(&cache, 0, Duration::from_millis(400));
        daemon.shutdown();

        assert_eq!(
            final_dirty_count, 0,
            "dirty count did not reach zero within 400ms; final dirty count={final_dirty_count}"
        );
        let writes = cache.inner().write_sequence();
        assert!(writes.starts_with(&[BlockNumber(1), BlockNumber(2), BlockNumber(3)]));
        assert_eq!(cache.inner().write_count(), 3);
    }

    #[test]
    fn flush_daemon_shutdown_flushes_all_dirty_blocks() {
        use std::sync::Arc as StdArc;

        let (_rt, daemon_cx) = test_daemon_runtime();
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 32);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache = StdArc::new(
            ArcCache::new_with_policy(counted, 16, ArcWritePolicy::WriteBack).expect("cache"),
        );
        let daemon = cache
            .start_flush_daemon(
                &daemon_cx,
                FlushDaemonConfig {
                    interval: Duration::from_millis(5),
                    batch_size: 4,
                    ..FlushDaemonConfig::default()
                },
            )
            .expect("start daemon");

        for i in 0..6_u64 {
            cache
                .write_block(&cx, BlockNumber(i), &[1_u8; 4096])
                .expect("write");
        }
        assert!(cache.dirty_count() > 0);

        daemon.shutdown();
        assert_eq!(cache.dirty_count(), 0);
        assert_eq!(cache.inner().write_count(), 6);
    }

    #[test]
    fn flush_daemon_shutdown_wakes_sleeping_interval_promptly() -> Result<()> {
        use std::sync::Arc as StdArc;

        let (_rt, daemon_cx) = test_daemon_runtime();
        let mem = MemoryByteDevice::new(4096 * 8);
        let dev = ByteBlockDevice::new(mem, 4096)?;
        let counted = CountingBlockDevice::new(dev);
        let cache = StdArc::new(ArcCache::new_with_policy(
            counted,
            8,
            ArcWritePolicy::WriteBack,
        )?);
        let interval = Duration::from_secs(2);
        let daemon = cache.start_flush_daemon(
            &daemon_cx,
            FlushDaemonConfig {
                interval,
                batch_size: 1,
                ..FlushDaemonConfig::default()
            },
        )?;

        let started = Instant::now();
        daemon.shutdown();
        let elapsed = started.elapsed();

        if elapsed >= interval / 4 {
            return Err(FfsError::Format(format!(
                "shutdown should wake the daemon instead of waiting for interval, elapsed={elapsed:?}"
            )));
        }
        if cache.dirty_count() != 0 {
            return Err(FfsError::Format(format!(
                "shutdown should leave no dirty blocks, dirty_count={}",
                cache.dirty_count()
            )));
        }
        if cache.inner().write_count() != 0 {
            return Err(FfsError::Format(format!(
                "idle shutdown should not write blocks, write_count={}",
                cache.inner().write_count()
            )));
        }
        Ok(())
    }

    #[test]
    fn flush_daemon_reduces_batch_size_under_budget_pressure() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 16);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache =
            ArcCache::new_with_policy(counted, 8, ArcWritePolicy::WriteBack).expect("cache");

        for i in 0..4_u64 {
            cache
                .write_block(&cx, BlockNumber(i), &[0xA5; 4096])
                .expect("write");
        }
        assert_eq!(cache.dirty_count(), 4);

        let low_budget_cx =
            Cx::for_testing_with_budget(asupersync::Budget::new().with_poll_quota(8));
        let config = FlushDaemonConfig {
            interval: Duration::from_millis(1),
            batch_size: 4,
            reduced_batch_size: 1,
            budget_poll_quota_threshold: 16,
            budget_yield_sleep: Duration::ZERO,
            high_watermark: 0.99,
            critical_watermark: 1.0,
        };
        let mut daemon_throttled = false;
        cache.run_flush_daemon_cycle(&low_budget_cx, &config, 1, &mut daemon_throttled);

        assert!(daemon_throttled);
        assert_eq!(cache.inner().write_count(), 1);
        assert_eq!(cache.dirty_count(), 3);
    }

    #[test]
    fn flush_daemon_budget_yield_honors_expired_cx_without_sleeping() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 16);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache =
            ArcCache::new_with_policy(counted, 8, ArcWritePolicy::WriteBack).expect("cache");

        for i in 0..4_u64 {
            cache
                .write_block(&cx, BlockNumber(i), &[0xC3; 4096])
                .expect("write");
        }
        assert_eq!(cache.dirty_count(), 4);

        let expired = asupersync::Budget::new().with_deadline(asupersync::types::Time::ZERO);
        let expired_cx = Cx::for_testing_with_budget(expired);
        let yield_sleep = Duration::from_millis(250);
        let config = FlushDaemonConfig {
            interval: Duration::from_millis(1),
            batch_size: 4,
            reduced_batch_size: 1,
            budget_poll_quota_threshold: u32::MAX,
            budget_yield_sleep: yield_sleep,
            high_watermark: 0.99,
            critical_watermark: 1.0,
        };
        let mut daemon_throttled = false;

        let start = Instant::now();
        cache.run_flush_daemon_cycle(&expired_cx, &config, 1, &mut daemon_throttled);
        let elapsed = start.elapsed();

        assert!(daemon_throttled);
        assert!(
            elapsed < yield_sleep / 2,
            "expired Cx should skip flush yield sleep promptly, elapsed={elapsed:?}"
        );
        assert_eq!(cache.inner().write_count(), 0);
        assert_eq!(cache.dirty_count(), 4);
    }

    #[test]
    fn flush_daemon_budget_yield_observes_mid_sleep_cancellation() {
        use std::thread;

        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 16);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache =
            ArcCache::new_with_policy(counted, 8, ArcWritePolicy::WriteBack).expect("cache");

        for i in 0..4_u64 {
            cache
                .write_block(&cx, BlockNumber(i), &[0xD4; 4096])
                .expect("write");
        }
        assert_eq!(cache.dirty_count(), 4);

        let low_budget_cx =
            Cx::for_testing_with_budget(asupersync::Budget::new().with_poll_quota(8));
        let cancel_cx = low_budget_cx.clone();
        let yield_sleep = Duration::from_millis(250);
        let config = FlushDaemonConfig {
            interval: Duration::from_millis(1),
            batch_size: 4,
            reduced_batch_size: 1,
            budget_poll_quota_threshold: 16,
            budget_yield_sleep: yield_sleep,
            high_watermark: 0.99,
            critical_watermark: 1.0,
        };
        let mut daemon_throttled = false;

        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_millis(15));
            cancel_cx.set_cancel_requested(true);
        });

        let start = Instant::now();
        cache.run_flush_daemon_cycle(&low_budget_cx, &config, 1, &mut daemon_throttled);
        let elapsed = start.elapsed();
        canceller.join().expect("canceller thread should finish");

        assert!(daemon_throttled);
        assert!(
            elapsed < yield_sleep / 2,
            "cancelled Cx should interrupt flush yield sleep promptly, elapsed={elapsed:?}"
        );
        assert!(
            cache.inner().write_count() <= 1,
            "cancelled cycle should not flush more than one reduced batch"
        );
        assert!(cache.dirty_count() >= 3);
    }

    #[test]
    fn foreground_reads_remain_responsive_under_budget_pressure() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 32);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache =
            ArcCache::new_with_policy(counted, 16, ArcWritePolicy::WriteBack).expect("cache");

        for i in 0..8_u64 {
            cache
                .write_block(&cx, BlockNumber(i), &[0x5A; 4096])
                .expect("write");
        }
        assert_eq!(cache.dirty_count(), 8);

        let low_budget_cx =
            Cx::for_testing_with_budget(asupersync::Budget::new().with_poll_quota(8));
        let config = FlushDaemonConfig {
            interval: Duration::from_millis(1),
            batch_size: 8,
            reduced_batch_size: 1,
            budget_poll_quota_threshold: 16,
            budget_yield_sleep: Duration::from_millis(1),
            ..FlushDaemonConfig::default()
        };
        let mut daemon_throttled = false;
        cache.run_flush_daemon_cycle(&low_budget_cx, &config, 1, &mut daemon_throttled);
        assert!(daemon_throttled);

        let start = Instant::now();
        let _ = cache
            .read_block(&cx, BlockNumber(0))
            .expect("foreground read");
        let elapsed = start.elapsed();
        assert!(
            elapsed <= Duration::from_millis(20),
            "foreground read exceeded latency bound under pressure: {elapsed:?}"
        );
    }

    #[test]
    fn flush_daemon_flushes_1000_blocks_within_two_intervals() {
        use std::sync::Arc as StdArc;

        let cx = Cx::for_testing();
        let interval = Duration::from_millis(20);
        let mem = MemoryByteDevice::new(4096 * 1500);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache = StdArc::new(
            ArcCache::new_with_policy(counted, 1200, ArcWritePolicy::WriteBack).expect("cache"),
        );
        for i in 0..1000_u64 {
            let fill = u8::try_from(i & 0xFF).expect("u8");
            cache
                .write_block(&cx, BlockNumber(i), &vec![fill; 4096])
                .expect("write");
        }
        assert_eq!(cache.dirty_count(), 1000);

        let (_rt, daemon_cx) = test_daemon_runtime();
        let daemon = cache
            .start_flush_daemon(
                &daemon_cx,
                FlushDaemonConfig {
                    interval,
                    batch_size: 256,
                    ..FlushDaemonConfig::default()
                },
            )
            .expect("start daemon");

        let timeout = interval.saturating_mul(2) + Duration::from_millis(30);
        let final_dirty_count = wait_until_dirty_count(&cache, 0, timeout);
        daemon.shutdown();

        assert_eq!(
            final_dirty_count, 0,
            "dirty count did not reach zero within {timeout:?}; final dirty count={final_dirty_count}"
        );
        assert_eq!(cache.inner().write_count(), 1000);
    }

    #[test]
    fn mvcc_uncommitted_dirty_blocks_are_not_flushed() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache =
            ArcCache::new_with_policy(counted, 4, ArcWritePolicy::WriteBack).expect("cache");

        cache
            .stage_txn_write(&cx, TxnId(41), BlockNumber(1), &[0xAA; 4096])
            .expect("stage");
        assert_eq!(cache.dirty_count(), 1);

        cache.flush_dirty(&cx).expect("flush");
        assert_eq!(cache.inner().write_count(), 0);
        assert_eq!(cache.dirty_count(), 1);

        let discarded = cache.abort_staged_txn(TxnId(41));
        assert_eq!(discarded, 1);
        assert_eq!(cache.dirty_count(), 0);
    }

    #[test]
    fn mvcc_commit_then_flush_marks_persisted_with_pin() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 8);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let lifecycle = StdArc::new(RecordingFlushLifecycle::default());
        let cache = ArcCache::new_with_policy_and_mvcc_lifecycle(
            counted,
            8,
            ArcWritePolicy::WriteBack,
            lifecycle.clone(),
        )
        .expect("cache");

        cache
            .stage_txn_write(&cx, TxnId(7), BlockNumber(2), &[0x11; 4096])
            .expect("stage");
        cache
            .commit_staged_txn(&cx, TxnId(7), CommitSeq(77))
            .expect("commit");

        // Committed-but-unflushed block is served from cache immediately.
        let read = cache.read_block(&cx, BlockNumber(2)).expect("read");
        assert_eq!(read.as_slice(), &[0x11; 4096]);
        assert_eq!(cache.inner().write_count(), 0);

        cache.flush_dirty(&cx).expect("flush");
        assert_eq!(cache.dirty_count(), 0);
        assert_eq!(cache.inner().write_count(), 1);
        assert_eq!(lifecycle.pin_count(), 1);
        assert_eq!(lifecycle.persisted_count(), 1);
    }

    #[test]
    fn flush_batch_notifies_repair_lifecycle_with_flushed_blocks() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 8);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let repair_lifecycle = StdArc::new(RecordingRepairFlushLifecycle::default());
        let cache = ArcCache::new_with_policy_and_repair_lifecycle(
            counted,
            8,
            ArcWritePolicy::WriteBack,
            repair_lifecycle.clone(),
        )
        .expect("cache");

        cache
            .write_block(&cx, BlockNumber(1), &[0xAA; 4096])
            .expect("write block 1");
        cache
            .write_block(&cx, BlockNumber(2), &[0xBB; 4096])
            .expect("write block 2");

        let flushed = cache.flush_dirty_batch(&cx, 8).expect("flush dirty batch");
        assert_eq!(flushed, 2);
        assert_eq!(repair_lifecycle.call_count(), 1);
        assert_eq!(
            repair_lifecycle.flushed_blocks(),
            vec![vec![BlockNumber(1), BlockNumber(2)]]
        );
    }

    #[test]
    fn arc_cache_flush_barrier_precedes_persistence_and_keeps_versions_pinned() {
        #[derive(Debug)]
        struct ObservedBarrierDevice {
            inner: ByteBlockDevice<StdArc<SectorFaultDevice<MemoryByteDevice>>>,
            lifecycle: StdArc<RecordingFlushLifecycle>,
        }

        impl BlockDevice for ObservedBarrierDevice {
            fn read_block(&self, cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
                self.inner.read_block(cx, block)
            }

            fn write_block(&self, cx: &Cx, block: BlockNumber, data: &[u8]) -> Result<()> {
                self.inner.write_block(cx, block, data)
            }

            fn block_size(&self) -> u32 {
                self.inner.block_size()
            }

            fn block_count(&self) -> u64 {
                self.inner.block_count()
            }

            fn sync(&self, cx: &Cx) -> Result<()> {
                assert_eq!(self.lifecycle.active_pin_count(), 2);
                assert_eq!(self.lifecycle.persisted_count(), 0);
                self.inner.sync(cx)
            }
        }

        // Exercise explicit flushing, bounded daemon flushing, and sync through
        // the public BlockDevice interface against separate volatile/durable bytes.
        for mode in 0..3 {
            let cx = Cx::for_testing();
            let faulted = StdArc::new(
                SectorFaultDevice::new(MemoryByteDevice::new(4096 * 8), 512).expect("fault device"),
            );
            let lifecycle = StdArc::new(RecordingFlushLifecycle::default());
            let repair = StdArc::new(RecordingRepairFlushLifecycle::default());
            let dev = ObservedBarrierDevice {
                inner: ByteBlockDevice::new(StdArc::clone(&faulted), 4096).expect("device"),
                lifecycle: StdArc::clone(&lifecycle),
            };
            let cache = ArcCache::new_with_policy_and_lifecycles(
                dev,
                8,
                ArcWritePolicy::WriteBack,
                lifecycle.clone(),
                repair.clone(),
            )
            .expect("cache");
            cache
                .stage_txn_write(&cx, TxnId(7), BlockNumber(1), &[0xAA; 4096])
                .expect("stage first block");
            cache
                .stage_txn_write(&cx, TxnId(7), BlockNumber(2), &[0xBB; 4096])
                .expect("stage second block");
            cache
                .commit_staged_txn(&cx, TxnId(7), CommitSeq(77))
                .expect("commit");

            match mode {
                0 => cache.flush_dirty(&cx).expect("flush all"),
                1 => {
                    assert_eq!(cache.flush_dirty_batch(&cx, 2).expect("flush batch"), 2);
                }
                _ => cache.sync(&cx).expect("sync"),
            }

            assert_eq!(faulted.sync_count(), 1, "one barrier per batch");
            assert_eq!(
                faulted.crash(),
                0,
                "successful flush must survive power loss"
            );
            assert_eq!(cache.dirty_count(), 0);
            assert_eq!(lifecycle.persisted_count(), 2);
            assert_eq!(lifecycle.active_pin_count(), 0);
            assert_eq!(repair.call_count(), 1);
            let mut durable = [0_u8; 8192];
            faulted
                .inner()
                .read_exact_at(&cx, ByteOffset(4096), &mut durable)
                .expect("read durable backing without cache");
            assert_eq!(&durable[..4096], &[0xAA; 4096]);
            assert_eq!(&durable[4096..], &[0xBB; 4096]);
        }
    }

    #[test]
    fn arc_cache_failed_sync_retains_retryable_dirty_blocks_without_notifications() {
        for batch in [false, true] {
            let cx = Cx::for_testing();
            let faulted = StdArc::new(
                SectorFaultDevice::new(MemoryByteDevice::new(4096 * 8), 512).expect("fault device"),
            );
            faulted.add_rule(SectorFaultRule {
                op: SectorFaultOp::Sync,
                sector_range: None,
                trigger_on_match: Some(0),
                action: SectorFaultAction::FailIo,
            });
            let dev = ByteBlockDevice::new(StdArc::clone(&faulted), 4096).expect("device");
            let lifecycle = StdArc::new(RecordingFlushLifecycle::default());
            let repair = StdArc::new(RecordingRepairFlushLifecycle::default());
            let cache = ArcCache::new_with_policy_and_lifecycles(
                dev,
                8,
                ArcWritePolicy::WriteBack,
                lifecycle.clone(),
                repair.clone(),
            )
            .expect("cache");
            cache
                .write_block(&cx, BlockNumber(1), &[0xAA; 4096])
                .expect("write first block");
            cache
                .write_block(&cx, BlockNumber(2), &[0xBB; 4096])
                .expect("write second block");

            let result = if batch {
                cache.flush_dirty_batch(&cx, 2).map(|_| ())
            } else {
                cache.flush_dirty(&cx)
            };
            assert!(matches!(result, Err(FfsError::Io(_))));
            assert_eq!(cache.dirty_count(), 2);
            assert_eq!(lifecycle.persisted_count(), 0);
            assert_eq!(lifecycle.active_pin_count(), 0);
            assert_eq!(repair.call_count(), 0);
            assert_eq!(faulted.crash(), 16, "failed sync has no durability claim");

            // A newer version must replace the failed batch's retained payload.
            cache
                .write_block(&cx, BlockNumber(1), &[0xCC; 4096])
                .expect("overwrite after failed sync");
            cache.sync(&cx).expect("retry successful barrier");
            assert_eq!(cache.dirty_count(), 0);
            assert_eq!(lifecycle.persisted_count(), 2);
            assert_eq!(lifecycle.active_pin_count(), 0);
            let mut notified = repair.flushed_blocks().concat();
            notified.sort_unstable();
            assert_eq!(notified, vec![BlockNumber(1), BlockNumber(2)]);
            assert_eq!(faulted.crash(), 0);
            let mut durable = [0_u8; 8192];
            faulted
                .inner()
                .read_exact_at(&cx, ByteOffset(4096), &mut durable)
                .expect("read durable backing without cache");
            assert_eq!(&durable[..4096], &[0xCC; 4096]);
            assert_eq!(&durable[4096..], &[0xBB; 4096]);
        }
    }

    #[test]
    fn mvcc_concurrent_commit_abort_with_daemon_running() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 32);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let lifecycle = StdArc::new(RecordingFlushLifecycle::default());
        let cache = StdArc::new(
            ArcCache::new_with_policy_and_mvcc_lifecycle(
                counted,
                16,
                ArcWritePolicy::WriteBack,
                lifecycle.clone(),
            )
            .expect("cache"),
        );
        let (_rt, daemon_cx) = test_daemon_runtime();
        let daemon = cache
            .start_flush_daemon(
                &daemon_cx,
                FlushDaemonConfig {
                    interval: Duration::from_millis(10),
                    batch_size: 2,
                    ..FlushDaemonConfig::default()
                },
            )
            .expect("start daemon");

        let c1 = StdArc::clone(&cache);
        let t1 = std::thread::spawn(move || {
            let cx = Cx::for_testing();
            c1.stage_txn_write(&cx, TxnId(100), BlockNumber(4), &[0x44; 4096])
                .expect("stage t1");
            c1.commit_staged_txn(&cx, TxnId(100), CommitSeq(100))
                .expect("commit t1");
        });

        let c2 = StdArc::clone(&cache);
        let t2 = std::thread::spawn(move || {
            let cx = Cx::for_testing();
            c2.stage_txn_write(&cx, TxnId(200), BlockNumber(5), &[0x55; 4096])
                .expect("stage t2");
            let discarded = c2.abort_staged_txn(TxnId(200));
            assert_eq!(discarded, 1);
        });

        let c3 = StdArc::clone(&cache);
        let t3 = std::thread::spawn(move || {
            let cx = Cx::for_testing();
            c3.stage_txn_write(&cx, TxnId(300), BlockNumber(6), &[0x66; 4096])
                .expect("stage t3");
            c3.commit_staged_txn(&cx, TxnId(300), CommitSeq(300))
                .expect("commit t3");
        });

        t1.join().expect("t1 join");
        t2.join().expect("t2 join");
        t3.join().expect("t3 join");

        let final_dirty_count = wait_until_dirty_count(&cache, 0, Duration::from_millis(600));
        daemon.shutdown();

        assert_eq!(
            final_dirty_count, 0,
            "dirty count did not reach zero within 600ms; final dirty count={final_dirty_count}"
        );
        let writes = cache.inner().write_sequence();
        assert!(writes.contains(&BlockNumber(4)));
        assert!(writes.contains(&BlockNumber(6)));
        assert!(!writes.contains(&BlockNumber(5)));
        assert_eq!(lifecycle.pin_count(), 2);
        assert_eq!(lifecycle.persisted_count(), 2);

        // Aborted txn data is not visible.
        let aborted_read = cache.read_block(&cx, BlockNumber(5)).expect("aborted read");
        assert_eq!(aborted_read.as_slice(), &[0_u8; 4096]);
    }

    // ── Transaction staging/commit/abort edge-case tests ────────────────

    #[test]
    fn stage_txn_write_rejects_wrong_data_size() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new_with_policy(dev, 4, ArcWritePolicy::WriteBack).expect("cache");

        // Too short
        let err = cache.stage_txn_write(&cx, TxnId(1), BlockNumber(0), &[0xAA; 100]);
        assert!(err.is_err());
        // Too long
        let err = cache.stage_txn_write(&cx, TxnId(1), BlockNumber(0), &[0xAA; 8192]);
        assert!(err.is_err());
        // Exact size succeeds
        cache
            .stage_txn_write(&cx, TxnId(1), BlockNumber(0), &[0xAA; 4096])
            .expect("exact size should succeed");
    }

    #[test]
    fn commit_staged_txn_returns_zero_for_empty_staging() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new_with_policy(dev, 4, ArcWritePolicy::WriteBack).expect("cache");

        // Commit a txn that was never staged
        let committed = cache
            .commit_staged_txn(&cx, TxnId(999), CommitSeq(1))
            .expect("commit empty");
        assert_eq!(committed, 0);
    }

    #[test]
    fn abort_staged_txn_returns_zero_for_unknown_txn() {
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new_with_policy(dev, 4, ArcWritePolicy::WriteBack).expect("cache");

        let discarded = cache.abort_staged_txn(TxnId(42));
        assert_eq!(discarded, 0);
    }

    #[test]
    fn commit_multiple_blocks_in_single_txn() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 16);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache =
            ArcCache::new_with_policy(counted, 8, ArcWritePolicy::WriteBack).expect("cache");

        let txn = TxnId(10);
        for block in 0..5_u64 {
            cache
                .stage_txn_write(
                    &cx,
                    txn,
                    BlockNumber(block),
                    &[u8::try_from(block).unwrap(); 4096],
                )
                .expect("stage");
        }
        assert_eq!(cache.dirty_count(), 5);
        // Staged but not committed — should not flush
        cache.flush_dirty(&cx).expect("flush");
        assert_eq!(cache.inner().write_count(), 0);

        let committed = cache
            .commit_staged_txn(&cx, txn, CommitSeq(1))
            .expect("commit");
        assert_eq!(committed, 5);

        // All blocks should be readable from cache
        for block in 0..5_u64 {
            let buf = cache.read_block(&cx, BlockNumber(block)).expect("read");
            assert_eq!(buf.as_slice()[0], u8::try_from(block).unwrap());
        }

        // Now flush should write all 5 blocks
        cache.flush_dirty(&cx).expect("flush after commit");
        assert_eq!(cache.inner().write_count(), 5);
        assert_eq!(cache.dirty_count(), 0);
    }

    #[test]
    fn commit_overwrites_existing_cached_block() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 8);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache =
            ArcCache::new_with_policy(counted, 8, ArcWritePolicy::WriteBack).expect("cache");

        // Pre-populate block 0 via direct write
        cache
            .write_block(&cx, BlockNumber(0), &[0x11; 4096])
            .expect("initial write");

        // Stage a txn write to the same block with different data
        cache
            .stage_txn_write(&cx, TxnId(50), BlockNumber(0), &[0x22; 4096])
            .expect("stage overwrite");
        cache
            .commit_staged_txn(&cx, TxnId(50), CommitSeq(50))
            .expect("commit overwrite");

        // Read should return the txn-committed data, not the original
        let buf = cache
            .read_block(&cx, BlockNumber(0))
            .expect("read after overwrite");
        assert_eq!(buf.as_slice(), &[0x22; 4096]);
    }

    #[test]
    fn stage_commit_abort_interleaved_txns() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 16);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let cache =
            ArcCache::new_with_policy(counted, 8, ArcWritePolicy::WriteBack).expect("cache");

        // Stage txn A on blocks 0,1
        cache
            .stage_txn_write(&cx, TxnId(1), BlockNumber(0), &[0xAA; 4096])
            .expect("stage A-0");
        cache
            .stage_txn_write(&cx, TxnId(1), BlockNumber(1), &[0xAB; 4096])
            .expect("stage A-1");

        // Stage txn B on blocks 2,3
        cache
            .stage_txn_write(&cx, TxnId(2), BlockNumber(2), &[0xBB; 4096])
            .expect("stage B-2");
        cache
            .stage_txn_write(&cx, TxnId(2), BlockNumber(3), &[0xBC; 4096])
            .expect("stage B-3");

        // Commit A, abort B
        let committed_a = cache
            .commit_staged_txn(&cx, TxnId(1), CommitSeq(1))
            .expect("commit A");
        assert_eq!(committed_a, 2);
        let discarded_b = cache.abort_staged_txn(TxnId(2));
        assert_eq!(discarded_b, 2);

        // A's blocks should be readable
        let buf0 = cache.read_block(&cx, BlockNumber(0)).expect("read 0");
        assert_eq!(buf0.as_slice(), &[0xAA; 4096]);
        let buf1 = cache.read_block(&cx, BlockNumber(1)).expect("read 1");
        assert_eq!(buf1.as_slice(), &[0xAB; 4096]);

        // B's blocks should read as zeros (never committed)
        let buf2 = cache.read_block(&cx, BlockNumber(2)).expect("read 2");
        assert_eq!(buf2.as_slice(), &[0_u8; 4096]);
        let buf3 = cache.read_block(&cx, BlockNumber(3)).expect("read 3");
        assert_eq!(buf3.as_slice(), &[0_u8; 4096]);

        // Flush should only write A's blocks
        cache.flush_dirty(&cx).expect("flush");
        let writes = cache.inner().write_sequence();
        assert!(writes.contains(&BlockNumber(0)));
        assert!(writes.contains(&BlockNumber(1)));
        assert!(!writes.contains(&BlockNumber(2)));
        assert!(!writes.contains(&BlockNumber(3)));
    }

    #[test]
    fn restage_same_block_in_txn_updates_data() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new_with_policy(dev, 4, ArcWritePolicy::WriteBack).expect("cache");

        cache
            .stage_txn_write(&cx, TxnId(1), BlockNumber(0), &[0x11; 4096])
            .expect("stage first");
        cache
            .stage_txn_write(&cx, TxnId(1), BlockNumber(0), &[0x22; 4096])
            .expect("stage second");

        cache
            .commit_staged_txn(&cx, TxnId(1), CommitSeq(1))
            .expect("commit");

        let buf = cache.read_block(&cx, BlockNumber(0)).expect("read");
        assert_eq!(buf.as_slice(), &[0x22; 4096], "second staging should win");
    }

    #[test]
    fn new_with_policy_and_both_lifecycles() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 8);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);
        let mvcc_lifecycle = StdArc::new(RecordingFlushLifecycle::default());
        let repair_lifecycle = StdArc::new(RecordingRepairFlushLifecycle::default());
        let cache = ArcCache::new_with_policy_and_lifecycles(
            counted,
            8,
            ArcWritePolicy::WriteBack,
            mvcc_lifecycle.clone(),
            repair_lifecycle.clone(),
        )
        .expect("cache with both lifecycles");

        // Stage and commit a txn write
        cache
            .stage_txn_write(&cx, TxnId(7), BlockNumber(0), &[0x77; 4096])
            .expect("stage");
        cache
            .commit_staged_txn(&cx, TxnId(7), CommitSeq(7))
            .expect("commit");

        // Also do a direct write
        cache
            .write_block(&cx, BlockNumber(1), &[0x88; 4096])
            .expect("direct write");

        cache.flush_dirty(&cx).expect("flush");

        // Mvcc lifecycle should see the committed block
        assert!(mvcc_lifecycle.pin_count() >= 1);
        assert!(mvcc_lifecycle.persisted_count() >= 1);

        // Repair lifecycle should see all flushed blocks
        assert!(repair_lifecycle.call_count() >= 1);
    }

    #[test]
    fn deferred_arc_cache_txn_operations() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 16);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);

        let (_rt, daemon_cx) = test_daemon_runtime();
        let deferred = DeferredArcCache::new(
            &daemon_cx,
            counted,
            8,
            FlushDaemonConfig {
                interval: Duration::from_millis(5),
                batch_size: 4,
                ..FlushDaemonConfig::default()
            },
        )
        .expect("deferred cache");

        // Stage and commit through the deferred cache's inner Arc
        deferred
            .cache()
            .stage_txn_write(&cx, TxnId(10), BlockNumber(0), &[0xDD; 4096])
            .expect("stage via deferred");
        deferred
            .cache()
            .commit_staged_txn(&cx, TxnId(10), CommitSeq(10))
            .expect("commit via deferred");

        // Read should be served from cache
        let buf = deferred.read_block(&cx, BlockNumber(0)).expect("read");
        assert_eq!(buf.as_slice(), &[0xDD; 4096]);

        // Shutdown cleanly
        let inner = deferred.shutdown();
        // After shutdown, the cache should have flushed
        assert_eq!(inner.dirty_count(), 0);
    }

    #[test]
    fn memory_pressure_none_preserves_capacity() {
        let mem = MemoryByteDevice::new(4096 * 16);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 10).expect("cache");

        let report = cache.memory_pressure_callback(MemoryPressure::None);
        assert_eq!(report.target_size, 10);
    }

    #[test]
    fn memory_pressure_levels_decrease_capacity_monotonically() {
        let mem = MemoryByteDevice::new(4096 * 64);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 32).expect("cache");

        let none = cache.memory_pressure_callback(MemoryPressure::None);
        let _ = cache.restore_target_size();
        let low = cache.memory_pressure_callback(MemoryPressure::Low);
        let _ = cache.restore_target_size();
        let medium = cache.memory_pressure_callback(MemoryPressure::Medium);
        let _ = cache.restore_target_size();
        let high = cache.memory_pressure_callback(MemoryPressure::High);
        let _ = cache.restore_target_size();
        let critical = cache.memory_pressure_callback(MemoryPressure::Critical);

        assert!(critical.target_size <= high.target_size);
        assert!(high.target_size <= medium.target_size);
        assert!(medium.target_size <= low.target_size);
        assert!(low.target_size <= none.target_size);
    }

    #[test]
    fn flush_daemon_config_default_is_valid() {
        let config = FlushDaemonConfig::default();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn flush_daemon_config_zero_interval_is_invalid() {
        let config = FlushDaemonConfig {
            interval: Duration::ZERO,
            ..FlushDaemonConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn flush_daemon_config_zero_batch_size_is_invalid() {
        let config = FlushDaemonConfig {
            batch_size: 0,
            ..FlushDaemonConfig::default()
        };
        assert!(config.validate().is_err());
    }

    // ── CacheMetrics tests ──────────────────────────────────────────────

    #[test]
    fn cache_metrics_initial_state() {
        let state = ArcState::new(4);
        let m = state.snapshot_metrics();
        assert_eq!(m.hits, 0);
        assert_eq!(m.misses, 0);
        assert_eq!(m.evictions, 0);
        assert_eq!(m.t1_len, 0);
        assert_eq!(m.t2_len, 0);
        assert_eq!(m.b1_len, 0);
        assert_eq!(m.b2_len, 0);
        assert_eq!(m.resident, 0);
        assert_eq!(m.dirty_blocks, 0);
        assert_eq!(m.dirty_bytes, 0);
        assert_eq!(m.writeback_queue_depth, 0);
        assert_eq!(m.oldest_dirty_age_ticks, None);
        assert!(m.dirty_ratio().abs() < f64::EPSILON);
        assert_eq!(m.capacity, 4);
        assert_eq!(m.p, 0);
        assert!(m.hit_ratio().abs() < f64::EPSILON);
    }

    #[test]
    fn cache_metrics_track_hits_and_misses() {
        let mut state = ArcState::new(4);
        // First access to block 0: miss
        arc_access(&mut state, BlockNumber(0));
        let m = state.snapshot_metrics();
        assert_eq!(m.misses, 1);
        assert_eq!(m.hits, 0);

        // Second access to block 0: hit (it's now resident)
        arc_access(&mut state, BlockNumber(0));
        let m = state.snapshot_metrics();
        assert_eq!(m.misses, 1);
        assert_eq!(m.hits, 1);
        assert!((m.hit_ratio() - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn cache_metrics_hit_ratio_handles_numeric_limits() {
        let mut metrics = ArcState::new(4).snapshot_metrics();
        metrics.hits = u64::MAX;
        metrics.misses = u64::MAX;

        assert!((metrics.hit_ratio() - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn arc_state_metric_counters_saturate_at_numeric_limits() {
        let mut state = ArcState::new(2);

        state.hits = u64::MAX;
        state.on_hit(BlockNumber(0));
        assert_eq!(state.hits, u64::MAX);

        state.misses = u64::MAX;
        state.on_miss_or_ghost_hit(BlockNumber(1));
        assert_eq!(state.misses, u64::MAX);

        state.evictions = u64::MAX;
        ArcState::increment_counter(&mut state.evictions);
        assert_eq!(state.evictions, u64::MAX);

        state.dirty_flushes = u64::MAX - 1;
        ArcState::add_usize_to_counter(&mut state.dirty_flushes, 2);
        assert_eq!(state.dirty_flushes, u64::MAX);

        #[cfg(not(feature = "s3fifo"))]
        {
            let mut b1_state = ArcState::new(2);
            b1_state.b1_ghost_hits = u64::MAX;
            b1_state.b1.push_back(BlockNumber(10));
            b1_state.loc.insert(BlockNumber(10), ArcList::B1);
            b1_state.on_miss_or_ghost_hit(BlockNumber(10));
            assert_eq!(b1_state.b1_ghost_hits, u64::MAX);

            let mut b2_state = ArcState::new(2);
            b2_state.b2_ghost_hits = u64::MAX;
            b2_state.b2.push_back(BlockNumber(20));
            b2_state.loc.insert(BlockNumber(20), ArcList::B2);
            b2_state.on_miss_or_ghost_hit(BlockNumber(20));
            assert_eq!(b2_state.b2_ghost_hits, u64::MAX);
        }
    }

    #[test]
    fn cache_metrics_track_evictions() {
        let mut state = ArcState::new(2);
        // Fill cache: blocks 0, 1
        arc_access(&mut state, BlockNumber(0));
        arc_access(&mut state, BlockNumber(1));
        let m = state.snapshot_metrics();
        assert_eq!(m.evictions, 0);
        assert_eq!(m.resident, 2);

        // Block 2 causes eviction
        arc_access(&mut state, BlockNumber(2));
        let m = state.snapshot_metrics();
        assert_eq!(m.evictions, 1);
        assert_eq!(m.resident, 2);
    }

    #[test]
    fn cache_metrics_list_sizes() {
        let mut state = ArcState::new(4);
        arc_access(&mut state, BlockNumber(10));
        arc_access(&mut state, BlockNumber(20));
        let m = state.snapshot_metrics();
        assert_eq!(m.t1_len, 2); // both in T1 (first access)
        assert_eq!(m.t2_len, 0);

        // Hit block 10: moves T1 → T2
        arc_access(&mut state, BlockNumber(10));
        let m = state.snapshot_metrics();
        assert_eq!(m.t1_len, 1);
        assert_eq!(m.t2_len, 1);
    }

    #[test]
    fn arc_cache_metrics_via_block_device() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 4).expect("cache");

        let m = cache.metrics();
        assert_eq!(m.hits, 0);
        assert_eq!(m.misses, 0);

        let _ = cache.read_block(&cx, BlockNumber(0)).expect("read0");
        let m = cache.metrics();
        assert_eq!(m.misses, 1);
        assert_eq!(m.hits, 0);

        let _ = cache.read_block(&cx, BlockNumber(0)).expect("read0 again");
        let m = cache.metrics();
        assert_eq!(m.misses, 1);
        assert_eq!(m.hits, 1);
        assert!((m.hit_ratio() - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn cache_runtime_metrics_snapshot_uses_export_field_names() {
        let metrics = CacheMetrics {
            hits: 7,
            misses: 3,
            evictions: 2,
            dirty_flushes: 0,
            t1_len: 0,
            t2_len: 0,
            b1_len: 0,
            b2_len: 0,
            resident: 4,
            dirty_blocks: 5,
            dirty_bytes: 4096 * 5,
            writeback_queue_depth: 2,
            oldest_dirty_age_ticks: Some(9),
            capacity: 8,
            p: 0,
            b1_ghost_hits: 0,
            b2_ghost_hits: 0,
        };

        let export = metrics.runtime_metrics_snapshot();
        assert_eq!(export.cache_hits, 7);
        assert_eq!(export.cache_misses, 3);
        assert_eq!(export.cache_evictions, 2);
        assert_eq!(export.cache_dirty_count, 5);
        assert_eq!(export.writeback_queue_depth, 2);
        assert!((export.hit_rate - 0.7).abs() < 1e-12);
    }

    const REPRESENTATIVE_CACHE_RUNTIME_METRICS_JSON_GOLDEN: &str = r#"{
  "cache_hits": 6,
  "cache_misses": 2,
  "cache_evictions": 1,
  "cache_dirty_count": 3,
  "writeback_queue_depth": 2,
  "hit_rate": 0.75
}"#;

    fn representative_cache_runtime_metrics_snapshot() -> CacheRuntimeMetricsSnapshot {
        CacheMetrics {
            hits: 6,
            misses: 2,
            evictions: 1,
            dirty_flushes: 0,
            t1_len: 1,
            t2_len: 2,
            b1_len: 0,
            b2_len: 1,
            resident: 4,
            dirty_blocks: 3,
            dirty_bytes: 4096 * 3,
            writeback_queue_depth: 2,
            oldest_dirty_age_ticks: Some(4),
            capacity: 8,
            p: 1,
            b1_ghost_hits: 2,
            b2_ghost_hits: 1,
        }
        .runtime_metrics_snapshot()
    }

    #[test]
    fn representative_cache_runtime_metrics_json_exact_golden_contract() {
        let metrics = representative_cache_runtime_metrics_snapshot();
        let json = serde_json::to_string_pretty(&metrics).expect("serialize representative JSON");

        assert_eq!(json, REPRESENTATIVE_CACHE_RUNTIME_METRICS_JSON_GOLDEN);

        let parsed: CacheRuntimeMetricsSnapshot =
            serde_json::from_str(&json).expect("deserialize representative JSON");
        assert_eq!(parsed, metrics);
    }

    #[test]
    fn arc_cache_runtime_metrics_export_serializes_to_json() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 2).expect("cache");

        let _ = cache.read_block(&cx, BlockNumber(0)).expect("read miss");
        let _ = cache.read_block(&cx, BlockNumber(0)).expect("read hit");

        let json = serde_json::to_value(cache.runtime_metrics()).expect("serialize metrics");
        assert_eq!(json["cache_hits"], 1);
        assert_eq!(json["cache_misses"], 1);
        assert_eq!(json["cache_evictions"], 0);
        assert_eq!(json["cache_dirty_count"], 0);
        assert_eq!(json["writeback_queue_depth"], 0);
        assert!((json["hit_rate"].as_f64().expect("hit rate") - 0.5).abs() < 1e-12);
    }

    fn current_arc_cache_admission_sample() -> CacheAdmissionPolicySample {
        CacheAdmissionPolicySample {
            policy: CacheAdmissionPolicy::CurrentArc,
            cache_hits: 8_500,
            cache_misses: 1_500,
            cache_evictions: 700,
            p99_latency_micros: 900,
            memory_overhead_bytes: 256 * 1024 * 1024,
            dirty_ratio: 0.22,
            writeback_queue_depth: 1_000,
        }
    }

    fn segmented_s3fifo_cache_admission_sample() -> CacheAdmissionPolicySample {
        CacheAdmissionPolicySample {
            policy: CacheAdmissionPolicy::SegmentedS3Fifo,
            cache_hits: 9_300,
            cache_misses: 700,
            cache_evictions: 300,
            p99_latency_micros: 650,
            memory_overhead_bytes: 512 * 1024 * 1024,
            dirty_ratio: 0.18,
            writeback_queue_depth: 500,
        }
    }

    fn large_ram_cache_admission_input() -> LargeRamCacheAdmissionInput {
        LargeRamCacheAdmissionInput {
            config: LargeRamCacheBudgetConfig::default(),
            host_memory: CacheHostMemoryObservation {
                total_ram_bytes: Some(384 * 1024 * 1024 * 1024),
                available_ram_bytes: Some(320 * 1024 * 1024 * 1024),
                numa_nodes: Some(4),
            },
            artifact_evidence: CacheAdmissionArtifactEvidence::complete(),
            current_arc: current_arc_cache_admission_sample(),
            candidate: segmented_s3fifo_cache_admission_sample(),
        }
    }

    #[test]
    fn large_ram_cache_contract_downgrades_missing_and_small_hosts() {
        let missing = LargeRamCacheAdmissionInput {
            host_memory: CacheHostMemoryObservation {
                total_ram_bytes: None,
                available_ram_bytes: Some(16 * 1024 * 1024 * 1024),
                numa_nodes: None,
            },
            ..large_ram_cache_admission_input()
        };
        let missing_report = evaluate_large_ram_cache_admission(&missing);
        assert_eq!(missing_report.mode, CacheAdmissionMode::CapabilitySkip);
        assert_eq!(
            missing_report.reason,
            CacheAdmissionReason::MissingHostMemory
        );
        assert_eq!(
            missing_report.claim_state,
            CacheAdmissionClaimState::MissingReference
        );

        let small_host = LargeRamCacheAdmissionInput {
            host_memory: CacheHostMemoryObservation {
                total_ram_bytes: Some(64 * 1024 * 1024 * 1024),
                available_ram_bytes: Some(48 * 1024 * 1024 * 1024),
                numa_nodes: Some(1),
            },
            ..large_ram_cache_admission_input()
        };
        let small_report = evaluate_large_ram_cache_admission(&small_host);
        assert_eq!(small_report.mode, CacheAdmissionMode::CapabilitySkip);
        assert_eq!(
            small_report.reason,
            CacheAdmissionReason::HostBelowLargeRamFloor
        );
        assert_eq!(
            small_report.claim_state,
            CacheAdmissionClaimState::SmallHostSmoke
        );
    }

    #[test]
    fn large_ram_cache_contract_requires_artifact_gates() {
        let input = LargeRamCacheAdmissionInput {
            artifact_evidence: CacheAdmissionArtifactEvidence::complete()
                .without(CacheAdmissionEvidenceGate::RawLogs),
            ..large_ram_cache_admission_input()
        };
        let report = evaluate_large_ram_cache_admission(&input);
        assert_eq!(report.mode, CacheAdmissionMode::KeepCurrentArc);
        assert_eq!(
            report.reason,
            CacheAdmissionReason::MissingArtifactGate(CacheAdmissionEvidenceGate::RawLogs)
        );
        assert_eq!(report.selected_policy, CacheAdmissionPolicy::CurrentArc);
        assert_eq!(
            report.claim_state,
            CacheAdmissionClaimState::MissingReference
        );
    }

    #[test]
    fn large_ram_cache_contract_rejects_dirty_queue_and_memory_pressure() {
        let dirty = LargeRamCacheAdmissionInput {
            candidate: CacheAdmissionPolicySample {
                dirty_ratio: 0.60,
                ..segmented_s3fifo_cache_admission_sample()
            },
            ..large_ram_cache_admission_input()
        };
        let dirty_report = evaluate_large_ram_cache_admission(&dirty);
        assert_eq!(
            dirty_report.reason,
            CacheAdmissionReason::CandidateDirtyPressureTooHigh
        );

        let deep_queue = LargeRamCacheAdmissionInput {
            candidate: CacheAdmissionPolicySample {
                writeback_queue_depth: 2_000_000,
                ..segmented_s3fifo_cache_admission_sample()
            },
            ..large_ram_cache_admission_input()
        };
        let queue_report = evaluate_large_ram_cache_admission(&deep_queue);
        assert_eq!(
            queue_report.reason,
            CacheAdmissionReason::CandidateWritebackQueueTooDeep
        );

        let memory = LargeRamCacheAdmissionInput {
            candidate: CacheAdmissionPolicySample {
                memory_overhead_bytes: 3 * 1024 * 1024 * 1024,
                ..segmented_s3fifo_cache_admission_sample()
            },
            ..large_ram_cache_admission_input()
        };
        let memory_report = evaluate_large_ram_cache_admission(&memory);
        assert_eq!(
            memory_report.reason,
            CacheAdmissionReason::CandidateMemoryOverheadTooHigh
        );
    }

    #[test]
    fn large_ram_cache_contract_selects_candidate_design_only_with_fallback() {
        let input = large_ram_cache_admission_input();
        let report = evaluate_large_ram_cache_admission(&input);

        assert_eq!(report.mode, CacheAdmissionMode::CandidateDesignOnly);
        assert_eq!(
            report.reason,
            CacheAdmissionReason::CandidateLowerExpectedLoss
        );
        assert_eq!(
            report.selected_policy,
            CacheAdmissionPolicy::SegmentedS3Fifo
        );
        assert_eq!(report.fallback_policy, CacheAdmissionPolicy::CurrentArc);
        assert_eq!(report.claim_state, CacheAdmissionClaimState::Experimental);
        assert!(report.hit_rate_gain >= input.config.min_hit_rate_gain);
        assert!(report.candidate_expected_loss < report.current_expected_loss);
    }

    #[test]
    fn large_ram_cache_contract_json_fixture_records_flush_backpressure_and_claim() {
        let input = large_ram_cache_admission_input();
        let input_json = serde_json::to_value(&input).expect("serialize input");
        let gates = input_json["artifact_evidence"]["gates"]
            .as_array()
            .expect("artifact gates");
        assert!(
            gates
                .iter()
                .any(|gate| gate.as_str() == Some("BackpressurePolicy"))
        );
        assert!(
            gates
                .iter()
                .any(|gate| gate.as_str() == Some("FlushPolicy"))
        );
        assert!(
            gates
                .iter()
                .any(|gate| gate.as_str() == Some("ReleaseClaimState"))
        );

        let report = evaluate_large_ram_cache_admission(&input);
        let report_json = serde_json::to_value(report).expect("serialize report");
        assert_eq!(report_json["mode"], "CandidateDesignOnly");
        assert_eq!(report_json["fallback_policy"], "CurrentArc");
        assert_eq!(report_json["claim_state"], "Experimental");
    }

    #[test]
    fn arc_cache_pressure_reduces_and_restores_target_size() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 16);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 10).expect("cache");

        for block in 0..6_u64 {
            let _ = cache
                .read_block(&cx, BlockNumber(block))
                .expect("warm read");
        }

        let reduced = cache.memory_pressure_callback(MemoryPressure::High);
        assert_eq!(reduced.target_size, 5);
        assert_eq!(cache.metrics().capacity, 5);

        let restored = cache.restore_target_size();
        assert_eq!(restored.target_size, 10);
        assert_eq!(cache.metrics().capacity, 10);
    }

    #[test]
    fn arc_cache_pressure_prefers_evicting_cold_clean_entries() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 16);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 8).expect("cache");

        // Warm seven cold blocks and one hot block, filling the cache to capacity.
        //
        // The reads use a stride of 2 deliberately: under the default S3-FIFO
        // policy a *consecutive* read-miss streak (0,1,2,3,...) is detected as a
        // one-pass scan and admitted to the ghost queue only, so those blocks
        // would never become resident. Non-consecutive block numbers keep the
        // scan detector disarmed, so every block is genuinely admitted and the
        // pressure path has real cold residents to evict.
        let cold_blocks = [0_u64, 2, 4, 6, 8, 10, 12];
        for block in cold_blocks {
            let _ = cache
                .read_block(&cx, BlockNumber(block))
                .expect("cold read");
        }
        let hot_block = 14_u64;
        let _ = cache
            .read_block(&cx, BlockNumber(hot_block))
            .expect("hot admit");
        // Re-access promotes the hot block to the frequent (main) queue and makes
        // it the youngest entry there, so the oldest-first pressure victim search
        // reaches it last.
        let _ = cache
            .read_block(&cx, BlockNumber(hot_block))
            .expect("hot touch");

        // High pressure halves the target. With eight residents (one hot, seven
        // cold) the four evictions can be satisfied entirely from cold entries.
        let report = cache.memory_pressure_callback(MemoryPressure::High);
        assert_eq!(report.target_size, 4);
        assert!(report.current_size <= 4);

        let before = cache.metrics();
        let _ = cache
            .read_block(&cx, BlockNumber(hot_block))
            .expect("read hot block");
        let after_hot = cache.metrics();
        assert_eq!(
            after_hot.hits,
            before.hits.saturating_add(1),
            "hot block should remain resident under pressure"
        );

        // The first-warmed cold block is the oldest clean resident, so it is the
        // first pressure victim and must miss after the shrink.
        let _ = cache
            .read_block(&cx, BlockNumber(cold_blocks[0]))
            .expect("read colder block");
        let after_cold = cache.metrics();
        assert_eq!(
            after_cold.misses,
            after_hot.misses.saturating_add(1),
            "cold block should be evicted first under pressure"
        );
    }

    #[test]
    fn arc_cache_pressure_preserves_dirty_entries_until_flushed() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 32);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new_with_policy(dev, 10, ArcWritePolicy::WriteBack).expect("cache");

        for block in 0..6_u64 {
            let payload = vec![u8::try_from(block).expect("block fits u8"); 4096];
            cache
                .write_block(&cx, BlockNumber(block), &payload)
                .expect("write");
        }

        let report = cache.memory_pressure_callback(MemoryPressure::Critical);
        let metrics = cache.metrics();
        assert_eq!(report.target_size, 2);
        assert_eq!(metrics.capacity, 2);
        assert_eq!(metrics.dirty_blocks, 6);
        assert!(
            metrics.resident > metrics.capacity,
            "dirty entries must not be evicted under pressure"
        );

        cache.flush_dirty(&cx).expect("flush dirty");
        let post_flush_report = cache.memory_pressure_callback(MemoryPressure::Critical);
        let post_flush_metrics = cache.metrics();
        assert_eq!(post_flush_metrics.dirty_blocks, 0);
        assert!(post_flush_metrics.resident <= post_flush_metrics.capacity);
        assert!(post_flush_report.current_size <= post_flush_report.target_size);
    }

    // ── Concurrency stress tests ────────────────────────────────────────

    #[test]
    fn arc_cache_concurrent_reads_no_deadlock() {
        use std::sync::Arc as StdArc;
        use std::thread;

        const NUM_THREADS: usize = 8;
        const OPS_PER_THREAD: usize = 500;
        const NUM_BLOCKS: usize = 16;
        const BLOCK_SIZE: u32 = 4096;
        const CACHE_CAPACITY: usize = 4;

        let mem = MemoryByteDevice::new(BLOCK_SIZE as usize * NUM_BLOCKS);
        let dev = ByteBlockDevice::new(mem, BLOCK_SIZE).expect("device");

        // Pre-populate the device so reads succeed.
        let cx = Cx::for_testing();
        for i in 0..NUM_BLOCKS {
            let fill = u8::try_from(i & 0xFF).unwrap_or(0);
            let data = vec![fill; BLOCK_SIZE as usize];
            dev.write_block(&cx, BlockNumber(i as u64), &data)
                .expect("seed");
        }

        let cache = StdArc::new(ArcCache::new(dev, CACHE_CAPACITY).expect("cache"));

        let handles: Vec<_> = (0..NUM_THREADS)
            .map(|t| {
                let cache = StdArc::clone(&cache);
                thread::spawn(move || {
                    let cx = Cx::for_testing();
                    for i in 0..OPS_PER_THREAD {
                        let idx = (t + i) % NUM_BLOCKS;
                        let block = BlockNumber(idx as u64);
                        let buf = cache.read_block(&cx, block).expect("read");
                        let expected = u8::try_from(idx & 0xFF).unwrap_or(0);
                        assert_eq!(buf.as_slice()[0], expected);
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().expect("thread panicked");
        }

        let m = cache.metrics();
        let total_ops = u64::try_from(NUM_THREADS * OPS_PER_THREAD).expect("fits u64");
        assert_eq!(m.hits + m.misses, total_ops);
        assert!(m.hits > 0, "should have some cache hits");
    }

    #[test]
    fn arc_cache_same_block_concurrent_miss_coalesces_device_read() {
        use std::sync::Barrier;
        use std::thread;

        const THREADS: usize = 32;
        const NUM_BLOCKS: usize = 16;
        const BLOCK_SIZE: u32 = 4096;

        let mem = MemoryByteDevice::new(BLOCK_SIZE as usize * NUM_BLOCKS);
        let dev = ByteBlockDevice::new(mem, BLOCK_SIZE).expect("device");

        let cx = Cx::for_testing();
        let payload = vec![0x5A; BLOCK_SIZE as usize];
        dev.write_block(&cx, BlockNumber(7), &payload)
            .expect("seed");

        let counted = CountingBlockDevice::new(dev);
        let cache = StdArc::new(ArcCache::new(counted, 8).expect("cache"));
        let barrier = StdArc::new(Barrier::new(THREADS));

        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let cache = StdArc::clone(&cache);
                let barrier = StdArc::clone(&barrier);
                thread::spawn(move || {
                    let cx = Cx::for_testing();
                    barrier.wait();
                    let buf = cache.read_block(&cx, BlockNumber(7)).expect("read");
                    assert_eq!(buf.as_slice()[0], 0x5A);
                })
            })
            .collect();

        for handle in handles {
            handle.join().expect("thread panicked");
        }

        let metrics = cache.metrics();
        assert_eq!(
            cache.inner().read_count(),
            1,
            "same-block concurrent cold miss should hit the device once"
        );
        assert_eq!(metrics.misses, 1);
        assert_eq!(metrics.hits, u64::try_from(THREADS - 1).expect("fits u64"));
        assert_eq!(cache.page_locks.in_flight_len(), 0);
    }

    #[test]
    fn page_lock_table_same_block_waiter_notifies_with_bounded_join() {
        use std::sync::mpsc;
        use std::thread;

        const NUM_BLOCKS: usize = 16;
        const BLOCK_SIZE: u32 = 4096;
        const TARGET_BLOCK: BlockNumber = BlockNumber(7);

        let mem = MemoryByteDevice::new(BLOCK_SIZE as usize * NUM_BLOCKS);
        let dev = ByteBlockDevice::new(mem, BLOCK_SIZE).expect("device");

        let cx = Cx::for_testing();
        let payload = vec![0x5A; BLOCK_SIZE as usize];
        dev.write_block(&cx, TARGET_BLOCK, &payload)
            .expect("seed target block");

        let (first_read_started_tx, first_read_started_rx) = mpsc::channel();
        let (first_read_release_tx, first_read_release_rx) = mpsc::channel();
        let pausing = PausingFirstReadBlockDevice::new(
            dev,
            TARGET_BLOCK,
            first_read_started_tx,
            first_read_release_rx,
        );
        let cache = StdArc::new(ArcCache::new(pausing, 8).expect("cache"));
        let (done_tx, done_rx) = mpsc::channel();

        let leader_cache = StdArc::clone(&cache);
        let leader_done = done_tx.clone();
        let leader = thread::spawn(move || {
            let cx = Cx::for_testing();
            let buf = leader_cache
                .read_block(&cx, TARGET_BLOCK)
                .expect("leader read");
            assert_eq!(buf.as_slice()[0], 0x5A);
            leader_done.send("leader").expect("send leader completion");
        });

        first_read_started_rx
            .recv_timeout(PAGE_LOCK_WAITER_TIMEOUT)
            .expect("first same-block miss reached the device");

        let waiter_cache = StdArc::clone(&cache);
        let waiter_done = done_tx;
        let waiter = thread::spawn(move || {
            let cx = Cx::for_testing();
            let buf = waiter_cache
                .read_block(&cx, TARGET_BLOCK)
                .expect("waiter read");
            assert_eq!(buf.as_slice()[0], 0x5A);
            waiter_done.send("waiter").expect("send waiter completion");
        });

        let waiters = wait_until_page_lock_waiters(
            &cache.page_locks,
            TARGET_BLOCK,
            1,
            PAGE_LOCK_WAITER_TIMEOUT,
        );
        first_read_release_tx
            .send(())
            .expect("release first same-block miss");
        assert_eq!(
            waiters, 1,
            "same-block second reader should park on the page-lock condvar"
        );

        let mut completions = [
            done_rx
                .recv_timeout(PAGE_LOCK_WAITER_TIMEOUT)
                .expect("first reader completed after notify"),
            done_rx
                .recv_timeout(PAGE_LOCK_WAITER_TIMEOUT)
                .expect("second reader completed after notify"),
        ];
        completions.sort_unstable();
        assert_eq!(completions, ["leader", "waiter"]);

        leader.join().expect("leader thread panicked");
        waiter.join().expect("waiter thread panicked");

        let metrics = cache.metrics();
        assert_eq!(
            cache.inner().read_count(),
            1,
            "parked waiter should reuse the leader's populated cache entry"
        );
        assert_eq!(metrics.misses, 1);
        assert_eq!(metrics.hits, 1);
        assert_eq!(cache.page_locks.in_flight_len(), 0);
    }

    #[test]
    fn sharded_arc_cache_aggregates_hits_and_capacity() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 32);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ShardedArcCache::new(dev, 8, 4).expect("sharded cache");

        assert_eq!(cache.shard_count(), 4);
        assert_eq!(cache.metrics().capacity, 8);

        for block in 0..8_u64 {
            let first = cache
                .read_block(&cx, BlockNumber(block))
                .expect("first read");
            let second = cache
                .read_block(&cx, BlockNumber(block))
                .expect("second read");
            assert_eq!(first.as_slice(), second.as_slice());
        }

        let metrics = cache.metrics();
        assert_eq!(metrics.misses, 8);
        assert_eq!(metrics.hits, 8);
        assert_eq!(metrics.resident, 8);
        assert_eq!(metrics.capacity, 8);
        assert!(
            cache
                .shard_metrics()
                .iter()
                .all(|shard| shard.capacity == 2)
        );
    }

    #[test]
    fn sharded_arc_cache_power_of_two_mask_matches_modulo_routing() {
        let power_two_dev = ByteBlockDevice::new(MemoryByteDevice::new(4096 * 64), 4096)
            .expect("power-of-two device");
        let power_two_cache =
            ShardedArcCache::new(power_two_dev, 16, 8).expect("power-of-two sharded cache");
        let non_power_two_dev = ByteBlockDevice::new(MemoryByteDevice::new(4096 * 64), 4096)
            .expect("non-power-of-two device");
        let non_power_two_cache =
            ShardedArcCache::new(non_power_two_dev, 15, 5).expect("non-power-of-two sharded cache");

        for block in 0..128_u64 {
            assert_eq!(
                power_two_cache.shard_index_for(BlockNumber(block)),
                usize::try_from(block % 8).expect("modulo shard fits usize"),
            );
            assert_eq!(
                non_power_two_cache.shard_index_for(BlockNumber(block)),
                usize::try_from(block % 5).expect("modulo shard fits usize"),
            );
        }
    }

    #[test]
    fn sharded_arc_cache_writeback_sync_flushes_all_shards_once() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 16);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache =
            ShardedArcCache::new_with_policy(dev, 8, 4, ArcWritePolicy::WriteBack).expect("cache");

        let block_len = usize::try_from(cache.block_size()).expect("block size fits usize");
        cache
            .write_block(&cx, BlockNumber(0), &vec![7_u8; block_len])
            .expect("write block 0");
        cache
            .write_block(&cx, BlockNumber(5), &vec![9_u8; block_len])
            .expect("write block 5");
        assert_eq!(cache.metrics().dirty_blocks, 2);

        cache.sync(&cx).expect("sync");
        assert_eq!(cache.metrics().dirty_blocks, 0);

        let block0 = cache
            .inner()
            .read_block(&cx, BlockNumber(0))
            .expect("underlying block 0");
        let block5 = cache
            .inner()
            .read_block(&cx, BlockNumber(5))
            .expect("underlying block 5");
        assert!(block0.as_slice().iter().all(|byte| *byte == 7));
        assert!(block5.as_slice().iter().all(|byte| *byte == 9));
    }

    #[test]
    fn page_lock_table_tracks_large_distinct_in_flight_set() {
        const IN_FLIGHT_BLOCKS: usize = 256;

        let cx = Cx::for_testing();
        let table = PageLockTable::new(1);
        let mut permits = Vec::with_capacity(IN_FLIGHT_BLOCKS);
        for block in 0..IN_FLIGHT_BLOCKS {
            let block = BlockNumber(u64::try_from(block).expect("block id fits"));
            permits.push(table.acquire(&cx, block).expect("acquire page permit"));
        }

        assert_eq!(table.in_flight_len(), IN_FLIGHT_BLOCKS);
        assert!(matches!(
            &*table.shards[0].in_flight.lock(),
            InFlightBlocks::Large(_)
        ));
        permits.truncate(IN_FLIGHT_BLOCKS / 2);
        assert_eq!(table.in_flight_len(), IN_FLIGHT_BLOCKS / 2);
        drop(permits);
        assert_eq!(table.in_flight_len(), 0);
        assert!(matches!(
            &*table.shards[0].in_flight.lock(),
            InFlightBlocks::Inline(blocks) if blocks.is_empty()
        ));
    }

    #[test]
    fn arc_cache_concurrent_mixed_read_write() {
        use std::sync::Arc as StdArc;
        use std::thread;

        const READERS: usize = 4;
        const WRITERS: usize = 2;
        const OPS: usize = 200;
        const NUM_BLOCKS: usize = 8;
        const BLOCK_SIZE: u32 = 4096;

        let mem = MemoryByteDevice::new(BLOCK_SIZE as usize * NUM_BLOCKS);
        let dev = ByteBlockDevice::new(mem, BLOCK_SIZE).expect("device");

        // Seed device.
        let cx = Cx::for_testing();
        for i in 0..NUM_BLOCKS {
            dev.write_block(&cx, BlockNumber(i as u64), &vec![0u8; BLOCK_SIZE as usize])
                .expect("seed");
        }

        let cache = StdArc::new(ArcCache::new(dev, 4).expect("cache"));

        let mut handles = Vec::new();

        // Reader threads.
        for t in 0..READERS {
            let cache = StdArc::clone(&cache);
            handles.push(thread::spawn(move || {
                let cx = Cx::for_testing();
                for i in 0..OPS {
                    let idx = (t + i) % NUM_BLOCKS;
                    let _ = cache
                        .read_block(&cx, BlockNumber(idx as u64))
                        .expect("read");
                }
            }));
        }

        // Writer threads.
        for t in 0..WRITERS {
            let cache = StdArc::clone(&cache);
            handles.push(thread::spawn(move || {
                let cx = Cx::for_testing();
                for i in 0..OPS {
                    let idx = (t + i) % NUM_BLOCKS;
                    let fill = u8::try_from((t + i) & 0xFF).unwrap_or(0);
                    let data = vec![fill; BLOCK_SIZE as usize];
                    cache
                        .write_block(&cx, BlockNumber(idx as u64), &data)
                        .expect("write");
                }
            }));
        }

        for h in handles {
            h.join().expect("thread panicked");
        }

        let m = cache.metrics();
        assert!(m.hits + m.misses > 0, "should have recorded some accesses");
        assert!(m.resident <= 4, "resident should not exceed capacity");
    }

    // ── Lab runtime deterministic concurrency tests ─────────────────────

    use asupersync::lab::{LabConfig, LabRuntime};
    use asupersync::types::Budget;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context as TaskContext, Poll};

    struct YieldOnce {
        yielded: bool,
    }

    impl Future for YieldOnce {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
            if self.yielded {
                Poll::Ready(())
            } else {
                self.yielded = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    async fn lab_yield_now() {
        YieldOnce { yielded: false }.await;
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct LabCacheSummary {
        hits: u64,
        misses: u64,
        resident: usize,
        dirty_blocks: usize,
        read_events: usize,
    }

    fn run_lab_arc_cache_scenario(seed: u64) -> LabCacheSummary {
        const READERS: usize = 3;
        const WRITERS: usize = 2;
        const READ_OPS: usize = 40;
        const WRITE_OPS: usize = 25;
        const NUM_BLOCKS: usize = 8;
        const BLOCK_SIZE: u32 = 4096;
        const CAPACITY: usize = 4;

        info!(
            target: "ffs::block::lab",
            event = "lab_seed",
            seed = seed
        );

        let mut runtime = LabRuntime::new(LabConfig::new(seed).max_steps(200_000));
        let region = runtime.state.create_root_region(Budget::INFINITE);

        let mem = MemoryByteDevice::new(BLOCK_SIZE as usize * NUM_BLOCKS);
        let dev = ByteBlockDevice::new(mem, BLOCK_SIZE).expect("device");
        let cx = Cx::for_testing();
        for block in 0..NUM_BLOCKS {
            let seed_byte = u8::try_from(block).expect("block index fits u8");
            dev.write_block(
                &cx,
                BlockNumber(u64::try_from(block).expect("block index fits u64")),
                &vec![seed_byte; BLOCK_SIZE as usize],
            )
            .expect("seed write");
        }

        let cache = StdArc::new(ArcCache::new(dev, CAPACITY).expect("cache"));
        let read_events = StdArc::new(std::sync::Mutex::new(Vec::<u8>::new()));

        for reader in 0..READERS {
            let cache = StdArc::clone(&cache);
            let read_events = StdArc::clone(&read_events);
            let (task_id, _handle) = runtime
                .state
                .create_task(region, Budget::INFINITE, async move {
                    let cx = Cx::for_testing();
                    for step in 0..READ_OPS {
                        let block_index = (reader + step) % NUM_BLOCKS;
                        let block =
                            BlockNumber(u64::try_from(block_index).expect("block index fits u64"));
                        let buf = cache.read_block(&cx, block).expect("read");
                        read_events
                            .lock()
                            .expect("read events lock not poisoned")
                            .push(buf.as_slice()[0]);
                        lab_yield_now().await;
                    }
                })
                .expect("create reader task");
            runtime.scheduler.lock().schedule(task_id, 0);
        }

        for writer in 0..WRITERS {
            let cache = StdArc::clone(&cache);
            let (task_id, _handle) = runtime
                .state
                .create_task(region, Budget::INFINITE, async move {
                    let cx = Cx::for_testing();
                    for step in 0..WRITE_OPS {
                        let block_index = (writer * 2 + step) % NUM_BLOCKS;
                        let fill = u8::try_from((writer * 97 + step) & 0xFF).unwrap_or(0);
                        let block =
                            BlockNumber(u64::try_from(block_index).expect("block index fits u64"));
                        cache
                            .write_block(&cx, block, &vec![fill; BLOCK_SIZE as usize])
                            .expect("write");
                        lab_yield_now().await;
                    }
                })
                .expect("create writer task");
            runtime.scheduler.lock().schedule(task_id, 0);
        }

        runtime.run_until_quiescent();

        let observed_reads = StdArc::try_unwrap(read_events)
            .expect("all read event handles dropped")
            .into_inner()
            .expect("read events lock not poisoned")
            .len();
        let metrics = cache.metrics();

        LabCacheSummary {
            hits: metrics.hits,
            misses: metrics.misses,
            resident: metrics.resident,
            dirty_blocks: metrics.dirty_blocks,
            read_events: observed_reads,
        }
    }

    #[test]
    fn lab_arc_cache_same_seed_is_deterministic() {
        let first = run_lab_arc_cache_scenario(21);
        let second = run_lab_arc_cache_scenario(21);
        let third = run_lab_arc_cache_scenario(21);
        assert_eq!(first, second, "same seed should produce same cache summary");
        assert_eq!(second, third, "same seed should remain stable");
    }

    #[test]
    fn lab_arc_cache_invariants_across_seeds() {
        const READERS: usize = 3;
        const WRITERS: usize = 2;
        const READ_OPS: usize = 40;
        const WRITE_OPS: usize = 25;
        const EXPECTED_READS: usize = READERS * READ_OPS;
        const EXPECTED_ACCESSES: usize = EXPECTED_READS + (WRITERS * WRITE_OPS);
        const CAPACITY: usize = 4;

        for seed in 0_u64..25 {
            let summary = run_lab_arc_cache_scenario(seed);
            assert_eq!(
                summary.read_events, EXPECTED_READS,
                "seed {seed}: all reader operations should complete"
            );
            assert_eq!(
                summary.hits + summary.misses,
                u64::try_from(EXPECTED_ACCESSES).expect("expected accesses fit u64"),
                "seed {seed}: hit/miss accounting should match all cache accesses"
            );
            assert!(
                summary.resident <= CAPACITY,
                "seed {seed}: resident {} exceeds capacity {}",
                summary.resident,
                CAPACITY
            );
            assert_eq!(
                summary.dirty_blocks, 0,
                "seed {seed}: write-through cache should not retain dirty blocks"
            );
        }
    }

    // ── Fault injection framework tests (bd-32yn.8) ──────────────────

    /// Simple in-memory BlockDevice for fault injection tests.
    struct MemBlockDevice {
        blocks: Mutex<HashMap<u64, Vec<u8>>>,
        block_size: u32,
        block_count: u64,
    }

    impl MemBlockDevice {
        fn new(block_size: u32, block_count: u64) -> Self {
            Self {
                blocks: Mutex::new(HashMap::new()),
                block_size,
                block_count,
            }
        }
    }

    impl BlockDevice for MemBlockDevice {
        fn read_block(&self, _cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
            let data = self
                .blocks
                .lock()
                .get(&block.0)
                .cloned()
                .unwrap_or_else(|| vec![0_u8; self.block_size as usize]);
            Ok(BlockBuf::new(data))
        }

        fn write_block(&self, _cx: &Cx, block: BlockNumber, data: &[u8]) -> Result<()> {
            self.blocks.lock().insert(block.0, data.to_vec());
            Ok(())
        }

        fn block_size(&self) -> u32 {
            self.block_size
        }

        fn block_count(&self) -> u64 {
            self.block_count
        }

        fn sync(&self, _cx: &Cx) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn fault_passthrough_no_faults() {
        // With no rules, FaultInjector delegates transparently.
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 42);
        let cx = Cx::for_testing();

        // Write then read — should work identically to unwrapped device.
        let data = vec![0xAB_u8; 4096];
        fi.write_block(&cx, BlockNumber(0), &data).unwrap();
        let buf = fi.read_block(&cx, BlockNumber(0)).unwrap();
        assert_eq!(buf.as_slice(), &data[..]);

        // Fault log should be empty.
        assert!(fi.fault_log().is_empty());
    }

    #[test]
    fn fault_fail_on_read_returns_error() {
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 1);
        let cx = Cx::for_testing();

        fi.fail_on_read(BlockNumber(5), FaultMode::OneShot);

        // Reading block 5 should fail.
        let err = fi.read_block(&cx, BlockNumber(5)).unwrap_err();
        assert!(matches!(err, FfsError::Corruption { .. }));

        // Reading a different block should succeed.
        let _ = fi.read_block(&cx, BlockNumber(0)).unwrap();
    }

    #[test]
    fn fault_fail_on_write_returns_error() {
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 2);
        let cx = Cx::for_testing();

        fi.fail_on_write(BlockNumber(3), FaultMode::OneShot);

        let data = vec![0_u8; 4096];
        let err = fi.write_block(&cx, BlockNumber(3), &data).unwrap_err();
        assert!(matches!(err, FfsError::Corruption { .. }));

        // Writing a different block should succeed.
        fi.write_block(&cx, BlockNumber(0), &data).unwrap();
    }

    #[test]
    fn fault_oneshot_cleared_after_trigger() {
        // One-shot fault fires once, then subsequent accesses succeed.
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 3);
        let cx = Cx::for_testing();

        fi.fail_on_read(BlockNumber(7), FaultMode::OneShot);

        // First read: fails.
        assert!(fi.read_block(&cx, BlockNumber(7)).is_err());
        // Second read: succeeds (one-shot cleared).
        assert!(fi.read_block(&cx, BlockNumber(7)).is_ok());
    }

    #[test]
    fn fault_persistent_fires_every_time() {
        // Persistent fault fires on every matching access.
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 4);
        let cx = Cx::for_testing();

        fi.fail_on_read(BlockNumber(2), FaultMode::Persistent);

        for _ in 0..5 {
            assert!(fi.read_block(&cx, BlockNumber(2)).is_err());
        }
        // Should have logged 5 faults.
        assert_eq!(fi.fault_log().len(), 5);
    }

    #[test]
    fn fault_mixed_read_write_targets() {
        // Can register both read and write faults on different blocks.
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 5);
        let cx = Cx::for_testing();

        fi.fail_on_read(BlockNumber(1), FaultMode::OneShot);
        fi.fail_on_write(BlockNumber(2), FaultMode::OneShot);

        let data = vec![0_u8; 4096];

        // Read block 1 fails, write block 1 succeeds.
        assert!(fi.read_block(&cx, BlockNumber(1)).is_err());
        fi.write_block(&cx, BlockNumber(1), &data).unwrap();

        // Write block 2 fails, read block 2 succeeds.
        assert!(fi.write_block(&cx, BlockNumber(2), &data).is_err());
        fi.read_block(&cx, BlockNumber(2)).unwrap();
    }

    #[test]
    fn fault_deterministic_same_seed_same_sequence() {
        // Two injectors with the same seed and rules produce the same
        // fault log sequence numbers.
        let run = |seed: u64| -> Vec<u64> {
            let dev = MemBlockDevice::new(4096, 16);
            let fi = FaultInjector::new(dev, seed);
            let cx = Cx::for_testing();

            fi.fail_on_read(BlockNumber(0), FaultMode::Persistent);
            fi.fail_on_write(BlockNumber(1), FaultMode::Persistent);

            let data = vec![0_u8; 4096];
            let _ = fi.read_block(&cx, BlockNumber(0));
            let _ = fi.write_block(&cx, BlockNumber(1), &data);
            let _ = fi.read_block(&cx, BlockNumber(0));

            fi.fault_log().iter().map(|r| r.sequence).collect()
        };

        let seq_a = run(99);
        let seq_b = run(99);
        assert_eq!(seq_a, seq_b);
        assert_eq!(seq_a, vec![0, 1, 2]);
    }

    #[test]
    fn fault_reproducible_across_runs() {
        // Run the same scenario twice and verify identical fault log.
        let scenario = || -> Vec<FaultRecord> {
            let dev = MemBlockDevice::new(4096, 8);
            let fi = FaultInjector::new(dev, 77);
            let cx = Cx::for_testing();

            fi.fail_on_read(BlockNumber(3), FaultMode::OneShot);
            fi.fail_on_write(BlockNumber(5), FaultMode::OneShot);

            let data = vec![0_u8; 4096];
            let _ = fi.read_block(&cx, BlockNumber(3));
            let _ = fi.write_block(&cx, BlockNumber(5), &data);

            fi.fault_log()
        };

        let log_1 = scenario();
        let log_2 = scenario();
        assert_eq!(log_1.len(), log_2.len());
        for (a, b) in log_1.iter().zip(log_2.iter()) {
            assert_eq!(a.target, b.target);
            assert_eq!(a.sequence, b.sequence);
        }
    }

    #[test]
    fn fault_log_captures_all_injected_faults() {
        // Verify the log records every triggered fault with correct target
        // and monotonically increasing sequence numbers.
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 10);
        let cx = Cx::for_testing();

        fi.fail_on_read(BlockNumber(0), FaultMode::Persistent);
        fi.fail_on_write(BlockNumber(1), FaultMode::Persistent);

        let data = vec![0_u8; 4096];
        let _ = fi.read_block(&cx, BlockNumber(0));
        let _ = fi.write_block(&cx, BlockNumber(1), &data);
        let _ = fi.read_block(&cx, BlockNumber(0));

        let log = fi.fault_log();
        assert_eq!(log.len(), 3);
        assert_eq!(log[0].target, FaultTarget::Read(BlockNumber(0)));
        assert_eq!(log[0].sequence, 0);
        assert_eq!(log[1].target, FaultTarget::Write(BlockNumber(1)));
        assert_eq!(log[1].sequence, 1);
        assert_eq!(log[2].target, FaultTarget::Read(BlockNumber(0)));
        assert_eq!(log[2].sequence, 2);
    }

    #[test]
    fn fault_log_sequence_saturates_at_numeric_limit() {
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 11);
        let cx = Cx::for_testing();

        fi.fail_on_read(BlockNumber(0), FaultMode::Persistent);
        fi.sequence.store(u64::MAX, Ordering::Relaxed);

        assert!(fi.read_block(&cx, BlockNumber(0)).is_err());
        assert!(fi.read_block(&cx, BlockNumber(0)).is_err());

        let log = fi.fault_log();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].sequence, u64::MAX);
        assert_eq!(log[1].sequence, u64::MAX);
        assert_eq!(fi.sequence.load(Ordering::Relaxed), u64::MAX);
    }

    #[test]
    fn fault_crash_point_registered_fires_on_operation() {
        // Register a fault that acts as a "crash point" — it fires at
        // a specific write operation, simulating a crash during fsync.
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 20);
        let cx = Cx::for_testing();

        // Simulate: crash when writing metadata block 10.
        fi.fail_on_write(BlockNumber(10), FaultMode::OneShot);

        let data = vec![0xFF_u8; 4096];
        // Writes to blocks 0-9 succeed.
        for b in 0..10 {
            fi.write_block(&cx, BlockNumber(b), &data).unwrap();
        }
        // Write to block 10 crashes.
        assert!(fi.write_block(&cx, BlockNumber(10), &data).is_err());
        // Writes to blocks 11+ succeed (crash point was one-shot).
        fi.write_block(&cx, BlockNumber(11), &data).unwrap();
    }

    #[test]
    fn fault_crash_point_fires_at_correct_moment() {
        // Set up a write-then-sync sequence. The crash point fires on
        // the write, so the sync never executes.
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 30);
        let cx = Cx::for_testing();

        fi.fail_on_write(BlockNumber(5), FaultMode::OneShot);

        let data = vec![0xCC_u8; 4096];
        // Write block 5 fails — "crash before sync".
        let err = fi.write_block(&cx, BlockNumber(5), &data);
        assert!(err.is_err());

        // Block 5 was never written — reading it returns zeros.
        let buf = fi.read_block(&cx, BlockNumber(5)).unwrap();
        assert_eq!(&buf.as_slice()[..4], &[0, 0, 0, 0]);
    }

    #[test]
    fn fault_recovery_after_crash_point() {
        // After a crash point fires (one-shot), the device recovers and
        // subsequent I/O works correctly, simulating post-crash remount.
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 40);
        let cx = Cx::for_testing();

        // Write some data before crash.
        let pre_crash = vec![0xAA_u8; 4096];
        fi.write_block(&cx, BlockNumber(0), &pre_crash).unwrap();

        // Crash on block 1.
        fi.fail_on_write(BlockNumber(1), FaultMode::OneShot);
        let data = vec![0xBB_u8; 4096];
        assert!(fi.write_block(&cx, BlockNumber(1), &data).is_err());

        // "Recovery": subsequent I/O works.
        fi.write_block(&cx, BlockNumber(1), &data).unwrap();
        fi.sync(&cx).unwrap();

        // Pre-crash data is intact.
        let buf0 = fi.read_block(&cx, BlockNumber(0)).unwrap();
        assert_eq!(&buf0.as_slice()[..4], &[0xAA, 0xAA, 0xAA, 0xAA]);

        // Post-recovery data is correct.
        let buf1 = fi.read_block(&cx, BlockNumber(1)).unwrap();
        assert_eq!(&buf1.as_slice()[..4], &[0xBB, 0xBB, 0xBB, 0xBB]);
    }

    // ── ThrottleInjector tests (bd-32yn.4) ────────────────────────────

    #[test]
    fn throttle_passthrough_no_delay() {
        let dev = MemBlockDevice::new(4096, 8);
        let config = ThrottleConfig::default();
        let ti = ThrottleInjector::new(dev, config, 42);
        let cx = Cx::for_testing();

        let data = vec![0xCC_u8; 4096];
        ti.write_block(&cx, BlockNumber(0), &data).unwrap();
        let buf = ti.read_block(&cx, BlockNumber(0)).unwrap();
        assert_eq!(&buf.as_slice()[..4], &[0xCC, 0xCC, 0xCC, 0xCC]);

        let log = ti.throttle_log();
        assert_eq!(log.len(), 2); // write + read
        assert!(!log[0].stalled);
        assert!(!log[1].stalled);
    }

    #[test]
    fn throttle_respect_deadline_cancels_before_inner_write() {
        let dev = CountingBlockDevice::new(MemBlockDevice::new(4096, 8));
        let config = ThrottleConfig {
            write_latency: Duration::from_millis(10),
            respect_deadline: true,
            ..Default::default()
        };
        let ti = ThrottleInjector::new(dev, config, 12);
        let past_deadline = asupersync::Budget::new().with_deadline(asupersync::types::Time::ZERO);
        let cx = Cx::for_testing_with_budget(past_deadline);
        let data = vec![0xEE_u8; 4096];

        let err = ti
            .write_block(&cx, BlockNumber(0), &data)
            .expect_err("expired deadline should cancel before throttled write");

        assert!(matches!(err, FfsError::Cancelled));
        assert_eq!(ti.inner.write_count(), 0);
        assert!(ti.throttle_log().is_empty());
    }

    #[test]
    fn throttle_respect_deadline_rejects_delay_that_cannot_fit() {
        let dev = CountingBlockDevice::new(MemBlockDevice::new(4096, 8));
        let config = ThrottleConfig {
            write_latency: Duration::from_secs(1),
            respect_deadline: true,
            ..Default::default()
        };
        let ti = ThrottleInjector::new(dev, config, 13);
        let deadline = Cx::for_testing().now() + Duration::from_millis(1);
        let cx = Cx::for_testing_with_budget(asupersync::Budget::new().with_deadline(deadline));
        let data = vec![0xEF_u8; 4096];

        let start = Instant::now();
        let err = ti
            .write_block(&cx, BlockNumber(0), &data)
            .expect_err("delay that exceeds the remaining deadline should cancel");

        assert!(matches!(err, FfsError::Cancelled));
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "cancellation should not sleep the full throttle delay"
        );
        assert_eq!(ti.inner.write_count(), 0);
        assert!(ti.throttle_log().is_empty());
    }

    #[test]
    fn throttle_respect_deadline_observes_mid_sleep_cancellation() {
        let dev = CountingBlockDevice::new(MemBlockDevice::new(4096, 8));
        let config = ThrottleConfig {
            write_latency: Duration::from_millis(250),
            respect_deadline: true,
            ..Default::default()
        };
        let ti = ThrottleInjector::new(dev, config, 15);
        let cx = Cx::for_testing();
        let cancel_cx = cx.clone();
        let data = vec![0xF1_u8; 4096];

        let canceller = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            cancel_cx.set_cancel_requested(true);
        });

        let start = Instant::now();
        let err = ti
            .write_block(&cx, BlockNumber(0), &data)
            .expect_err("mid-sleep cancellation should stop throttled write");
        let elapsed = start.elapsed();
        canceller.join().expect("canceller thread should finish");

        assert!(matches!(err, FfsError::Cancelled));
        assert!(
            elapsed < Duration::from_millis(125),
            "cancelled Cx should interrupt throttle delay promptly, elapsed={elapsed:?}"
        );
        assert_eq!(ti.inner.write_count(), 0);
        assert!(ti.throttle_log().is_empty());
    }

    #[test]
    fn throttle_delay_overflow_saturates_and_respects_deadline() {
        let dev = CountingBlockDevice::new(MemBlockDevice::new(4096, 8));
        let config = ThrottleConfig {
            write_latency: Duration::MAX,
            stall_probability: 1.0,
            stall_duration: Duration::from_nanos(1),
            respect_deadline: true,
            ..Default::default()
        };
        let ti = ThrottleInjector::new(dev, config, 14);
        let deadline = Cx::for_testing().now() + Duration::from_millis(1);
        let cx = Cx::for_testing_with_budget(asupersync::Budget::new().with_deadline(deadline));
        let data = vec![0xF0_u8; 4096];

        let err = ti
            .write_block(&cx, BlockNumber(0), &data)
            .expect_err("saturated delay should not panic or reach inner write");

        assert!(matches!(err, FfsError::Cancelled));
        assert_eq!(ti.inner.write_count(), 0);
        assert!(ti.throttle_log().is_empty());
    }

    #[test]
    fn throttle_uniform_read_latency() {
        let dev = MemBlockDevice::new(4096, 8);
        let config = ThrottleConfig {
            read_latency: Duration::from_millis(10),
            ..Default::default()
        };
        let ti = ThrottleInjector::new(dev, config, 1);
        let cx = Cx::for_testing();

        let start = Instant::now();
        let _ = ti.read_block(&cx, BlockNumber(0)).unwrap();
        let elapsed = start.elapsed();

        assert!(
            elapsed >= Duration::from_millis(9),
            "read should take >= 9ms, took {elapsed:?}"
        );

        let log = ti.throttle_log();
        assert_eq!(log.len(), 1);
        assert!(log[0].is_read);
        assert_eq!(log[0].delay, Duration::from_millis(10));
    }

    #[test]
    fn throttle_uniform_write_latency() {
        let dev = MemBlockDevice::new(4096, 8);
        let config = ThrottleConfig {
            write_latency: Duration::from_millis(10),
            ..Default::default()
        };
        let ti = ThrottleInjector::new(dev, config, 2);
        let cx = Cx::for_testing();

        let data = vec![0_u8; 4096];
        let start = Instant::now();
        ti.write_block(&cx, BlockNumber(0), &data).unwrap();
        let elapsed = start.elapsed();

        assert!(
            elapsed >= Duration::from_millis(9),
            "write should take >= 9ms, took {elapsed:?}"
        );

        let log = ti.throttle_log();
        assert_eq!(log.len(), 1);
        assert!(!log[0].is_read);
    }

    #[test]
    fn throttle_bandwidth_limiting() {
        let dev = MemBlockDevice::new(4096, 8);
        // 4096 bytes at 409600 bytes/sec = 10ms delay
        let config = ThrottleConfig {
            bandwidth_bps: 409_600,
            ..Default::default()
        };
        let ti = ThrottleInjector::new(dev, config, 3);
        let cx = Cx::for_testing();

        let start = Instant::now();
        let _ = ti.read_block(&cx, BlockNumber(0)).unwrap();
        let elapsed = start.elapsed();

        assert!(
            elapsed >= Duration::from_millis(9),
            "bandwidth-limited read should take >= 9ms, took {elapsed:?}"
        );
    }

    #[test]
    fn throttle_stall_deterministic() {
        let dev = MemBlockDevice::new(4096, 8);
        let config = ThrottleConfig {
            stall_probability: 1.0, // always stall
            stall_duration: Duration::from_millis(15),
            ..Default::default()
        };
        let ti = ThrottleInjector::new(dev, config, 4);
        let cx = Cx::for_testing();

        let start = Instant::now();
        let _ = ti.read_block(&cx, BlockNumber(0)).unwrap();
        let elapsed = start.elapsed();

        assert!(
            elapsed >= Duration::from_millis(14),
            "stalled read should take >= 14ms, took {elapsed:?}"
        );

        let log = ti.throttle_log();
        assert!(log[0].stalled);
    }

    #[test]
    fn throttle_no_stall_at_zero_probability() {
        let dev = MemBlockDevice::new(4096, 8);
        let config = ThrottleConfig {
            stall_probability: 0.0,
            stall_duration: Duration::from_secs(10),
            ..Default::default()
        };
        let ti = ThrottleInjector::new(dev, config, 5);
        let cx = Cx::for_testing();

        let start = Instant::now();
        let _ = ti.read_block(&cx, BlockNumber(0)).unwrap();
        let elapsed = start.elapsed();

        // No stall, no latency → near-instant
        assert!(
            elapsed < Duration::from_millis(100),
            "should be fast, took {elapsed:?}"
        );

        let log = ti.throttle_log();
        assert!(!log[0].stalled);
    }

    #[test]
    fn throttle_progressive_degradation() {
        let dev = MemBlockDevice::new(4096, 8);
        let config = ThrottleConfig {
            read_latency: Duration::from_millis(5),
            ..Default::default()
        };
        let ti = ThrottleInjector::new(dev, config, 6);
        let cx = Cx::for_testing();

        // First read: 5ms configured latency.
        let _ = ti.read_block(&cx, BlockNumber(0)).unwrap();
        let log = ti.throttle_log();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].delay, Duration::from_millis(5));

        // Progressive: increase latency to 15ms.
        ti.update_config(ThrottleConfig {
            read_latency: Duration::from_millis(15),
            ..Default::default()
        });

        let _ = ti.read_block(&cx, BlockNumber(0)).unwrap();
        let log = ti.throttle_log();
        assert_eq!(log.len(), 2);
        assert_eq!(log[1].delay, Duration::from_millis(15));
    }

    #[test]
    fn throttle_reset_clears_log() {
        let dev = MemBlockDevice::new(4096, 8);
        let config = ThrottleConfig::default();
        let ti = ThrottleInjector::new(dev, config, 7);
        let cx = Cx::for_testing();

        let _ = ti.read_block(&cx, BlockNumber(0)).unwrap();
        assert_eq!(ti.throttle_log().len(), 1);

        ti.reset();
        assert!(ti.throttle_log().is_empty());
    }

    #[test]
    fn throttle_zero_seed_is_normalized_for_rng_replay() {
        let dev = MemBlockDevice::new(4096, 8);
        let ti = ThrottleInjector::new(dev, ThrottleConfig::default(), 0);
        assert_ne!(
            ti.seed(),
            0,
            "zero is a degenerate xorshift state and must be normalized"
        );

        let first = ti.next_random();
        let second = ti.next_random();
        assert_ne!(
            first.to_bits(),
            0,
            "normalized zero seed should not emit a zero first sample"
        );
        assert_ne!(
            first.to_bits(),
            second.to_bits(),
            "normalized zero seed should advance the RNG state"
        );

        ti.reset();
        assert_eq!(
            ti.next_random().to_bits(),
            first.to_bits(),
            "reset should restore deterministic replay from the normalized seed"
        );
    }

    #[test]
    fn throttle_rng_advances_once_per_concurrent_sample() {
        let dev = MemBlockDevice::new(4096, 8);
        let ti = StdArc::new(ThrottleInjector::new(dev, ThrottleConfig::default(), 321));
        let seed = ti.seed();
        let threads = 4;
        let samples_per_thread = 128;
        let barrier = StdArc::new(std::sync::Barrier::new(threads));

        std::thread::scope(|s| {
            for _ in 0..threads {
                let ti = StdArc::clone(&ti);
                let barrier = StdArc::clone(&barrier);
                s.spawn(move || {
                    barrier.wait();
                    for _ in 0..samples_per_thread {
                        let _ = ti.next_random();
                    }
                });
            }
        });

        let mut expected = seed;
        for _ in 0..threads * samples_per_thread {
            expected = ThrottleInjector::<MemBlockDevice>::advance_rng_state(expected);
        }

        assert_eq!(
            ti.rng_state.load(Ordering::Relaxed),
            expected,
            "concurrent sampling should not lose RNG state advances"
        );
    }

    #[test]
    fn throttle_log_sequence_monotonic() {
        let dev = MemBlockDevice::new(4096, 8);
        let config = ThrottleConfig::default();
        let ti = ThrottleInjector::new(dev, config, 8);
        let cx = Cx::for_testing();

        for i in 0..5 {
            let _ = ti.read_block(&cx, BlockNumber(i)).unwrap();
        }

        let log = ti.throttle_log();
        assert_eq!(log.len(), 5);
        for (i, record) in log.iter().enumerate() {
            assert_eq!(record.sequence, u64::try_from(i).unwrap());
        }
    }

    #[test]
    fn throttle_log_sequence_saturates_at_numeric_limit() {
        let dev = MemBlockDevice::new(4096, 8);
        let ti = ThrottleInjector::new(dev, ThrottleConfig::default(), 9);
        let cx = Cx::for_testing();

        ti.sequence.store(u64::MAX, Ordering::Relaxed);

        let _ = ti.read_block(&cx, BlockNumber(0)).unwrap();
        let _ = ti.read_block(&cx, BlockNumber(1)).unwrap();

        let log = ti.throttle_log();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].sequence, u64::MAX);
        assert_eq!(log[1].sequence, u64::MAX);
        assert_eq!(ti.sequence.load(Ordering::Relaxed), u64::MAX);
    }

    #[test]
    fn throttle_combined_with_fault_injector() {
        // Stack: FaultInjector<ThrottleInjector<MemBlockDevice>>
        let dev = MemBlockDevice::new(4096, 8);
        let config = ThrottleConfig {
            read_latency: Duration::from_millis(5),
            ..Default::default()
        };
        let throttled = ThrottleInjector::new(dev, config, 9);
        let faulted = FaultInjector::new(throttled, 10);
        let cx = Cx::for_testing();

        // Normal read with throttle: should work.
        let data = vec![0xDD_u8; 4096];
        faulted
            .inner
            .inner
            .write_block(&cx, BlockNumber(0), &data)
            .ok();
        let buf = faulted.read_block(&cx, BlockNumber(0)).unwrap();
        assert_eq!(buf.as_slice()[0], 0xDD);

        // Inject fault: read should fail.
        faulted.fail_on_read(BlockNumber(1), FaultMode::OneShot);
        assert!(faulted.read_block(&cx, BlockNumber(1)).is_err());
    }

    #[test]
    fn throttle_concurrent_no_deadlock() {
        let dev = MemBlockDevice::new(4096, 16);
        let config = ThrottleConfig {
            read_latency: Duration::from_millis(1),
            write_latency: Duration::from_millis(1),
            ..Default::default()
        };
        let ti = StdArc::new(ThrottleInjector::new(dev, config, 11));
        let barrier = StdArc::new(std::sync::Barrier::new(4));

        std::thread::scope(|s| {
            for thread_id in 0_u64..4 {
                let ti = StdArc::clone(&ti);
                let barrier = StdArc::clone(&barrier);
                s.spawn(move || {
                    let cx = Cx::for_testing();
                    barrier.wait();
                    for i in 0..10 {
                        let block = BlockNumber(thread_id * 4 + i);
                        let data = vec![u8::try_from(i).unwrap_or(0); 4096];
                        ti.write_block(&cx, block, &data).unwrap();
                        let _ = ti.read_block(&cx, block).unwrap();
                    }
                });
            }
        });

        // 4 threads * 10 iterations * 2 ops (write + read) = 80 events
        assert_eq!(ti.throttle_log().len(), 80);
    }

    #[test]
    fn throttle_debug_format() {
        const THROTTLE_INJECTOR_DEBUG_GOLDEN: &str = "ThrottleInjector { config: ThrottleConfig { read_latency: 10ms, \
write_latency: 0ns, bandwidth_bps: 0, stall_probability: 0.0, stall_duration: \
0ns, respect_deadline: true }, seed: 99, events: 0, log_len: 0, rng_state: 99, \
.. }";

        let dev = MemBlockDevice::new(4096, 4);
        let config = ThrottleConfig {
            read_latency: Duration::from_millis(10),
            ..Default::default()
        };
        let ti = ThrottleInjector::new(dev, config, 99);
        assert_eq!(format!("{ti:?}"), THROTTLE_INJECTOR_DEBUG_GOLDEN);
    }

    #[test]
    fn throttle_same_seed_same_stall_pattern() {
        // Two injectors with the same seed should produce identical stall patterns.
        let config = ThrottleConfig {
            stall_probability: 0.5,
            stall_duration: Duration::from_millis(1),
            ..Default::default()
        };

        let dev1 = MemBlockDevice::new(4096, 8);
        let ti1 = ThrottleInjector::new(dev1, config.clone(), 123);
        let dev2 = MemBlockDevice::new(4096, 8);
        let ti2 = ThrottleInjector::new(dev2, config, 123);
        let cx = Cx::for_testing();

        for i in 0..20 {
            let _ = ti1.read_block(&cx, BlockNumber(i % 8)).unwrap();
            let _ = ti2.read_block(&cx, BlockNumber(i % 8)).unwrap();
        }

        let log1 = ti1.throttle_log();
        let log2 = ti2.throttle_log();
        assert_eq!(log1.len(), log2.len());
        for (r1, r2) in log1.iter().zip(log2.iter()) {
            assert_eq!(
                r1.stalled, r2.stalled,
                "stall mismatch at seq {}",
                r1.sequence
            );
        }
    }

    #[test]
    fn deferred_arc_cache_writes_and_flushes_on_drop() {
        let (_rt, daemon_cx) = test_daemon_runtime();
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 16);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);

        let deferred = DeferredArcCache::new(
            &daemon_cx,
            counted,
            8,
            FlushDaemonConfig {
                // Keep the "writes are initially deferred" assertion below
                // independent of scheduler timing; shutdown/drop still proves
                // the daemon joins and performs its final flush.
                interval: Duration::from_millis(250),
                batch_size: 4,
                ..FlushDaemonConfig::default()
            },
        )
        .expect("deferred cache");

        // Writes should be deferred (not immediately hitting the device).
        for i in 0..4_u64 {
            deferred
                .write_block(&cx, BlockNumber(i), &[u8::try_from(i).unwrap(); 4096])
                .expect("write");
        }
        assert!(deferred.dirty_count() > 0);
        assert_eq!(deferred.cache().inner().write_count(), 0);

        // Read back through the cache to confirm correctness.
        let buf = deferred.read_block(&cx, BlockNumber(2)).expect("read");
        assert_eq!(buf.as_slice()[0], 2);

        // Drop triggers daemon shutdown + final flush.
        drop(deferred);
        // (No assertion possible after drop — verified by absence of panic.)
    }

    #[test]
    fn deferred_arc_cache_shutdown_returns_cache() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 16);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let counted = CountingBlockDevice::new(dev);

        let (_rt, daemon_cx) = test_daemon_runtime();
        let deferred = DeferredArcCache::new(
            &daemon_cx,
            counted,
            8,
            FlushDaemonConfig {
                interval: Duration::from_millis(5),
                batch_size: 4,
                ..FlushDaemonConfig::default()
            },
        )
        .expect("deferred cache");

        for i in 0..3_u64 {
            deferred
                .write_block(&cx, BlockNumber(i), &[0xBB_u8; 4096])
                .expect("write");
        }

        let cache = deferred.shutdown();
        // After shutdown, all dirty blocks should be flushed.
        assert_eq!(cache.dirty_count(), 0);
        assert_eq!(cache.inner().write_count(), 3);
    }

    // ── Edge-case hardening tests ──────────────────────────────────────

    #[test]
    fn aligned_vec_zero_size_is_empty() {
        let v = AlignedVec::new(0, 4096);
        assert!(v.is_empty());
        assert_eq!(v.len(), 0);
        assert_eq!(v.as_slice(), &[] as &[u8]);
        assert_eq!(v.into_vec(), Vec::<u8>::new());
    }

    #[test]
    fn aligned_vec_alignment_one_is_identity() {
        let v = AlignedVec::new(16, 1);
        assert_eq!(v.len(), 16);
        assert_eq!(v.alignment(), 1);
        assert_eq!(v.as_slice(), &[0_u8; 16]);
    }

    #[test]
    fn aligned_vec_from_vec_already_aligned_avoids_copy() {
        // When the vec is already aligned, from_vec should reuse it directly.
        let data = vec![0xAA_u8; 4096];
        let ptr_before = data.as_ptr();
        let v = AlignedVec::from_vec(data, 1);
        // With alignment=1, the original vec pointer should be preserved.
        assert_eq!(v.as_slice().as_ptr(), ptr_before);
        assert_eq!(v.len(), 4096);
    }

    #[test]
    fn aligned_vec_from_vec_empty() {
        let v = AlignedVec::from_vec(Vec::new(), 4096);
        assert!(v.is_empty());
        assert_eq!(v.alignment(), 4096);
    }

    #[test]
    fn aligned_vec_into_vec_with_offset() {
        // Test the non-trivial path where start > 0 and len < storage.len()
        let v = AlignedVec::new(128, 512);
        assert_eq!(v.into_vec().len(), 128);
    }

    #[test]
    fn block_buf_zeroed_zero_length() {
        let buf = BlockBuf::zeroed(0);
        assert!(buf.is_empty());
        assert_eq!(buf.len(), 0);
    }

    #[test]
    fn block_buf_make_mut_creates_independent_copy() {
        let mut a = BlockBuf::new(vec![1, 2, 3]);
        let b = a.clone_ref();
        // Both share the same Arc.
        a.make_mut()[0] = 99;
        // After COW, b should still be original data.
        assert_eq!(a.as_slice(), &[99, 2, 3]);
        assert_eq!(b.as_slice(), &[1, 2, 3]);
    }

    #[test]
    fn block_buf_into_inner_with_shared_ref_copies() {
        let a = BlockBuf::new(vec![10, 20, 30]);
        let _b = a.clone_ref();
        // Arc refcount > 1, so into_inner must copy.
        let v = a.into_inner();
        assert_eq!(v, vec![10, 20, 30]);
    }

    #[test]
    fn dirty_tracker_empty_has_zero_counts() {
        let dt = DirtyTracker::default();
        assert_eq!(dt.dirty_count(), 0);
        assert_eq!(dt.dirty_bytes(), 0);
        assert!(dt.oldest_dirty_age_ticks().is_none());
        assert_eq!(dt.dirty_blocks_oldest_first(), [] as [BlockNumber; 0]);
        assert!(!dt.is_dirty(BlockNumber(0)));
        assert!(dt.entry(BlockNumber(0)).is_none());
        let (in_flight, committed) = dt.state_counts();
        assert_eq!(in_flight, 0);
        assert_eq!(committed, 0);
    }

    #[test]
    fn dirty_tracker_mark_clear_roundtrip() {
        let mut dt = DirtyTracker::default();
        dt.mark_dirty(BlockNumber(5), 4096, TxnId(1), None, DirtyState::InFlight);
        assert!(dt.is_dirty(BlockNumber(5)));
        assert_eq!(dt.dirty_count(), 1);
        assert_eq!(dt.dirty_bytes(), 4096);

        dt.clear_dirty_unconditional(BlockNumber(5));
        assert!(!dt.is_dirty(BlockNumber(5)));
        assert_eq!(dt.dirty_count(), 0);
        assert_eq!(dt.dirty_bytes(), 0);
    }

    #[test]
    fn dirty_tracker_clear_conditional_prevents_race() {
        let mut dt = DirtyTracker::default();
        let block = BlockNumber(1);

        // 1. T1 marks block dirty (seq 0)
        dt.mark_dirty(block, 4096, TxnId(1), None, DirtyState::Committed);
        let entry1 = dt.entry(block).unwrap();
        assert_eq!(entry1.seq, 0);

        // 2. T2 marks block dirty again (seq 1) before T1's flush completes
        dt.mark_dirty(block, 4096, TxnId(2), None, DirtyState::InFlight);
        let entry2 = dt.entry(block).unwrap();
        assert_eq!(entry2.seq, 1);

        // 3. T1's flush completes and tries to clear seq 0
        dt.clear_dirty(block, entry1.seq);

        // 4. Verification: entry2 (seq 1) should STILL be there!
        let entry_final = dt
            .entry(block)
            .expect("T2's dirty entry was incorrectly cleared by T1's flush completion!");
        assert_eq!(entry_final.seq, 1);
        assert_eq!(dt.dirty_count(), 1);
    }

    #[test]
    fn pending_flush_candidate_is_dropped_after_new_dirty_sequence() {
        let mut state = ArcState::new(2);
        let block = BlockNumber(1);
        let old_payload = BlockBuf::new(vec![0x11; 4096]);
        let new_payload = BlockBuf::new(vec![0x22; 4096]);

        state.on_miss_or_ghost_hit(block);
        state.resident.insert(block, old_payload);
        state.mark_dirty(
            block,
            4096,
            TxnId(1),
            Some(CommitSeq(1)),
            DirtyState::Committed,
        );

        let stale_retry = state.take_dirty_and_pending_flushes();
        assert_eq!(stale_retry.len(), 1);
        assert_eq!(stale_retry[0].commit_seq, CommitSeq(1));

        state.resident.insert(block, new_payload);
        state.mark_dirty(
            block,
            4096,
            TxnId(2),
            Some(CommitSeq(2)),
            DirtyState::Committed,
        );
        state.pending_flush.extend(stale_retry);

        let retry = state.take_dirty_and_pending_flushes();
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].txn_id, TxnId(2));
        assert_eq!(retry[0].commit_seq, CommitSeq(2));
        assert_eq!(retry[0].data.as_slice(), &[0x22; 4096]);
    }

    #[test]
    fn dirty_tracker_clear_unconditional_works() {
        let mut dt = DirtyTracker::default();
        let block = BlockNumber(1);
        dt.mark_dirty(block, 4096, TxnId(1), None, DirtyState::Committed);
        dt.clear_dirty_unconditional(block);
        assert!(!dt.is_dirty(block));
    }

    #[test]
    fn dirty_tracker_remark_updates_age() {
        let mut dt = DirtyTracker::default();
        dt.mark_dirty(BlockNumber(1), 4096, TxnId(1), None, DirtyState::InFlight);
        dt.mark_dirty(BlockNumber(2), 4096, TxnId(1), None, DirtyState::InFlight);
        // Block 1 is oldest.
        assert_eq!(dt.dirty_blocks_oldest_first()[0], BlockNumber(1));

        // Re-mark block 1 — it should move to the tail (newest).
        dt.mark_dirty(
            BlockNumber(1),
            4096,
            TxnId(1),
            Some(CommitSeq(1)),
            DirtyState::Committed,
        );
        assert_eq!(dt.dirty_blocks_oldest_first()[0], BlockNumber(2));
        assert_eq!(dt.dirty_count(), 2);
    }

    #[test]
    fn dirty_tracker_state_counts_partition() {
        let mut dt = DirtyTracker::default();
        dt.mark_dirty(BlockNumber(1), 100, TxnId(1), None, DirtyState::InFlight);
        dt.mark_dirty(
            BlockNumber(2),
            200,
            TxnId(1),
            Some(CommitSeq(1)),
            DirtyState::Committed,
        );
        dt.mark_dirty(BlockNumber(3), 300, TxnId(2), None, DirtyState::InFlight);
        let (in_flight, committed) = dt.state_counts();
        assert_eq!(in_flight, 2);
        assert_eq!(committed, 1);
        assert_eq!(dt.dirty_bytes(), 600);
    }

    #[test]
    fn cache_metrics_hit_ratio_zero_when_no_accesses() {
        let m = CacheMetrics {
            hits: 0,
            misses: 0,
            evictions: 0,
            dirty_flushes: 0,
            t1_len: 0,
            t2_len: 0,
            b1_len: 0,
            b2_len: 0,
            resident: 0,
            dirty_blocks: 0,
            dirty_bytes: 0,
            writeback_queue_depth: 0,
            oldest_dirty_age_ticks: None,
            capacity: 0,
            p: 0,
            b1_ghost_hits: 0,
            b2_ghost_hits: 0,
        };
        assert!(
            m.hit_ratio().abs() < f64::EPSILON,
            "hit_ratio should be zero"
        );
        assert!(
            m.dirty_ratio().abs() < f64::EPSILON,
            "dirty_ratio should be zero"
        );
    }

    #[test]
    fn cache_metrics_dirty_ratio_zero_when_zero_capacity() {
        let m = CacheMetrics {
            hits: 10,
            misses: 5,
            evictions: 0,
            dirty_flushes: 0,
            t1_len: 0,
            t2_len: 0,
            b1_len: 0,
            b2_len: 0,
            resident: 0,
            dirty_blocks: 5,
            dirty_bytes: 20480,
            writeback_queue_depth: 0,
            oldest_dirty_age_ticks: Some(3),
            capacity: 0,
            p: 0,
            b1_ghost_hits: 0,
            b2_ghost_hits: 0,
        };
        assert!(
            m.dirty_ratio().abs() < f64::EPSILON,
            "dirty_ratio should be zero with zero capacity"
        );
        // hit_ratio should still work.
        let ratio = m.hit_ratio();
        assert!((ratio - 10.0 / 15.0).abs() < 1e-10);
    }

    #[test]
    fn memory_pressure_target_capacity_clamps_to_one() {
        // Even under Critical pressure, target should be >= 1.
        assert!(MemoryPressure::Critical.target_capacity(1) >= 1);
        assert!(MemoryPressure::Critical.target_capacity(2) >= 1);
        assert!(MemoryPressure::Critical.target_capacity(100) >= 1);
    }

    #[test]
    fn memory_pressure_none_preserves_full_capacity() {
        assert_eq!(MemoryPressure::None.target_capacity(100), 100);
        assert_eq!(MemoryPressure::None.target_capacity(1), 1);
    }

    #[test]
    fn memory_pressure_ordering_decreases_target() {
        let cap = 100;
        let none = MemoryPressure::None.target_capacity(cap);
        let low = MemoryPressure::Low.target_capacity(cap);
        let med = MemoryPressure::Medium.target_capacity(cap);
        let high = MemoryPressure::High.target_capacity(cap);
        let crit = MemoryPressure::Critical.target_capacity(cap);
        assert!(none >= low);
        assert!(low >= med);
        assert!(med >= high);
        assert!(high >= crit);
        assert!(crit >= 1);
    }

    #[test]
    fn flush_daemon_config_equal_watermarks_is_invalid() {
        let config = FlushDaemonConfig {
            high_watermark: 0.5,
            critical_watermark: 0.5,
            ..FlushDaemonConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn flush_daemon_config_inverted_watermarks_is_invalid() {
        let config = FlushDaemonConfig {
            high_watermark: 0.9,
            critical_watermark: 0.8,
            ..FlushDaemonConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn flush_daemon_config_out_of_range_watermarks_is_invalid() {
        let config = FlushDaemonConfig {
            high_watermark: 1.5,
            critical_watermark: 2.0,
            ..FlushDaemonConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn flush_daemon_config_zero_reduced_batch_is_invalid() {
        let config = FlushDaemonConfig {
            reduced_batch_size: 0,
            ..FlushDaemonConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn byte_block_device_oob_read_returns_error() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 2);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        // Block 2 is out of bounds (only blocks 0, 1 exist).
        let result = dev.read_block(&cx, BlockNumber(2));
        assert!(result.is_err());
    }

    #[test]
    fn byte_block_device_oob_write_returns_error() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 2);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let result = dev.write_block(&cx, BlockNumber(2), &[0_u8; 4096]);
        assert!(result.is_err());
    }

    #[test]
    fn byte_block_device_block_count_and_size() {
        let mem = MemoryByteDevice::new(4096 * 10);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        assert_eq!(dev.block_size(), 4096);
        assert_eq!(dev.block_count(), 10);
    }

    #[test]
    fn byte_block_device_write_wrong_size_returns_error() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 2);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        // Write data that is not exactly block_size.
        let result = dev.write_block(&cx, BlockNumber(0), &[0_u8; 100]);
        assert!(result.is_err());
    }

    #[test]
    fn arc_cache_capacity_one() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new(dev, 1).expect("cache");

        cache
            .write_block(&cx, BlockNumber(0), &[0xAA; 4096])
            .expect("write 0");
        cache
            .write_block(&cx, BlockNumber(1), &[0xBB; 4096])
            .expect("write 1");

        // With capacity 1, reading block 1 should succeed (most recent).
        let r = cache.read_block(&cx, BlockNumber(1)).expect("read 1");
        assert_eq!(r.as_slice()[0], 0xBB);

        // Block 0 was evicted but still readable from device.
        let r0 = cache.read_block(&cx, BlockNumber(0)).expect("read 0");
        assert_eq!(r0.as_slice()[0], 0xAA);

        let m = cache.metrics();
        assert!(m.resident <= 1);
    }

    #[test]
    fn arc_cache_metrics_after_sync_show_zero_dirty() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 8);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new_with_policy(dev, 4, ArcWritePolicy::WriteBack).expect("cache");

        cache
            .write_block(&cx, BlockNumber(0), &[1; 4096])
            .expect("write");
        assert!(cache.dirty_count() > 0);

        cache.sync(&cx).expect("sync");
        assert_eq!(cache.dirty_count(), 0);
        let m = cache.metrics();
        assert_eq!(m.dirty_blocks, 0);
        assert_eq!(m.dirty_bytes, 0);
        assert_eq!(m.writeback_queue_depth, 0);
    }

    #[test]
    fn arc_cache_runtime_metrics_track_writeback_queue_depth() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 16);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new_with_policy(dev, 8, ArcWritePolicy::WriteBack).expect("cache");

        for block in 0..4_u64 {
            cache
                .write_block(
                    &cx,
                    BlockNumber(block),
                    &[u8::try_from(block).expect("fits"); 4096],
                )
                .expect("write");
        }

        let flushed = cache.flush_dirty_batch(&cx, 1).expect("flush batch");
        assert_eq!(flushed, 1);

        let export = cache.runtime_metrics();
        assert_eq!(export.cache_dirty_count, 3);
        assert_eq!(export.writeback_queue_depth, 3);
    }

    #[test]
    fn arc_cache_write_back_read_returns_cached_dirty_data() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let cache = ArcCache::new_with_policy(dev, 4, ArcWritePolicy::WriteBack).expect("cache");

        cache
            .write_block(&cx, BlockNumber(0), &[0xFF; 4096])
            .expect("write");
        // The dirty data should be readable from cache before sync.
        let r = cache.read_block(&cx, BlockNumber(0)).expect("read");
        assert_eq!(r.as_slice(), &[0xFF; 4096]);
    }

    #[test]
    fn fault_injector_reset_clears_rules_and_log() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let fi = FaultInjector::new(dev, 42);

        fi.fail_on_read(BlockNumber(0), FaultMode::Persistent);
        let _ = fi.read_block(&cx, BlockNumber(0)); // triggers fault
        assert!(!fi.fault_log().is_empty());

        fi.reset();
        assert!(fi.fault_log().is_empty());
        // After reset, read should succeed (no rules).
        fi.read_block(&cx, BlockNumber(0))
            .expect("read after reset");
    }

    #[test]
    fn fault_injector_multiple_rules_same_block() {
        let cx = Cx::for_testing();
        let mem = MemoryByteDevice::new(4096 * 4);
        let dev = ByteBlockDevice::new(mem, 4096).expect("device");
        let fi = FaultInjector::new(dev, 0);

        // Add two OneShot rules for the same read target.
        fi.fail_on_read(BlockNumber(0), FaultMode::OneShot);
        fi.fail_on_read(BlockNumber(0), FaultMode::OneShot);

        // First read triggers first rule.
        assert!(fi.read_block(&cx, BlockNumber(0)).is_err());
        // Second read triggers second rule.
        assert!(fi.read_block(&cx, BlockNumber(0)).is_err());
        // Third read should succeed (both OneShot rules fired).
        fi.read_block(&cx, BlockNumber(0)).expect("third read");
        assert_eq!(fi.fault_log().len(), 2);
    }

    #[test]
    fn fault_count_limited_fires_n_times_then_clears() {
        let cx = Cx::for_testing();
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 50);

        fi.fail_on_read(BlockNumber(3), FaultMode::CountLimited(3));

        // First 3 reads should fail.
        for i in 0..3 {
            assert!(
                fi.read_block(&cx, BlockNumber(3)).is_err(),
                "read {i} should fail"
            );
        }
        // Fourth read should succeed (count exhausted).
        fi.read_block(&cx, BlockNumber(3))
            .expect("read after count exhausted");
        // Fifth read also succeeds.
        fi.read_block(&cx, BlockNumber(3)).expect("subsequent read");

        assert_eq!(fi.fault_log().len(), 3);
    }

    #[test]
    fn fault_count_limited_write_fires_n_times() {
        let cx = Cx::for_testing();
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 51);
        let data = vec![0_u8; 4096];

        fi.fail_on_write(BlockNumber(1), FaultMode::CountLimited(2));

        // First 2 writes fail.
        assert!(fi.write_block(&cx, BlockNumber(1), &data).is_err());
        assert!(fi.write_block(&cx, BlockNumber(1), &data).is_err());
        // Third write succeeds.
        fi.write_block(&cx, BlockNumber(1), &data)
            .expect("write after count exhausted");

        assert_eq!(fi.fault_log().len(), 2);
    }

    #[test]
    fn fault_count_limited_one_is_equivalent_to_oneshot() {
        let cx = Cx::for_testing();
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 52);

        fi.fail_on_read(BlockNumber(0), FaultMode::CountLimited(1));

        // Single read fails.
        assert!(fi.read_block(&cx, BlockNumber(0)).is_err());
        // Next read succeeds, same as OneShot.
        fi.read_block(&cx, BlockNumber(0))
            .expect("read after single count");

        assert_eq!(fi.fault_log().len(), 1);
    }

    #[test]
    fn fault_count_limited_zero_never_fires() {
        let cx = Cx::for_testing();
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 53);

        fi.fail_on_read(BlockNumber(0), FaultMode::CountLimited(0));

        // Should never fire — count is zero.
        fi.read_block(&cx, BlockNumber(0))
            .expect("read with zero count");
        fi.read_block(&cx, BlockNumber(0))
            .expect("second read with zero count");

        assert!(fi.fault_log().is_empty());
    }

    #[test]
    fn fault_count_limited_reset_clears_count() {
        let cx = Cx::for_testing();
        let dev = MemBlockDevice::new(4096, 16);
        let fi = FaultInjector::new(dev, 54);

        fi.fail_on_read(BlockNumber(0), FaultMode::CountLimited(2));

        // Fire once.
        assert!(fi.read_block(&cx, BlockNumber(0)).is_err());
        assert_eq!(fi.fault_log().len(), 1);

        // Reset clears everything.
        fi.reset();
        assert!(fi.fault_log().is_empty());

        // After reset, reads succeed (rule removed).
        fi.read_block(&cx, BlockNumber(0))
            .expect("read after reset");
    }

    #[test]
    fn flush_pin_token_noop_is_noop() {
        let flush_pin = FlushPinToken::noop();
        assert!(flush_pin.is_noop());
        let real_flush_pin = FlushPinToken::new(42_u32);
        assert!(!real_flush_pin.is_noop());
    }

    #[test]
    fn normalized_alignment_edge_cases() {
        assert_eq!(normalized_alignment(0), 1);
        assert_eq!(normalized_alignment(1), 1);
        assert_eq!(normalized_alignment(2), 2);
        assert_eq!(normalized_alignment(3), 4);
        assert_eq!(normalized_alignment(4), 4);
        assert_eq!(normalized_alignment(5), 8);
        assert_eq!(normalized_alignment(4096), 4096);
    }

    #[test]
    fn normalized_alignment_oversized_request_clamps_to_supported_max() {
        assert_eq!(
            normalized_alignment(MAX_SUPPORTED_ALIGNMENT),
            MAX_SUPPORTED_ALIGNMENT
        );
        assert_eq!(
            normalized_alignment(MAX_SUPPORTED_ALIGNMENT + 1),
            MAX_SUPPORTED_ALIGNMENT
        );
        assert_eq!(normalized_alignment(usize::MAX), MAX_SUPPORTED_ALIGNMENT);
    }

    #[test]
    fn aligned_vec_extreme_alignment_is_bounded() {
        let v = AlignedVec::new(1, usize::MAX);
        assert_eq!(v.alignment(), MAX_SUPPORTED_ALIGNMENT);
        assert_eq!(v.len(), 1);
        assert_eq!(v.as_slice().len(), 1);
        assert_eq!(
            (v.as_slice().as_ptr() as usize) % MAX_SUPPORTED_ALIGNMENT,
            0
        );
    }

    // ── Additional edge-case hardening tests ──────────────────────────

    #[test]
    fn aligned_vec_large_alignment() {
        let v = AlignedVec::new(64, 1024);
        assert_eq!(v.len(), 64);
        assert_eq!(v.alignment(), 1024);
        assert_eq!(v.as_slice().len(), 64);
        let ptr = v.as_slice().as_ptr() as usize;
        assert_eq!(ptr % 1024, 0, "should be 1024-byte aligned");
    }

    #[test]
    fn aligned_vec_non_power_of_two_alignment_rounds_up() {
        let v = AlignedVec::new(32, 7); // 7 → 8
        assert_eq!(v.alignment(), 8);
    }

    #[test]
    fn aligned_vec_mut_slice_writes_persist() {
        let mut v = AlignedVec::new(8, 1);
        v.as_mut_slice().fill(0xAB);
        assert!(v.as_slice().iter().all(|&b| b == 0xAB));
    }

    #[test]
    fn aligned_vec_into_vec_zero_offset_no_copy() {
        let v = AlignedVec::new(16, 1);
        let vec = v.into_vec();
        assert_eq!(vec.len(), 16);
    }

    #[test]
    fn aligned_vec_eq_ignores_alignment() {
        let a = AlignedVec::from_vec(vec![1, 2, 3], 4);
        let b = AlignedVec::from_vec(vec![1, 2, 3], 8);
        assert_eq!(
            a, b,
            "equality should be content-based, not alignment-based"
        );
    }

    #[test]
    fn block_buf_len_matches_content() {
        let buf = BlockBuf::new(vec![0; 512]);
        assert_eq!(buf.len(), 512);
        assert!(!buf.is_empty());

        let empty = BlockBuf::new(Vec::new());
        assert!(empty.is_empty());
    }

    #[test]
    fn block_buf_eq_by_content() {
        let a = BlockBuf::new(vec![0xAA; 128]);
        let b = BlockBuf::new(vec![0xAA; 128]);
        assert_eq!(a, b);

        let c = BlockBuf::new(vec![0xBB; 128]);
        assert_ne!(a, c);
    }

    #[test]
    fn block_buf_alignment_is_page_aligned() {
        let buf = BlockBuf::new(vec![0; 4096]);
        assert_eq!(buf.alignment(), DEFAULT_BLOCK_ALIGNMENT);
    }

    #[test]
    fn block_buf_clone_ref_shares_data() {
        let buf = BlockBuf::new(vec![0xFF; 64]);
        let cloned = buf.clone_ref();
        assert_eq!(buf.as_slice(), cloned.as_slice());
        // They share the same Arc, so modifying one doesn't affect the other
        // (CoW on make_mut).
    }

    #[test]
    fn block_buf_zeroed_is_all_zeros() {
        let buf = BlockBuf::zeroed(4096);
        assert!(buf.as_slice().iter().all(|&b| b == 0));
        assert_eq!(buf.len(), 4096);
    }

    #[test]
    fn cache_metrics_hit_ratio_all_hits() {
        let m = CacheMetrics {
            hits: 100,
            misses: 0,
            evictions: 0,
            dirty_flushes: 0,
            t1_len: 0,
            t2_len: 0,
            b1_len: 0,
            b2_len: 0,
            resident: 0,
            dirty_blocks: 0,
            dirty_bytes: 0,
            writeback_queue_depth: 0,
            oldest_dirty_age_ticks: None,
            capacity: 10,
            p: 5,
            b1_ghost_hits: 0,
            b2_ghost_hits: 0,
        };
        assert!((m.hit_ratio() - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn cache_metrics_dirty_ratio_at_capacity() {
        let m = CacheMetrics {
            hits: 0,
            misses: 0,
            evictions: 0,
            dirty_flushes: 0,
            t1_len: 0,
            t2_len: 0,
            b1_len: 0,
            b2_len: 0,
            resident: 10,
            dirty_blocks: 10,
            dirty_bytes: 40960,
            writeback_queue_depth: 0,
            oldest_dirty_age_ticks: Some(0),
            capacity: 10,
            p: 5,
            b1_ghost_hits: 0,
            b2_ghost_hits: 0,
        };
        assert!((m.dirty_ratio() - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn arc_write_policy_debug_and_eq() {
        assert_eq!(ArcWritePolicy::WriteThrough, ArcWritePolicy::WriteThrough);
        assert_ne!(ArcWritePolicy::WriteThrough, ArcWritePolicy::WriteBack);
        let _ = format!("{:?}", ArcWritePolicy::WriteBack);
    }

    #[test]
    fn memory_pressure_all_variants_target_fractions() {
        // Ensure all 5 variants produce distinct target capacities for capacity 100.
        let cap = 100;
        let targets: Vec<usize> = [
            MemoryPressure::None,
            MemoryPressure::Low,
            MemoryPressure::Medium,
            MemoryPressure::High,
            MemoryPressure::Critical,
        ]
        .iter()
        .map(|p| p.target_capacity(cap))
        .collect();

        // Should be monotonically decreasing.
        for w in targets.windows(2) {
            assert!(w[0] >= w[1], "targets should decrease: {targets:?}");
        }
        assert_eq!(targets[0], 100); // None → full capacity
    }

    #[test]
    fn memory_pressure_critical_clamps_to_one() {
        // Even with a small capacity, target should be at least 1.
        assert_eq!(MemoryPressure::Critical.target_capacity(1), 1);
        assert_eq!(MemoryPressure::Critical.target_capacity(2), 1);
    }

    #[test]
    fn flush_daemon_config_default_validates() {
        let cfg = FlushDaemonConfig::default();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn flush_daemon_config_valid_custom() {
        let cfg = FlushDaemonConfig {
            interval: Duration::from_millis(100),
            batch_size: 64,
            budget_poll_quota_threshold: 128,
            reduced_batch_size: 16,
            budget_yield_sleep: Duration::from_millis(5),
            high_watermark: 0.7,
            critical_watermark: 0.9,
        };
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn flush_pin_token_debug_format() {
        const FLUSH_PIN_TOKEN_NOOP_DEBUG_GOLDEN: &str = "FlushPinToken(false)";
        const FLUSH_PIN_TOKEN_REAL_DEBUG_GOLDEN: &str = "FlushPinToken(true)";

        let noop = FlushPinToken::noop();
        let dbg = format!("{noop:?}");
        assert_eq!(dbg, FLUSH_PIN_TOKEN_NOOP_DEBUG_GOLDEN);

        let real = FlushPinToken::new(42_u32);
        let dbg = format!("{real:?}");
        assert_eq!(dbg, FLUSH_PIN_TOKEN_REAL_DEBUG_GOLDEN);
    }

    #[test]
    fn flush_pin_token_default_is_noop() {
        let flush_pin = FlushPinToken::default();
        assert!(flush_pin.is_noop());
    }

    #[test]
    fn fault_mode_debug_and_eq() {
        assert_eq!(FaultMode::OneShot, FaultMode::OneShot);
        assert_ne!(FaultMode::OneShot, FaultMode::Persistent);
        assert_eq!(FaultMode::CountLimited(3), FaultMode::CountLimited(3));
        assert_ne!(FaultMode::CountLimited(3), FaultMode::CountLimited(5));
        assert_ne!(FaultMode::CountLimited(1), FaultMode::OneShot);
        let _ = format!("{:?}", FaultMode::Persistent);
        let _ = format!("{:?}", FaultMode::CountLimited(10));
    }

    #[test]
    fn fault_target_debug_and_eq() {
        let r = FaultTarget::Read(BlockNumber(5));
        let w = FaultTarget::Write(BlockNumber(5));
        assert_ne!(r, w);
        assert_eq!(r, FaultTarget::Read(BlockNumber(5)));
        let _ = format!("{r:?}");
    }

    #[test]
    fn throttle_config_default_is_zero_latency() {
        let cfg = ThrottleConfig::default();
        assert_eq!(cfg.read_latency, Duration::ZERO);
        assert_eq!(cfg.write_latency, Duration::ZERO);
        assert_eq!(cfg.bandwidth_bps, 0);
        assert!(
            cfg.stall_probability.abs() < f64::EPSILON,
            "stall_probability should be zero"
        );
        assert!(cfg.respect_deadline);
    }

    #[test]
    fn cache_pressure_report_debug_and_clone() {
        let report = CachePressureReport {
            current_size: 100,
            target_size: 80,
            dirty_count: 10,
            eviction_rate: 0.05,
        };
        let cloned = report;
        assert_eq!(report.current_size, cloned.current_size);
        let _ = format!("{report:?}");
    }

    // ── Property-based tests (proptest) ────────────────────────────────

    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        /// ARC invariants hold after arbitrary access sequences.
        #[test]
        fn proptest_arc_invariants_under_random_access(
            capacity in 1_usize..32,
            accesses in prop::collection::vec(0_u64..128, 1..200),
        ) {
            let mut state = ArcState::new(capacity);
            for &key in &accesses {
                arc_access(&mut state, BlockNumber(key));
            }
            // Final invariant checks (arc_access already asserts per-access).
            prop_assert_eq!(state.resident.len(), state.t1.len() + state.t2.len());
            prop_assert!(state.resident.len() <= state.capacity);
        }

        /// All distinct accessed keys are trackable in the ARC loc map.
        #[test]
        fn proptest_arc_loc_map_consistent(
            capacity in 2_usize..16,
            accesses in prop::collection::vec(0_u64..64, 1..100),
        ) {
            let mut state = ArcState::new(capacity);
            for &key in &accesses {
                arc_access(&mut state, BlockNumber(key));
            }
            // Every key in T1/T2/B1/B2 must be in loc.
            for &k in &state.t1 {
                prop_assert!(state.loc.contains_key(&k), "T1 key {:?} not in loc", k);
            }
            for &k in &state.t2 {
                prop_assert!(state.loc.contains_key(&k), "T2 key {:?} not in loc", k);
            }
            #[cfg(feature = "s3fifo")]
            {
                for k in state.b1_live_keys() {
                    prop_assert!(!state.resident.contains_key(&k), "live B1 key {:?} is resident", k);
                }
                for k in state.b2_live_keys() {
                    prop_assert!(!state.resident.contains_key(&k), "live B2 key {:?} is resident", k);
                }
            }
            #[cfg(not(feature = "s3fifo"))]
            {
                for &k in &state.b1 {
                    prop_assert!(state.loc.contains_key(&k), "B1 key {:?} not in loc", k);
                }
                for &k in &state.b2 {
                    prop_assert!(state.loc.contains_key(&k), "B2 key {:?} not in loc", k);
                }
            }
        }

        /// Repeated access to the same key always results in a hit (after first miss).
        #[test]
        fn proptest_repeated_access_is_hit(
            capacity in 1_usize..16,
            key in 0_u64..100,
            repeats in 2_usize..20,
        ) {
            let mut state = ArcState::new(capacity);
            // First access: miss.
            arc_access(&mut state, BlockNumber(key));
            prop_assert_eq!(state.misses, 1);

            let hits_before = state.hits;
            for _ in 1..repeats {
                arc_access(&mut state, BlockNumber(key));
            }
            // All subsequent accesses should be hits.
            prop_assert_eq!(
                state.hits,
                hits_before + (repeats as u64 - 1),
                "repeated access should always hit",
            );
        }

        /// Dirty blocks are never evicted by ARC replacement.
        /// When dirty blocks pin, resident may temporarily exceed capacity;
        /// we test only that the dirty block is never removed from resident.
        #[test]
        fn proptest_dirty_blocks_not_evicted(
            capacity in 2_usize..8,
            dirty_key in 0_u64..4,
            other_keys in prop::collection::vec(4_u64..32, 10..50),
        ) {
            let mut state = ArcState::new(capacity);

            // Insert and mark the dirty block.
            state.on_miss_or_ghost_hit(BlockNumber(dirty_key));
            state.resident.insert(BlockNumber(dirty_key), BlockBuf::new(vec![0xDD]));
            state.dirty.mark_dirty(
                BlockNumber(dirty_key),
                1,
                TxnId(0),
                None,
                DirtyState::InFlight,
            );

            // Access many other distinct keys to force eviction pressure.
            for &key in &other_keys {
                if state.resident.contains_key(&BlockNumber(key)) {
                    state.on_hit(BlockNumber(key));
                } else {
                    state.on_miss_or_ghost_hit(BlockNumber(key));
                    state.resident.insert(BlockNumber(key), BlockBuf::new(vec![0_u8]));
                }
            }

            // The dirty block must still be resident (never evicted).
            prop_assert!(
                state.resident.contains_key(&BlockNumber(dirty_key)),
                "dirty block {} was evicted from resident map",
                dirty_key,
            );
        }

        /// Cache capacity is respected: resident count never exceeds capacity.
        #[test]
        fn proptest_capacity_never_exceeded(
            capacity in 1_usize..16,
            accesses in prop::collection::vec(0_u64..256, 1..300),
        ) {
            let mut state = ArcState::new(capacity);
            for &key in &accesses {
                arc_access(&mut state, BlockNumber(key));
                prop_assert!(
                    state.resident.len() <= state.capacity,
                    "resident {} exceeds capacity {} after accessing key {}",
                    state.resident.len(),
                    state.capacity,
                    key,
                );
            }
        }

        /// hits + misses equals the total number of accesses.
        #[test]
        fn proptest_hits_plus_misses_equals_accesses(
            capacity in 1_usize..16,
            accesses in prop::collection::vec(0_u64..64, 1..100),
        ) {
            let mut state = ArcState::new(capacity);
            for &key in &accesses {
                arc_access(&mut state, BlockNumber(key));
            }
            prop_assert_eq!(
                state.hits + state.misses,
                accesses.len() as u64,
                "hits ({}) + misses ({}) != accesses ({})",
                state.hits,
                state.misses,
                accesses.len(),
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        #[test]
        fn proptest_lab_arc_cache_seeded_determinism_and_invariants(
            seed in any::<u64>(),
        ) {
            const READERS: usize = 3;
            const WRITERS: usize = 2;
            const READ_OPS: usize = 40;
            const WRITE_OPS: usize = 25;
            const EXPECTED_READS: usize = READERS * READ_OPS;
            const EXPECTED_ACCESSES: usize = EXPECTED_READS + (WRITERS * WRITE_OPS);
            const CAPACITY: usize = 4;

            let first = run_lab_arc_cache_scenario(seed);
            let second = run_lab_arc_cache_scenario(seed);
            prop_assert_eq!(first, second, "same seed should produce same lab summary");

            prop_assert_eq!(first.read_events, EXPECTED_READS);
            prop_assert_eq!(
                first.hits + first.misses,
                u64::try_from(EXPECTED_ACCESSES).expect("expected accesses fit u64"),
            );
            prop_assert!(
                first.resident <= CAPACITY,
                "resident {} exceeds capacity {}",
                first.resident,
                CAPACITY,
            );
            prop_assert_eq!(
                first.dirty_blocks, 0,
                "write-through cache should not retain dirty blocks",
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        // ── Additional property tests (GreenSnow) ─────────────────────

        /// AlignedVec alignment guarantee: exposed slice starts at the
        /// requested alignment for all sizes and alignment values.
        #[test]
        fn proptest_aligned_vec_alignment_guarantee(
            size in 0_usize..=8192,
            alignment_shift in 0_u32..=12,
        ) {
            let alignment = 1_usize << alignment_shift;
            let aligned = AlignedVec::new(size, alignment);
            prop_assert_eq!(aligned.len(), size);
            if size > 0 {
                let ptr = aligned.as_slice().as_ptr() as usize;
                prop_assert_eq!(
                    ptr % alignment, 0,
                    "ptr {:#x} not aligned to {}", ptr, alignment,
                );
            }
        }

        /// AlignedVec from_vec preserves data byte-for-byte.
        #[test]
        fn proptest_aligned_vec_from_vec_preserves_data(
            data in prop::collection::vec(any::<u8>(), 0..=1024),
            alignment_shift in 0_u32..=12,
        ) {
            let alignment = 1_usize << alignment_shift;
            let aligned = AlignedVec::from_vec(data.clone(), alignment);
            prop_assert_eq!(aligned.as_slice(), data.as_slice());
            prop_assert_eq!(aligned.len(), data.len());
        }

        /// AlignedVec into_vec roundtrip preserves data.
        #[test]
        fn proptest_aligned_vec_into_vec_roundtrip(
            data in prop::collection::vec(any::<u8>(), 0..=1024),
            alignment_shift in 0_u32..=12,
        ) {
            let alignment = 1_usize << alignment_shift;
            let aligned = AlignedVec::from_vec(data.clone(), alignment);
            let recovered = aligned.into_vec();
            prop_assert_eq!(recovered, data);
        }

        /// BlockBuf CoW semantics: clone_ref shares data, make_mut
        /// triggers copy-on-write, original is preserved.
        #[test]
        fn proptest_block_buf_cow_semantics(
            data in prop::collection::vec(any::<u8>(), 1..=512),
            mutate_byte in any::<u8>(),
        ) {
            let mut buf = BlockBuf::new(data.clone());
            let clone = buf.clone_ref();

            // Clone shares the same data.
            prop_assert_eq!(clone.as_slice(), data.as_slice());

            // Mutate original via make_mut.
            buf.make_mut()[0] = mutate_byte;

            // Clone is unaffected (CoW).
            prop_assert_eq!(clone.as_slice(), data.as_slice());
            prop_assert_eq!(buf.as_slice()[0], mutate_byte);
        }

        /// BlockBuf::zeroed creates an all-zero buffer of the right length.
        #[test]
        fn proptest_block_buf_zeroed(
            len in 0_usize..=8192,
        ) {
            let buf = BlockBuf::zeroed(len);
            prop_assert_eq!(buf.len(), len);
            prop_assert!(buf.as_slice().iter().all(|&b| b == 0));
        }

        /// BlockBuf into_inner roundtrip preserves data.
        #[test]
        fn proptest_block_buf_into_inner_roundtrip(
            data in prop::collection::vec(any::<u8>(), 0..=512),
        ) {
            let buf = BlockBuf::new(data.clone());
            prop_assert_eq!(buf.into_inner(), data);
        }

        /// DirtyTracker: mark N blocks, dirty_count matches.
        #[test]
        fn proptest_dirty_tracker_count_matches_marks(
            block_ids in prop::collection::hash_set(0_u64..100, 0..=50),
        ) {
            let mut tracker = DirtyTracker::default();
            for &id in &block_ids {
                tracker.mark_dirty(
                    BlockNumber(id), 4096, TxnId(0), None, DirtyState::InFlight,
                );
            }
            prop_assert_eq!(tracker.dirty_count(), block_ids.len());
            prop_assert_eq!(tracker.dirty_bytes(), block_ids.len() * 4096);
        }

        /// DirtyTracker: clear restores count to zero.
        #[test]
        fn proptest_dirty_tracker_clear_restores_zero(
            block_ids in prop::collection::vec(0_u64..50, 1..=20),
        ) {
            let mut tracker = DirtyTracker::default();
            for &id in &block_ids {
                tracker.mark_dirty(
                    BlockNumber(id), 4096, TxnId(0), None, DirtyState::Committed,
                );
            }
            let unique: HashSet<u64> = block_ids.iter().copied().collect();
            for &id in &unique {
                tracker.clear_dirty_unconditional(BlockNumber(id));
            }
            prop_assert_eq!(tracker.dirty_count(), 0);
            prop_assert_eq!(tracker.dirty_bytes(), 0);
        }

        /// DirtyTracker: oldest_first ordering is FIFO by insertion order.
        #[test]
        fn proptest_dirty_tracker_fifo_ordering(
            block_ids in prop::collection::vec(0_u64..200, 1..=30),
        ) {
            let mut tracker = DirtyTracker::default();
            for &id in &block_ids {
                tracker.mark_dirty(
                    BlockNumber(id), 4096, TxnId(0), None, DirtyState::InFlight,
                );
            }
            // Re-derive insertion order: last occurrence of each unique ID
            // (re-marking moves to end).
            let mut last_seen_order = Vec::new();
            let mut seen_rev = HashSet::new();
            for &id in block_ids.iter().rev() {
                if seen_rev.insert(id) {
                    last_seen_order.push(id);
                }
            }
            last_seen_order.reverse();
            let oldest_first = tracker.dirty_blocks_oldest_first();
            let oldest_ids: Vec<u64> = oldest_first.iter().map(|b| b.0).collect();
            prop_assert_eq!(oldest_ids, last_seen_order);
        }

        /// DirtyTracker: double-mark replaces old entry, count stays same.
        #[test]
        fn proptest_dirty_tracker_double_mark_replaces(
            block_id in 0_u64..100,
            bytes1 in 1_usize..=8192,
            bytes2 in 1_usize..=8192,
        ) {
            let mut tracker = DirtyTracker::default();
            tracker.mark_dirty(
                BlockNumber(block_id), bytes1, TxnId(0), None, DirtyState::InFlight,
            );
            prop_assert_eq!(tracker.dirty_count(), 1);
            prop_assert_eq!(tracker.dirty_bytes(), bytes1);

            tracker.mark_dirty(
                BlockNumber(block_id), bytes2, TxnId(1), None, DirtyState::Committed,
            );
            prop_assert_eq!(tracker.dirty_count(), 1);
            prop_assert_eq!(tracker.dirty_bytes(), bytes2);
        }

        /// MemoryPressure::target_capacity always in [1, max_capacity].
        #[test]
        fn proptest_memory_pressure_target_in_range(
            max_capacity in 1_usize..=10000,
            pressure_idx in 0_u8..=4,
        ) {
            let pressure = match pressure_idx {
                0 => MemoryPressure::None,
                1 => MemoryPressure::Low,
                2 => MemoryPressure::Medium,
                3 => MemoryPressure::High,
                _ => MemoryPressure::Critical,
            };
            let target = pressure.target_capacity(max_capacity);
            prop_assert!(target >= 1, "target {} < 1", target);
            prop_assert!(
                target <= max_capacity,
                "target {} > max {}", target, max_capacity,
            );
        }

        /// CacheMetrics hit_ratio is always in [0.0, 1.0].
        #[test]
        fn proptest_cache_metrics_hit_ratio_bounded(
            hits in 0_u64..=1_000_000,
            misses in 0_u64..=1_000_000,
        ) {
            let metrics = CacheMetrics {
                hits, misses,
                evictions: 0, dirty_flushes: 0,
                t1_len: 0, t2_len: 0, b1_len: 0, b2_len: 0,
                resident: 0, dirty_blocks: 0, dirty_bytes: 0, writeback_queue_depth: 0,
                oldest_dirty_age_ticks: None, capacity: 100, p: 0,
                b1_ghost_hits: 0, b2_ghost_hits: 0,
            };
            let ratio = metrics.hit_ratio();
            prop_assert!((0.0..=1.0).contains(&ratio), "ratio {}", ratio);
        }

        /// CacheMetrics dirty_ratio in [0.0, 1.0] when dirty_blocks <= capacity.
        #[test]
        fn proptest_cache_metrics_dirty_ratio_bounded(
            dirty_blocks in 0_usize..=100,
            capacity in 1_usize..=100,
        ) {
            prop_assume!(dirty_blocks <= capacity);
            let metrics = CacheMetrics {
                hits: 0, misses: 0, evictions: 0, dirty_flushes: 0,
                t1_len: 0, t2_len: 0, b1_len: 0, b2_len: 0,
                resident: 0, dirty_blocks, dirty_bytes: 0, writeback_queue_depth: 0,
                oldest_dirty_age_ticks: None, capacity, p: 0,
                b1_ghost_hits: 0, b2_ghost_hits: 0,
            };
            let ratio = metrics.dirty_ratio();
            prop_assert!((0.0..=1.0).contains(&ratio), "ratio {}", ratio);
        }

        /// normalized_alignment always returns 1 or a power of 2.
        #[test]
        fn proptest_normalized_alignment_power_of_two(
            requested in 0_usize..=65536,
        ) {
            let result = normalized_alignment(requested);
            prop_assert!(
                result == 1 || result.is_power_of_two(),
                "normalized_alignment({}) = {} is not 1 or power of 2",
                requested, result,
            );
            prop_assert!(
                result >= requested || requested <= 1,
                "normalized_alignment({}) = {} is less than requested",
                requested, result,
            );
        }

        /// ARC evictions monotonically increase with access count.
        #[test]
        fn proptest_arc_evictions_monotonic(
            capacity in 1_usize..8,
            accesses in prop::collection::vec(0_u64..64, 1..100),
        ) {
            let mut state = ArcState::new(capacity);
            let mut prev_evictions = 0_u64;
            for &key in &accesses {
                arc_access(&mut state, BlockNumber(key));
                prop_assert!(
                    state.evictions >= prev_evictions,
                    "evictions decreased from {} to {}",
                    prev_evictions, state.evictions,
                );
                prev_evictions = state.evictions;
            }
        }

        /// DirtyTracker state_counts partitions into in_flight + committed == dirty_count.
        #[test]
        fn proptest_dirty_tracker_state_counts_partition(
            ops in proptest::collection::vec(
                (0_u64..32, any::<bool>()),
                1..32,
            ),
        ) {
            let mut tracker = DirtyTracker::default();
            for (i, &(block, committed)) in ops.iter().enumerate() {
                let state = if committed {
                    DirtyState::Committed
                } else {
                    DirtyState::InFlight
                };
                tracker.mark_dirty(
                    BlockNumber(block),
                    8,
                    TxnId(0),
                    if committed { Some(CommitSeq(i as u64)) } else { None },
                    state,
                );
            }
            let (in_flight, committed) = tracker.state_counts();
            prop_assert_eq!(
                in_flight + committed,
                tracker.dirty_count(),
                "state_counts sum ({} + {}) != dirty_count ({})",
                in_flight, committed, tracker.dirty_count(),
            );
        }

        /// DirtyTracker dirty_bytes matches the sum of bytes of all tracked blocks.
        #[test]
        fn proptest_dirty_tracker_bytes_accounting(
            ops in proptest::collection::vec(
                (0_u64..16, 1_usize..256),
                1..32,
            ),
        ) {
            let mut tracker = DirtyTracker::default();
            let mut expected_blocks = HashMap::<u64, usize>::new();
            for &(block, bytes) in &ops {
                tracker.mark_dirty(
                    BlockNumber(block),
                    bytes,
                    TxnId(0),
                    None,
                    DirtyState::Committed,
                );
                expected_blocks.insert(block, bytes);
            }
            let expected_bytes: usize = expected_blocks.values().sum();
            prop_assert_eq!(
                tracker.dirty_bytes(),
                expected_bytes,
                "dirty_bytes mismatch",
            );
        }

        /// DirtyTracker oldest age matches a simple sequence-number model.
        ///
        /// Re-marking the current oldest block can legitimately decrease age
        /// because that block is moved to the newest position.
        #[test]
        fn proptest_dirty_tracker_oldest_age_matches_sequence_model(
            blocks in proptest::collection::vec(0_u64..64, 1..32),
        ) {
            let mut tracker = DirtyTracker::default();
            let mut model_next_seq = 0_u64;
            let mut model_by_block: HashMap<u64, u64> = HashMap::new();

            for &block in &blocks {
                tracker.mark_dirty(
                    BlockNumber(block),
                    8,
                    TxnId(0),
                    None,
                    DirtyState::Committed,
                );

                model_by_block.insert(block, model_next_seq);
                model_next_seq = model_next_seq.saturating_add(1);

                let expected = model_by_block
                    .values()
                    .min()
                    .map(|oldest_seq| model_next_seq.saturating_sub(*oldest_seq));
                prop_assert_eq!(
                    tracker.oldest_dirty_age_ticks(),
                    expected,
                    "oldest age mismatch after marking block {}",
                    block,
                );
            }
        }

        /// FlushDaemonConfig::validate accepts valid configs.
        #[test]
        fn proptest_flush_daemon_config_valid_accepted(
            interval_ms in 1_u64..10_000,
            batch_size in 1_usize..1024,
            reduced_batch_size in 1_usize..256,
            high_wm in 0.01_f64..0.5,
            critical_delta in 0.01_f64..0.5,
        ) {
            let critical_wm = (high_wm + critical_delta).min(1.0);
            // Only test when the constraint actually holds
            prop_assume!(high_wm < critical_wm && critical_wm <= 1.0);
            let config = FlushDaemonConfig {
                interval: Duration::from_millis(interval_ms),
                batch_size,
                budget_poll_quota_threshold: 256,
                reduced_batch_size,
                budget_yield_sleep: Duration::from_millis(10),
                high_watermark: high_wm,
                critical_watermark: critical_wm,
            };
            prop_assert!(config.validate().is_ok(), "valid config rejected");
        }

        /// FlushDaemonConfig::validate rejects zero interval.
        #[test]
        fn proptest_flush_daemon_config_rejects_zero_interval(
            batch_size in 1_usize..256,
        ) {
            let config = FlushDaemonConfig {
                interval: Duration::ZERO,
                batch_size,
                ..FlushDaemonConfig::default()
            };
            prop_assert!(config.validate().is_err());
        }

        /// FlushDaemonConfig::validate rejects invalid watermarks.
        #[test]
        fn proptest_flush_daemon_config_rejects_inverted_watermarks(
            high in 0.5_f64..1.0,
            critical in 0.0_f64..0.5,
        ) {
            // high >= critical should always fail
            prop_assume!(high >= critical);
            let config = FlushDaemonConfig {
                high_watermark: high,
                critical_watermark: critical,
                ..FlushDaemonConfig::default()
            };
            prop_assert!(config.validate().is_err());
        }

        /// MemoryPressure target_capacity ordering:
        /// Critical <= High <= Medium <= Low <= None == max_capacity.
        #[test]
        fn proptest_memory_pressure_ordering(
            max_capacity in 2_usize..1024,
        ) {
            let none = MemoryPressure::None.target_capacity(max_capacity);
            let low = MemoryPressure::Low.target_capacity(max_capacity);
            let med = MemoryPressure::Medium.target_capacity(max_capacity);
            let high = MemoryPressure::High.target_capacity(max_capacity);
            let crit = MemoryPressure::Critical.target_capacity(max_capacity);
            prop_assert!(crit <= high, "Critical {} > High {}", crit, high);
            prop_assert!(high <= med, "High {} > Medium {}", high, med);
            prop_assert!(med <= low, "Medium {} > Low {}", med, low);
            prop_assert!(low <= none, "Low {} > None {}", low, none);
            prop_assert_eq!(none, max_capacity);
        }

        /// ArcCache stage/commit/abort via ArcState internal API:
        /// staged writes are accessible after staging, and abort clears them.
        #[test]
        fn proptest_arc_state_stage_commit_abort(
            blocks in proptest::collection::vec(0_u64..32, 1..8),
            abort in any::<bool>(),
        ) {
            let mut state = ArcState::new(64);
            let txn_id = TxnId(1);
            for &block in &blocks {
                state.stage_txn_write(txn_id, BlockNumber(block), &[0xAA; 8])
                    .expect("stage");
            }

            let taken = state.take_staged_txn(txn_id);
            if abort {
                // Taken set should contain all unique blocks staged
                let unique_blocks: std::collections::BTreeSet<_> = blocks.iter().copied().collect();
                prop_assert_eq!(taken.len(), unique_blocks.len());
                // After take, staging again for same txn should work
                let taken2 = state.take_staged_txn(txn_id);
                prop_assert!(taken2.is_empty());
            } else {
                // Commit path: insert into resident + mark dirty
                for (block, data) in &taken {
                    state.on_miss_or_ghost_hit(*block);
                    state.resident.insert(*block, BlockBuf::new(data.clone()));
                    state.mark_dirty(
                        *block,
                        data.len(),
                        txn_id,
                        Some(CommitSeq(1)),
                        DirtyState::Committed,
                    );
                }
                let unique_blocks: std::collections::BTreeSet<_> = blocks.iter().copied().collect();
                prop_assert_eq!(state.dirty.dirty_count(), unique_blocks.len());
                // All committed blocks should be resident
                for &block in &unique_blocks {
                    prop_assert!(state.resident.contains_key(&BlockNumber(block)));
                }
            }
        }

        /// ArcCache: staged block ownership prevents cross-txn staging.
        #[test]
        fn proptest_arc_state_staged_block_ownership(
            block in 0_u64..64,
        ) {
            let mut state = ArcState::new(64);
            let txn_a = TxnId(1);
            let txn_b = TxnId(2);
            state.stage_txn_write(txn_a, BlockNumber(block), &[0xAA; 8])
                .expect("stage by txn_a");
            // Staging same block by different txn should fail
            let result = state.stage_txn_write(txn_b, BlockNumber(block), &[0xBB; 8]);
            prop_assert!(result.is_err(), "cross-txn staging should fail");
            // Same txn can re-stage (overwrite)
            state.stage_txn_write(txn_a, BlockNumber(block), &[0xCC; 8])
                .expect("re-stage by same txn");
        }
    }

    // ── DirtyTracker unit tests ─────────────────────────────────────────

    #[test]
    fn dirty_tracker_empty_has_no_entries() {
        let tracker = DirtyTracker::default();
        assert_eq!(tracker.dirty_count(), 0);
        assert_eq!(tracker.dirty_bytes(), 0);
        assert!(tracker.oldest_dirty_age_ticks().is_none());
        assert_eq!(tracker.dirty_blocks_oldest_first(), [] as [BlockNumber; 0]);
        assert!(!tracker.is_dirty(BlockNumber(0)));
        assert!(tracker.entry(BlockNumber(0)).is_none());
        assert_eq!(tracker.state_counts(), (0, 0));
    }

    #[test]
    fn dirty_tracker_mark_and_clear() {
        let mut tracker = DirtyTracker::default();
        tracker.mark_dirty(BlockNumber(5), 4096, TxnId(1), None, DirtyState::InFlight);
        assert!(tracker.is_dirty(BlockNumber(5)));
        assert_eq!(tracker.dirty_count(), 1);
        assert_eq!(tracker.dirty_bytes(), 4096);
        assert_eq!(tracker.state_counts(), (1, 0));

        tracker.clear_dirty_unconditional(BlockNumber(5));
        assert!(!tracker.is_dirty(BlockNumber(5)));
        assert_eq!(tracker.dirty_count(), 0);
        assert_eq!(tracker.dirty_bytes(), 0);
    }

    #[test]
    fn dirty_tracker_clear_absent_block_is_noop() {
        let mut tracker = DirtyTracker::default();
        tracker.clear_dirty_unconditional(BlockNumber(99));
        assert_eq!(tracker.dirty_count(), 0);
    }

    #[test]
    fn dirty_tracker_remark_updates_age_and_bytes() {
        let mut tracker = DirtyTracker::default();
        tracker.mark_dirty(BlockNumber(1), 1024, TxnId(1), None, DirtyState::InFlight);
        tracker.mark_dirty(BlockNumber(2), 2048, TxnId(1), None, DirtyState::InFlight);
        assert_eq!(
            tracker.dirty_blocks_oldest_first(),
            vec![BlockNumber(1), BlockNumber(2)]
        );
        assert_eq!(tracker.dirty_bytes(), 1024 + 2048);

        // Re-mark block 1 with a larger size — moves to newest, updates bytes.
        tracker.mark_dirty(BlockNumber(1), 4096, TxnId(2), None, DirtyState::Committed);
        assert_eq!(
            tracker.dirty_blocks_oldest_first(),
            vec![BlockNumber(2), BlockNumber(1)]
        );
        assert_eq!(tracker.dirty_bytes(), 2048 + 4096);
        assert_eq!(tracker.state_counts(), (1, 1));
    }

    #[test]
    fn dirty_tracker_oldest_age_ticks_reflects_sequence_gap() {
        let mut tracker = DirtyTracker::default();
        tracker.mark_dirty(BlockNumber(0), 512, TxnId(1), None, DirtyState::Committed);
        assert_eq!(tracker.oldest_dirty_age_ticks(), Some(1));

        tracker.mark_dirty(BlockNumber(1), 512, TxnId(1), None, DirtyState::Committed);
        assert_eq!(tracker.oldest_dirty_age_ticks(), Some(2));

        // Clear oldest — age gap shrinks.
        tracker.clear_dirty_unconditional(BlockNumber(0));
        assert_eq!(tracker.oldest_dirty_age_ticks(), Some(1));
    }

    #[test]
    fn dirty_tracker_flushable_entry() {
        let mut tracker = DirtyTracker::default();
        tracker.mark_dirty(
            BlockNumber(7),
            4096,
            TxnId(3),
            Some(CommitSeq(42)),
            DirtyState::Committed,
        );
        let entry = tracker.entry(BlockNumber(7)).expect("entry exists");
        assert!(entry.is_flushable());
        assert_eq!(entry.txn_id, TxnId(3));
        assert_eq!(entry.commit_seq, Some(CommitSeq(42)));

        tracker.mark_dirty(BlockNumber(8), 4096, TxnId(4), None, DirtyState::InFlight);
        let entry = tracker.entry(BlockNumber(8)).expect("entry exists");
        assert!(!entry.is_flushable());
    }

    // ── ARC pressure and capacity trim tests ─────────────────────────────

    #[test]
    fn memory_pressure_critical_reduces_capacity_to_20_percent() {
        assert_eq!(MemoryPressure::Critical.target_capacity(100), 20);
        assert_eq!(MemoryPressure::Critical.target_capacity(10), 2);
        // Clamp to minimum of 1
        assert_eq!(MemoryPressure::Critical.target_capacity(1), 1);
    }

    #[test]
    fn memory_pressure_none_returns_full_capacity() {
        assert_eq!(MemoryPressure::None.target_capacity(100), 100);
        assert_eq!(MemoryPressure::None.target_capacity(1), 1);
    }

    #[cfg(not(feature = "s3fifo"))]
    #[test]
    fn arc_state_pressure_level_shrinks_and_restores() {
        let mut state = ArcState::new(10);
        // Fill cache.
        for i in 0..10_u64 {
            arc_access(&mut state, BlockNumber(i));
        }
        assert_eq!(state.resident_len(), 10);

        // Apply high pressure — target becomes 5.
        state.set_pressure_level(MemoryPressure::High);
        assert_eq!(state.capacity, 5);
        let batch = state.trim_to_capacity();
        assert_eq!(state.resident_len(), 5);
        assert!(batch.evicted_blocks >= 5);

        // Restore — target goes back to 10.
        state.restore_target_capacity();
        assert_eq!(state.capacity, 10);
    }

    #[cfg(not(feature = "s3fifo"))]
    #[test]
    fn arc_state_trim_skips_dirty_blocks() {
        let mut state = ArcState::new(3);
        arc_access(&mut state, BlockNumber(1));
        arc_access(&mut state, BlockNumber(2));
        arc_access(&mut state, BlockNumber(3));
        assert_eq!(state.resident_len(), 3);

        // Mark all blocks dirty — trim cannot evict any.
        for block in [BlockNumber(1), BlockNumber(2), BlockNumber(3)] {
            state
                .dirty
                .mark_dirty(block, 4096, TxnId(1), None, DirtyState::InFlight);
        }
        state.set_target_capacity(1);
        let batch = state.trim_to_capacity();
        assert_eq!(batch.evicted_blocks, 0);
        assert_eq!(state.resident_len(), 3); // All preserved due to dirty.
    }

    #[cfg(not(feature = "s3fifo"))]
    #[test]
    fn arc_state_clean_index_tracks_dirty_front_across_trim() {
        let mut state = ArcState::new(8);
        for block in 0..8_u64 {
            arc_access(&mut state, BlockNumber(block));
        }

        for block in 0..6_u64 {
            state.mark_dirty(
                BlockNumber(block),
                4096,
                TxnId(block + 1),
                None,
                DirtyState::InFlight,
            );
        }

        assert_eq!(
            state.oldest_clean_resident(ArcList::T1),
            Some(BlockNumber(6))
        );
        assert_eq!(state.oldest_clean_resident(ArcList::T2), None);

        state.set_target_capacity(2);
        let batch = state.trim_to_capacity();
        assert_eq!(batch.evicted_blocks, 2);
        assert_eq!(state.resident_len(), 6);
        assert_eq!(state.oldest_clean_resident(ArcList::T1), None);
        assert_eq!(state.oldest_clean_resident(ArcList::T2), None);

        state.clear_dirty_unconditional(BlockNumber(0));
        assert_eq!(
            state.oldest_clean_resident(ArcList::T1),
            Some(BlockNumber(0))
        );
        assert_eq!(state.oldest_clean_resident(ArcList::T2), None);
    }

    // ── Capacity-1 boundary tests ───────────────────────────────────────

    #[cfg(not(feature = "s3fifo"))]
    #[test]
    fn arc_state_capacity_one_evicts_on_new_access() {
        let mut state = ArcState::new(1);
        arc_access(&mut state, BlockNumber(10));
        assert_eq!(state.resident_len(), 1);
        assert!(state.resident.contains_key(&BlockNumber(10)));

        arc_access(&mut state, BlockNumber(20));
        assert_eq!(state.resident_len(), 1);
        assert!(state.resident.contains_key(&BlockNumber(20)));
        assert!(!state.resident.contains_key(&BlockNumber(10)));
    }

    #[cfg(not(feature = "s3fifo"))]
    #[test]
    fn arc_state_capacity_one_hit_promotes_to_t2() {
        let mut state = ArcState::new(1);
        arc_access(&mut state, BlockNumber(42));
        assert_eq!(state.t1.len(), 1);
        assert!(state.t2.is_empty());

        // Second access promotes T1 -> T2.
        arc_access(&mut state, BlockNumber(42));
        assert!(state.t1.is_empty());
        assert_eq!(state.t2.len(), 1);
    }

    // ── AlignedVec edge cases ───────────────────────────────────────────

    #[test]
    fn aligned_vec_zero_len_produces_empty_slice() {
        let v = AlignedVec::new(0, 4096);
        assert_eq!(v.len(), 0);
        assert!(v.is_empty());
        assert_eq!(v.as_slice(), [] as [u8; 0]);
    }

    #[test]
    fn aligned_vec_non_power_of_two_rounds_up() {
        let v = AlignedVec::new(100, 3);
        assert_eq!(v.alignment(), 4); // 3 rounds up to 4
        assert_eq!(v.len(), 100);
        assert_eq!((v.as_slice().as_ptr() as usize) % 4, 0);
    }

    #[test]
    fn aligned_vec_from_vec_preserves_data() {
        let data = vec![1_u8, 2, 3, 4, 5];
        let aligned = AlignedVec::from_vec(data, 16);
        assert_eq!(aligned.as_slice(), &[1, 2, 3, 4, 5]);
        assert_eq!((aligned.as_slice().as_ptr() as usize) % 16, 0);
    }

    #[test]
    fn aligned_vec_from_empty_vec() {
        let aligned = AlignedVec::from_vec(Vec::new(), 4096);
        assert!(aligned.is_empty());
        assert_eq!(aligned.len(), 0);
    }

    #[test]
    fn aligned_vec_alignment_one_has_no_padding() {
        let v = AlignedVec::new(10, 1);
        assert_eq!(v.alignment(), 1);
        assert_eq!(v.len(), 10);
    }

    // ── Normalized alignment tests ──────────────────────────────────────

    #[test]
    fn normalized_alignment_zero_returns_one() {
        assert_eq!(normalized_alignment(0), 1);
    }

    #[test]
    fn normalized_alignment_one_returns_one() {
        assert_eq!(normalized_alignment(1), 1);
    }

    #[test]
    fn normalized_alignment_power_of_two_unchanged() {
        assert_eq!(normalized_alignment(2), 2);
        assert_eq!(normalized_alignment(4), 4);
        assert_eq!(normalized_alignment(4096), 4096);
    }

    #[test]
    fn normalized_alignment_non_power_rounds_up() {
        assert_eq!(normalized_alignment(3), 4);
        assert_eq!(normalized_alignment(5), 8);
        assert_eq!(normalized_alignment(1000), 1024);
    }

    // ── BlockBuf edge cases ─────────────────────────────────────────────

    #[test]
    fn block_buf_empty() {
        let buf = BlockBuf::new(Vec::new());
        assert_eq!(buf.len(), 0);
        assert_eq!(buf.as_slice(), [] as [u8; 0]);
    }

    #[test]
    fn block_buf_make_mut_cow_semantics() {
        let mut buf = BlockBuf::new(vec![10, 20, 30]);
        let clone1 = buf.clone_ref();
        let clone2 = buf.clone_ref();

        // Mutate via make_mut (triggers COW).
        buf.make_mut()[1] = 99;
        assert_eq!(buf.as_slice(), &[10, 99, 30]);
        assert_eq!(clone1.as_slice(), &[10, 20, 30]); // Unmodified.
        assert_eq!(clone2.as_slice(), &[10, 20, 30]); // Unmodified.
    }

    // ── CacheMetrics computation tests ──────────────────────────────────

    #[test]
    fn cache_metrics_hit_rate_zero_accesses() {
        let metrics = CacheMetrics {
            hits: 0,
            misses: 0,
            evictions: 0,
            dirty_flushes: 0,
            t1_len: 0,
            t2_len: 0,
            b1_len: 0,
            b2_len: 0,
            resident: 0,
            dirty_blocks: 0,
            dirty_bytes: 0,
            writeback_queue_depth: 0,
            oldest_dirty_age_ticks: None,
            capacity: 10,
            p: 0,
            b1_ghost_hits: 0,
            b2_ghost_hits: 0,
        };
        assert!(metrics.hit_ratio().abs() < f64::EPSILON);
        assert!(metrics.dirty_ratio().abs() < f64::EPSILON);
    }

    #[test]
    fn cache_metrics_hit_rate_all_hits() {
        let metrics = CacheMetrics {
            hits: 100,
            misses: 0,
            evictions: 0,
            dirty_flushes: 0,
            t1_len: 5,
            t2_len: 5,
            b1_len: 0,
            b2_len: 0,
            resident: 10,
            dirty_blocks: 0,
            dirty_bytes: 0,
            writeback_queue_depth: 0,
            oldest_dirty_age_ticks: None,
            capacity: 10,
            p: 0,
            b1_ghost_hits: 0,
            b2_ghost_hits: 0,
        };
        assert!((metrics.hit_ratio() - 1.0).abs() < 1e-12);
    }

    #[test]
    fn cache_metrics_dirty_ratio_full_dirty() {
        let metrics = CacheMetrics {
            hits: 10,
            misses: 0,
            evictions: 0,
            dirty_flushes: 0,
            t1_len: 5,
            t2_len: 5,
            b1_len: 0,
            b2_len: 0,
            resident: 10,
            dirty_blocks: 10,
            dirty_bytes: 40960,
            writeback_queue_depth: 0,
            oldest_dirty_age_ticks: Some(5),
            capacity: 10,
            p: 0,
            b1_ghost_hits: 0,
            b2_ghost_hits: 0,
        };
        assert!((metrics.dirty_ratio() - 1.0).abs() < 1e-12);
    }

    // ── ARC state invariant stress test ────────────────────────────────

    #[cfg(not(feature = "s3fifo"))]
    #[test]
    fn arc_state_scan_then_frequency_pattern_maintains_invariants() {
        let mut state = ArcState::new(8);

        // Sequential scan: access blocks 0..20 once each.
        for i in 0..20_u64 {
            arc_access(&mut state, BlockNumber(i));
        }

        // Now repeatedly access a small hot set.
        for _ in 0..50 {
            for i in 0..4_u64 {
                arc_access(&mut state, BlockNumber(i));
            }
        }

        // Hot blocks should be in T2 (frequency list).
        for i in 0..4_u64 {
            assert!(
                state.t2.contains(&BlockNumber(i)),
                "hot block {i} should be in T2"
            );
        }
        assert!(state.resident_len() <= state.capacity);
    }

    #[cfg(not(feature = "s3fifo"))]
    #[test]
    fn arc_state_ghost_list_bounded_at_capacity() {
        let mut state = ArcState::new(4);
        // Access 20 unique blocks to generate many ghost entries.
        for i in 0..20_u64 {
            arc_access(&mut state, BlockNumber(i));
        }
        // Ghost lists should never exceed capacity.
        assert!(state.b1.len() <= state.capacity);
        assert!(state.b2.len() <= state.capacity);
    }

    // ── CachePressureReport tests ───────────────────────────────────────

    #[test]
    fn cache_pressure_report_zero_state() {
        let state = ArcState::new(10);
        let report = state.pressure_report();
        assert_eq!(report.current_size, 0);
        assert_eq!(report.target_size, 10);
        assert_eq!(report.dirty_count, 0);
        assert!(report.eviction_rate.abs() < f64::EPSILON);
    }

    #[cfg(not(feature = "s3fifo"))]
    #[test]
    fn arc_state_p_target_stays_within_capacity() {
        let mut state = ArcState::new(4);
        // Drive p up by generating B1 ghost hits.
        for round in 0..5_u64 {
            for i in 0..8_u64 {
                arc_access(&mut state, BlockNumber(round * 100 + i));
            }
        }
        assert!(
            state.p <= state.capacity,
            "p={} > capacity={}",
            state.p,
            state.capacity
        );
    }

    /// bd-6owbg — regression guard for the never-hold-both
    /// lock-ordering invariant on `FaultInjector` (rules + log
    /// must NEVER be held simultaneously). Spawns 4 concurrent
    /// workers — fail_on_read registration, check_fault via
    /// read_block, fault_log read, and reset — guarded by a 15s
    /// watchdog that panics with a tagged message if any worker
    /// hangs. Any future regression that nested log.lock() under
    /// rules.lock() would deadlock against a concurrent fault_log
    /// caller and surface here.
    #[test]
    fn fault_injector_concurrent_inject_and_reset_no_hang() {
        use std::sync::Arc as StdArc;
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
        use std::thread;
        use std::time::{Duration, Instant};

        const INJECTOR_WATCHDOG_POLL_INTERVAL: Duration = Duration::from_millis(10);

        struct PassThrough;
        impl BlockDevice for PassThrough {
            fn read_block(&self, _cx: &Cx, _block: BlockNumber) -> Result<BlockBuf> {
                Ok(BlockBuf::new(vec![0_u8; 4096]))
            }
            fn write_block(&self, _cx: &Cx, _block: BlockNumber, _data: &[u8]) -> Result<()> {
                Ok(())
            }
            fn block_size(&self) -> u32 {
                4096
            }
            fn block_count(&self) -> u64 {
                1024
            }
            fn sync(&self, _cx: &Cx) -> Result<()> {
                Ok(())
            }
        }

        let injector = StdArc::new(FaultInjector::new(PassThrough, 0xCAFE_BABE));
        let cx = Cx::for_testing();
        let cx = StdArc::new(cx);

        let done = StdArc::new(AtomicBool::new(false));
        let deadline = Instant::now() + Duration::from_secs(15);
        let watchdog_done = StdArc::clone(&done);
        let watchdog = thread::spawn(move || {
            loop {
                if watchdog_done.load(AtomicOrdering::Acquire) {
                    return;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(INJECTOR_WATCHDOG_POLL_INTERVAL.min(remaining));
            }
            assert!(
                watchdog_done.load(AtomicOrdering::Acquire),
                "bd-6owbg: FaultInjector lock-ordering watchdog tripped - \
                 inject/reset/log workers did not finish within 15s",
            );
        });

        // Worker A: register faults (acquires rules alone).
        let inj_a = StdArc::clone(&injector);
        let worker_a = thread::spawn(move || {
            for i in 0..64_u64 {
                inj_a.fail_on_read(BlockNumber(i % 16), FaultMode::OneShot);
            }
        });

        // Worker B: trigger faults (acquires rules → drop → log).
        let inj_b = StdArc::clone(&injector);
        let cx_b = StdArc::clone(&cx);
        let worker_b = thread::spawn(move || {
            for i in 0..64_u64 {
                let _ = inj_b.read_block(&cx_b, BlockNumber(i % 16));
            }
        });

        // Worker C: read fault_log (acquires log alone).
        let inj_c = StdArc::clone(&injector);
        let worker_c = thread::spawn(move || {
            for _ in 0..64 {
                let _ = inj_c.fault_log();
            }
        });

        // Worker D: reset (acquires rules + log sequentially).
        let inj_d = StdArc::clone(&injector);
        let worker_d = thread::spawn(move || {
            for _ in 0..16 {
                inj_d.reset();
            }
        });

        worker_a.join().expect("worker A panicked");
        worker_b.join().expect("worker B panicked");
        worker_c.join().expect("worker C panicked");
        worker_d.join().expect("worker D panicked");
        let watchdog_join_started = Instant::now();
        done.store(true, AtomicOrdering::Release);
        watchdog.join().expect("watchdog panicked");
        assert!(
            watchdog_join_started.elapsed() <= INJECTOR_WATCHDOG_POLL_INTERVAL * 25,
            "watchdog should observe completion promptly after workers finish"
        );
    }

    /// bd-6owbg — regression guard for the never-hold-both
    /// lock-ordering invariant on `ThrottleInjector` (config + log
    /// must NEVER be held simultaneously). Same shape as the
    /// FaultInjector test above, with apply_delay (config-then-log)
    /// + update_config + throttle_log + reset workers.
    #[test]
    fn throttle_injector_concurrent_apply_and_reset_no_hang() {
        use std::sync::Arc as StdArc;
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
        use std::thread;
        use std::time::{Duration, Instant};

        const INJECTOR_WATCHDOG_POLL_INTERVAL: Duration = Duration::from_millis(10);

        struct PassThrough;
        impl BlockDevice for PassThrough {
            fn read_block(&self, _cx: &Cx, _block: BlockNumber) -> Result<BlockBuf> {
                Ok(BlockBuf::new(vec![0_u8; 4096]))
            }
            fn write_block(&self, _cx: &Cx, _block: BlockNumber, _data: &[u8]) -> Result<()> {
                Ok(())
            }
            fn block_size(&self) -> u32 {
                4096
            }
            fn block_count(&self) -> u64 {
                1024
            }
            fn sync(&self, _cx: &Cx) -> Result<()> {
                Ok(())
            }
        }

        // Zero-latency config so apply_delay doesn't actually sleep.
        let config = ThrottleConfig {
            read_latency: Duration::ZERO,
            write_latency: Duration::ZERO,
            bandwidth_bps: 0,
            stall_probability: 0.0,
            stall_duration: Duration::ZERO,
            respect_deadline: false,
        };
        let injector = StdArc::new(ThrottleInjector::new(PassThrough, config, 0xDEAD_BEEF));
        let cx = StdArc::new(Cx::for_testing());

        let done = StdArc::new(AtomicBool::new(false));
        let deadline = Instant::now() + Duration::from_secs(15);
        let watchdog_done = StdArc::clone(&done);
        let watchdog = thread::spawn(move || {
            loop {
                if watchdog_done.load(AtomicOrdering::Acquire) {
                    return;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(INJECTOR_WATCHDOG_POLL_INTERVAL.min(remaining));
            }
            assert!(
                watchdog_done.load(AtomicOrdering::Acquire),
                "bd-6owbg: ThrottleInjector lock-ordering watchdog tripped - \
                 apply/update/log/reset workers did not finish within 15s",
            );
        });

        // Worker A: apply_delay via read_block (config → drop → log).
        let inj_a = StdArc::clone(&injector);
        let cx_a = StdArc::clone(&cx);
        let worker_a = thread::spawn(move || {
            for i in 0..64_u64 {
                let _ = inj_a.read_block(&cx_a, BlockNumber(i));
            }
        });

        // Worker B: update_config (acquires config alone).
        let inj_b = StdArc::clone(&injector);
        let worker_b = thread::spawn(move || {
            for _ in 0..32 {
                inj_b.update_config(ThrottleConfig {
                    read_latency: Duration::ZERO,
                    write_latency: Duration::ZERO,
                    bandwidth_bps: 0,
                    stall_probability: 0.0,
                    stall_duration: Duration::ZERO,
                    respect_deadline: false,
                });
            }
        });

        // Worker C: throttle_log (acquires log alone).
        let inj_c = StdArc::clone(&injector);
        let worker_c = thread::spawn(move || {
            for _ in 0..64 {
                let _ = inj_c.throttle_log();
            }
        });

        // Worker D: reset (acquires log alone).
        let inj_d = StdArc::clone(&injector);
        let worker_d = thread::spawn(move || {
            for _ in 0..16 {
                inj_d.reset();
            }
        });

        worker_a.join().expect("worker A panicked");
        worker_b.join().expect("worker B panicked");
        worker_c.join().expect("worker C panicked");
        worker_d.join().expect("worker D panicked");
        let watchdog_join_started = Instant::now();
        done.store(true, AtomicOrdering::Release);
        watchdog.join().expect("watchdog panicked");
        assert!(
            watchdog_join_started.elapsed() <= INJECTOR_WATCHDOG_POLL_INTERVAL * 25,
            "watchdog should observe completion promptly after workers finish"
        );
    }

    #[derive(Debug, Clone)]
    struct InMemoryByteDevice {
        bytes: Arc<Mutex<Vec<u8>>>,
    }

    impl InMemoryByteDevice {
        fn new(initial: Vec<u8>) -> Self {
            Self {
                bytes: Arc::new(Mutex::new(initial)),
            }
        }

        fn snapshot(&self) -> Vec<u8> {
            self.bytes.lock().clone()
        }
    }

    impl ByteDevice for InMemoryByteDevice {
        fn len_bytes(&self) -> u64 {
            self.bytes.lock().len() as u64
        }

        fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
            cx_checkpoint(cx)?;
            let guard = self.bytes.lock();
            #[expect(clippy::cast_possible_truncation)]
            let start = offset.0 as usize;
            let end = start
                .checked_add(buf.len())
                .filter(|&end| end <= guard.len())
                .ok_or_else(|| FfsError::Format("in-memory read out of bounds".to_owned()))?;
            buf.copy_from_slice(&guard[start..end]);
            drop(guard);
            Ok(())
        }

        fn write_all_at(&self, cx: &Cx, offset: ByteOffset, buf: &[u8]) -> Result<()> {
            cx_checkpoint(cx)?;
            let mut guard = self.bytes.lock();
            #[expect(clippy::cast_possible_truncation)]
            let start = offset.0 as usize;
            let end = start
                .checked_add(buf.len())
                .filter(|&end| end <= guard.len())
                .ok_or_else(|| FfsError::Format("in-memory write out of bounds".to_owned()))?;
            guard[start..end].copy_from_slice(buf);
            drop(guard);
            Ok(())
        }

        fn sync(&self, cx: &Cx) -> Result<()> {
            cx_checkpoint(cx)
        }
    }

    #[test]
    fn volume_device_concurrent_subsector_rmw_and_sentinel_bounds_bd_i0gk5() {
        let cx = Cx::for_testing();
        let mut raw = vec![0xAA_u8; 4096];
        raw.extend(std::iter::repeat_n(0x00_u8, 8192));
        raw.extend(std::iter::repeat_n(0xBB_u8, 4096));
        let backing = InMemoryByteDevice::new(raw);

        let vol = VolumeDevice::new(backing.clone(), 4096, 8192, 512, 512)
            .expect("valid volume bounds and sector sizes");
        assert_eq!(vol.len_bytes(), 8192);
        assert_eq!(vol.base(), 4096);
        assert_eq!(vol.logical_sector_size(), 512);
        assert_eq!(vol.physical_sector_size(), 512);

        // Out-of-bounds reads and writes at the volume end must fail before
        // touching the trailing 0xBB sentinel partition.
        let mut scratch = [0_u8; 16];
        assert!(
            vol.read_exact_at(&cx, ByteOffset(8192 - 8), &mut scratch)
                .is_err()
        );
        assert!(
            vol.write_all_at(&cx, ByteOffset(8192 - 8), &[0xFF; 16])
                .is_err()
        );

        // 16 concurrent threads writing 256 disjoint 2-byte FAT16 entries inside
        // sector 0 of the volume: every 2-byte entry must survive without RMW races.
        let mut handles = Vec::new();
        for tid in 0..16_u16 {
            let vol_clone = vol.clone();
            handles.push(thread::spawn(move || {
                let worker_cx = Cx::for_testing();
                for slot in 0..16_u16 {
                    let entry_index = tid * 16 + slot;
                    let byte_off = u64::from(entry_index) * 2;
                    let value = (entry_index + 1).to_le_bytes();
                    vol_clone
                        .write_all_at(&worker_cx, ByteOffset(byte_off), &value)
                        .expect("sub-sector RMW write must succeed");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("worker panicked");
        }
        assert_eq!(vol.rmw_operations(), 256);
        assert_eq!(vol.passthrough_writes(), 0);

        let mut sector0 = [0_u8; 512];
        vol.read_exact_at(&cx, ByteOffset(0), &mut sector0)
            .expect("read sector 0");
        for entry_index in 0..256_u16 {
            let off = (entry_index as usize) * 2;
            let actual = u16::from_le_bytes([sector0[off], sector0[off + 1]]);
            assert_eq!(
                actual,
                entry_index + 1,
                "lost RMW update at slot {entry_index}"
            );
        }

        // Sector-aligned write uses the zero-copy passthrough path.
        let aligned_payload = [0x5A_u8; 512];
        vol.write_all_at(&cx, ByteOffset(512), &aligned_payload)
            .expect("aligned write must succeed");
        assert_eq!(vol.passthrough_writes(), 1);

        // Read-only volume rejects writes with FfsError::ReadOnly.
        let ro_vol = VolumeDevice::new_read_only(backing.clone(), 4096, 8192, 512, 512)
            .expect("read-only volume");
        assert!(matches!(
            ro_vol.write_all_at(&cx, ByteOffset(0), &[1, 2]),
            Err(FfsError::ReadOnly)
        ));

        // Adjacent sentinels before 4096 and after 12288 must be 100% untouched.
        let snap = backing.snapshot();
        assert!(snap[..4096].iter().all(|&b| b == 0xAA));
        assert!(snap[12288..].iter().all(|&b| b == 0xBB));
    }

    #[test]
    fn sector_fault_device_crash_torn_write_and_bit_rot_bd_i0gk5() {
        let cx = Cx::for_testing();
        let backing = InMemoryByteDevice::new(vec![0_u8; 4096]);
        let fault_dev = SectorFaultDevice::new(backing, 512).expect("fault device");

        // Write sector 0 and sync -> durable.
        fault_dev
            .write_all_at(&cx, ByteOffset(0), &[0x11_u8; 512])
            .expect("write sector 0");
        assert_eq!(fault_dev.unflushed_sector_count(), 1);
        fault_dev.sync(&cx).expect("sync sector 0");
        assert_eq!(fault_dev.unflushed_sector_count(), 0);

        // Write sector 1 without sync, then crash -> sector 1 reverts to 0, sector 0 stays 0x11.
        fault_dev
            .write_all_at(&cx, ByteOffset(512), &[0x22_u8; 512])
            .expect("write sector 1");
        let mut read_before_crash = [0_u8; 512];
        fault_dev
            .read_exact_at(&cx, ByteOffset(512), &mut read_before_crash)
            .expect("volatile read before crash");
        assert_eq!(read_before_crash, [0x22_u8; 512]);
        assert_eq!(fault_dev.crash(), 1);

        let mut read_after_crash = [0_u8; 512];
        fault_dev
            .read_exact_at(&cx, ByteOffset(512), &mut read_after_crash)
            .expect("read sector 1 after crash");
        assert_eq!(read_after_crash, [0_u8; 512]);
        fault_dev
            .read_exact_at(&cx, ByteOffset(0), &mut read_after_crash)
            .expect("read sector 0 after crash");
        assert_eq!(read_after_crash, [0x11_u8; 512]);

        // Torn write across sectors 2..4 keeping only 1 sector.
        fault_dev.add_rule(SectorFaultRule {
            op: SectorFaultOp::Write,
            sector_range: Some((2, 4)),
            trigger_on_match: Some(0),
            action: SectorFaultAction::TornWrite { keep_sectors: 1 },
        });
        assert!(
            fault_dev
                .write_all_at(&cx, ByteOffset(1024), &[0x33_u8; 1024])
                .is_err()
        );
        fault_dev.sync(&cx).expect("sync torn sector 2");
        let mut sec2 = [0_u8; 512];
        let mut sec3 = [0_u8; 512];
        fault_dev
            .read_exact_at(&cx, ByteOffset(1024), &mut sec2)
            .expect("read sector 2");
        fault_dev
            .read_exact_at(&cx, ByteOffset(1536), &mut sec3)
            .expect("read sector 3");
        assert_eq!(sec2, [0x33_u8; 512]);
        assert_eq!(sec3, [0_u8; 512]);

        // Persistent bit-rot injection.
        fault_dev.inject_bit_rot(ByteOffset(0), 0xFF);
        fault_dev
            .read_exact_at(&cx, ByteOffset(0), &mut sec2)
            .expect("read with bitrot");
        assert_eq!(sec2[0], 0x11 ^ 0xFF);
        assert_eq!(sec2[1], 0x11);
    }

    #[test]
    fn owned_child_region_survives_over_1000_open_close_cycles_on_one_runtime() {
        let runtime = asupersync::runtime::RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .blocking_threads(0, 4)
            .build()
            .expect("build runtime");
        let root_cx = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        for idx in 0..1_100 {
            let region = OwnedChildRegion::open_sync(&root_cx)
                .unwrap_or_else(|err| panic!("cycle {idx}: open_sync failed: {err}"));
            region.close_sync();
        }
    }

    #[test]
    fn sleep_with_cx_wakes_on_idle_runtime_wall_clock_and_cancellation() {
        let runtime = asupersync::runtime::RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .blocking_threads(0, 4)
            .build()
            .expect("build runtime");
        // Give scheduler worker threads time to enter indefinite idle park.
        std::thread::sleep(std::time::Duration::from_millis(20));

        let timer_cx = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        let started = std::time::Instant::now();
        sleep_with_cx(&timer_cx, std::time::Duration::from_millis(35));
        let elapsed = started.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(30)
                && elapsed < std::time::Duration::from_secs(2),
            "sleep_with_cx on idle runtime must expire on wall clock without hanging: {elapsed:?}"
        );

        let cancel_cx = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        let cancel_trigger = cancel_cx.clone();
        let started_cancel = std::time::Instant::now();
        std::thread::scope(|scope| {
            let sleeper = scope.spawn(|| {
                sleep_with_cx(&cancel_cx, std::time::Duration::from_secs(60));
            });
            std::thread::sleep(std::time::Duration::from_millis(20));
            cancel_trigger.cancel_with(
                asupersync::types::CancelKind::User,
                Some("wake sleeper immediately"),
            );
            sleeper.join().expect("join sleeper");
        });
        assert!(
            started_cancel.elapsed() < std::time::Duration::from_secs(2),
            "sleep_with_cx must wake promptly on cancellation"
        );
    }
}
