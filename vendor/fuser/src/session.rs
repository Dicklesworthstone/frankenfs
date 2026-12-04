//! Filesystem session
//!
//! A session runs a filesystem implementation while it is being mounted to a specific mount
//! point. A session begins by mounting the filesystem and ends by unmounting it. While the
//! filesystem is mounted, the session loop receives, dispatches and replies to kernel requests
//! for filesystem operations under its mount point.

use libc::{EAGAIN, EINTR, ENODEV, ENOENT};
use log::{info, warn};
#[cfg(target_os = "linux")]
use nix::sched::{CpuSet, sched_getaffinity, sched_getcpu, sched_setaffinity};
use nix::unistd::{Pid, geteuid};
use std::fmt;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::{
    collections::{HashMap, VecDeque},
    io,
    ops::DerefMut,
};

use crate::Filesystem;
use crate::MountOption;
use crate::interrupt::InterruptRegistry;
use crate::ll::fuse_abi as abi;
use crate::request::Request;
use crate::{channel::ChannelSender, notify::Notifier};
use crate::{
    channel::{Channel, ReceiveStop},
    mnt::Mount,
};

/// The max size of write requests from the kernel. The absolute minimum is 4k,
/// FUSE recommends at least 128k, max 16M. The FUSE default is 16M on macOS
/// and 128k on other systems.
pub const MAX_WRITE_SIZE: usize = 16 * 1024 * 1024;

/// Size of the buffer for reading a request from the kernel. Since the kernel may send
/// up to MAX_WRITE_SIZE bytes in a write request, we use that value plus some extra space.
const BUFFER_SIZE: usize = MAX_WRITE_SIZE + 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DispatchStep {
    Dispatched,
    Retry,
    End,
}

/// Retire every dispatch worker, retaining the primary or first worker error
/// and collecting per-worker dispatched request counts (`bd-iah1f`).
fn join_dispatch_workers(
    mut result: io::Result<()>,
    primary_served: u64,
    workers: Vec<thread::ScopedJoinHandle<'_, (u64, io::Result<()>)>>,
) -> (Vec<u64>, io::Result<()>) {
    let mut counts = Vec::with_capacity(1 + workers.len());
    counts.push(primary_served);
    for worker in workers {
        let (served, joined) = match worker.join() {
            Ok(pair) => pair,
            Err(_) => (0, Err(io::Error::other("FUSE dispatch worker panicked"))),
        };
        counts.push(served);
        if let Err(error) = joined {
            warn!("FUSE dispatch worker failed: {error}");
            if result.is_ok() {
                result = Err(error);
            }
        }
    }
    (counts, result)
}

/// One dispatch-gate slot, padded to its own cache line.
///
/// The padding is the whole point: an unpadded `RwLock<()>` array would put
/// several workers' lock words in one line and reintroduce exactly the
/// coherence traffic this type exists to remove.
#[derive(Debug, Default)]
#[repr(align(64))]
pub(crate) struct DispatchSlot(RwLock<()>);

/// Per-worker dispatch gate — a "big reader" lock (bd-svhrq).
///
/// # Why not one `RwLock`
///
/// The previous gate was a single `RwLock<()>`: every concurrency-safe request
/// on every worker took `read()` on ONE lock word, so N dispatch workers
/// ping-ponged one cache line on the hot path of a metadata workload whose
/// requests are ~100% shared-set. The exclusion the gate provides was never the
/// problem; the shared word was.
///
/// # The replacement, and why it is semantically identical
///
/// One slot per worker. A shared acquisition takes only *its own* worker's
/// slot, so two readers never contend and a reader's lock word is private to
/// its thread. An exclusive acquisition takes *every* slot, so it still
/// excludes every concurrent request exactly as the single lock did:
///
/// * reader ∥ reader — different slots, no interaction (was: same word).
/// * reader ∥ writer — the writer holds that reader's slot, so they exclude.
/// * writer ∥ writer — both take all slots, so they exclude.
///
/// The exclusion SET is unchanged. Only the cost of the common case moved.
///
/// # Deadlock argument
///
/// Writers acquire slots in ascending index order, so two writers cannot form
/// an AB-BA cycle. A reader holds at most one slot and never blocks on a
/// second, so no reader can be part of a cycle either. A writer blocked at
/// slot `i` therefore waits only on readers, which always make progress.
#[derive(Debug)]
pub(crate) struct DispatchGate {
    slots: Box<[DispatchSlot]>,
}

/// One owned kernel request waiting in a CPU-local queue.
///
/// The original receive buffer cannot outlive a reader iteration.  The
/// per-core scheduler therefore owns exactly the received bytes until one
/// worker reconstructs and dispatches the request.  A request is moved, never
/// cloned: that is the exactly-once invariant for a FUSE reply.
#[derive(Debug)]
struct QueuedRequest {
    bytes: Vec<u8>,
    file_handle: Option<u64>,
}

#[derive(Debug, Default)]
struct PerCoreLane {
    pending: Mutex<VecDeque<QueuedRequest>>,
}

/// Enqueue order for one handle across every CPU lane. The active request
/// remains at the head until completion; later requests cannot overtake it.
#[derive(Debug, Default)]
struct PerCoreHandleOrder {
    lanes: VecDeque<usize>,
    active: bool,
}

impl PerCoreHandleOrder {
    fn is_ready_on(&self, lane: usize) -> bool {
        !self.active && self.lanes.front() == Some(&lane)
    }
}

/// Immutable counters exported from the real per-core transport scheduler.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PerCoreMetricsSnapshot {
    /// CPU identifier for each scheduler lane.
    pub cpus: Vec<usize>,
    /// Requests executed by each scheduler lane.
    pub requests: Vec<u64>,
    /// Requests stolen away from each source lane.
    pub stolen_from: Vec<u64>,
    /// Requests stolen by each destination lane.
    pub stolen_to: Vec<u64>,
}

/// Metrics attached to the queues that actually own FUSE requests.
#[derive(Debug)]
pub struct PerCoreMetrics {
    cpus: Box<[usize]>,
    requests: Box<[std::sync::atomic::AtomicU64]>,
    stolen_from: Box<[std::sync::atomic::AtomicU64]>,
    stolen_to: Box<[std::sync::atomic::AtomicU64]>,
}

impl PerCoreMetrics {
    fn new(cpus: Vec<usize>) -> Self {
        let lanes = cpus.len();
        let counters = || {
            (0..lanes)
                .map(|_| std::sync::atomic::AtomicU64::new(0))
                .collect::<Vec<_>>()
                .into_boxed_slice()
        };
        Self {
            cpus: cpus.into_boxed_slice(),
            requests: counters(),
            stolen_from: counters(),
            stolen_to: counters(),
        }
    }

    fn increment(counter: &std::sync::atomic::AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Snapshot request execution and theft counts by processing lane.
    #[must_use]
    pub fn snapshot(&self) -> PerCoreMetricsSnapshot {
        let load = |counters: &[std::sync::atomic::AtomicU64]| {
            counters
                .iter()
                .map(|counter| counter.load(Ordering::Relaxed))
                .collect()
        };
        PerCoreMetricsSnapshot {
            cpus: self.cpus.to_vec(),
            requests: load(&self.requests),
            stolen_from: load(&self.stolen_from),
            stolen_to: load(&self.stolen_to),
        }
    }
}

/// CPU-keyed request queues for the per-core transport mode.
///
/// Each request is placed in the lane selected by the CPU that read it from
/// `/dev/fuse`.  Idle workers first drain their current CPU lane, then steal a
/// ready request from the busiest donor.  One active request per file handle
/// preserves enqueue order for that handle even while work moves between CPUs.
#[derive(Debug)]
struct PerCoreScheduler {
    cpus: Box<[usize]>,
    lanes: Box<[PerCoreLane]>,
    // Whenever both locks are needed, take a lane's pending lock first, then
    // this connection-wide order lock. No path acquires them in reverse.
    handle_order: Mutex<HashMap<u64, PerCoreHandleOrder>>,
    metrics: Arc<PerCoreMetrics>,
}

impl PerCoreScheduler {
    #[cfg(test)]
    fn new(lanes: usize) -> Self {
        let lanes = lanes.max(1);
        let cpus = (0..lanes).collect::<Vec<_>>();
        Self::with_metrics(cpus.clone(), Arc::new(PerCoreMetrics::new(cpus)))
    }

    fn with_metrics(cpus: Vec<usize>, metrics: Arc<PerCoreMetrics>) -> Self {
        let lanes = cpus.len().max(1);
        Self {
            cpus: cpus.into_boxed_slice(),
            lanes: (0..lanes)
                .map(|_| PerCoreLane::default())
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            handle_order: Mutex::new(HashMap::new()),
            metrics,
        }
    }

    fn lane_for_cpu(&self, cpu: usize) -> usize {
        self.cpus
            .iter()
            .position(|&candidate| candidate == cpu)
            .unwrap_or_else(|| cpu % self.lanes.len())
    }

    // Queue operations take lane indices, never CPU IDs. The transport maps
    // its current CPU once, before entering these methods. Mapping twice can
    // select the wrong lane when the allowed CPU set is not zero-based.
    fn enqueue(&self, lane: usize, bytes: Vec<u8>, file_handle: Option<u64>) {
        let mut pending = self.lanes[lane]
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(file_handle) = file_handle {
            self.handle_order
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .entry(file_handle)
                .or_default()
                .lanes
                .push_back(lane);
        }
        pending.push_back(QueuedRequest { bytes, file_handle });
    }

    fn pop_local(&self, lane: usize) -> Option<QueuedRequest> {
        let queue = &self.lanes[lane];
        let mut pending = queue
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut handle_order = self
            .handle_order
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let position = pending.iter().position(|request| {
            request.file_handle.is_none_or(|file_handle| {
                handle_order
                    .get(&file_handle)
                    .is_some_and(|order| order.is_ready_on(lane))
            })
        })?;
        let request = pending.remove(position)?;
        if let Some(order) = request
            .file_handle
            .and_then(|file_handle| handle_order.get_mut(&file_handle))
        {
            order.active = true;
        }
        Some(request)
    }

    fn steal_ready(&self, receiver: usize) -> Option<(usize, QueuedRequest)> {
        let mut donor = None;
        let mut donor_depth = 0;
        for (lane, queue) in self.lanes.iter().enumerate() {
            if lane == receiver {
                continue;
            }
            let pending = queue
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let handle_order = self
                .handle_order
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let eligible = pending
                .iter()
                .filter(|request| {
                    request.file_handle.is_none_or(|file_handle| {
                        handle_order
                            .get(&file_handle)
                            .is_some_and(|order| order.is_ready_on(lane))
                    })
                })
                .count();
            if eligible > donor_depth {
                donor = Some(lane);
                donor_depth = eligible;
            }
        }
        let donor = donor?;
        // Recheck eligibility under the same locks used by a local worker:
        // another worker may have claimed the handle after the donor scan.
        let request = self.pop_local(donor)?;
        PerCoreMetrics::increment(&self.metrics.stolen_from[donor]);
        PerCoreMetrics::increment(&self.metrics.stolen_to[receiver]);
        Some((donor, request))
    }

    fn complete(&self, source_lane: usize, processing_lane: usize, file_handle: Option<u64>) {
        if let Some(file_handle) = file_handle {
            let mut handle_order = self
                .handle_order
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(order) = handle_order.get_mut(&file_handle)
                && order.active
                && order.lanes.front() == Some(&source_lane)
            {
                order.lanes.pop_front();
                order.active = false;
                if order.lanes.is_empty() {
                    handle_order.remove(&file_handle);
                }
            }
        }
        PerCoreMetrics::increment(&self.metrics.requests[processing_lane]);
    }

    #[cfg(test)]
    fn metrics(&self) -> Arc<PerCoreMetrics> {
        Arc::clone(&self.metrics)
    }
}

#[cfg(target_os = "linux")]
fn per_core_cpus(worker_count: usize) -> io::Result<Vec<usize>> {
    let allowed = sched_getaffinity(Pid::from_raw(0)).map_err(io::Error::other)?;
    let cpus = (0..CpuSet::count())
        .filter_map(|cpu| allowed.is_set(cpu).ok().filter(|set| *set).map(|_| cpu))
        .take(worker_count)
        .collect::<Vec<_>>();
    if cpus.len() < worker_count {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "per-core FUSE routing requires one allowed CPU per worker",
        ));
    }
    Ok(cpus)
}

#[cfg(target_os = "linux")]
fn pin_current_worker(cpu: usize) -> io::Result<()> {
    let mut only = CpuSet::new();
    only.set(cpu).map_err(io::Error::other)?;
    sched_setaffinity(Pid::from_raw(0), &only).map_err(io::Error::other)?;
    if sched_getcpu().map_err(io::Error::other)? != cpu {
        return Err(io::Error::other("FUSE worker migrated after CPU pinning"));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn per_core_cpus(worker_count: usize) -> io::Result<Vec<usize>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("per-core FUSE routing is unsupported for {worker_count} workers on this platform"),
    ))
}

#[cfg(not(target_os = "linux"))]
fn pin_current_worker(_cpu: usize) -> io::Result<()> {
    unreachable!("non-Linux per-core routing is rejected before worker launch")
}

impl DispatchGate {
    /// Build a gate with one slot per dispatch worker (at least one).
    pub(crate) fn new(worker_count: usize) -> Self {
        let slots = (0..worker_count.max(1))
            .map(|_| DispatchSlot::default())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self { slots }
    }

    /// Take this worker's slot shared. Concurrency-safe requests only.
    ///
    /// `worker` is reduced modulo the slot count rather than asserted, because
    /// an out-of-range index must degrade to "shares a slot with someone" — a
    /// performance loss — and never to a missing exclusion.
    fn shared(&self, worker: usize) -> std::sync::RwLockReadGuard<'_, ()> {
        let slot = &self.slots[worker % self.slots.len()];
        slot.0
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Take every slot exclusively, in ascending index order.
    fn exclusive(&self) -> Vec<std::sync::RwLockWriteGuard<'_, ()>> {
        self.slots
            .iter()
            .map(|slot| {
                slot.0
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
            })
            .collect()
    }

    /// Number of slots, i.e. the worker count this gate was built for.
    #[cfg(test)]
    pub(crate) fn slot_count(&self) -> usize {
        self.slots.len()
    }
}

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
/// How requests should be filtered based on the calling UID.
pub enum SessionACL {
    /// Allow requests from any user. Corresponds to the `allow_other` mount option.
    All,
    /// Allow requests from root. Corresponds to the `allow_root` mount option.
    RootAndOwner,
    /// Allow requests from the owning UID. This is FUSE's default mode of operation.
    #[default]
    Owner,
}

/// The session data structure
#[derive(Debug)]
pub struct Session<FS: Filesystem> {
    /// Filesystem operation implementations
    pub(crate) filesystem: FS,
    /// Communication channel to the kernel driver
    pub(crate) ch: Channel,
    /// Handle to the mount.  Dropping this unmounts.
    mount: Arc<Mutex<Option<(PathBuf, Mount)>>>,
    /// Whether to restrict access to owner, root + owner, or unrestricted
    /// Used to implement allow_root and auto_unmount
    pub(crate) allowed: SessionACL,
    /// User that launched the fuser process
    pub(crate) session_owner: u32,
    /// FUSE protocol major version
    pub(crate) proto_major: u32,
    /// FUSE protocol minor version
    pub(crate) proto_minor: u32,
    /// True if the filesystem is initialized (init operation done)
    pub(crate) initialized: bool,
    /// True once INIT negotiated FUSE_SETXATTR_EXT: setxattr requests then
    /// carry `setxattr_flags` ahead of the name.
    pub(crate) setxattr_ext: bool,
    /// True if the filesystem was destroyed (destroy operation done)
    pub(crate) destroyed: bool,
    /// One-shot destroy guard shared by classic and io_uring workers.
    pub(crate) destroy_called: Arc<AtomicBool>,
    /// Original requests still awaiting replies on this connection.
    pub(crate) interrupts: Arc<InterruptRegistry>,
    /// Only the mount-owning session runs `Filesystem::destroy` from `Drop`.
    destroy_on_drop: bool,
    /// Serialize filesystem callbacks when transport workers are concurrent.
    pub(crate) dispatch_lock: Option<Arc<Mutex<()>>>,
    /// Reader/writer gate used by [`Session::run_with_workers`]: concurrency-safe
    /// requests take it shared, everything else takes it exclusively. `None`
    /// (the default) means single-threaded dispatch and costs nothing.
    pub(crate) dispatch_gate: Option<Arc<DispatchGate>>,
    /// Index of this session clone among the dispatch workers (bd-svhrq).
    ///
    /// Selects which [`DispatchGate`] slot the shared path takes, so two workers
    /// never touch the same lock word on the hot path. The mount-owning session
    /// is worker 0; `run_with_workers` hands out 1..N.
    pub(crate) dispatch_worker: usize,
    /// CPU-keyed queues used only by the explicit per-core transport mode.
    per_core_scheduler: Option<Arc<PerCoreScheduler>>,
    /// Request FUSE-over-io_uring during the INIT handshake.
    pub(crate) io_uring_requested: bool,
    /// The kernel accepted FUSE-over-io_uring for this connection.
    pub(crate) io_uring_negotiated: bool,
    /// Payload size advertised by every io_uring queue entry.
    pub(crate) io_uring_payload_size: u32,
}

impl<FS: Filesystem> AsFd for Session<FS> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.ch.as_fd()
    }
}

impl<FS: Filesystem> Session<FS> {
    /// Create a new session by mounting the given filesystem to the given mountpoint
    pub fn new<P: AsRef<Path>>(
        filesystem: FS,
        mountpoint: P,
        options: &[MountOption],
    ) -> io::Result<Session<FS>> {
        let mountpoint = mountpoint.as_ref();
        info!("Mounting {}", mountpoint.display());
        // If AutoUnmount is requested, but not AllowRoot or AllowOther we enforce the ACL
        // ourself and implicitly set AllowOther because fusermount needs allow_root or allow_other
        // to handle the auto_unmount option
        let (file, mount) = if options.contains(&MountOption::AutoUnmount)
            && !(options.contains(&MountOption::AllowRoot)
                || options.contains(&MountOption::AllowOther))
        {
            warn!(
                "Given auto_unmount without allow_root or allow_other; adding allow_other, with userspace permission handling"
            );
            let mut modified_options = options.to_vec();
            modified_options.push(MountOption::AllowOther);
            Mount::new(mountpoint, &modified_options)?
        } else {
            Mount::new(mountpoint, options)?
        };

        let ch = Channel::new(file);
        let allowed = if options.contains(&MountOption::AllowRoot) {
            SessionACL::RootAndOwner
        } else if options.contains(&MountOption::AllowOther) {
            SessionACL::All
        } else {
            SessionACL::Owner
        };

        Ok(Session {
            filesystem,
            ch,
            mount: Arc::new(Mutex::new(Some((mountpoint.to_owned(), mount)))),
            allowed,
            session_owner: geteuid().as_raw(),
            proto_major: 0,
            proto_minor: 0,
            initialized: false,
            setxattr_ext: false,
            destroyed: false,
            destroy_called: Arc::new(AtomicBool::new(false)),
            interrupts: Arc::new(InterruptRegistry::default()),
            destroy_on_drop: true,
            dispatch_lock: None,
            dispatch_gate: None,
            dispatch_worker: 0,
            per_core_scheduler: None,
            io_uring_requested: false,
            io_uring_negotiated: false,
            io_uring_payload_size: 0,
        })
    }

    /// Wrap an existing /dev/fuse file descriptor. This doesn't mount the
    /// filesystem anywhere; that must be done separately.
    pub fn from_fd(filesystem: FS, fd: OwnedFd, acl: SessionACL) -> Self {
        let ch = Channel::new(Arc::new(fd.into()));
        Session {
            filesystem,
            ch,
            mount: Arc::new(Mutex::new(None)),
            allowed: acl,
            session_owner: geteuid().as_raw(),
            proto_major: 0,
            proto_minor: 0,
            initialized: false,
            setxattr_ext: false,
            destroyed: false,
            destroy_called: Arc::new(AtomicBool::new(false)),
            interrupts: Arc::new(InterruptRegistry::default()),
            destroy_on_drop: true,
            dispatch_lock: None,
            dispatch_gate: None,
            dispatch_worker: 0,
            per_core_scheduler: None,
            io_uring_requested: false,
            io_uring_negotiated: false,
            io_uring_payload_size: 0,
        }
    }

    fn dispatch_request(&mut self, req: &Request<'_>) {
        if !req.register_interrupt(&self.interrupts) {
            return;
        }
        // Waiting for a gate held by the original request would prevent the
        // cancellation notification from ever reaching that request.
        if req.is_interrupt() {
            return req.dispatch(self);
        }
        let dispatch_lock = self.dispatch_lock.clone();
        if let Some(lock) = dispatch_lock {
            let _guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            return req.dispatch(self);
        }
        let dispatch_gate = self.dispatch_gate.clone();
        let Some(gate) = dispatch_gate else {
            return req.dispatch(self);
        };
        if req.is_concurrency_safe() {
            let _shared = gate.shared(self.dispatch_worker);
            req.dispatch(self);
        } else {
            let _exclusive = gate.exclusive();
            req.dispatch(self);
        }
    }

    fn dispatch_next_step(&mut self, buf: &mut [u8]) -> io::Result<DispatchStep> {
        match self.ch.receive(buf) {
            Ok(0) => Ok(DispatchStep::End),
            Ok(size) => match Request::new(self.ch.sender(), &buf[..size]) {
                Some(req) => {
                    self.dispatch_request(&req);
                    Ok(DispatchStep::Dispatched)
                }
                None => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid FUSE request received",
                )),
            },
            Err(err) => match err.raw_os_error() {
                Some(ENOENT | EINTR | EAGAIN) => Ok(DispatchStep::Retry),
                Some(ENODEV) => Ok(DispatchStep::End),
                _ => Err(err),
            },
        }
    }

    fn dispatch_next(&mut self, buf: &mut [u8]) -> io::Result<bool> {
        Ok(!matches!(self.dispatch_next_step(buf)?, DispatchStep::End))
    }

    fn current_cpu(&self) -> usize {
        #[cfg(target_os = "linux")]
        {
            sched_getcpu().unwrap_or(self.dispatch_worker)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.dispatch_worker
        }
    }

    fn dispatch_per_core_queued(
        &mut self,
        scheduler: &PerCoreScheduler,
        source_lane: usize,
        processing_lane: usize,
        request: QueuedRequest,
    ) {
        let file_handle = request.file_handle;
        if let Some(request) = Request::new(self.ch.sender(), &request.bytes) {
            self.dispatch_request(&request);
        }
        scheduler.complete(source_lane, processing_lane, file_handle);
    }

    /// Receive into the CPU-keyed queues, then dispatch a ready local request
    /// or steal one from the busiest donor.  Queued bytes have one owner at all
    /// times, so the same kernel request cannot be processed twice.
    fn dispatch_next_per_core(&mut self, buf: &mut [u8]) -> io::Result<DispatchStep> {
        let Some(scheduler) = self.per_core_scheduler.clone() else {
            return self.dispatch_next_step(buf);
        };
        let processing_lane = scheduler.lane_for_cpu(self.current_cpu());
        if let Some(request) = scheduler.pop_local(processing_lane) {
            self.dispatch_per_core_queued(&scheduler, processing_lane, processing_lane, request);
            return Ok(DispatchStep::Dispatched);
        }
        if let Some((source_lane, request)) = scheduler.steal_ready(processing_lane) {
            self.dispatch_per_core_queued(&scheduler, source_lane, processing_lane, request);
            return Ok(DispatchStep::Dispatched);
        }

        match self.ch.receive(buf) {
            Ok(0) => Ok(DispatchStep::End),
            Ok(size) => {
                let bytes = buf[..size].to_vec();
                let Some(request) = Request::new(self.ch.sender(), &bytes) else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid FUSE request received",
                    ));
                };
                if request.is_interrupt() {
                    self.dispatch_request(&request);
                    return Ok(DispatchStep::Dispatched);
                }
                let file_handle = request.ordering_file_handle();
                drop(request);
                let requesting_lane = scheduler.lane_for_cpu(self.current_cpu());
                scheduler.enqueue(requesting_lane, bytes, file_handle);
                Ok(DispatchStep::Retry)
            }
            Err(err) => match err.raw_os_error() {
                Some(ENOENT | EINTR | EAGAIN) => Ok(DispatchStep::Retry),
                Some(ENODEV) => Ok(DispatchStep::End),
                _ => Err(err),
            },
        }
    }

    pub(crate) fn run_classic_loop_counted(&mut self, buf: &mut [u8]) -> (u64, io::Result<()>) {
        let mut served = 0_u64;
        loop {
            match self.dispatch_next_step(buf) {
                Ok(DispatchStep::Dispatched) => served = served.saturating_add(1),
                Ok(DispatchStep::Retry) => {}
                Ok(DispatchStep::End) => return (served, Ok(())),
                Err(err) => return (served, Err(err)),
            }
        }
    }

    pub(crate) fn run_classic_loop(&mut self, buf: &mut [u8]) -> io::Result<()> {
        self.run_classic_loop_counted(buf).1
    }

    fn run_per_core_loop_counted(&mut self, buf: &mut [u8]) -> (u64, io::Result<()>) {
        let mut served = 0_u64;
        loop {
            match self.dispatch_next_per_core(buf) {
                Ok(DispatchStep::Dispatched) => served = served.saturating_add(1),
                Ok(DispatchStep::Retry) => {}
                Ok(DispatchStep::End) => return (served, Ok(())),
                Err(error) => return (served, Err(error)),
            }
        }
    }

    /// Run the session loop that receives kernel requests and dispatches them to method
    /// calls into the filesystem. This read-dispatch-loop is non-concurrent to prevent
    /// having multiple buffers (which take up much memory), but the filesystem methods
    /// may run concurrent by spawning threads.
    pub fn run(&mut self) -> io::Result<()> {
        // Buffer for receiving requests from the kernel. Only one is allocated and
        // it is reused immediately after dispatching to conserve memory and allocations.
        let mut buffer = vec![0; BUFFER_SIZE];
        let buf = aligned_sub_buf(
            buffer.deref_mut(),
            std::mem::align_of::<abi::fuse_in_header>(),
        );
        self.run_classic_loop(buf)
    }

    /// Run the session loop on `worker_count` concurrent dispatch threads.
    ///
    /// Every worker reads from the same `/dev/fuse` fd — the kernel hands each
    /// blocked reader a different pending request — so `worker_count` requests
    /// can be in flight at once instead of one. Requests are still ordered
    /// against each other by [`Session::dispatch_request`]'s reader/writer
    /// gate: concurrency-safe reads run in parallel, and everything else keeps
    /// the whole-session exclusion of the single-threaded loop. The gate is
    /// per-worker ([`DispatchGate`]), so the shared path costs each worker one
    /// uncontended lock on a private cache line rather than a shared word.
    ///
    /// INIT is always handled on this thread before any worker starts, so the
    /// worker clones inherit a fully negotiated session.
    pub fn run_with_workers(&mut self, worker_count: usize) -> io::Result<()>
    where
        FS: Clone + Send,
    {
        let mut buffer = vec![0; BUFFER_SIZE];
        let buf = aligned_sub_buf(
            buffer.deref_mut(),
            std::mem::align_of::<abi::fuse_in_header>(),
        );
        if worker_count <= 1 {
            let (served, res) = self.run_classic_loop_counted(buf);
            info!(
                "FUSE dispatch worker summary: worker_count=1 per_worker_requests={:?} total_requests={served}",
                [served]
            );
            return res;
        }
        let mut init_served = 0_u64;
        while !self.initialized {
            match self.dispatch_next_step(buf)? {
                DispatchStep::Dispatched => init_served = init_served.saturating_add(1),
                DispatchStep::Retry => {}
                DispatchStep::End => return Ok(()),
            }
        }

        self.dispatch_gate = Some(Arc::new(DispatchGate::new(worker_count)));
        self.dispatch_worker = 0;
        info!("FUSE dispatch workers: {worker_count}");
        let (per_worker_requests, res) = thread::scope(|scope| {
            // This must live inside the scope: a setup error or unwind must
            // stop readers before thread::scope implicitly waits for them.
            let readers = self.ch.stop_readers_on_drop();
            let mut workers = Vec::with_capacity(worker_count - 1);
            for index in 1..worker_count {
                let mut worker = self.worker_clone(index);
                let spawned = thread::Builder::new()
                    .name(format!("fuse-dispatch-{index}"))
                    .spawn_scoped(scope, move || {
                        let _readers = worker.ch.stop_readers_on_drop();
                        let mut worker_buffer = vec![0; BUFFER_SIZE];
                        let worker_buf = aligned_sub_buf(
                            worker_buffer.deref_mut(),
                            std::mem::align_of::<abi::fuse_in_header>(),
                        );
                        worker.run_classic_loop_counted(worker_buf)
                    });
                match spawned {
                    Ok(worker) => workers.push(worker),
                    Err(error) => {
                        drop(readers);
                        return join_dispatch_workers(Err(error), init_served, workers);
                    }
                }
            }
            let (primary_loop, primary_res) = self.run_classic_loop_counted(buf);
            drop(readers);
            join_dispatch_workers(
                primary_res,
                init_served.saturating_add(primary_loop),
                workers,
            )
        });
        let total_requests: u64 = per_worker_requests.iter().copied().sum();
        info!(
            "FUSE dispatch worker summary: worker_count={worker_count} per_worker_requests={per_worker_requests:?} total_requests={total_requests}"
        );
        res
    }

    /// Run an explicit CPU-keyed FUSE dispatch scheduler.
    ///
    /// Unlike [`Self::run_with_workers`], a reader never invokes a filesystem
    /// callback straight from `/dev/fuse`. It first transfers the owned request
    /// bytes into the queue for the CPU that received it. Workers drain their
    /// local lane and steal ready donor work only when local work is absent.
    /// File-handle requests retain FIFO order through the queue's active-handle
    /// guard; every queued byte buffer is removed exactly once before dispatch.
    pub fn run_with_per_core_workers(
        &mut self,
        worker_count: usize,
        metrics: Arc<PerCoreMetrics>,
    ) -> io::Result<()>
    where
        FS: Clone + Send,
    {
        let mut buffer = vec![0; BUFFER_SIZE];
        let buf = aligned_sub_buf(
            buffer.deref_mut(),
            std::mem::align_of::<abi::fuse_in_header>(),
        );
        if worker_count <= 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "per-core FUSE routing requires at least two workers",
            ));
        }
        let cpus = per_core_cpus(worker_count)?;
        let mut init_served = 0_u64;
        while !self.initialized {
            match self.dispatch_next_step(buf)? {
                DispatchStep::Dispatched => init_served = init_served.saturating_add(1),
                DispatchStep::Retry => {}
                DispatchStep::End => return Ok(()),
            }
        }

        let scheduler = Arc::new(PerCoreScheduler::with_metrics(cpus.clone(), metrics));
        self.per_core_scheduler = Some(scheduler);
        self.dispatch_gate = Some(Arc::new(DispatchGate::new(worker_count)));
        self.dispatch_worker = 0;
        info!("FUSE CPU-keyed dispatch workers: {worker_count}");
        let (per_worker_requests, res) = thread::scope(|scope| {
            let readers = self.ch.stop_readers_on_drop();
            let mut workers = Vec::with_capacity(worker_count - 1);
            for (index, &cpu) in cpus.iter().enumerate().skip(1) {
                let mut worker = self.worker_clone(index);
                let spawned = thread::Builder::new()
                    .name(format!("fuse-per-core-{index}"))
                    .spawn_scoped(scope, move || {
                        let _readers = worker.ch.stop_readers_on_drop();
                        if let Err(error) = pin_current_worker(cpu) {
                            return (0, Err(error));
                        }
                        let mut worker_buffer = vec![0; BUFFER_SIZE];
                        let worker_buf = aligned_sub_buf(
                            worker_buffer.deref_mut(),
                            std::mem::align_of::<abi::fuse_in_header>(),
                        );
                        worker.run_per_core_loop_counted(worker_buf)
                    });
                match spawned {
                    Ok(worker) => workers.push(worker),
                    Err(error) => {
                        drop(readers);
                        return join_dispatch_workers(Err(error), init_served, workers);
                    }
                }
            }
            let (primary_loop, primary_res) = match pin_current_worker(cpus[0]) {
                Ok(()) => self.run_per_core_loop_counted(buf),
                Err(error) => (0, Err(error)),
            };
            drop(readers);
            join_dispatch_workers(
                primary_res,
                init_served.saturating_add(primary_loop),
                workers,
            )
        });
        let total_requests: u64 = per_worker_requests.iter().copied().sum();
        info!(
            "FUSE per-core dispatch worker summary: worker_count={worker_count} per_worker_requests={per_worker_requests:?} total_requests={total_requests}"
        );
        res
    }

    /// A handle onto the same connection and filesystem for a dispatch worker.
    ///
    /// The clone must never run `Filesystem::destroy` from `Drop` and must never
    /// own the mount: both belong to the session that created the connection.
    fn worker_clone(&self, dispatch_worker: usize) -> Self
    where
        FS: Clone,
    {
        Self {
            filesystem: self.filesystem.clone(),
            ch: self.ch.clone(),
            mount: Arc::new(Mutex::new(None)),
            allowed: self.allowed,
            session_owner: self.session_owner,
            proto_major: self.proto_major,
            proto_minor: self.proto_minor,
            initialized: self.initialized,
            setxattr_ext: self.setxattr_ext,
            destroyed: self.destroyed,
            destroy_called: Arc::clone(&self.destroy_called),
            interrupts: Arc::clone(&self.interrupts),
            destroy_on_drop: false,
            dispatch_lock: self.dispatch_lock.clone(),
            dispatch_gate: self.dispatch_gate.clone(),
            dispatch_worker,
            per_core_scheduler: self.per_core_scheduler.clone(),
            io_uring_requested: self.io_uring_requested,
            io_uring_negotiated: self.io_uring_negotiated,
            io_uring_payload_size: self.io_uring_payload_size,
        }
    }

    /// Run a hybrid classic/io_uring session on Linux.
    ///
    /// INIT, interrupts, and notifications retain the classic `/dev/fuse`
    /// channel. Once the kernel accepts `FUSE_OVER_IO_URING`, normal requests
    /// use per-CPU rings. If the capability is unavailable, this falls back to
    /// the classic loop without changing request semantics.
    #[cfg(target_os = "linux")]
    pub fn run_with_io_uring(&mut self, queue_depth: usize, payload_size: u32) -> io::Result<()>
    where
        FS: Clone + Send,
    {
        // `request.rs` clamps negotiated `max_write`/`max_readahead` to at
        // least 8 KiB during INIT; use the exact same floor for ring buffer
        // registration so `RingSlot` capacity always matches `fc->max_write`.
        let effective_payload_size = payload_size.max(8 * 1024);
        self.io_uring_requested = true;
        self.io_uring_payload_size = effective_payload_size;

        let mut buffer = vec![0; BUFFER_SIZE];
        let buf = aligned_sub_buf(
            buffer.deref_mut(),
            std::mem::align_of::<abi::fuse_in_header>(),
        );
        while !self.initialized {
            if !self.dispatch_next(buf)? {
                return Ok(());
            }
        }

        if !self.io_uring_negotiated {
            warn!("kernel declined FUSE-over-io_uring; using classic transport");
            return self.run_classic_loop(buf);
        }

        self.dispatch_lock = Some(Arc::new(Mutex::new(())));
        crate::io_uring::run_hybrid(self, queue_depth, effective_payload_size, buf)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn ring_worker_clone(&self) -> Self
    where
        FS: Clone,
    {
        Self {
            filesystem: self.filesystem.clone(),
            ch: self.ch.clone(),
            mount: Arc::new(Mutex::new(None)),
            allowed: self.allowed,
            session_owner: self.session_owner,
            proto_major: self.proto_major,
            proto_minor: self.proto_minor,
            initialized: self.initialized,
            setxattr_ext: self.setxattr_ext,
            destroyed: self.destroyed,
            destroy_called: Arc::clone(&self.destroy_called),
            interrupts: Arc::clone(&self.interrupts),
            destroy_on_drop: false,
            dispatch_lock: self.dispatch_lock.clone(),
            dispatch_gate: self.dispatch_gate.clone(),
            dispatch_worker: self.dispatch_worker,
            per_core_scheduler: self.per_core_scheduler.clone(),
            io_uring_requested: self.io_uring_requested,
            io_uring_negotiated: self.io_uring_negotiated,
            io_uring_payload_size: self.io_uring_payload_size,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn dispatch_ring_request(&mut self, req: &Request<'_>) {
        self.dispatch_request(req);
    }

    /// Unmount the filesystem
    pub fn unmount(&mut self) {
        drop(std::mem::take(&mut *self.mount.lock().unwrap()));
    }

    /// Returns a thread-safe object that can be used to unmount the Filesystem
    pub fn unmount_callable(&mut self) -> SessionUnmounter {
        SessionUnmounter {
            mount: self.mount.clone(),
        }
    }

    /// Returns an object that can be used to send notifications to the kernel
    pub fn notifier(&self) -> Notifier {
        Notifier::new(self.ch.sender())
    }
}

#[cfg(test)]
#[path = "interrupt_dispatch_tests.rs"]
mod interrupt_dispatch_tests;

#[derive(Clone, Debug)]
/// A thread-safe object that can be used to unmount a Filesystem
pub struct SessionUnmounter {
    mount: Arc<Mutex<Option<(PathBuf, Mount)>>>,
}

impl SessionUnmounter {
    /// Unmount the filesystem
    pub fn unmount(&mut self) -> io::Result<()> {
        drop(std::mem::take(&mut *self.mount.lock().unwrap()));
        Ok(())
    }
}

fn aligned_sub_buf(buf: &mut [u8], alignment: usize) -> &mut [u8] {
    let off = alignment - (buf.as_ptr() as usize) % alignment;
    if off == alignment {
        buf
    } else {
        &mut buf[off..]
    }
}

impl<FS: 'static + Filesystem + Send> Session<FS> {
    /// Run the session loop in a background thread
    pub fn spawn(self) -> io::Result<BackgroundSession> {
        BackgroundSession::new(self)
    }
}

impl<FS: Filesystem> Drop for Session<FS> {
    fn drop(&mut self) {
        if self.destroy_on_drop && !self.destroy_called.swap(true, Ordering::AcqRel) {
            self.filesystem.destroy();
            self.destroyed = true;
        }

        if let Some((mountpoint, _mount)) = std::mem::take(&mut *self.mount.lock().unwrap()) {
            info!("unmounting session at {}", mountpoint.display());
        }
    }
}

/// The background session data structure
pub struct BackgroundSession {
    /// Thread guard of the background session
    pub guard: JoinHandle<io::Result<()>>,
    /// Object for creating Notifiers for client use
    sender: ChannelSender,
    /// Ensures the filesystem is unmounted when the session ends
    _mount: Option<Mount>,
    /// Real request-queue metrics when this session uses per-core routing.
    per_core_metrics: Option<Arc<PerCoreMetrics>>,
    receive_stop: Option<Arc<ReceiveStop>>,
}

fn background_receive_stop(
    channel: &mut Channel,
    mount: Option<&Mount>,
) -> io::Result<Option<Arc<ReceiveStop>>> {
    #[cfg(all(target_os = "linux", fuser_mount_impl = "pure-rust"))]
    if mount.is_some_and(Mount::can_close_read_only) {
        return channel.enable_receive_stop().map(Some);
    }
    #[cfg(not(all(target_os = "linux", fuser_mount_impl = "pure-rust")))]
    let _ = (channel, mount);
    Ok(None)
}

struct BackgroundUnmount {
    sender: Option<ChannelSender>,
    mount: Option<Mount>,
    read_only: bool,
}

impl BackgroundUnmount {
    fn finish(&mut self, timeout: std::time::Duration) -> io::Result<()> {
        let started = std::time::Instant::now();
        drop(self.sender.take());
        let Some(mount) = self.mount.take() else {
            return Ok(());
        };
        if self.read_only {
            #[cfg(all(target_os = "linux", fuser_mount_impl = "pure-rust"))]
            return mount.finish_read_only_auto_unmount(timeout.saturating_sub(started.elapsed()));
            #[cfg(not(all(target_os = "linux", fuser_mount_impl = "pure-rust")))]
            {
                let _ = timeout;
                drop(mount);
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "read-only descriptor teardown unavailable",
                ));
            }
        }
        drop(mount);
        Ok(())
    }
}

impl Drop for BackgroundUnmount {
    fn drop(&mut self) {
        if let Err(error) = self.finish(std::time::Duration::ZERO) {
            warn!("FUSE background unmount resources failed to retire: {error}");
        }
    }
}

impl BackgroundSession {
    /// Create a new background session for the given session by running its
    /// session loop in a background thread. If the returned handle is dropped,
    /// the filesystem is unmounted and the given session ends.
    pub fn new<FS: Filesystem + Send + 'static>(
        mut se: Session<FS>,
    ) -> io::Result<BackgroundSession> {
        let sender = se.ch.sender();
        // Take the fuse_session, so that we can unmount it
        let mount = std::mem::take(&mut *se.mount.lock().unwrap()).map(|(_, mount)| mount);
        let receive_stop = background_receive_stop(&mut se.ch, mount.as_ref())?;
        let guard = thread::spawn(move || {
            let mut se = se;
            se.run()
        });
        Ok(BackgroundSession {
            guard,
            sender,
            _mount: mount,
            per_core_metrics: None,
            receive_stop,
        })
    }

    /// Like [`BackgroundSession::new`], but dispatches on `worker_count`
    /// concurrent threads (see [`Session::run_with_workers`]). A count of 1 is
    /// the historical single-threaded loop.
    pub fn new_with_workers<FS: Filesystem + Clone + Send + 'static>(
        mut se: Session<FS>,
        worker_count: usize,
    ) -> io::Result<BackgroundSession> {
        let sender = se.ch.sender();
        // Take the fuse_session, so that we can unmount it
        let mount = std::mem::take(&mut *se.mount.lock().unwrap()).map(|(_, mount)| mount);
        let receive_stop = background_receive_stop(&mut se.ch, mount.as_ref())?;
        let guard = thread::spawn(move || {
            let mut se = se;
            se.run_with_workers(worker_count)
        });
        Ok(BackgroundSession {
            guard,
            sender,
            _mount: mount,
            per_core_metrics: None,
            receive_stop,
        })
    }

    /// Start a background session with CPU-keyed queues and work stealing.
    pub fn new_with_per_core_workers<FS: Filesystem + Clone + Send + 'static>(
        mut se: Session<FS>,
        worker_count: usize,
    ) -> io::Result<BackgroundSession> {
        let sender = se.ch.sender();
        let mount = std::mem::take(&mut *se.mount.lock().unwrap()).map(|(_, mount)| mount);
        let receive_stop = background_receive_stop(&mut se.ch, mount.as_ref())?;
        let cpus = per_core_cpus(worker_count.max(1))?;
        let metrics = Arc::new(PerCoreMetrics::new(cpus));
        let worker_metrics = Arc::clone(&metrics);
        let guard = thread::spawn(move || {
            let mut se = se;
            se.run_with_per_core_workers(worker_count, worker_metrics)
        });
        Ok(BackgroundSession {
            guard,
            sender,
            _mount: mount,
            per_core_metrics: Some(metrics),
            receive_stop,
        })
    }

    /// Metrics from the queues that served this session's requests.
    #[must_use]
    pub fn per_core_metrics(&self) -> Option<Arc<PerCoreMetrics>> {
        self.per_core_metrics.as_ref().map(Arc::clone)
    }
    /// Unmount the filesystem and join the background thread.
    ///
    /// Returns the session's I/O error, or an error if the thread panicked.
    /// Read-only auto-unmount also reports retained device owners or helper
    /// failures instead of treating descriptor release as completed detach.
    pub fn join(self) -> io::Result<()> {
        let (dispatch, finish) = self.join_dispatch();
        let unmount = finish(std::time::Duration::MAX);
        dispatch.and(unmount)
    }

    /// Retire dispatch and return ownership of the remaining unmount work.
    ///
    /// Drop external notifier/reply owners after this returns, then invoke the
    /// returned closure. It closes the read-only device before helper EOF.
    /// Supply the remaining unmount grace period; it also reaps the helper and
    /// checks the constructor's namespace for actual mountpoint absence.
    /// Writable/direct mounts retain their existing unmount-before-join order.
    /// The closure also attempts cleanup if abandoned, logging any failure.
    #[must_use]
    pub fn join_dispatch(
        self,
    ) -> (
        io::Result<()>,
        impl FnOnce(std::time::Duration) -> io::Result<()> + Send + 'static,
    ) {
        let Self {
            guard,
            sender,
            _mount,
            receive_stop,
            ..
        } = self;
        let mut unmount = BackgroundUnmount {
            sender: Some(sender),
            mount: _mount,
            read_only: receive_stop.is_some(),
        };
        if let Some(stop) = receive_stop {
            stop.request_stop();
        } else {
            drop(unmount.mount.take());
        }
        let dispatch = guard
            .join()
            .map_err(|_| io::Error::other("FUSE background session panicked"))
            .and_then(|result| result);
        (dispatch, move |timeout| unmount.finish(timeout))
    }

    /// Returns an object that can be used to send notifications to the kernel
    pub fn notifier(&self) -> Notifier {
        Notifier::new(self.sender.clone())
    }
}

// replace with #[derive(Debug)] if Debug ever gets implemented for
// thread_scoped::JoinGuard
impl fmt::Debug for BackgroundSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(f, "BackgroundSession {{ guard: JoinGuard<()> }}",)
    }
}

#[cfg(test)]
mod dispatch_gate_tests {
    use super::{
        BackgroundSession, DispatchGate, PerCoreMetrics, PerCoreScheduler, join_dispatch_workers,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    #[test]
    fn dispatch_join_drains_workers_and_preserves_primary_or_first_failure() {
        struct Retired(Arc<AtomicUsize>);
        impl Drop for Retired {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Release);
            }
        }
        for (primary_errno, worker_errno, panic_worker) in [
            (None, None, false),
            (None, Some(libc::ENOSPC), false),
            (None, Some(libc::ENOSPC), true),
            (Some(libc::EIO), Some(libc::ENOSPC), true),
            (None, None, true),
        ] {
            let retired = Arc::new(AtomicUsize::new(0));
            std::thread::scope(|scope| {
                let workers = (0..3)
                    .map(|index| {
                        let retirement = Retired(Arc::clone(&retired));
                        scope.spawn(move || {
                            let _retirement = retirement;
                            if index == 0
                                && let Some(errno) = worker_errno
                            {
                                return (0_u64, Err(std::io::Error::from_raw_os_error(errno)));
                            }
                            assert!(!(panic_worker && index == 1), "worker panic control");
                            (u64::try_from(index).unwrap_or(0) + 1, Ok(()))
                        })
                    })
                    .collect();
                let primary = primary_errno.map_or(Ok(()), |errno| {
                    Err(std::io::Error::from_raw_os_error(errno))
                });
                let (counts, joined) = join_dispatch_workers(primary, 10, workers);
                assert_eq!(counts.len(), 4, "counts include primary plus 3 workers");
                assert_eq!(counts[0], 10);
                assert_eq!(
                    retired.load(Ordering::Acquire),
                    3,
                    "every worker must retire"
                );
                if let Some(errno) = primary_errno.or(worker_errno) {
                    assert_eq!(
                        joined.expect_err("retain I/O failure").raw_os_error(),
                        Some(errno)
                    );
                } else if panic_worker {
                    assert_eq!(
                        joined.expect_err("report worker panic").kind(),
                        std::io::ErrorKind::Other
                    );
                } else {
                    joined.expect("all clean workers succeed");
                }
            });
        }
    }

    #[test]
    fn background_join_preserves_io_errors_and_reports_panics() {
        let session = |work: fn() -> std::io::Result<()>| BackgroundSession {
            guard: std::thread::spawn(work),
            sender: crate::channel::Channel::new(Arc::new(
                std::fs::File::open("/dev/null").unwrap(),
            ))
            .sender(),
            _mount: None,
            per_core_metrics: None,
            receive_stop: None,
        };
        session(|| Ok(())).join().expect("clean worker joins");
        let error = session(|| Err(std::io::Error::from_raw_os_error(libc::ENOSPC)))
            .join()
            .expect_err("worker failure must reach the caller");
        assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
        let error = session(|| panic!("worker panic control"))
            .join()
            .expect_err("worker panic must return an error");
        assert_eq!(error.kind(), std::io::ErrorKind::Other);
        assert!(error.to_string().contains("panicked"));
    }

    #[test]
    fn background_join_dispatch_preserves_results_and_defers_release() {
        for fail in [false, true] {
            let device = Arc::new(std::fs::File::open("/dev/null").unwrap());
            let observed = Arc::downgrade(&device);
            let session = BackgroundSession {
                guard: std::thread::spawn(move || {
                    if fail {
                        Err(std::io::Error::from_raw_os_error(libc::ENOSPC))
                    } else {
                        Ok(())
                    }
                }),
                sender: crate::channel::Channel::new(device).sender(),
                _mount: None,
                per_core_metrics: None,
                receive_stop: None,
            };
            let (dispatch, finish) = session.join_dispatch();
            assert!(
                observed.upgrade().is_some(),
                "release ran before the consumer could drain notifiers"
            );
            if fail {
                assert_eq!(dispatch.unwrap_err().raw_os_error(), Some(libc::ENOSPC));
            } else {
                dispatch.unwrap();
            }
            finish(Duration::from_secs(1)).unwrap();
            assert!(observed.upgrade().is_none());
        }
    }

    #[test]
    fn dispatch_join_stops_sibling_readers_on_exit_and_unwind() {
        use std::io::Write;
        use std::net::Shutdown;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        #[derive(Clone)]
        struct PanicFs {
            calls: Arc<AtomicUsize>,
            destroyed: Arc<AtomicUsize>,
        }
        impl crate::Filesystem for PanicFs {
            fn getattr(
                &mut self,
                _request: &crate::Request<'_>,
                _ino: u64,
                _fh: Option<u64>,
                _reply: crate::ReplyAttr,
            ) {
                self.calls.fetch_add(1, Ordering::Release);
                panic!("dispatch callback unwind control");
            }

            fn destroy(&mut self) {
                self.destroyed.fetch_add(1, Ordering::Release);
            }
        }

        // Transport component: real scoped readers over a socket, with a
        // planted bad packet or callback panic. This is not a kernel mount.
        for (configured_stop, panic_callback) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let calls = Arc::new(AtomicUsize::new(0));
            let destroyed = Arc::new(AtomicUsize::new(0));
            std::thread::scope(|scope| {
                // The peer also closes on assertion unwind, before scope's
                // implicit joins, so even the old deadlock fails boundedly.
                let (reader, mut peer) = UnixStream::pair().unwrap();
                let mut session = super::Session::from_fd(
                    PanicFs {
                        calls: Arc::clone(&calls),
                        destroyed: Arc::clone(&destroyed),
                    },
                    OwnedFd::from(reader),
                    super::SessionACL::All,
                );
                session.initialized = true;
                session.proto_major = 7;
                session.proto_minor = super::abi::FUSE_KERNEL_MINOR_VERSION;
                if configured_stop {
                    session.ch.enable_receive_stop().unwrap();
                }
                let (completed_tx, completed_rx) = std::sync::mpsc::channel();
                let worker = scope.spawn(move || {
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        session.run_with_workers(2)
                    }));
                    drop(session);
                    let _ = completed_tx.send(result);
                });
                if panic_callback {
                    // Native-endian FUSE_GETATTR: 40-byte header, 16-byte body.
                    let mut packet = [0u8; 56];
                    packet[..4].copy_from_slice(&56u32.to_ne_bytes());
                    packet[4..8].copy_from_slice(&3u32.to_ne_bytes());
                    packet[8..16].copy_from_slice(&1u64.to_ne_bytes());
                    packet[16..24].copy_from_slice(&1u64.to_ne_bytes());
                    peer.write_all(&packet).unwrap();
                } else {
                    peer.write_all(&[1]).unwrap();
                }
                let completed = completed_rx.recv_timeout(Duration::from_secs(2));
                let completed_unaided = completed.is_ok();
                let result = match completed {
                    Ok(result) => result,
                    Err(_) => {
                        // An unconfigured legacy channel is the planted red:
                        // one terminated reader strands its live sibling.
                        // Rescue either mode before inspecting the outcome.
                        peer.shutdown(Shutdown::Both).unwrap();
                        completed_rx.recv_timeout(Duration::from_secs(2)).unwrap()
                    }
                };
                worker.join().unwrap();
                assert_eq!(
                    completed_unaided, configured_stop,
                    "reader retirement differs from the bounded legacy control (panic={panic_callback})"
                );
                if panic_callback {
                    match result {
                        Err(_) => {} // Primary callback unwound after retiring siblings.
                        Ok(Err(error)) => assert!(error.to_string().contains("panicked")),
                        Ok(Ok(())) => panic!("callback panic was reported as success"),
                    }
                    assert_eq!(calls.load(Ordering::Acquire), 1);
                } else {
                    assert_eq!(
                        result.unwrap().unwrap_err().kind(),
                        std::io::ErrorKind::InvalidData
                    );
                    assert_eq!(calls.load(Ordering::Acquire), 0);
                }
                assert_eq!(destroyed.load(Ordering::Acquire), 1);
            });
        }
    }

    #[test]
    fn per_core_queue_is_keyed_by_the_requesting_cpu() {
        let scheduler = PerCoreScheduler::new(4);
        // CPU 5 maps to lane 1. The worker CPU is intentionally not an inode
        // or PID: the lane is selected at receive time by sched_getcpu.
        let lane = scheduler.lane_for_cpu(5);
        assert_eq!(lane, 1);
        scheduler.enqueue(lane, vec![1], None);
        assert!(scheduler.pop_local(0).is_none());
        let request = scheduler.pop_local(lane).expect("request queued for CPU 5");
        assert_eq!(request.bytes, vec![1]);
        scheduler.complete(lane, lane, request.file_handle);
    }

    #[test]
    fn per_core_nonidentity_cpu_sets_preserve_source_and_processing_lanes() {
        for cpus in [vec![1, 2], vec![2, 5, 8, 11]] {
            let scheduler = PerCoreScheduler::with_metrics(
                cpus.clone(),
                Arc::new(PerCoreMetrics::new(cpus.clone())),
            );
            for (source, &cpu) in cpus.iter().enumerate() {
                // The transport resolves CPU IDs once, before calling the
                // queue. In particular, lane 1 must not become CPU 1 again.
                assert_eq!(scheduler.lane_for_cpu(cpu), source);
                let receiver = (source + 1) % cpus.len();
                scheduler.enqueue(source, vec![1], Some(77));
                scheduler.enqueue(source, vec![2], Some(77));
                assert!(scheduler.pop_local(receiver).is_none());

                let (donor, first) = scheduler
                    .steal_ready(receiver)
                    .expect("steal first request");
                assert_eq!(donor, source);
                assert_eq!(first.bytes, vec![1]);
                assert!(scheduler.pop_local(source).is_none());
                scheduler.complete(donor, receiver, first.file_handle);

                let second = scheduler.pop_local(source).expect("source handle released");
                assert_eq!(second.bytes, vec![2]);
                scheduler.complete(source, source, second.file_handle);
            }
            let metrics = scheduler.metrics().snapshot();
            assert_eq!(metrics.cpus, cpus);
            assert_eq!(metrics.requests, vec![2; metrics.cpus.len()]);
            assert_eq!(metrics.stolen_from, vec![1; metrics.cpus.len()]);
            assert_eq!(metrics.stolen_to, vec![1; metrics.cpus.len()]);
        }
    }

    #[test]
    fn same_handle_keeps_global_enqueue_order_across_cpu_lanes() {
        let scheduler = PerCoreScheduler::new(3);
        scheduler.enqueue(0, vec![1], Some(77));
        scheduler.enqueue(1, vec![2], Some(77));
        scheduler.enqueue(0, vec![3], Some(77));
        scheduler.enqueue(2, vec![9], Some(88));
        scheduler.enqueue(1, vec![8], None);

        // A later same-handle request cannot overtake a pending predecessor
        // on another lane. Unrelated metadata behind it can still run.
        let metadata = scheduler.pop_local(1).expect("independent metadata");
        assert_eq!(metadata.bytes, vec![8]);
        scheduler.complete(1, 1, metadata.file_handle);
        assert!(scheduler.pop_local(1).is_none());

        let first = scheduler.pop_local(0).expect("first handle request");
        let independent = scheduler.pop_local(2).expect("independent handle");
        assert_eq!(first.bytes, vec![1]);
        assert_eq!(independent.bytes, vec![9]);
        assert!(scheduler.pop_local(0).is_none());
        assert!(scheduler.pop_local(1).is_none());
        assert!(scheduler.steal_ready(2).is_none());
        scheduler.complete(2, 2, independent.file_handle);
        scheduler.complete(0, 0, first.file_handle);

        // Completion unlocks only the next request in global enqueue order,
        // not a later request that happens to share the original CPU lane.
        assert!(scheduler.pop_local(0).is_none());
        let (source, second) = scheduler.steal_ready(0).expect("second request");
        assert_eq!(source, 1);
        assert_eq!(second.bytes, vec![2]);
        assert!(scheduler.pop_local(0).is_none());
        scheduler.complete(source, 0, second.file_handle);

        let (source, third) = scheduler.steal_ready(1).expect("third request");
        assert_eq!(source, 0);
        assert_eq!(third.bytes, vec![3]);
        scheduler.complete(source, 1, third.file_handle);
        assert!(scheduler.steal_ready(2).is_none());

        // Reusing a drained handle does not inherit an active predecessor.
        scheduler.enqueue(2, vec![4], Some(77));
        let reused = scheduler.pop_local(2).expect("reused handle");
        assert_eq!(reused.bytes, vec![4]);
        scheduler.complete(2, 2, reused.file_handle);
        assert!(scheduler.handle_order.lock().unwrap().is_empty());
    }

    #[test]
    fn per_file_handle_requests_keep_enqueue_order_when_work_is_stolen() {
        let scheduler = PerCoreScheduler::new(2);
        scheduler.enqueue(0, vec![1], Some(77));
        scheduler.enqueue(0, vec![2], Some(77));

        let first = scheduler.pop_local(0).expect("first handle request");
        assert_eq!(first.bytes, vec![1]);
        // THE NEGATIVE CASE: a naive queue thief could run request 2 while
        // request 1 is active, reversing handle-visible effects.
        assert!(
            scheduler.steal_ready(1).is_none(),
            "a second request for an active file handle must not be stolen"
        );
        scheduler.complete(0, 0, first.file_handle);

        let (source, second) = scheduler
            .steal_ready(1)
            .expect("second handle request becomes ready after completion");
        assert_eq!(source, 0);
        assert_eq!(second.bytes, vec![2]);
        scheduler.complete(source, 1, second.file_handle);
    }

    #[test]
    fn moved_request_cannot_be_processed_twice() {
        let scheduler = PerCoreScheduler::new(2);
        scheduler.enqueue(0, vec![9], None);

        let (source, request) = scheduler.steal_ready(1).expect("steal queued request");
        assert_eq!(request.bytes, vec![9]);
        // Removing the one owned buffer is the planted exactly-once negative:
        // a clone-before-remove implementation would expose the same request
        // to CPU 0 as well as the thief.
        assert!(scheduler.pop_local(0).is_none());
        scheduler.complete(source, 1, request.file_handle);
        assert!(scheduler.steal_ready(1).is_none());
        let metrics = scheduler.metrics().snapshot();
        assert_eq!(metrics.cpus, vec![0, 1]);
        assert_eq!(metrics.requests, vec![0, 1]);
        assert_eq!(metrics.stolen_from, vec![1, 0]);
        assert_eq!(metrics.stolen_to, vec![0, 1]);
    }

    #[test]
    fn gate_has_one_slot_per_worker_and_never_zero() {
        assert_eq!(DispatchGate::new(8).slot_count(), 8);
        assert_eq!(DispatchGate::new(1).slot_count(), 1);
        // A zero worker count must still produce a usable gate: `shared` indexes
        // modulo the slot count and would panic on an empty slice.
        assert_eq!(DispatchGate::new(0).slot_count(), 1);
    }

    #[test]
    fn two_workers_take_the_shared_path_at_the_same_time() {
        // The whole point of the per-worker gate: readers on distinct workers
        // must not exclude each other. A single `RwLock` also passes this (read
        // locks are shared), so this is the baseline, not the discriminator.
        let gate = DispatchGate::new(2);
        let first = gate.shared(0);
        let second = gate.shared(1);
        drop((first, second));
    }

    #[test]
    fn exclusive_still_excludes_every_worker_slot() {
        // THE NEGATIVE CASE. A naive per-worker gate that made `exclusive` take
        // only the caller's own slot would leave every other worker running
        // concurrently with a mutation — the exact bug this shape invites. Hold
        // the exclusive guard, then prove from another thread that a shared
        // acquisition on a DIFFERENT worker index cannot complete.
        let gate = Arc::new(DispatchGate::new(4));
        let entered = Arc::new(AtomicBool::new(false));
        let guards = gate.exclusive();

        let handle = {
            let gate = Arc::clone(&gate);
            let entered = Arc::clone(&entered);
            std::thread::spawn(move || {
                let held = gate.shared(3);
                entered.store(true, Ordering::SeqCst);
                drop(held);
            })
        };

        // Give the spawned thread a real chance to acquire if the gate is broken.
        let deadline = Instant::now() + Duration::from_millis(250);
        while Instant::now() < deadline {
            assert!(
                !entered.load(Ordering::SeqCst),
                "a shared acquisition on worker 3 completed while an exclusive \
                 guard was held: exclusive() is not covering every slot"
            );
            std::thread::yield_now();
        }

        drop(guards);
        handle.join().expect("shared waiter panicked");
        assert!(
            entered.load(Ordering::SeqCst),
            "the shared waiter never made progress after the exclusive guard was released"
        );
    }

    #[test]
    fn concurrent_writers_do_not_deadlock_against_concurrent_readers() {
        // Writers take all slots in ascending order and readers take exactly one,
        // so no cycle is possible. Exercised under contention with a watchdog:
        // an ordering mistake here hangs a mount rather than slowing it.
        let gate = Arc::new(DispatchGate::new(4));
        let writes = Arc::new(AtomicUsize::new(0));
        let reads = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();

        for worker in 0..4 {
            let gate = Arc::clone(&gate);
            let reads = Arc::clone(&reads);
            handles.push(std::thread::spawn(move || {
                for _ in 0..2_000 {
                    let held = gate.shared(worker);
                    reads.fetch_add(1, Ordering::Relaxed);
                    drop(held);
                }
            }));
        }
        for _ in 0..2 {
            let gate = Arc::clone(&gate);
            let writes = Arc::clone(&writes);
            handles.push(std::thread::spawn(move || {
                for _ in 0..500 {
                    let held = gate.exclusive();
                    writes.fetch_add(1, Ordering::Relaxed);
                    drop(held);
                }
            }));
        }

        let deadline = Instant::now() + Duration::from_secs(30);
        for handle in handles {
            assert!(
                Instant::now() < deadline,
                "dispatch gate contention exceeded its watchdog: suspect a lock cycle"
            );
            handle.join().expect("gate contender panicked");
        }
        assert_eq!(reads.load(Ordering::Relaxed), 8_000);
        assert_eq!(writes.load(Ordering::Relaxed), 1_000);
    }

    #[test]
    fn an_out_of_range_worker_index_shares_a_slot_rather_than_panicking() {
        // Degrades to contention, never to a missing exclusion.
        let gate = DispatchGate::new(2);
        let held = gate.shared(9);
        drop(held);
    }
}
