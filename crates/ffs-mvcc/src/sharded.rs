//! Sharded MVCC version store for concurrent multi-writer access.
//!
//! [`ShardedMvccStore`] partitions block versions across multiple shards,
//! each with its own [`parking_lot::RwLock`].  Writers to different block
//! ranges proceed without contention.  The commit sequence is a global
//! [`AtomicU64`], lock-free for the common case.
//!
//! Snapshot lifecycle is managed externally via [`SnapshotRegistry`].

use crate::SnapshotRegistry;
use crate::compression::{self, CompressionPolicy, VersionData};
use crate::{
    AdaptivePolicyConfig, BlockVersion, BlockVersionStats, CommitError, CommittedTxnRecord,
    ConflictPolicy, ContentionMetrics, ContentionSampleDetail, EbrVersionReclaimer,
    EbrVersionStats, EvidenceRecord, MergeAppliedDetail, MergeProof, MergeProofCheckedDetail,
    MergeRejectedDetail, MvccEvidenceSink, PolicySwitchedDetail, SerializationConflictDetail,
    SsiRwEdge, Transaction, TransactionCommitDetail, TransactionOutcomeStats, TxnAbortReason,
    TxnAbortedDetail, detect_ssi_dangerous_structure, earliest_ssi_outgoing,
    merge_proof_variant_name, resolve_version_bytes_cow_at_or_before, saturating_increment_atomic,
    validate_transaction_id,
};
use asupersync::Cx;
use ffs_block::BlockDevice;
use ffs_error::Result as FfsResult;
use ffs_types::{BlockNumber, CommitSeq, Snapshot, TxnId};
use parking_lot::{Condvar, Mutex, RwLock, RwLockWriteGuard};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;
use tracing::{debug, info, trace};

/// Number of MVCC version-store shards to provision per available CPU.
pub const MVCC_SHARDS_PER_CORE: usize = 4;
/// Minimum shard count for host-sized sharded stores.
pub const MIN_MVCC_SHARDS: usize = 16;
/// Maximum shard count for host-sized sharded stores.
pub const MAX_MVCC_SHARDS: usize = 1024;

#[derive(Clone, Copy)]
enum CommitLockPhase {
    ShardWait,
    ShardHold,
    PublicationLockWait,
    PublicationLockHold,
    PublicationPrefixWait,
    PublicationTotal,
}

trait CommitLockProbe {
    type Stamp;

    fn start(&self) -> Self::Stamp;
    fn finish(&mut self, phase: CommitLockPhase, started: Self::Stamp);
}

struct NoopCommitLockProbe;

impl CommitLockProbe for NoopCommitLockProbe {
    type Stamp = ();

    #[inline(always)]
    fn start(&self) {}

    #[inline(always)]
    fn finish(&mut self, _phase: CommitLockPhase, _started: ()) {}
}

/// Log2 timing histogram used by the bench-only commit-lock probe.
///
/// Each worker owns its profile while committing, so recording introduces no
/// shared atomics or probe mutex that could manufacture contention. Normal
/// builds do not expose or instantiate this type.
#[cfg(feature = "bench-instrumentation")]
#[derive(Clone, Debug)]
pub struct LockTimingHistogram {
    buckets: [u64; 64],
    samples: u64,
    total_ns: u64,
    max_ns: u64,
}

#[cfg(feature = "bench-instrumentation")]
impl Default for LockTimingHistogram {
    fn default() -> Self {
        Self {
            buckets: [0; 64],
            samples: 0,
            total_ns: 0,
            max_ns: 0,
        }
    }
}

#[cfg(feature = "bench-instrumentation")]
impl LockTimingHistogram {
    fn record(&mut self, elapsed_ns: u64) {
        let bucket = usize::try_from(elapsed_ns.max(1).ilog2()).expect("ilog2 fits usize");
        self.buckets[bucket] = self.buckets[bucket].saturating_add(1);
        self.samples = self.samples.saturating_add(1);
        self.total_ns = self.total_ns.saturating_add(elapsed_ns);
        self.max_ns = self.max_ns.max(elapsed_ns);
    }

    fn merge(&mut self, other: &Self) {
        for (dst, src) in self.buckets.iter_mut().zip(&other.buckets) {
            *dst = dst.saturating_add(*src);
        }
        self.samples = self.samples.saturating_add(other.samples);
        self.total_ns = self.total_ns.saturating_add(other.total_ns);
        self.max_ns = self.max_ns.max(other.max_ns);
    }

    fn percentile_upper_ns(&self, percentile: u64) -> u64 {
        if self.samples == 0 {
            return 0;
        }
        let target = self.samples.saturating_mul(percentile).saturating_add(99) / 100;
        let mut cumulative = 0_u64;
        for (index, count) in self.buckets.iter().enumerate() {
            cumulative = cumulative.saturating_add(*count);
            if cumulative >= target {
                let shift = u32::try_from(index + 1).expect("histogram shift fits u32");
                return 1_u64
                    .checked_shl(shift)
                    .map_or(u64::MAX, |upper| upper.saturating_sub(1));
            }
        }
        u64::MAX
    }

    /// Return a compact summary. Percentiles are inclusive upper bounds of the
    /// matching power-of-two bucket rather than interpolated point estimates.
    #[must_use]
    pub fn summary(&self) -> LockTimingSummary {
        LockTimingSummary {
            samples: self.samples,
            mean_ns: self.total_ns.checked_div(self.samples).unwrap_or(0),
            p50_upper_ns: self.percentile_upper_ns(50),
            p95_upper_ns: self.percentile_upper_ns(95),
            p99_upper_ns: self.percentile_upper_ns(99),
            max_ns: self.max_ns,
        }
    }
}

/// Compact view of a bench-only commit-lock timing histogram.
#[cfg(feature = "bench-instrumentation")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LockTimingSummary {
    /// Number of recorded lock events.
    pub samples: u64,
    /// Integer mean duration in nanoseconds.
    pub mean_ns: u64,
    /// Inclusive upper bound of the p50 log2 bucket, in nanoseconds.
    pub p50_upper_ns: u64,
    /// Inclusive upper bound of the p95 log2 bucket, in nanoseconds.
    pub p95_upper_ns: u64,
    /// Inclusive upper bound of the p99 log2 bucket, in nanoseconds.
    pub p99_upper_ns: u64,
    /// Largest observed duration in nanoseconds.
    pub max_ns: u64,
}

/// Worker-local timing profile for the real sharded MVCC commit path.
#[cfg(feature = "bench-instrumentation")]
#[derive(Clone, Debug, Default)]
pub struct CommitLockProfile {
    shard_wait: LockTimingHistogram,
    shard_hold: LockTimingHistogram,
    publication_lock_wait: LockTimingHistogram,
    publication_lock_hold: LockTimingHistogram,
    publication_prefix_wait: LockTimingHistogram,
    publication_total: LockTimingHistogram,
}

#[cfg(feature = "bench-instrumentation")]
impl CommitLockProfile {
    /// Merge another worker's counters after both workers have stopped.
    pub fn merge(&mut self, other: &Self) {
        self.shard_wait.merge(&other.shard_wait);
        self.shard_hold.merge(&other.shard_hold);
        self.publication_lock_wait
            .merge(&other.publication_lock_wait);
        self.publication_lock_hold
            .merge(&other.publication_lock_hold);
        self.publication_prefix_wait
            .merge(&other.publication_prefix_wait);
        self.publication_total.merge(&other.publication_total);
    }

    /// Shard write-lock acquisition wait histogram.
    #[must_use]
    pub fn shard_wait(&self) -> LockTimingSummary {
        self.shard_wait.summary()
    }

    /// Shard write-lock hold histogram.
    #[must_use]
    pub fn shard_hold(&self) -> LockTimingSummary {
        self.shard_hold.summary()
    }

    /// Initial publication-mutex acquisition wait histogram.
    #[must_use]
    pub fn publication_lock_wait(&self) -> LockTimingSummary {
        self.publication_lock_wait.summary()
    }

    /// Publication-mutex held-segment histogram. Condvar sleep is excluded.
    #[must_use]
    pub fn publication_lock_hold(&self) -> LockTimingSummary {
        self.publication_lock_hold.summary()
    }

    /// Ordered-prefix Condvar wait histogram. This includes sleep and reacquire.
    #[must_use]
    pub fn publication_prefix_wait(&self) -> LockTimingSummary {
        self.publication_prefix_wait.summary()
    }

    /// End-to-end ordered-publication call histogram.
    #[must_use]
    pub fn publication_total(&self) -> LockTimingSummary {
        self.publication_total.summary()
    }
}

#[cfg(feature = "bench-instrumentation")]
impl CommitLockProbe for CommitLockProfile {
    type Stamp = std::time::Instant;

    #[inline]
    fn start(&self) -> Self::Stamp {
        std::time::Instant::now()
    }

    #[inline]
    fn finish(&mut self, phase: CommitLockPhase, started: Self::Stamp) {
        let elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        match phase {
            CommitLockPhase::ShardWait => self.shard_wait.record(elapsed_ns),
            CommitLockPhase::ShardHold => self.shard_hold.record(elapsed_ns),
            CommitLockPhase::PublicationLockWait => {
                self.publication_lock_wait.record(elapsed_ns);
            }
            CommitLockPhase::PublicationLockHold => {
                self.publication_lock_hold.record(elapsed_ns);
            }
            CommitLockPhase::PublicationPrefixWait => {
                self.publication_prefix_wait.record(elapsed_ns);
            }
            CommitLockPhase::PublicationTotal => self.publication_total.record(elapsed_ns),
        }
    }
}

/// Ordered-publication algorithm used by [`CommitPublicationGate`].
///
/// Both modes implement the SAME contract — `publish(seq)` returns only once
/// `completed >= seq`, and `completed` only ever advances over a contiguous
/// prefix — so they are indistinguishable to every reader, and the block bytes
/// a snapshot resolves are identical under either. They differ only in the
/// synchronization used to reach that state (bd-bhh0i publication convoy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PublicationMode {
    /// Compatibility fallback: one global `Mutex<BTreeSet>` plus a `Condvar`,
    /// taken on every commit that is not already covered by the watermark.
    Mutex,
    /// Production default: the committer stores its sequence into a slot of a
    /// power-of-two ring and CAS-walks the contiguous ready prefix forward. No
    /// mutex and no ordered-tree work on the common path; the `Condvar`
    /// survives only as the parking path for a committer whose predecessor has
    /// not published yet.
    #[default]
    WaitFree,
    /// [`Self::WaitFree`] with the pre-park spin disabled: a committer whose
    /// predecessor has not published parks immediately instead of re-draining
    /// `PUBLICATION_SPIN_ROUNDS` times.
    ///
    /// The spin trades CPU for wall time, and the trade is not obviously
    /// correct: profiling the wait-free gate at 8 writers put
    /// `publish_with_probe` at **16.33% self** against **5.85%** for the mutex
    /// gate, because a futex wait accrues no CPU samples while a spin does. This
    /// variant exists so the spin can be A/B'd against no-spin inside ONE binary
    /// rather than argued about.
    WaitFreeNoSpin,
}

impl PublicationMode {
    /// Mode selected by `FFS_MVCC_WAITFREE_PUBLISH`.
    ///
    /// The wait-free gate is the production default after the `bd-bhh0i`
    /// cutover. `0`/`false`/`off`/`no`/`mutex` restore the compatibility gate;
    /// `nospin` selects the diagnostic no-spin variant. An unrecognized or
    /// non-Unicode override fails closed to the compatibility gate.
    #[must_use]
    pub fn from_env() -> Self {
        match std::env::var("FFS_MVCC_WAITFREE_PUBLISH") {
            Ok(value) => Self::from_env_value(Some(&value)),
            Err(std::env::VarError::NotPresent) => Self::from_env_value(None),
            Err(std::env::VarError::NotUnicode(_)) => Self::Mutex,
        }
    }

    fn from_env_value(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            None | Some("1" | "true" | "on" | "yes") => Self::WaitFree,
            Some("nospin" | "no-spin") => Self::WaitFreeNoSpin,
            // Every other value, recognised ("0"/"false"/"off"/"no"/"mutex") or
            // not, means the mutex path: this knob must fail towards today's
            // behaviour, never towards the wait-free ring.
            Some(_) => Self::Mutex,
        }
    }
}

/// Ring slots for [`PublicationMode::WaitFree`]. A slot is reusable once the
/// watermark passes the sequence that previously occupied it, so the ring only
/// has to exceed the number of commit sequences that can be allocated but not
/// yet published — which is bounded by the number of threads inside `commit`.
const PUBLICATION_RING_SLOTS: u64 = 1024;
const PUBLICATION_RING_MASK: u64 = PUBLICATION_RING_SLOTS - 1;
/// Re-drain attempts before a committer parks on the `Condvar`. A predecessor
/// that has entered `commit` is only a few hundred nanoseconds from publishing,
/// so a short spin usually beats a futex round trip; the parking path bounds the
/// cost when it does not.
const PUBLICATION_SPIN_ROUNDS: u32 = 64;

struct CommitPublicationGate {
    completed_commit: AtomicU64,
    wait_lock: Mutex<PublicationState>,
    ready: Condvar,
    mode: PublicationMode,
    /// Ready-sequence ring for [`PublicationMode::WaitFree`]. Empty under
    /// [`PublicationMode::Mutex`], which allocates nothing extra.
    ring: Box<[AtomicU64]>,
    /// Committers parked on `ready` under [`PublicationMode::WaitFree`]. Read
    /// without the mutex so an advancing committer can skip the lock entirely
    /// when nobody is waiting.
    parked: AtomicUsize,
}

#[derive(Debug, Default)]
struct PublicationState {
    ready_commits: BTreeSet<u64>,
    waiters: usize,
}

impl CommitPublicationGate {
    /// Production always selects a mode explicitly (see
    /// [`ShardedMvccStore::with_compression_policy`]); the gate tests use this
    /// to build the default mutex gate directly.
    #[cfg(test)]
    fn new() -> Self {
        Self::with_mode(PublicationMode::Mutex)
    }

    fn with_mode(mode: PublicationMode) -> Self {
        let ring = match mode {
            PublicationMode::Mutex => Vec::new(),
            PublicationMode::WaitFree | PublicationMode::WaitFreeNoSpin => (0
                ..PUBLICATION_RING_SLOTS)
                .map(|_| AtomicU64::new(0))
                .collect(),
        };
        Self {
            completed_commit: AtomicU64::new(0),
            wait_lock: Mutex::new(PublicationState::default()),
            ready: Condvar::new(),
            mode,
            ring: ring.into_boxed_slice(),
            parked: AtomicUsize::new(0),
        }
    }

    fn completed(&self) -> u64 {
        self.completed_commit.load(Ordering::Acquire)
    }

    /// Advance the published watermark during exclusive startup replay or
    /// checkpoint restoration (before concurrent commits begin).
    fn advance_to_replayed(&self, commit_seq: CommitSeq) {
        self.completed_commit
            .fetch_max(commit_seq.0, Ordering::Release);
    }

    fn advance_ready_prefix(&self, state: &mut PublicationState) -> bool {
        let mut advanced = false;
        loop {
            let next = self.completed().saturating_add(1);
            if !state.ready_commits.remove(&next) {
                return advanced;
            }
            self.completed_commit.store(next, Ordering::Release);
            advanced = true;
        }
    }

    fn publish(&self, commit_seq: CommitSeq) {
        self.publish_with_probe(commit_seq, &mut NoopCommitLockProbe);
    }

    #[cfg_attr(feature = "bench-instrumentation", inline(never))]
    fn publish_with_probe<P: CommitLockProbe>(&self, commit_seq: CommitSeq, probe: &mut P) {
        let total_started = probe.start();
        match self.mode {
            PublicationMode::Mutex => self.publish_mutex(commit_seq, probe),
            PublicationMode::WaitFree => {
                self.publish_wait_free(commit_seq, probe, PUBLICATION_SPIN_ROUNDS);
            }
            PublicationMode::WaitFreeNoSpin => self.publish_wait_free(commit_seq, probe, 0),
        }
        probe.finish(CommitLockPhase::PublicationTotal, total_started);
    }

    fn publish_mutex<P: CommitLockProbe>(&self, commit_seq: CommitSeq, probe: &mut P) {
        if self.completed() >= commit_seq.0 {
            return;
        }

        let lock_wait_started = probe.start();
        let mut state = self.wait_lock.lock();
        probe.finish(CommitLockPhase::PublicationLockWait, lock_wait_started);
        let mut lock_hold_started = probe.start();
        if self.completed() >= commit_seq.0 {
            probe.finish(CommitLockPhase::PublicationLockHold, lock_hold_started);
            return;
        }

        state.ready_commits.insert(commit_seq.0);
        loop {
            let advanced = self.advance_ready_prefix(&mut state);
            if advanced && state.waiters > 0 {
                self.ready.notify_all();
            }
            if self.completed() >= commit_seq.0 {
                probe.finish(CommitLockPhase::PublicationLockHold, lock_hold_started);
                return;
            }

            state.waiters = state.waiters.saturating_add(1);
            probe.finish(CommitLockPhase::PublicationLockHold, lock_hold_started);
            let prefix_wait_started = probe.start();
            self.ready.wait(&mut state);
            probe.finish(CommitLockPhase::PublicationPrefixWait, prefix_wait_started);
            lock_hold_started = probe.start();
            state.waiters = state.waiters.saturating_sub(1);
        }
    }

    /// Advance `completed_commit` over every contiguous sequence already present
    /// in the ring. Any thread may run this; the CAS makes concurrent drains
    /// idempotent. Returns whether this call moved the watermark.
    ///
    /// `next` is never 0 (sequences start at 1) and the ring is zero-initialized,
    /// so an untouched slot can never be mistaken for a ready sequence. A slot is
    /// only written once the watermark has passed its previous occupant
    /// (`seq - PUBLICATION_RING_SLOTS`), so a stale value can never match `next`
    /// either — the ring is ABA-free without tagging.
    fn drain_ready_prefix(&self) -> bool {
        if self.ring.is_empty() {
            // `PublicationMode::Mutex` allocates no ring; the mutex path owns the
            // watermark there and never calls this.
            return false;
        }
        let mut advanced = false;
        loop {
            let current = self.completed_commit.load(Ordering::Acquire);
            let next = current.wrapping_add(1);
            let slot = usize::try_from(next & PUBLICATION_RING_MASK).unwrap_or(0);
            if self.ring[slot].load(Ordering::Acquire) != next {
                return advanced;
            }
            if self
                .completed_commit
                .compare_exchange(current, next, Ordering::SeqCst, Ordering::Acquire)
                .is_ok()
            {
                advanced = true;
            }
        }
    }

    /// Wake any parked committers after the watermark moved.
    ///
    /// The `parked` load and the `completed_commit` CAS in [`Self::drain_ready_prefix`]
    /// are both `SeqCst`, as are the parking side's `parked` increment and its
    /// `completed_commit` re-check. That total order rules out a lost wakeup:
    /// either the parker's increment precedes this load (so it is notified), or
    /// this CAS precedes the parker's re-check (so it never sleeps).
    fn notify_parked(&self) {
        if self.parked.load(Ordering::SeqCst) > 0 {
            let _state = self.wait_lock.lock();
            self.ready.notify_all();
        }
    }

    fn publish_wait_free<P: CommitLockProbe>(
        &self,
        commit_seq: CommitSeq,
        probe: &mut P,
        spin_rounds: u32,
    ) {
        let seq = commit_seq.0;
        if self.completed() >= seq {
            return;
        }

        // Claim the ring slot. It last held `seq - PUBLICATION_RING_SLOTS`, which
        // is consumed once the watermark passes it. Sequences are allocated inside
        // `commit` and published before it returns, so the number of allocated-but
        // -unpublished sequences never exceeds the number of committing threads and
        // this loop does not spin below ~1024 concurrent committers.
        let lock_wait_started = probe.start();
        while seq.saturating_sub(self.completed()) >= PUBLICATION_RING_SLOTS {
            self.drain_ready_prefix();
            std::hint::spin_loop();
        }
        probe.finish(CommitLockPhase::PublicationLockWait, lock_wait_started);

        let hold_started = probe.start();
        let slot = usize::try_from(seq & PUBLICATION_RING_MASK).unwrap_or(0);
        self.ring[slot].store(seq, Ordering::Release);
        if self.drain_ready_prefix() {
            self.notify_parked();
        }
        probe.finish(CommitLockPhase::PublicationLockHold, hold_started);
        if self.completed() >= seq {
            return;
        }

        // A predecessor is still installing. Spin briefly, then park.
        let prefix_wait_started = probe.start();
        for _ in 0..spin_rounds {
            std::hint::spin_loop();
            if self.drain_ready_prefix() {
                self.notify_parked();
            }
            if self.completed() >= seq {
                probe.finish(CommitLockPhase::PublicationPrefixWait, prefix_wait_started);
                return;
            }
        }

        let mut state = self.wait_lock.lock();
        self.parked.fetch_add(1, Ordering::SeqCst);
        while self.completed_commit.load(Ordering::SeqCst) < seq {
            self.ready.wait(&mut state);
        }
        self.parked.fetch_sub(1, Ordering::SeqCst);
        drop(state);
        probe.finish(CommitLockPhase::PublicationPrefixWait, prefix_wait_started);
    }
}

impl std::fmt::Debug for CommitPublicationGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.wait_lock.lock();
        f.debug_struct("CommitPublicationGate")
            .field("completed_commit", &self.completed())
            .field("waiters", &state.waiters)
            .field("ready_commits", &state.ready_commits.len())
            .finish_non_exhaustive()
    }
}

/// A single shard of the version store.
#[derive(Debug, Default)]
struct MvccShard {
    versions: FxHashMap<BlockNumber, ShardVersionChain>,
    /// Monotone count of installed block writes, including overwrites. Updated
    /// under this shard's installation lock, without a shared hot-path counter.
    committed_block_writes: u64,
    /// Per-shard SSI log.  Entries are kept here because SSI checks
    /// are per-block and shards are block-partitioned.
    ssi_log: Vec<CommittedTxnRecord>,
    /// Blocks in this shard whose version chain currently has >1 version — the
    /// only blocks `prune_versions_older_than` needs to visit. `install_committed_version_locked`
    /// (the sole version-add site) inserts a block here when its chain grows past
    /// 1, so this set is complete; prune drops a block once it collapses back to a
    /// single version. Lets prune skip the O(all-blocks) scan of single-version
    /// blocks (the common case under write-once/overwrite workloads, ~6% of a
    /// write-bench overwrite) and touch only O(changed) (bd-cc-prunecand).
    prune_candidates: FxHashSet<BlockNumber>,
    /// Blocks of prepared transactions whose outcome is still open. Empty
    /// unless a caller uses [`ShardedMvccStore::prepare_commit`].
    holds: FxHashMap<BlockNumber, PreparedHold>,
}

/// What prepared transactions still need from one block. A written block is
/// held exclusively; a block read under SSI is shared between readers.
#[derive(Debug, Default)]
struct PreparedHold {
    writer: Option<PreparedWriter>,
    readers: SmallVec<[TxnId; 2]>,
}

#[derive(Debug, Clone, Copy)]
struct PreparedWriter {
    txn_id: TxnId,
    /// The transaction already has an outgoing rw edge. One more incoming edge
    /// would make it the pivot of a cycle after its outcome can no longer be
    /// refused.
    has_outgoing_rw: bool,
}

/// How much of a transaction's footprint must be free of prepared holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldCheck {
    /// First-committer-wins: only its writes.
    Writes,
    /// SSI: its writes, and its reads of blocks whose prepared writer already
    /// has an outgoing edge.
    WritesAndPivotReads,
    /// Another preparation under SSI: its writes and all its reads. Two open
    /// outcomes may be published in either order, so no edge may lie between
    /// them.
    WritesAndReads,
}

type ShardVersionChain = SmallVec<[BlockVersion; 1]>;
type ShardWriteGuard<'a> = RwLockWriteGuard<'a, MvccShard>;
type ShardIndexVec = SmallVec<[usize; 4]>;
type ShardGuardVec<'a> = SmallVec<[(usize, ShardWriteGuard<'a>); 4]>;

#[derive(Debug, Clone, Copy)]
struct CommitInstallContext {
    snapshot: Snapshot,
    commit_seq: CommitSeq,
    txn_id: TxnId,
    dedup_enabled: bool,
}

/// Thread-safe, sharded MVCC version store.
///
/// Blocks are assigned to shards via `block_number.0 & shard_mask`.
/// `shard_count` is normalized to a power of two at construction, so this is
/// equivalent to modulo routing.
/// Each shard has its own `RwLock`, so writers to different block ranges
/// proceed without contention.
///
/// # Snapshot lifecycle
///
/// Use a [`SnapshotRegistry`] (from [`crate`]) alongside this store.
/// The registry tracks active snapshots; the store tracks version chains.
/// This separation avoids coupling snapshot lifecycle to the version-store
/// lock.
///
/// # Commit protocol
///
/// Transactions that touch multiple shards acquire shard locks in sorted
/// order to prevent deadlocks.
///
/// # Lock ordering invariant (bd-bky2f)
///
/// The struct holds four [`parking_lot::RwLock`]s plus a publication
/// gate `Mutex<()>`. Any code path that acquires more than one of
/// them MUST do so in this order to prevent AB-BA deadlock:
///
/// ```text
///     active_snapshots  ──→  shards  ──→  contention_metrics
///                           (per-shard,
///                            sorted index)
/// ```
///
/// `conflict_policy` is a leaf lock — only ever acquired alone, for
/// brief reads or a single write. `commit` and `commit_ssi` snapshot
/// the effective policy before acquiring shard locks, then use that
/// lock-free value during preflight. The publication gate's
/// `wait_lock` is internal to `CommitPublicationGate` and is acquired
/// after all shard locks are dropped.
///
/// Production callers comply:
///
/// | Caller             | conflict_policy | active_snapshots | shards     | contention_metrics |
/// |--------------------|-----------------|------------------|------------|---------------------|
/// | `commit`           | R (alone)       | -                | W (sorted) | R (alone, Adaptive); W (briefly) |
/// | `commit_ssi`       | R (alone)       | -                | W (sorted) | R (alone, Adaptive); W (briefly) |
/// | `prune_safe`       | -               | W                | W (per)    | -                   |
/// | `register_snapshot`| -               | W                | -          | -                   |
/// | `begin_registered` | -               | W                | -          | -                   |
/// | `release_snapshot` | -               | W                | -          | -                   |
/// | `set_conflict_policy` / `effective_policy`: leaf only       |
///
/// Acquiring `contention_metrics.write()` BEFORE
/// `active_snapshots.write()` (e.g., a hypothetical `gc_with_metrics`)
/// would deadlock against `commit`+`prune_safe` running concurrently.
/// New methods on this struct must respect the order. The
/// `lock_ordering_under_concurrent_commit_prune_and_register` test
/// exercises it under concurrent load with a watchdog timeout.
/// Number of cache-line-padded shards for [`ShardedActiveSnapshots`].
const ACTIVE_SNAPSHOT_SHARDS: usize = 32;
const ACTIVE_SNAPSHOT_SHARD_MASK: usize = ACTIVE_SNAPSHOT_SHARDS - 1;
/// Inline `(CommitSeq, refcount)` slots per shard before spilling to `BTreeMap`.
const INLINE_SNAPSHOT_SLOTS: usize = 4;

static NEXT_ACTIVE_SNAPSHOT_SHARD: AtomicUsize = AtomicUsize::new(0);

std::thread_local! {
    static THREAD_ACTIVE_SNAPSHOT_SHARD: usize = NEXT_ACTIVE_SNAPSHOT_SHARD
        .fetch_add(1, Ordering::Relaxed)
        & ACTIVE_SNAPSHOT_SHARD_MASK;
}

#[inline]
fn current_snapshot_shard_index() -> usize {
    THREAD_ACTIVE_SNAPSHOT_SHARD
        .try_with(|&idx| idx)
        .unwrap_or(0)
}

#[derive(Debug)]
struct SnapshotShardState {
    inline: [(CommitSeq, u64); INLINE_SNAPSHOT_SLOTS],
    inline_len: usize,
    overflow: BTreeMap<CommitSeq, u64>,
}

impl Default for SnapshotShardState {
    fn default() -> Self {
        Self {
            inline: [(CommitSeq(0), 0); INLINE_SNAPSHOT_SLOTS],
            inline_len: 0,
            overflow: BTreeMap::new(),
        }
    }
}

impl SnapshotShardState {
    #[inline]
    fn insert(&mut self, seq: CommitSeq) {
        for entry in &mut self.inline[..self.inline_len] {
            if entry.0 == seq {
                entry.1 = entry.1.saturating_add(1);
                return;
            }
        }
        if !self.overflow.is_empty()
            && let Some(count) = self.overflow.get_mut(&seq)
        {
            *count = count.saturating_add(1);
            return;
        }
        if self.inline_len < INLINE_SNAPSHOT_SLOTS {
            self.inline[self.inline_len] = (seq, 1);
            self.inline_len += 1;
            return;
        }
        self.overflow.insert(seq, 1);
    }

    #[inline]
    fn remove_one(&mut self, seq: CommitSeq) -> bool {
        for idx in 0..self.inline_len {
            if self.inline[idx].0 == seq {
                if self.inline[idx].1 <= 1 {
                    self.inline_len -= 1;
                    self.inline[idx] = self.inline[self.inline_len];
                } else {
                    self.inline[idx].1 -= 1;
                }
                return true;
            }
        }
        if !self.overflow.is_empty()
            && let Some(count) = self.overflow.get_mut(&seq)
        {
            if *count <= 1 {
                self.overflow.remove(&seq);
            } else {
                *count -= 1;
            }
            return true;
        }
        false
    }

    #[inline]
    fn min_seq(&self) -> Option<CommitSeq> {
        let mut min = self.inline[..self.inline_len]
            .iter()
            .map(|&(seq, _)| seq)
            .min();
        if let Some(&overflow_min) = self.overflow.keys().next() {
            min = Some(min.map_or(overflow_min, |cur| cur.min(overflow_min)));
        }
        min
    }

    #[inline]
    fn total_count(&self) -> usize {
        let mut total = 0_usize;
        for &(_, count) in &self.inline[..self.inline_len] {
            total = total.saturating_add(usize::try_from(count).unwrap_or(usize::MAX));
        }
        for &count in self.overflow.values() {
            total = total.saturating_add(usize::try_from(count).unwrap_or(usize::MAX));
        }
        total
    }

    #[cfg(test)]
    fn count_for(&self, seq: CommitSeq) -> u64 {
        for &(entry_seq, count) in &self.inline[..self.inline_len] {
            if entry_seq == seq {
                return count;
            }
        }
        self.overflow.get(&seq).copied().unwrap_or(0)
    }

    #[cfg(test)]
    fn set_count_for_test(&mut self, seq: CommitSeq, count: u64) {
        if count == 0 {
            for idx in 0..self.inline_len {
                if self.inline[idx].0 == seq {
                    self.inline_len -= 1;
                    self.inline[idx] = self.inline[self.inline_len];
                    return;
                }
            }
            self.overflow.remove(&seq);
            return;
        }
        for entry in &mut self.inline[..self.inline_len] {
            if entry.0 == seq {
                entry.1 = count;
                return;
            }
        }
        if let Some(existing) = self.overflow.get_mut(&seq) {
            *existing = count;
            return;
        }
        if self.inline_len < INLINE_SNAPSHOT_SLOTS {
            self.inline[self.inline_len] = (seq, count);
            self.inline_len += 1;
        } else {
            self.overflow.insert(seq, count);
        }
    }
}

#[repr(align(64))]
#[derive(Debug, Default)]
struct ActiveSnapshotShard {
    state: Mutex<SnapshotShardState>,
}

/// Cache-line-sharded active snapshot reference tracker for [`ShardedMvccStore`].
///
/// Each worker thread registers and releases snapshots against its own
/// cache-line-aligned shard using 4 inline zero-allocation slots, eliminating
/// global `active_snapshots.write()` contention across concurrent FUSE workers.
/// Cross-thread releases scan sibling shards one lock at a time (deadlock-free),
/// while `prune_safe` / `watermark` / `active_snapshot_count` acquire all
/// shards in strictly ascending index order (`0..ACTIVE_SNAPSHOT_SHARDS`),
/// preserving Lock-Rank 0 and exact GC linearizability.
#[derive(Debug)]
struct ShardedActiveSnapshots {
    shards: Box<[ActiveSnapshotShard]>,
}

impl Default for ShardedActiveSnapshots {
    fn default() -> Self {
        Self {
            shards: (0..ACTIVE_SNAPSHOT_SHARDS)
                .map(|_| ActiveSnapshotShard::default())
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        }
    }
}

impl ShardedActiveSnapshots {
    #[inline]
    fn register_with<T>(&self, capture: impl FnOnce() -> (T, CommitSeq)) -> T {
        let mut shard = self.shards[current_snapshot_shard_index()].state.lock();
        let (value, seq) = capture();
        shard.insert(seq);
        value
    }

    #[inline]
    fn register(&self, seq: CommitSeq) {
        let mut shard = self.shards[current_snapshot_shard_index()].state.lock();
        shard.insert(seq);
    }

    #[inline]
    fn release(&self, seq: CommitSeq) -> bool {
        let start = current_snapshot_shard_index();
        if self.shards[start].state.lock().remove_one(seq) {
            return true;
        }
        for offset in 1..ACTIVE_SNAPSHOT_SHARDS {
            let idx = (start + offset) & ACTIVE_SNAPSHOT_SHARD_MASK;
            if self.shards[idx].state.lock().remove_one(seq) {
                return true;
            }
        }
        false
    }

    #[inline]
    fn lock_all(
        &self,
    ) -> [parking_lot::MutexGuard<'_, SnapshotShardState>; ACTIVE_SNAPSHOT_SHARDS] {
        std::array::from_fn(|i| self.shards[i].state.lock())
    }

    fn watermark(&self) -> Option<CommitSeq> {
        let guards = self.lock_all();
        guards.iter().filter_map(|shard| shard.min_seq()).min()
    }

    fn total_count(&self) -> usize {
        let guards = self.lock_all();
        guards.iter().fold(0_usize, |total, shard| {
            total.saturating_add(shard.total_count())
        })
    }

    fn with_all_locked<R>(&self, f: impl FnOnce(Option<CommitSeq>) -> R) -> R {
        let guards = self.lock_all();
        let wm = guards.iter().filter_map(|shard| shard.min_seq()).min();
        f(wm)
    }

    #[cfg(test)]
    fn set_count_for_test(&self, seq: CommitSeq, count: u64) {
        self.shards[current_snapshot_shard_index()]
            .state
            .lock()
            .set_count_for_test(seq, count);
    }

    #[cfg(test)]
    fn count_for_test(&self, seq: CommitSeq) -> u64 {
        let guards = self.lock_all();
        guards
            .iter()
            .fold(0_u64, |acc, shard| acc.saturating_add(shard.count_for(seq)))
    }
}

#[derive(Debug)]
pub struct ShardedMvccStore {
    /// Per-shard version stores. **Lock-rank 1** — must only be
    /// acquired while no `contention_metrics` lock is held; may be
    /// acquired while `active_snapshots` is held. Multi-shard
    /// transactions must acquire in sorted shard-index order
    /// (enforced by `lock_shards`).
    shards: Vec<RwLock<MvccShard>>,
    /// Total number of aborted transactions since store creation.
    aborted_transactions: AtomicU64,
    /// Total number of SSI conflicts observed since store creation.
    ssi_conflicts: AtomicU64,
    /// Lock-free saturating total of committed block writes installed across
    /// all shards (kept away from the read-hot `any_version_installed` line).
    total_committed_block_writes: AtomicU64,
    shard_count: usize,
    // NOTE: `shard_mask` shares a cache line with the per-commit-written
    // next_txn/next_commit/publication_gate (report_hot_field_cache_line_layout),
    // but cache-line-isolating it is measurably NEUTRAL — a plain (non-atomic)
    // read-hot field is register-hoisted out of hot loops, so it is not re-read
    // from the invalidated line. False sharing only hurts ATOMIC reads. See the
    // 2026-07-13 negative-ledger row.
    shard_mask: u64,
    next_txn: AtomicU64,
    next_commit: AtomicU64,
    publication_gate: CommitPublicationGate,
    /// Set true the first time any commit installs a version, before that commit
    /// publishes. A read-only mount never writes, so this stays false and every
    /// `read_visible`/`read_visible_physical` returns `None` without hashing +
    /// read-locking a shard to probe an always-empty version map (bd-cc-mvccempty).
    /// Monotonic: once set it never clears (installed blocks retain their latest
    /// version). Ordering is carried by the existing publish/snapshot sync — a
    /// snapshot that can see a version was taken after that commit published, hence
    /// after this store, so a reader loading `false` provably has no visible version.
    any_version_installed: AtomicBool,
    /// Inline snapshot tracking. **Lock-rank 0** — must be acquired
    /// before `shards` and `contention_metrics`.
    active_snapshots: ShardedActiveSnapshots,
    /// Compression policy for version chains.
    compression_policy: CompressionPolicy,
    /// Conflict resolution policy (Strict / SafeMerge / Adaptive).
    /// **Leaf lock** — always acquired alone, never nested under
    /// `shards`, `active_snapshots`, or `contention_metrics`.
    conflict_policy: RwLock<ConflictPolicy>,
    /// Configuration for the adaptive expected-loss decision model.
    adaptive_config: AdaptivePolicyConfig,
    /// Runtime contention metrics tracked via EMA. **Lock-rank 2** —
    /// must be acquired last (or alone). Never acquire `shards` or
    /// `active_snapshots` while holding `contention_metrics`.
    contention_metrics: RwLock<ContentionMetrics>,
    /// Bench/test-only: force per-commit contention-metrics recording even under
    /// a fixed policy, so a same-binary A/B can reproduce the pre-gate behavior
    /// (the global `contention_metrics.write()` on every commit). Production
    /// leaves this `false` — fixed policies never read the metrics, so recording
    /// them would just serialize otherwise-disjoint parallel commits.
    force_metrics_record: AtomicBool,
    /// Epoch-based reclaimer for retired logical block versions across shards.
    ebr_reclaimer: EbrVersionReclaimer,
    /// Optional append-only evidence sink for transaction and merge decisions.
    evidence_sink: RwLock<Option<MvccEvidenceSink>>,
    /// Lock-free fast-path gate so commits skip touching `evidence_sink` when disabled.
    has_evidence_sink: AtomicBool,
    /// Reusable staging buffer for `flush_to_device_after`'s coalesced runs.
    ///
    /// A flush builds one contiguous buffer per run and drops it at the end, so a
    /// 64 MiB flush hands 16,384 pages back to the allocator and faults every one
    /// of them in again on the next flush. Counted 2026-08-27 on the bulk row:
    /// ~25,000 minor faults per 64 MiB batch, and turning the reserve off raised
    /// that to ~42,000 — the run buffer is the largest single source. Parking it
    /// here and `clear()`ing means the pages are faulted once for the life of the
    /// mount instead of once per flush.
    ///
    /// **Not a cache and not shared state** — it holds no data between flushes,
    /// only capacity. Taken out under the lock and put back after the last device
    /// write, so two concurrent flushes simply do not share it: the second finds
    /// an empty slot and allocates, exactly as before.
    flush_run_buf: Mutex<Vec<u8>>,
}

/// Largest run buffer parked for reuse in [`ShardedMvccStore::flush_run_buf`].
///
/// A buffer above this is dropped rather than kept, so one unusually large flush
/// cannot pin memory for the process lifetime. 64 MiB is the largest single run
/// the bulk-durable-write row produces, so the row that motivated the reuse is
/// covered exactly.
const FLUSH_RUN_BUF_KEEP_BYTES: usize = 64 * 1024 * 1024;

/// Keep every version needed by an in-flight checkpoint or JBD2/WAL durability
/// epoch visible to GC (`INV-MVCC-5`).
///
/// Created via [`ShardedMvccStore::pin_current_snapshot`]; automatically
/// releases its active-snapshot watermark registration on drop (including error
/// and cancellation paths).
pub struct ShardedSnapshotPin<'a> {
    store: &'a ShardedMvccStore,
    snapshot: Snapshot,
}

impl ShardedSnapshotPin<'_> {
    /// The contiguous published snapshot pinned by this durability guard.
    #[must_use]
    pub const fn snapshot(&self) -> Snapshot {
        self.snapshot
    }
}

impl Drop for ShardedSnapshotPin<'_> {
    fn drop(&mut self) {
        let _ = self.store.release_snapshot(self.snapshot);
    }
}

/// Error returned by [`ShardedMvccStore::commit_with_durability_hook`].
#[derive(Debug)]
pub enum CommitHookError<E> {
    /// MVCC validation, conflict, SSI cycle, or sequence-exhaustion failure.
    Commit(CommitError),
    /// Caller-provided durability barrier (e.g., JBD2 journal or MVCC WAL I/O)
    /// failed before MVCC visibility; no `CommitSeq` was allocated and no
    /// versions were published.
    Hook(E),
}

/// A validated transaction whose outcome is decided outside the store.
///
/// Its final block images are fixed and readable but cannot be changed, and
/// nothing of it is visible to readers. Until it is passed to
/// [`ShardedMvccStore::publish_prepared`] or
/// [`ShardedMvccStore::discard_prepared`] its blocks stay held: conflicting
/// commits fail with [`CommitError::Held`]. Dropping it without either call
/// keeps the holds for the lifetime of the store.
#[derive(Debug)]
#[must_use = "a prepared commit holds its blocks until it is published or discarded"]
pub struct PreparedCommit {
    txn_id: TxnId,
    snapshot: Snapshot,
    ssi: bool,
    writes: Vec<(BlockNumber, Vec<u8>)>,
    read_set: BTreeMap<BlockNumber, CommitSeq>,
    outgoing_rw: Option<SsiRwEdge>,
}

impl PreparedCommit {
    #[must_use]
    pub const fn txn_id(&self) -> TxnId {
        self.txn_id
    }

    /// The exact block images that publication will install, in block order.
    #[must_use]
    pub fn writes(&self) -> &[(BlockNumber, Vec<u8>)] {
        &self.writes
    }
}

#[derive(Debug, Clone, Copy)]
enum FlushMode {
    Cloned,
    Borrowed,
    Vectored,
}

impl ShardedMvccStore {
    /// Take the parked run buffer, or a fresh empty one.
    ///
    /// Returns an EMPTY buffer either way — only capacity is carried across
    /// flushes, never bytes — so a caller cannot observe a difference beyond the
    /// allocation it did not have to make.
    fn take_run_buf(&self) -> Vec<u8> {
        if !crate::flush_buf_reuse_enabled() {
            return Vec::new();
        }
        std::mem::take(&mut *self.flush_run_buf.lock())
    }

    /// Park a run buffer for the next flush, dropping it if it is oversized.
    ///
    /// Clears before parking so no flush's bytes are visible to the next one;
    /// `clear()` keeps the capacity, which is the entire point.
    fn put_run_buf(&self, mut buf: Vec<u8>) {
        if !crate::flush_buf_reuse_enabled() || buf.capacity() > FLUSH_RUN_BUF_KEEP_BYTES {
            return;
        }
        buf.clear();
        *self.flush_run_buf.lock() = buf;
    }

    /// Create a new sharded store with the given shard count.
    ///
    /// A reasonable default is `min(num_cpus, 64)`.
    #[must_use]
    pub fn new(shard_count: usize) -> Self {
        Self::with_compression_policy(shard_count, CompressionPolicy::default())
    }

    /// Create a host-sized store (`available_parallelism * 4`, bounded).
    ///
    /// This is the default constructor to prefer for high-core deployments: it
    /// creates enough independent version-store locks for 64+ core writer
    /// bursts without allowing unbounded shard metadata growth.
    #[must_use]
    pub fn for_host_parallelism() -> Self {
        Self::new(Self::host_parallelism_shard_count())
    }

    /// Recommended shard count for this host.
    #[must_use]
    pub fn host_parallelism_shard_count() -> usize {
        let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        cores
            .saturating_mul(MVCC_SHARDS_PER_CORE)
            .clamp(MIN_MVCC_SHARDS, MAX_MVCC_SHARDS)
            .next_power_of_two()
    }

    /// Create a new sharded store with an explicit ordered-publication mode.
    ///
    /// Only the synchronization used to advance the publication watermark
    /// differs between modes; see [`PublicationMode`]. Benchmarks use this to
    /// run both arms from ONE binary so an A/B cannot be confounded by codegen.
    #[must_use]
    pub fn with_publication_mode(shard_count: usize, mode: PublicationMode) -> Self {
        let mut store = Self::with_compression_policy(shard_count, CompressionPolicy::default());
        store.publication_gate = CommitPublicationGate::with_mode(mode);
        store
    }

    /// Create a new sharded store with a custom compression policy.
    #[must_use]
    pub fn with_compression_policy(shard_count: usize, policy: CompressionPolicy) -> Self {
        let shard_count = shard_count.clamp(1, MAX_MVCC_SHARDS).next_power_of_two();
        info!(shard_count, "sharded_mvcc_store: initializing");
        let shards = (0..shard_count)
            .map(|_| RwLock::new(MvccShard::default()))
            .collect();
        Self {
            shards,
            shard_count,
            shard_mask: u64::try_from(shard_count - 1).expect("shard mask fits in u64"),
            next_txn: AtomicU64::new(1),
            next_commit: AtomicU64::new(1),
            publication_gate: CommitPublicationGate::with_mode(PublicationMode::from_env()),
            any_version_installed: AtomicBool::new(false),
            active_snapshots: ShardedActiveSnapshots::default(),
            compression_policy: policy,
            conflict_policy: RwLock::new(ConflictPolicy::default()),
            adaptive_config: AdaptivePolicyConfig::default(),
            contention_metrics: RwLock::new(ContentionMetrics::default()),
            force_metrics_record: AtomicBool::new(false),
            ebr_reclaimer: EbrVersionReclaimer::default(),
            evidence_sink: RwLock::new(None),
            has_evidence_sink: AtomicBool::new(false),
            aborted_transactions: AtomicU64::new(0),
            ssi_conflicts: AtomicU64::new(0),
            total_committed_block_writes: AtomicU64::new(0),
            flush_run_buf: Mutex::new(Vec::new()),
        }
    }

    /// Enable append-only evidence recording to a JSONL ledger path.
    pub fn enable_evidence_ledger(&self, path: impl AsRef<Path>) -> FfsResult<()> {
        let sink = MvccEvidenceSink::open(path.as_ref())?;
        *self.evidence_sink.write() = Some(sink);
        self.has_evidence_sink.store(true, Ordering::Release);
        Ok(())
    }

    /// Disable evidence recording.
    pub fn disable_evidence_ledger(&self) {
        self.has_evidence_sink.store(false, Ordering::Release);
        *self.evidence_sink.write() = None;
    }

    /// Returns true if an evidence ledger sink is currently configured.
    #[must_use]
    pub fn has_evidence_ledger(&self) -> bool {
        self.has_evidence_sink.load(Ordering::Acquire)
    }

    /// Epoch-based retirement/reclamation counters for logical block versions.
    #[must_use]
    pub fn ebr_stats(&self) -> EbrVersionStats {
        self.ebr_reclaimer.stats()
    }

    /// Best-effort collection pass for deferred version reclamation.
    pub fn ebr_collect(&self) {
        self.ebr_reclaimer.collect();
    }

    /// Monotonic transaction outcome counters since store creation.
    #[must_use]
    pub fn transaction_outcome_stats(&self) -> TransactionOutcomeStats {
        TransactionOutcomeStats {
            aborted_transactions: self.aborted_transactions.load(Ordering::Relaxed),
            ssi_conflicts: self.ssi_conflicts.load(Ordering::Relaxed),
        }
    }

    /// Chain-length monitoring snapshot for logical block versions across all shards.
    #[must_use]
    pub fn block_version_stats(&self) -> BlockVersionStats {
        let chain_cap = self.compression_policy.max_chain_length;
        let critical_chain_length = chain_cap.map(|max_len| {
            let cap = max_len.max(1);
            cap.saturating_mul(4).max(cap.saturating_add(1))
        });

        let mut tracked_blocks = 0_usize;
        let mut max_chain_length = 0_usize;
        let mut chains_over_cap = 0_usize;
        let mut chains_over_critical = 0_usize;

        for shard in &self.shards {
            let shard = shard.read();
            tracked_blocks = tracked_blocks.saturating_add(shard.versions.len());
            for chain in shard.versions.values() {
                let len = chain.len();
                max_chain_length = max_chain_length.max(len);
                if let Some(cap) = chain_cap {
                    chains_over_cap += usize::from(len > cap);
                }
                if let Some(critical) = critical_chain_length {
                    chains_over_critical += usize::from(len >= critical);
                }
            }
        }

        BlockVersionStats {
            tracked_blocks,
            max_chain_length,
            chains_over_cap,
            chains_over_critical,
            chain_cap,
            critical_chain_length,
        }
    }

    /// Explicitly abort a transaction and emit an evidence entry.
    pub fn abort(&self, txn: Transaction, reason: TxnAbortReason, detail: Option<String>) {
        let txn_id = txn.id().0;
        let read_set_size = txn.read_set().len();
        let write_set_size = txn.pending_writes();
        drop(txn);
        self.emit_txn_aborted(TxnAbortedDetail {
            txn_id,
            reason,
            detail,
            read_set_size,
            write_set_size,
        });
    }

    fn append_evidence(&self, record: &EvidenceRecord, txn_id: u64) {
        if !self.has_evidence_sink.load(Ordering::Relaxed) {
            return;
        }
        if let Some(sink) = self.evidence_sink.read().as_ref() {
            sink.append(record, txn_id);
        }
    }

    fn emit_transaction_commit(
        &self,
        txn_id: u64,
        commit_seq: CommitSeq,
        write_set_size: usize,
        started: Option<Instant>,
    ) {
        if !self.has_evidence_sink.load(Ordering::Relaxed) {
            return;
        }
        let duration_us = started.map_or(0, |st| {
            u64::try_from(st.elapsed().as_micros()).unwrap_or(u64::MAX)
        });
        self.append_evidence(
            &EvidenceRecord::transaction_commit(TransactionCommitDetail {
                txn_id,
                commit_seq: commit_seq.0,
                write_set_size,
                duration_us,
            }),
            txn_id,
        );
    }

    fn emit_txn_aborted(&self, detail: TxnAbortedDetail) {
        saturating_increment_atomic(&self.aborted_transactions, Ordering::Relaxed);
        if !self.has_evidence_sink.load(Ordering::Relaxed) {
            return;
        }
        let txn_id = detail.txn_id;
        self.append_evidence(&EvidenceRecord::txn_aborted(detail), txn_id);
    }

    fn emit_serialization_conflict(
        &self,
        txn_id: u64,
        conflicting_txn: Option<u64>,
        conflict_type: &str,
    ) {
        saturating_increment_atomic(&self.ssi_conflicts, Ordering::Relaxed);
        if !self.has_evidence_sink.load(Ordering::Relaxed) {
            return;
        }
        self.append_evidence(
            &EvidenceRecord::serialization_conflict(SerializationConflictDetail {
                txn_id,
                conflicting_txn,
                conflict_type: conflict_type.to_owned(),
            }),
            txn_id,
        );
    }

    fn record_commit_abort(
        &self,
        txn_id: u64,
        read_set_size: usize,
        write_set_size: usize,
        error: &CommitError,
    ) {
        match error {
            CommitError::Conflict { .. } | CommitError::Held { .. } => {
                self.emit_txn_aborted(TxnAbortedDetail {
                    txn_id,
                    reason: TxnAbortReason::FcwConflict,
                    detail: Some(error.to_string()),
                    read_set_size,
                    write_set_size,
                });
            }
            CommitError::SsiConflict { concurrent_txn, .. } => {
                self.emit_txn_aborted(TxnAbortedDetail {
                    txn_id,
                    reason: TxnAbortReason::SsiCycle,
                    detail: Some(error.to_string()),
                    read_set_size,
                    write_set_size,
                });
                self.emit_serialization_conflict(
                    txn_id,
                    Some(concurrent_txn.0),
                    "two_edge_rw_antidependency_cycle",
                );
            }
            CommitError::ChainBackpressure { .. } => self.emit_txn_aborted(TxnAbortedDetail {
                txn_id,
                reason: TxnAbortReason::Timeout,
                detail: Some(error.to_string()),
                read_set_size,
                write_set_size,
            }),
            CommitError::DurabilityFailure { .. } => self.emit_txn_aborted(TxnAbortedDetail {
                txn_id,
                reason: TxnAbortReason::DurabilityFailure,
                detail: Some(error.to_string()),
                read_set_size,
                write_set_size,
            }),
        }
    }

    fn emit_merge_proof_checked(
        &self,
        txn_id: u64,
        block_id: u64,
        proof_variant: &str,
        valid: bool,
        rejection_reason: Option<&str>,
    ) {
        if !self.has_evidence_sink.load(Ordering::Relaxed) {
            return;
        }
        self.append_evidence(
            &EvidenceRecord::merge_proof_checked(MergeProofCheckedDetail {
                txn_id,
                block_id,
                proof_variant: proof_variant.to_owned(),
                valid,
                rejection_reason: rejection_reason.map(str::to_owned),
            }),
            txn_id,
        );
    }

    fn emit_merge_applied(
        &self,
        txn_id: u64,
        merged_block_count: usize,
        combined_write_set_bytes: usize,
        proof_variant: &str,
    ) {
        if !self.has_evidence_sink.load(Ordering::Relaxed) {
            return;
        }
        self.append_evidence(
            &EvidenceRecord::merge_applied(MergeAppliedDetail {
                txn_id,
                merged_block_count,
                combined_write_set_bytes,
                proof_variant: proof_variant.to_owned(),
            }),
            txn_id,
        );
    }

    fn emit_merge_rejected(&self, txn_id: u64, block_id: u64, proof_variant: &str, reason: &str) {
        if !self.has_evidence_sink.load(Ordering::Relaxed) {
            return;
        }
        self.append_evidence(
            &EvidenceRecord::merge_rejected(MergeRejectedDetail {
                txn_id,
                block_id,
                proof_variant: proof_variant.to_owned(),
                reason: reason.to_owned(),
            }),
            txn_id,
        );
    }

    fn emit_merge_check_and_reject(
        &self,
        txn_id: u64,
        block_id: u64,
        variant: &str,
        check_reason: &str,
        reject_reason: &str,
    ) {
        if !self.has_evidence_sink.load(Ordering::Relaxed) {
            return;
        }
        self.emit_merge_proof_checked(txn_id, block_id, variant, false, Some(check_reason));
        self.emit_merge_rejected(txn_id, block_id, variant, reject_reason);
    }

    fn maybe_emit_policy_switch(
        &self,
        prev_effective: ConflictPolicy,
        new_effective: ConflictPolicy,
        cm: &ContentionMetrics,
    ) {
        if !self.has_evidence_sink.load(Ordering::Relaxed) || prev_effective == new_effective {
            return;
        }
        let loss_strict = cm.expected_loss_strict(&self.adaptive_config);
        let loss_merge = cm.expected_loss_safe_merge(&self.adaptive_config);
        let loss_old = match prev_effective {
            ConflictPolicy::Strict => loss_strict,
            _ => loss_merge,
        };
        let loss_new = match new_effective {
            ConflictPolicy::Strict => loss_strict,
            _ => loss_merge,
        };
        let delta = loss_old - loss_new;
        self.append_evidence(
            &EvidenceRecord::policy_switched(PolicySwitchedDetail {
                from_policy: format!("{prev_effective:?}"),
                to_policy: format!("{new_effective:?}"),
                expected_loss_delta: delta,
                trigger_reason: "contention_rate_change".to_owned(),
            }),
            0,
        );
    }

    fn emit_contention_sample(&self, cm: &ContentionMetrics, effective: ConflictPolicy) {
        if !self.has_evidence_sink.load(Ordering::Relaxed) {
            return;
        }
        self.append_evidence(
            &EvidenceRecord::contention_sample(ContentionSampleDetail {
                conflict_rate: cm.conflict_rate,
                merge_success_rate: cm.merge_success_rate,
                abort_rate: cm.abort_rate,
                total_commits: cm.total_commits,
                total_conflicts: cm.total_conflicts,
                total_merges: cm.total_merges,
                total_aborts: cm.total_aborts,
                effective_policy: format!("{effective:?}"),
            }),
            0,
        );
    }

    /// Number of shards.
    #[must_use]
    pub fn shard_count(&self) -> usize {
        self.shard_count
    }

    /// Number of cache-line-aligned active snapshot shards.
    #[must_use]
    pub const fn snapshot_shard_count() -> usize {
        ACTIVE_SNAPSHOT_SHARDS
    }

    /// Peek the next commit sequence that will be allocated (intended for
    /// callers holding an external serialization lock such as WAL append).
    #[must_use]
    pub fn next_commit_seq_peek(&self) -> u64 {
        self.next_commit.load(Ordering::Acquire)
    }

    /// Peek the next transaction ID that will be allocated.
    #[must_use]
    pub fn next_txn_id_peek(&self) -> u64 {
        self.next_txn.load(Ordering::Acquire)
    }

    /// Apply a replayed WAL commit directly into the partitioned shards during
    /// startup recovery (`INV-MVCC-1`).
    ///
    /// Preserves bit-identical version histories, `current_snapshot()`, and
    /// `next_commit`/`next_txn` monotonicity relative to single-lock
    /// [`crate::persist::apply_wal_commit`].
    pub fn apply_replayed_commit(&self, commit: &crate::wal::WalCommit) {
        let target_commit = commit.commit_seq.0.saturating_add(1);
        self.next_commit.fetch_max(target_commit, Ordering::SeqCst);
        let target_txn = commit.txn_id.0.saturating_add(1);
        self.next_txn.fetch_max(target_txn, Ordering::SeqCst);

        let dedup_enabled = self.compression_policy.dedup_identical;
        let mut installed = 0_u64;
        for write in &commit.writes {
            let shard_idx = self.shard_index(write.block);
            let mut shard = self.shards[shard_idx].write();
            let version_data = Self::build_version_data(
                shard.versions.get(&write.block),
                write.data.clone(),
                dedup_enabled,
                write.block,
            );
            let new_len = {
                let versions = shard.versions.entry(write.block).or_default();
                let pos = versions.partition_point(|v| v.commit_seq <= commit.commit_seq);
                versions.insert(
                    pos,
                    BlockVersion {
                        block: write.block,
                        commit_seq: commit.commit_seq,
                        writer: commit.txn_id,
                        data: version_data,
                    },
                );
                versions.len()
            };
            shard.committed_block_writes = shard.committed_block_writes.saturating_add(1);
            if new_len == 2 {
                shard.prune_candidates.insert(write.block);
            }
            installed = installed.saturating_add(1);
        }
        if installed > 0 {
            let _ = self.total_committed_block_writes.try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |current| Some(current.saturating_add(installed)),
            );
            if !self.any_version_installed.load(Ordering::Relaxed) {
                self.any_version_installed.store(true, Ordering::Release);
            }
        }
        self.publication_gate.advance_to_replayed(commit.commit_seq);
    }

    /// Populate all shards from a validated checkpoint payload during startup
    /// recovery (`INV-MVCC-1`).
    pub fn restore_from_checkpoint_parts(
        &self,
        next_txn: u64,
        next_commit: u64,
        versions: Vec<(BlockNumber, Vec<BlockVersion>)>,
    ) {
        self.next_txn.store(next_txn, Ordering::SeqCst);
        self.next_commit.store(next_commit, Ordering::SeqCst);
        let mut installed = 0_u64;
        for (block, chain) in versions {
            if chain.is_empty() {
                continue;
            }
            let shard_idx = self.shard_index(block);
            let mut shard = self.shards[shard_idx].write();
            let len = chain.len();
            let entry = shard.versions.entry(block).or_default();
            entry.clear();
            entry.extend(chain);
            if len > 1 {
                shard.prune_candidates.insert(block);
            }
            let count_u64 = u64::try_from(len).unwrap_or(u64::MAX);
            shard.committed_block_writes = shard.committed_block_writes.saturating_add(count_u64);
            installed = installed.saturating_add(count_u64);
        }
        if installed > 0 {
            self.total_committed_block_writes
                .store(installed, Ordering::Release);
            self.any_version_installed.store(true, Ordering::Release);
        }
        self.publication_gate
            .advance_to_replayed(CommitSeq(next_commit.saturating_sub(1)));
    }

    /// Capture a consistent, block-sorted snapshot of all version chains and
    /// monotonic counters across all shards (acquiring all shard read locks in
    /// strictly ascending order to prevent deadlock).
    #[must_use]
    pub fn snapshot_all_versions_sorted(
        &self,
    ) -> (u64, u64, Vec<(BlockNumber, Vec<BlockVersion>)>) {
        let (next_txn, next_commit, out, ()) =
            self.snapshot_all_versions_sorted_while_locked(|| ());
        (next_txn, next_commit, out)
    }

    /// Like [`Self::snapshot_all_versions_sorted`], but invokes `on_locked`
    /// while all shard read guards are held (strictly rank 0) so callers such
    /// as [`crate::persist::PersistentShardedMvccStore::checkpoint`] can
    /// acquire rank-1 locks (e.g., `wal.read()`) without violating canonical
    /// `shards -> wal -> stats` lock ordering.
    pub fn snapshot_all_versions_sorted_while_locked<T>(
        &self,
        on_locked: impl FnOnce() -> T,
    ) -> (u64, u64, Vec<(BlockNumber, Vec<BlockVersion>)>, T) {
        let guards: Vec<_> = self.shards.iter().map(RwLock::read).collect();
        let locked_val = on_locked();
        let next_txn = self.next_txn.load(Ordering::Acquire);
        let next_commit = self.next_commit.load(Ordering::Acquire);
        let mut out: Vec<(BlockNumber, Vec<BlockVersion>)> = Vec::new();
        for guard in &guards {
            for (&block, chain) in &guard.versions {
                out.push((block, chain.to_vec()));
            }
        }
        drop(guards);
        out.sort_unstable_by_key(|(block, _)| *block);
        (next_txn, next_commit, out, locked_val)
    }

    /// Set the conflict resolution policy.
    pub fn set_conflict_policy(&self, policy: ConflictPolicy) {
        *self.conflict_policy.write() = policy;
    }

    /// Returns the current conflict policy.
    #[must_use]
    pub fn conflict_policy(&self) -> ConflictPolicy {
        *self.conflict_policy.read()
    }

    /// Returns a snapshot of current contention metrics.
    #[must_use]
    pub fn contention_metrics(&self) -> ContentionMetrics {
        *self.contention_metrics.read()
    }

    /// The effective policy for the next commit: resolves `Adaptive` to a
    /// concrete `Strict` or `SafeMerge` based on current contention metrics.
    #[must_use]
    pub fn effective_policy(&self) -> ConflictPolicy {
        let policy = *self.conflict_policy.read();
        match policy {
            ConflictPolicy::Adaptive => self
                .contention_metrics
                .read()
                .select_policy(&self.adaptive_config),
            other => other,
        }
    }

    /// The effective policy for the next commit AND whether its contention
    /// metrics must be maintained. Only [`ConflictPolicy::Adaptive`] consumes
    /// the metrics (`effective_policy` reads them to select a strategy; no
    /// production caller reads them otherwise), so under a fixed policy the
    /// per-commit `contention_metrics.write()` — a GLOBAL lock that serializes
    /// every otherwise-disjoint parallel commit across all shards — is pure
    /// unread telemetry and is skipped. One `conflict_policy` read answers both.
    fn commit_policy(&self) -> (ConflictPolicy, bool) {
        let configured = *self.conflict_policy.read();
        match configured {
            ConflictPolicy::Adaptive => (
                self.contention_metrics
                    .read()
                    .select_policy(&self.adaptive_config),
                true,
            ),
            other => (
                other,
                self.force_metrics_record
                    .load(std::sync::atomic::Ordering::Relaxed),
            ),
        }
    }

    /// Bench/test hook: force contention-metrics recording under a fixed policy,
    /// reproducing the pre-gate per-commit `contention_metrics.write()` so a
    /// same-binary A/B can measure the eliminated global-lock serialization.
    #[doc(hidden)]
    pub fn set_force_metrics_record(&self, on: bool) {
        self.force_metrics_record
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Map a block number to its shard index.
    #[inline]
    fn shard_index(&self, block: BlockNumber) -> usize {
        usize::try_from(block.0 & self.shard_mask).expect("masked shard index fits in usize")
    }

    fn latest_payload_matches(versions: &[BlockVersion], bytes: &[u8]) -> bool {
        versions.len().checked_sub(1).is_some_and(|last_idx| {
            compression::resolve_data_with(versions, last_idx, |v| &v.data)
                .is_some_and(|existing| existing == bytes)
        })
    }

    fn build_version_data(
        existing_versions: Option<&ShardVersionChain>,
        bytes: Vec<u8>,
        dedup_enabled: bool,
        block: BlockNumber,
    ) -> VersionData {
        if dedup_enabled
            && existing_versions
                .is_some_and(|versions| Self::latest_payload_matches(versions, bytes.as_slice()))
        {
            trace!(
                block = block.0,
                bytes_saved = bytes.len(),
                "sharded_version_dedup"
            );
            VersionData::Identical
        } else {
            VersionData::full(bytes)
        }
    }

    fn make_chain_head_full(versions: &mut [BlockVersion], keep_from: usize) {
        if keep_from < versions.len()
            && versions[keep_from].data.is_identical()
            && let Some(full_data) =
                compression::resolve_data_with(versions, keep_from, |v| &v.data)
        {
            // `resolve_data_with` returns `Cow::Owned` for any compressed
            // version; move that decompressed Vec out instead of cloning it
            // (matches the already-corrected twin in lib.rs make_chain_head_full).
            let full_data = full_data.into_owned();
            versions[keep_from].data = VersionData::full(full_data);
        }
    }

    fn latest_commit_seq_in_shard(shard: &MvccShard, block: BlockNumber) -> CommitSeq {
        shard
            .versions
            .get(&block)
            .and_then(|versions| versions.last())
            .map_or(CommitSeq(0), |version| version.commit_seq)
    }

    fn latest_published_commit_seq_in_shard(
        shard: &MvccShard,
        block: BlockNumber,
        published_high: CommitSeq,
    ) -> CommitSeq {
        shard
            .versions
            .get(&block)
            .and_then(|versions| {
                crate::newest_visible_index(versions, published_high)
                    .map(|idx| versions[idx].commit_seq)
            })
            .unwrap_or(CommitSeq(0))
    }

    /// Preflight validity check for a same-block FCW conflict: may the staged
    /// write commit (no conflict, or a valid merge against the latest version)?
    /// Returns `Ok(())` to proceed, `Err(Conflict)` to abort.
    ///
    /// Unlike the install path (`merged_write_bytes_locked`) this does NOT build
    /// the merged block — the preflight only needs a yes/no answer, and building
    /// the merged buffer here (discarded, then rebuilt at install) wastes a
    /// block-sized allocation + copy per conflicting block under the shard lock.
    /// `merge_valid == merge_bytes(..).is_some()`, so the gate is unchanged.
    fn check_write_mergeable_locked(
        txn: &Transaction,
        block: BlockNumber,
        shard: &MvccShard,
    ) -> Result<(), CommitError> {
        let staged = txn
            .staged_write(block)
            .ok_or_else(|| CommitError::DurabilityFailure {
                detail: format!("write_set keys must have staged bytes: {block:?}"),
            })?;
        let observed = Self::latest_commit_seq_in_shard(shard, block);
        if observed <= txn.snapshot().high {
            return Ok(());
        }

        let proof = txn.merge_proof(block).cloned().unwrap_or_default();
        // A freshly-allocated block (two concurrent creates writing disjoint inode
        // slots / group descriptors) has NO version at the shared snapshot, so the
        // version chain yields an empty base and the range-overlay merge would
        // spuriously reject on a length mismatch. Fall back to the base bytes the
        // committing txn recorded during its RMW — the on-disk content both writers
        // patched from, i.e. the true common ancestor (bd-bhh0i; the single-store
        // path fixed the same way at `MvccStore::resolved_write_*`).
        let base = shard
            .versions
            .get(&block)
            .and_then(|versions| {
                resolve_version_bytes_cow_at_or_before(versions, txn.snapshot().high)
            })
            .or_else(|| txn.staged_base(block).map(std::borrow::Cow::Borrowed))
            .unwrap_or_default();
        let latest = shard
            .versions
            .get(&block)
            .and_then(|versions| resolve_version_bytes_cow_at_or_before(versions, observed))
            .unwrap_or_default();
        if proof.merge_valid(&base, &latest, staged) {
            Ok(())
        } else {
            // bd-y2t0r: capture WHY a merge was refused, not just that it was.
            // The surviving conflict on that bead is a refusal despite both
            // writers declaring disjoint inode slots, and the two live
            // explanations need different fixes: an empty or short `base` means
            // ancestor resolution failed (the prune class), whereas full-length
            // buffers with a range proof means the ranges themselves were not
            // disjoint in BYTE terms. The lengths distinguish those immediately
            // and are otherwise invisible — the validators log their reason
            // through `tracing`, which nothing captures under a parallel test
            // suite (measured: a `RUST_LOG` run on that gate observed nothing
            // because no subscriber is installed).
            crate::record_merge_refusal(&proof, base.len(), latest.len(), staged.len());
            Err(CommitError::Conflict {
                block,
                snapshot: txn.snapshot().high,
                observed,
            })
        }
    }

    fn lock_shards(&self, shard_indices: &[usize]) -> ShardGuardVec<'_> {
        shard_indices
            .iter()
            .map(|&idx| (idx, self.shards[idx].write()))
            .collect()
    }

    /// Refuse a transaction that meets a block of a prepared transaction whose
    /// outcome is still open. No merge proof lifts a hold: publication installs
    /// exactly the images that were prepared.
    fn check_holds_locked(
        &self,
        txn: &Transaction,
        shard_guards: &[(usize, ShardWriteGuard<'_>)],
        check: HoldCheck,
    ) -> Result<(), CommitError> {
        if shard_guards.iter().all(|(_, shard)| shard.holds.is_empty()) {
            return Ok(());
        }
        let hold = |block: BlockNumber| {
            let shard_idx = self.shard_index(block);
            shard_guards
                .binary_search_by_key(&shard_idx, |(idx, _)| *idx)
                .ok()
                .and_then(|pos| shard_guards[pos].1.holds.get(&block))
        };
        for &block in txn.write_set().keys() {
            let holder = hold(block).and_then(|held| {
                held.writer
                    .map(|writer| writer.txn_id)
                    .or_else(|| held.readers.first().copied())
            });
            if let Some(holder) = holder {
                return Err(CommitError::Held { block, holder });
            }
        }
        if check == HoldCheck::Writes {
            return Ok(());
        }
        for &block in txn.read_set().keys() {
            if let Some(writer) = hold(block).and_then(|held| held.writer)
                && (check == HoldCheck::WritesAndReads || writer.has_outgoing_rw)
            {
                return Err(CommitError::Held {
                    block,
                    holder: writer.txn_id,
                });
            }
        }
        Ok(())
    }

    fn preflight_fcw_locked(
        &self,
        txn: &Transaction,
        shard_guards: &[(usize, ShardWriteGuard<'_>)],
        holds: HoldCheck,
        effective: ConflictPolicy,
        record_metrics: bool,
        merge_log_event: &'static str,
    ) -> Result<(), CommitError> {
        self.check_holds_locked(txn, shard_guards, holds)?;
        let mut had_conflict = false;
        let mut merge_succeeded = false;
        let has_evidence = self.has_evidence_sink.load(Ordering::Relaxed);
        let mut merged_block_count: usize = 0;
        let mut combined_write_bytes: usize = 0;
        let mut merge_variants: BTreeSet<&'static str> = BTreeSet::new();

        for &block in txn.write_set().keys() {
            let shard_idx = self.shard_index(block);
            let Some(shard) = shard_guards
                .binary_search_by_key(&shard_idx, |(idx, _)| *idx)
                .ok()
                .map(|pos| &shard_guards[pos].1)
            else {
                return Err(CommitError::DurabilityFailure {
                    detail: "shard guard missing".into(),
                });
            };
            let latest = Self::latest_commit_seq_in_shard(shard, block);
            if latest > txn.snapshot().high {
                had_conflict = true;
                let variant = txn
                    .merge_proof(block)
                    .map_or("Unsafe", merge_proof_variant_name);

                // Under Strict policy, any conflict is an immediate abort.
                if effective == ConflictPolicy::Strict {
                    self.emit_merge_check_and_reject(
                        txn.id().0,
                        block.0,
                        variant,
                        "strict_policy_rejects_all_merges",
                        "strict_fcw_conflict",
                    );
                    if record_metrics {
                        let mut cm = self.contention_metrics.write();
                        cm.record_commit(self.adaptive_config.ema_alpha, true, false, true);
                        let next_policy = cm.select_policy(&self.adaptive_config);
                        cm.last_selected = Some(next_policy);
                        let cm_snap = *cm;
                        drop(cm);
                        self.maybe_emit_policy_switch(effective, next_policy, &cm_snap);
                    }
                    return Err(CommitError::Conflict {
                        block,
                        snapshot: txn.snapshot().high,
                        observed: latest,
                    });
                }

                // SafeMerge: attempt merge-proof resolution (validity only; the
                // merged block is (re)built at install by merged_write_bytes_locked).
                if Self::check_write_mergeable_locked(txn, block, shard).is_ok() {
                    merge_succeeded = true;
                    if has_evidence {
                        let bytes_len = txn.staged_write(block).map_or(0, <[u8]>::len);
                        merged_block_count += 1;
                        combined_write_bytes += bytes_len;
                        merge_variants.insert(variant);
                        self.emit_merge_proof_checked(txn.id().0, block.0, variant, true, None);
                    }
                    debug!(
                        block = block.0,
                        merge_proof = ?txn.merge_proof(block),
                        snapshot_commit_seq = txn.snapshot().high.0,
                        observed_commit_seq = latest.0,
                        policy = ?effective,
                        "{merge_log_event}"
                    );
                } else {
                    self.emit_merge_check_and_reject(
                        txn.id().0,
                        block.0,
                        variant,
                        "merge_bytes_returned_none",
                        "merge_validation_failed",
                    );
                    if record_metrics {
                        let mut cm = self.contention_metrics.write();
                        cm.record_commit(self.adaptive_config.ema_alpha, true, false, true);
                        let next_policy = cm.select_policy(&self.adaptive_config);
                        cm.last_selected = Some(next_policy);
                        let cm_snap = *cm;
                        drop(cm);
                        self.maybe_emit_policy_switch(effective, next_policy, &cm_snap);
                    }
                    return Err(CommitError::Conflict {
                        block,
                        snapshot: txn.snapshot().high,
                        observed: latest,
                    });
                }
            }
        }

        if has_evidence && merged_block_count > 0 {
            let variants_joined: String = merge_variants.into_iter().collect::<Vec<_>>().join("+");
            self.emit_merge_applied(
                txn.id().0,
                merged_block_count,
                combined_write_bytes,
                &variants_joined,
            );
        }

        // Record successful preflight (no abort). Under a fixed conflict policy
        // nothing reads these metrics (only Adaptive's `effective_policy` does),
        // so skip the global `contention_metrics` write lock entirely — it would
        // otherwise serialize every parallel commit across all shards on the hot
        // path even though its output (`last_selected`) is never consumed.
        if record_metrics {
            let mut cm = self.contention_metrics.write();
            cm.record_commit(
                self.adaptive_config.ema_alpha,
                had_conflict,
                merge_succeeded,
                false,
            );
            let next_policy = cm.select_policy(&self.adaptive_config);
            cm.last_selected = Some(next_policy);
            let cm_snap = *cm;
            drop(cm);
            self.maybe_emit_policy_switch(effective, next_policy, &cm_snap);
            if cm_snap.total_commits.is_multiple_of(100) && cm_snap.total_commits > 0 {
                self.emit_contention_sample(&cm_snap, next_policy);
            }
        }
        Ok(())
    }

    fn merged_write_bytes_locked(
        shard: &MvccShard,
        block: BlockNumber,
        snapshot: Snapshot,
        bytes: Vec<u8>,
        merge_proof: Option<&MergeProof>,
        staged_base: Option<&[u8]>,
    ) -> Vec<u8> {
        let observed = Self::latest_commit_seq_in_shard(shard, block);
        if observed <= snapshot.high {
            return bytes;
        }

        let proof = merge_proof.cloned().unwrap_or_default();
        // Same freshly-allocated-block base fallback as the preflight
        // (`check_write_mergeable_locked`): install must rebuild the merged block
        // from the SAME common ancestor the preflight validated against, or a
        // disjoint-slot merge that the gate accepted would install unmerged bytes
        // (clobbering the concurrent writer's slot) via the `merge_bytes` None
        // fallback below (bd-bhh0i).
        let base = shard
            .versions
            .get(&block)
            .and_then(|versions| resolve_version_bytes_cow_at_or_before(versions, snapshot.high))
            .or_else(|| staged_base.map(std::borrow::Cow::Borrowed))
            .unwrap_or_default();
        let latest = shard
            .versions
            .get(&block)
            .and_then(|versions| resolve_version_bytes_cow_at_or_before(versions, observed))
            .unwrap_or_default();
        proof
            .merge_bytes(&base, &latest, &bytes)
            .unwrap_or_else(|| {
                tracing::error!("preflight missed an unmergeable conflict on block {block:?}");
                bytes.clone()
            })
    }

    fn install_resolved_version_locked(
        shard: &mut MvccShard,
        block: BlockNumber,
        version_bytes: Vec<u8>,
        ctx: CommitInstallContext,
    ) {
        let version_data = Self::build_version_data(
            shard.versions.get(&block),
            version_bytes,
            ctx.dedup_enabled,
            block,
        );
        let versions = shard.versions.entry(block).or_default();
        let pos = versions.partition_point(|v| v.commit_seq < ctx.commit_seq);
        versions.insert(
            pos,
            BlockVersion {
                block,
                commit_seq: ctx.commit_seq,
                writer: ctx.txn_id,
                data: version_data,
            },
        );
        shard.committed_block_writes = shard.committed_block_writes.saturating_add(1);
        // Record the block as a prune candidate the moment its chain FIRST crosses
        // to 2 versions. Installs add one version at a time, so every multi-version
        // chain passes through `len == 2` exactly once per episode — inserting only
        // then (not on every 2→3→… install to an already-tracked block) keeps this
        // near-free on the hot path while still catching every prunable block; prune
        // drops a block once it collapses back to 1 version (bd-cc-prunecand).
        if versions.len() == 2 {
            shard.prune_candidates.insert(block);
        }
    }

    fn install_committed_version_locked(
        shard: &mut MvccShard,
        block: BlockNumber,
        bytes: Vec<u8>,
        merge_proof: Option<&MergeProof>,
        staged_base: Option<&[u8]>,
        ctx: CommitInstallContext,
    ) {
        let version_bytes = Self::merged_write_bytes_locked(
            shard,
            block,
            ctx.snapshot,
            bytes,
            merge_proof,
            staged_base,
        );
        Self::install_resolved_version_locked(shard, block, version_bytes, ctx);
    }

    fn ssi_shards_for_txn(&self, txn: &Transaction) -> ShardIndexVec {
        let mut shard_indices: ShardIndexVec = txn
            .write_set()
            .keys()
            .chain(txn.read_set().keys())
            .map(|block| self.shard_index(*block))
            .collect();
        shard_indices.sort_unstable();
        shard_indices.dedup();
        shard_indices
    }

    fn validate_ssi_read_set_locked(
        &self,
        txn: &Transaction,
        shard_guards: &[(usize, ShardWriteGuard<'_>)],
    ) -> Result<Option<SsiRwEdge>, CommitError> {
        for block in txn.read_set().keys().chain(txn.write_set().keys()) {
            let shard_idx = self.shard_index(*block);
            if shard_guards
                .binary_search_by_key(&shard_idx, |(idx, _)| *idx)
                .is_err()
            {
                return Err(CommitError::DurabilityFailure {
                    detail: "shard guard missing".into(),
                });
            }
        }

        let mut records = BTreeMap::new();
        for (_, shard) in shard_guards {
            for record in shard.ssi_log.iter().rev() {
                if record.commit_seq <= txn.snapshot().high {
                    break;
                }
                records
                    .entry((record.commit_seq.0, record.txn_id.0))
                    .or_insert_with(|| record.clone());
            }
        }

        let (_checks_performed, dangerous_structure) =
            detect_ssi_dangerous_structure(txn, records.values());
        if let Some(dangerous_structure) = dangerous_structure {
            dangerous_structure.emit_logs(txn.id());
            return Err(dangerous_structure.to_commit_error());
        }

        Ok(earliest_ssi_outgoing(txn, records.values()))
    }

    fn append_ssi_record_locked(
        shard_guards: &mut [(usize, ShardWriteGuard<'_>)],
        record: &CommittedTxnRecord,
    ) {
        for (_, shard) in shard_guards {
            shard.ssi_log.push(record.clone());
        }
    }

    /// The current snapshot (latest committed version).
    #[must_use]
    pub fn current_snapshot(&self) -> Snapshot {
        let high = self.publication_gate.completed();
        Snapshot {
            high: CommitSeq(high),
        }
    }

    fn next_commit_seq(&self) -> Result<CommitSeq, CommitError> {
        // `fetch_update` (a checked CAS loop) is retained over a wait-free
        // `fetch_add`: the counter is BOUNDED (must error, not wrap, on
        // exhaustion — a wrapped commit seq breaks monotonicity), and a
        // conditional increment fundamentally needs compare-exchange. See the
        // 2026-07-13 negative-ledger row: the wait-free variant's isolated win is
        // real but end-to-end negligible (this atomic is <0.5% of a commit).
        match self
            .next_commit
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                current.checked_add(1)
            }) {
            Ok(prev) => Ok(CommitSeq(prev)),
            Err(current) => Err(CommitError::DurabilityFailure {
                detail: format!("commit sequence exhausted at {current}"),
            }),
        }
    }

    fn next_txn_id(&self) -> Result<TxnId, CommitError> {
        match self
            .next_txn
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                if (1..u64::MAX).contains(&current) {
                    Some(current + 1)
                } else {
                    None
                }
            }) {
            Ok(prev) => Ok(TxnId(prev)),
            Err(current) => Err(CommitError::DurabilityFailure {
                detail: format!("transaction id exhausted at {current}"),
            }),
        }
    }

    /// Begin a new transaction at the current snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`CommitError::DurabilityFailure`] if the transaction ID
    /// allocator is exhausted or has reached an invalid sentinel state.
    pub fn try_begin(&self) -> Result<Transaction, CommitError> {
        let id = self.next_txn_id()?;
        let snapshot = self.current_snapshot();
        Ok(Transaction::new(id, snapshot))
    }

    /// Begin a new transaction at the current snapshot.
    ///
    /// If the transaction ID allocator is exhausted, this compatibility entry
    /// point returns a sentinel transaction that [`Self::commit`] rejects before
    /// any writes are installed. Use [`Self::try_begin`] when callers need to
    /// handle exhaustion explicitly at begin time.
    pub fn begin(&self) -> Transaction {
        self.try_begin()
            .unwrap_or_else(|_| Transaction::new(TxnId(u64::MAX), self.current_snapshot()))
    }

    /// Begin a transaction and pin its snapshot under the lock used by GC.
    /// The caller must release the snapshot after the request ends, including
    /// after commit or abort. Transaction ID exhaustion follows [`Self::begin`].
    #[must_use]
    pub fn begin_registered(&self) -> Transaction {
        self.active_snapshots.register_with(|| {
            let txn = self.begin();
            let high = txn.snapshot().high;
            (txn, high)
        })
    }

    /// The latest commit sequence for a block (per-shard query).
    #[must_use]
    pub fn latest_commit_seq(&self, block: BlockNumber) -> CommitSeq {
        let shard_idx = self.shard_index(block);
        let shard = self.shards[shard_idx].read();
        let published_high = CommitSeq(self.publication_gate.completed());
        Self::latest_published_commit_seq_in_shard(&shard, block, published_high)
    }

    /// Read the version of `block` visible at `snapshot`.
    #[must_use]
    pub fn read_visible(&self, block: BlockNumber, snapshot: Snapshot) -> Option<Vec<u8>> {
        // No version has ever been installed (read-only mount): skip the shard hash
        // + read-lock + empty-map probe entirely (bd-cc-mvccempty).
        if !self.any_version_installed.load(Ordering::Acquire) {
            return None;
        }
        let shard_idx = self.shard_index(block);
        let shard = self.shards[shard_idx].read();
        // Newest-first check then O(log n) binary search over the ascending
        // `commit_seq` chain (via `newest_visible_index`), instead of an O(n)
        // reverse linear scan — identical result for any ascending chain
        // (`newest_visible_index_by_matches_reverse_scan_iso`), but a reader
        // holding the GC watermark down no longer pays a per-read walk past
        // every newer version. Mirrors `read_visible_physical`.
        shard
            .versions
            .get(&block)
            .and_then(|versions| crate::resolve_version_bytes_at_or_before(versions, snapshot.high))
    }

    /// Read the visible version of `block` as a [`ffs_block::BlockBuf`]
    /// (bd-cc-shardread). Mirrors [`Self::read_visible`] but shares
    /// uncompressed `VersionData::Full` storage instead of cloning through an
    /// owned `Vec`, completing the read interface the OpenFs store needs.
    /// Byte-identical to `read_visible` wrapped in a `BlockBuf` (verified by
    /// `sharded_read_visible_block_buf_shares_full_version_storage`).
    #[must_use]
    pub fn read_visible_block_buf(
        &self,
        block: BlockNumber,
        snapshot: Snapshot,
    ) -> Option<ffs_block::BlockBuf> {
        self.read_visible_block_buf_with_seq(block, snapshot)
            .map(|(buf, _)| buf)
    }

    /// Read the visible version of `block` at `snapshot` together with the
    /// exact [`CommitSeq`] that produced those bytes (used by SSI read-set
    /// tracking on `OpenFs` without a second shard lock acquisition).
    #[must_use]
    pub fn read_visible_block_buf_with_seq(
        &self,
        block: BlockNumber,
        snapshot: Snapshot,
    ) -> Option<(ffs_block::BlockBuf, CommitSeq)> {
        // Mirror `read_visible`'s empty-store fast path (bd-cc-mvccempty): with no
        // version ever installed (read-only mount), skip the shard hash + read-lock
        // + empty-map probe — the result is `None` either way (no map holds `block`).
        if !self.any_version_installed.load(Ordering::Acquire) {
            return None;
        }
        let shard_idx = self.shard_index(block);
        let shard = self.shards[shard_idx].read();
        shard.versions.get(&block).and_then(|versions| {
            let idx = crate::newest_visible_index(versions, snapshot.high)?;
            let buf = compression::resolve_block_buf_with(versions, idx, |version| &version.data)?;
            Some((buf, versions[idx].commit_seq))
        })
    }

    /// Resolve the visible PHYSICAL block for a logical block (bd-cc-shardread).
    /// The sharded store backs the no-COW ext4 write path and does NOT track COW
    /// physical remapping, so a visible logical block maps to itself — exactly the
    /// behaviour of `MvccStore::read_visible_physical` when a block has no
    /// `physical_versions` chain (its documented fallback). A cheap existence
    /// check (no byte resolution) under the shard read lock.
    #[must_use]
    pub fn read_visible_physical(
        &self,
        logical: BlockNumber,
        snapshot: Snapshot,
    ) -> Option<BlockNumber> {
        if !self.any_version_installed.load(Ordering::Acquire) {
            return None;
        }
        let shard = self.shards[self.shard_index(logical)].read();
        shard
            .versions
            .get(&logical)
            .and_then(|versions| crate::newest_visible_index(versions, snapshot.high))
            .map(|_| logical)
    }

    /// Durable checkpoint (bd-cc-shardflush): write the visible-at-current-snapshot
    /// version of every block across all shards to `device`, coalescing contiguous
    /// runs into one ranged `write_contiguous_blocks` each (mirrors
    /// `MvccStore::flush_to_device` / bd-ryqep over the sharded layout — same
    /// bytes/locations). A CONSISTENT checkpoint up to `current_snapshot().high`:
    /// each shard is read under its own lock, and `snapshot.high` bounds visibility
    /// so the result is a coherent prefix; concurrent commits beyond `high` land in
    /// the next checkpoint (and the WAL). Completes the OpenFs store interface so the
    /// sharded store is wireable.
    pub fn flush_to_device<D: BlockDevice>(&self, cx: &Cx, device: &D) -> FfsResult<usize> {
        self.flush_to_device_after(cx, device, CommitSeq(0))
            .map(|(flushed, _)| flushed)
    }

    /// Flush versions committed after `flushed_through` and return the snapshot
    /// through which the device is durable.
    ///
    /// The caller must serialize calls and advance its watermark only after this
    /// method succeeds. Keeping that cursor at the filesystem/device boundary
    /// lets the public [`Self::flush_to_device`] retain its full-checkpoint
    /// semantics for callers that supply unrelated devices.
    pub fn flush_to_device_after<D: BlockDevice>(
        &self,
        cx: &Cx,
        device: &D,
        flushed_through: CommitSeq,
    ) -> FfsResult<(usize, CommitSeq)> {
        let mode = if crate::flush_vectored_enabled() {
            FlushMode::Vectored
        } else if crate::flush_borrow_enabled() {
            FlushMode::Borrowed
        } else {
            FlushMode::Cloned
        };
        self.flush_to_device_after_with_mode(cx, device, flushed_through, mode)
    }

    fn flush_to_device_after_with_mode<D: BlockDevice>(
        &self,
        cx: &Cx,
        device: &D,
        flushed_through: CommitSeq,
        mode: FlushMode,
    ) -> FfsResult<(usize, CommitSeq)> {
        // Capture and registration must be atomic with respect to GC. A plain
        // current_snapshot() followed by registration leaves a window in which
        // pruning can remove versions that this checkpoint still needs.
        let snapshot_pin = self.pin_current_snapshot();
        let snapshot = snapshot_pin.snapshot();
        if snapshot.high <= flushed_through {
            return Ok((0, snapshot.high));
        }
        // 2026-08-27: BORROW PATH (`FFS_MVCC_FLUSH_BORROW`, default OFF). The clone
        // below exists only because the shard lock is released before the coalescing
        // loop; measured at 10.77% of daemon CPU plus one allocation per block. This
        // variant collects block numbers first (no copy), then re-resolves each block
        // under its own shard's read lock and appends the BORROWED bytes straight into
        // the run buffer, dropping the lock before every device write.
        // The pin outlives every path, including device errors and cancellation.
        // In particular, the two-pass paths may resolve a later block only after
        // an earlier device write allowed another writer to overwrite and prune.
        match mode {
            FlushMode::Vectored => {
                return self.flush_to_device_after_vectored(cx, device, flushed_through, snapshot);
            }
            FlushMode::Borrowed => {
                return self.flush_to_device_after_borrowed(cx, device, flushed_through, snapshot);
            }
            FlushMode::Cloned => {}
        }

        // Collect visible (block, bytes) across all shards (each under its read lock,
        // briefly), then sort + coalesce + write holding no shard lock.
        let mut items: Vec<(BlockNumber, Vec<u8>)> = Vec::new();
        for shard in &self.shards {
            let shard = shard.read();
            for (block, versions) in &shard.versions {
                let Some(idx) = crate::newest_visible_index(versions, snapshot.high) else {
                    continue;
                };
                if versions[idx].commit_seq <= flushed_through {
                    continue;
                }
                if let Some(bytes) = compression::resolve_data_with(versions, idx, |v| &v.data)
                    .map(std::borrow::Cow::into_owned)
                {
                    items.push((*block, bytes));
                }
            }
        }
        items.sort_unstable_by_key(|(block, _)| block.0);

        let mut flushed = 0_usize;
        let mut run_start: Option<BlockNumber> = None;
        let mut run_next: u64 = 0;
        let mut run_buf: Vec<u8> = self.take_run_buf();
        // 2026-08-27: one `reserve` instead of a realloc chain. The longest possible run
        // is every block in `items`, and that total is already materialized, so
        // this cannot reserve more than the call is about to touch. Measured at
        // 17.58% of daemon CPU on the bulk-durable-write row; see
        // `ffs_mvcc::flush_run_reserve_enabled`.
        if crate::flush_run_reserve_enabled() {
            run_buf.reserve(items.iter().map(|(_, data)| data.len()).sum());
        }
        for (block, data) in &items {
            let continues = run_start.is_some() && block.0 == run_next;
            if !continues {
                if let Some(start) = run_start.take() {
                    device.write_contiguous_blocks(cx, start, &run_buf)?;
                    run_buf.clear();
                }
                run_start = Some(*block);
            }
            run_buf.extend_from_slice(data);
            run_next = block.0.saturating_add(1);
            flushed += 1;
        }
        if let Some(start) = run_start.take() {
            device.write_contiguous_blocks(cx, start, &run_buf)?;
        }
        self.put_run_buf(run_buf);
        if flushed > 0 {
            device.sync(cx)?;
        }
        Ok((flushed, snapshot.high))
    }

    /// One owner per block, no coalescing copy at all (`FFS_MVCC_FLUSH_VECTORED`).
    ///
    /// The borrowed walk still builds `run_buf` — it appends every block's bytes
    /// into one contiguous buffer so the device can take a single ranged write.
    /// Measured 2026-08-27 that copy is **~10.5 percentage points of daemon CPU**
    /// on the bulk-durable-write row, and it is pure: `VersionData::Full` is
    /// already an `Arc<AlignedVec>`, so the flush can clone the handle, drop the
    /// shard lock exactly as it does today, and hand the device a gather list.
    /// `pwritev` over that list beat `memcpy`+`pwrite` by `~1.28x` at the syscall
    /// layer (`scripts/perf/bulk_durable_write_ab/iovprobe.c`).
    ///
    /// Compressed and `Identical` versions resolve to owned bytes and keep an
    /// owned chunk; they are not the bulk path.
    fn flush_to_device_after_vectored<D: BlockDevice>(
        &self,
        cx: &Cx,
        device: &D,
        flushed_through: CommitSeq,
        snapshot: Snapshot,
    ) -> FfsResult<(usize, CommitSeq)> {
        enum FlushChunk {
            Shared(std::sync::Arc<ffs_block::AlignedVec>),
            Owned(Vec<u8>),
        }
        impl FlushChunk {
            fn as_slice(&self) -> &[u8] {
                match self {
                    Self::Shared(buf) => buf.as_slice(),
                    Self::Owned(buf) => buf.as_slice(),
                }
            }
        }

        let mut keys: Vec<BlockNumber> = Vec::new();
        for shard in &self.shards {
            let shard = shard.read();
            keys.extend(shard.versions.keys().copied());
        }
        keys.sort_unstable_by_key(|block| block.0);

        let mut flushed = 0_usize;
        let mut run_start: Option<BlockNumber> = None;
        let mut run_next: u64 = 0;
        let mut run: Vec<FlushChunk> = Vec::new();

        let write_run =
            |device: &D, start: Option<BlockNumber>, run: &mut Vec<FlushChunk>| -> FfsResult<()> {
                if let Some(start) = start
                    && !run.is_empty()
                {
                    let slices: Vec<&[u8]> = run.iter().map(FlushChunk::as_slice).collect();
                    device.write_contiguous_blocks_vectored(cx, start, &slices)?;
                }
                run.clear();
                Ok(())
            };

        for block in &keys {
            let continues = run_start.is_some() && block.0 == run_next;
            if !continues {
                write_run(device, run_start.take(), &mut run)?;
            }
            let chunk = {
                let shard = self.shards[self.shard_index(*block)].read();
                shard.versions.get(block).and_then(|versions| {
                    let idx = crate::newest_visible_index(versions, snapshot.high)?;
                    if versions[idx].commit_seq <= flushed_through {
                        return None;
                    }
                    // The Full case hands back an Arc CLONE, so the shard lock is
                    // released here exactly as in the borrowed walk and the bytes
                    // still outlive the device write below.
                    match &versions[idx].data {
                        compression::VersionData::Full(buf) => {
                            Some(FlushChunk::Shared(std::sync::Arc::clone(buf)))
                        }
                        _ => compression::resolve_data_with(versions, idx, |v| &v.data)
                            .map(|bytes| FlushChunk::Owned(bytes.into_owned())),
                    }
                })
            };
            if let Some(chunk) = chunk {
                if !continues {
                    run_start = Some(*block);
                }
                run.push(chunk);
                run_next = block.0.saturating_add(1);
                flushed += 1;
            } else if !continues {
                run_start = None;
            }
        }
        write_run(device, run_start.take(), &mut run)?;
        if flushed > 0 {
            device.sync(cx)?;
        }
        Ok((flushed, snapshot.high))
    }

    /// Two-pass flush that never clones a block (`FFS_MVCC_FLUSH_BORROW`).
    ///
    /// Pass 1 walks every shard under its read lock and records only BLOCK NUMBERS.
    /// Pass 2 walks the sorted list, re-resolving each block under its own shard's read
    /// lock and appending the borrowed bytes into the run buffer; the lock is dropped
    /// before any `write_contiguous_blocks`, so no device I/O ever happens under a shard
    /// lock. Runs, bytes and locations are identical to the cloning path.
    ///
    /// Defensive against a block disappearing between the passes even though flush is
    /// caller-serialized at a fixed snapshot: a block that no longer resolves is skipped
    /// and never becomes a run start, so a skipped block cannot shift a run's origin.
    fn flush_to_device_after_borrowed<D: BlockDevice>(
        &self,
        cx: &Cx,
        device: &D,
        flushed_through: CommitSeq,
        snapshot: Snapshot,
    ) -> FfsResult<(usize, CommitSeq)> {
        let mut keys: Vec<BlockNumber> = Vec::new();
        for shard in &self.shards {
            let shard = shard.read();
            for (block, versions) in &shard.versions {
                let Some(idx) = crate::newest_visible_index(versions, snapshot.high) else {
                    continue;
                };
                if versions[idx].commit_seq <= flushed_through {
                    continue;
                }
                keys.push(*block);
            }
        }
        keys.sort_unstable_by_key(|block| block.0);

        let mut flushed = 0_usize;
        let mut run_start: Option<BlockNumber> = None;
        let mut run_next: u64 = 0;
        let mut run_buf: Vec<u8> = self.take_run_buf();
        if let Some(first) = keys.first().filter(|_| crate::flush_run_reserve_enabled()) {
            let shard = self.shards[self.shard_index(*first)].read();
            let block_len = shard
                .versions
                .get(first)
                .and_then(|versions| {
                    crate::newest_visible_index(versions, snapshot.high)
                        .and_then(|idx| compression::resolve_data_with(versions, idx, |v| &v.data))
                        .map(|bytes| bytes.len())
                })
                .unwrap_or(0);
            drop(shard);
            run_buf.reserve(keys.len().saturating_mul(block_len));
        }

        for block in &keys {
            let continues = run_start.is_some() && block.0 == run_next;
            if !continues && let Some(start) = run_start.take() {
                device.write_contiguous_blocks(cx, start, &run_buf)?;
                run_buf.clear();
            }
            let appended = {
                let shard = self.shards[self.shard_index(*block)].read();
                shard.versions.get(block).is_some_and(|versions| {
                    crate::newest_visible_index(versions, snapshot.high).is_some_and(|idx| {
                        if versions[idx].commit_seq <= flushed_through {
                            return false;
                        }
                        compression::resolve_data_with(versions, idx, |v| &v.data).is_some_and(
                            |bytes| {
                                run_buf.extend_from_slice(&bytes);
                                true
                            },
                        )
                    })
                })
            };
            if appended {
                if !continues {
                    run_start = Some(*block);
                }
                run_next = block.0.saturating_add(1);
                flushed += 1;
            } else if !continues {
                run_start = None;
            }
        }
        if let Some(start) = run_start.take() {
            device.write_contiguous_blocks(cx, start, &run_buf)?;
        }
        self.put_run_buf(run_buf);
        if flushed > 0 {
            device.sync(cx)?;
        }
        Ok((flushed, snapshot.high))
    }

    /// Commit a transaction with first-committer-wins (FCW) conflict detection.
    ///
    /// Shard locks are acquired in sorted order to prevent deadlocks.
    #[allow(clippy::result_large_err)]
    pub fn commit(&self, txn: Transaction) -> Result<CommitSeq, (CommitError, Transaction)> {
        self.commit_with_probe(txn, &mut NoopCommitLockProbe)
    }

    /// Commit through the production algorithm while recording worker-local
    /// lock timings. This entry point exists only for the characterization
    /// binary and is absent from normal builds.
    #[cfg(feature = "bench-instrumentation")]
    #[allow(clippy::result_large_err)]
    pub fn commit_profiled(
        &self,
        txn: Transaction,
        profile: &mut CommitLockProfile,
    ) -> Result<CommitSeq, (CommitError, Transaction)> {
        self.commit_with_probe(txn, profile)
    }

    #[cfg_attr(feature = "bench-instrumentation", inline(never))]
    #[allow(clippy::result_large_err)]
    fn commit_with_probe<P: CommitLockProbe>(
        &self,
        txn: Transaction,
        probe: &mut P,
    ) -> Result<CommitSeq, (CommitError, Transaction)> {
        let txn_id = txn.id().0;
        let read_set_size = txn.read_set().len();
        let write_set_size = txn.pending_writes();
        let started = self
            .has_evidence_sink
            .load(Ordering::Relaxed)
            .then(Instant::now);

        if let Err(error) = validate_transaction_id(txn.id()) {
            self.record_commit_abort(txn_id, read_set_size, write_set_size, &error);
            return Err((error, txn));
        }

        if txn.write_set().is_empty() {
            // Read-only transaction: nothing to commit.
            let commit_seq = self.current_snapshot().high;
            self.emit_transaction_commit(txn_id, commit_seq, 0, started);
            return Ok(commit_seq);
        }

        let shard_indices = self.involved_shards(&txn);
        let (effective, record_metrics) = self.commit_policy();
        let shard_wait_started = probe.start();
        let mut shard_guards = self.lock_shards(&shard_indices);
        probe.finish(CommitLockPhase::ShardWait, shard_wait_started);
        let shard_hold_started = probe.start();

        if let Err(error) = self.preflight_fcw_locked(
            &txn,
            &shard_guards,
            HoldCheck::Writes,
            effective,
            record_metrics,
            "sharded_fcw_conflict_merged",
        ) {
            drop(shard_guards);
            probe.finish(CommitLockPhase::ShardHold, shard_hold_started);
            self.record_commit_abort(txn_id, read_set_size, write_set_size, &error);
            return Err((error, txn));
        }

        let commit_seq = match self.next_commit_seq() {
            Ok(seq) => seq,
            Err(err) => {
                drop(shard_guards);
                probe.finish(CommitLockPhase::ShardHold, shard_hold_started);
                self.record_commit_abort(txn_id, read_set_size, write_set_size, &err);
                return Err((err, txn));
            }
        };
        trace!(
            commit_seq = commit_seq.0,
            shards_involved = shard_indices.len(),
            blocks_written = txn.write_set().len(),
            "sharded_commit"
        );

        let install_ctx = CommitInstallContext {
            snapshot: txn.snapshot(),
            commit_seq,
            txn_id: txn.id(),
            dedup_enabled: self.compression_policy.dedup_identical,
        };
        let mut installed_writes = 0_u64;
        for (block, staged) in txn.into_staged_writes() {
            let shard_idx = self.shard_index(block);
            let Some(shard) = shard_guards
                .binary_search_by_key(&shard_idx, |(idx, _)| *idx)
                .ok()
                .map(|pos| &mut shard_guards[pos].1)
            else {
                tracing::error!("missing shard guard for block {block:?}");
                continue;
            };
            Self::install_committed_version_locked(
                shard,
                block,
                staged.bytes,
                Some(&staged.merge_proof),
                staged.base.as_deref(),
                install_ctx,
            );
            installed_writes = installed_writes.saturating_add(1);
        }
        if installed_writes > 0 {
            let _ = self.total_committed_block_writes.try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |current| Some(current.saturating_add(installed_writes)),
            );
        }
        // A version now exists; enable the version-aware read path. Set before
        // publish so any snapshot that can see this commit also sees the flag.
        // Monotonic (never clears), so a relaxed load guards the Release store:
        // after the first-ever install this is a no-op, avoiding a redundant
        // per-commit (previously per-BLOCK) store that dirties a cache line EVERY
        // read loads (any_version_installed at read fast paths) — committer↔reader
        // false sharing on the parallel path.
        if !self.any_version_installed.load(Ordering::Relaxed) {
            self.any_version_installed.store(true, Ordering::Release);
        }

        // Release shard locks before ordered publication. All version data is
        // already installed; the gate only preserves monotonic snapshot
        // visibility without burning CPU when commits finish out of order.
        drop(shard_guards);
        probe.finish(CommitLockPhase::ShardHold, shard_hold_started);
        self.publication_gate.publish_with_probe(commit_seq, probe);
        self.emit_transaction_commit(txn_id, commit_seq, write_set_size, started);

        Ok(commit_seq)
    }

    /// Commit with Serializable Snapshot Isolation (SSI) enforcement.
    #[allow(clippy::result_large_err)]
    pub fn commit_ssi(&self, txn: Transaction) -> Result<CommitSeq, (CommitError, Transaction)> {
        let txn_id = txn.id().0;
        let read_set_size = txn.read_set().len();
        let write_set_size = txn.pending_writes();
        let started = self
            .has_evidence_sink
            .load(Ordering::Relaxed)
            .then(Instant::now);

        if let Err(error) = validate_transaction_id(txn.id()) {
            self.record_commit_abort(txn_id, read_set_size, write_set_size, &error);
            return Err((error, txn));
        }

        // A tracked read-only transaction still participates in SSI. Its
        // reads must be validated and retained for a pivot that commits later.
        // Only a transaction with no reads or writes can bypass the history.
        if txn.write_set().is_empty() && txn.read_set().is_empty() {
            let commit_seq = self.current_snapshot().high;
            self.emit_transaction_commit(txn_id, commit_seq, 0, started);
            return Ok(commit_seq);
        }

        let shard_indices = self.ssi_shards_for_txn(&txn);
        let (effective, record_metrics) = self.commit_policy();
        let mut shard_guards = self.lock_shards(&shard_indices);

        if let Err(error) = self.preflight_fcw_locked(
            &txn,
            &shard_guards,
            HoldCheck::WritesAndPivotReads,
            effective,
            record_metrics,
            "sharded_ssi_fcw_conflict_merged",
        ) {
            drop(shard_guards);
            self.record_commit_abort(txn_id, read_set_size, write_set_size, &error);
            return Err((error, txn));
        }

        let outgoing_rw = match self.validate_ssi_read_set_locked(&txn, &shard_guards) {
            Ok(outgoing) => outgoing,
            Err(error) => {
                drop(shard_guards);
                self.record_commit_abort(txn_id, read_set_size, write_set_size, &error);
                return Err((error, txn));
            }
        };

        let commit_seq = match self.next_commit_seq() {
            Ok(seq) => seq,
            Err(err) => {
                drop(shard_guards);
                self.record_commit_abort(txn_id, read_set_size, write_set_size, &err);
                return Err((err, txn));
            }
        };
        let install_ctx = CommitInstallContext {
            snapshot: txn.snapshot(),
            commit_seq,
            txn_id: txn.id(),
            dedup_enabled: self.compression_policy.dedup_identical,
        };
        let read_set = txn.read_set().clone();
        let write_keys: BTreeSet<BlockNumber> = txn.write_set().keys().copied().collect();

        let mut installed_writes = 0_u64;
        for (block, staged) in txn.into_staged_writes() {
            let shard_idx = self.shard_index(block);
            let Some(shard) = shard_guards
                .binary_search_by_key(&shard_idx, |(idx, _)| *idx)
                .ok()
                .map(|pos| &mut shard_guards[pos].1)
            else {
                tracing::error!("missing shard guard for block {block:?}");
                continue;
            };
            Self::install_committed_version_locked(
                shard,
                block,
                staged.bytes,
                Some(&staged.merge_proof),
                staged.base.as_deref(),
                install_ctx,
            );
            installed_writes = installed_writes.saturating_add(1);
        }
        if installed_writes > 0 {
            let _ = self.total_committed_block_writes.try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |current| Some(current.saturating_add(installed_writes)),
            );
        }
        // Monotonic flag; relaxed-load guard skips the redundant Release store
        // (and its committer↔reader false sharing) after the first-ever install.
        if !write_keys.is_empty() && !self.any_version_installed.load(Ordering::Relaxed) {
            self.any_version_installed.store(true, Ordering::Release);
        }

        let ssi_record = CommittedTxnRecord {
            txn_id: install_ctx.txn_id,
            commit_seq,
            snapshot: install_ctx.snapshot,
            write_set: write_keys,
            read_set,
            outgoing_rw,
        };
        Self::append_ssi_record_locked(&mut shard_guards, &ssi_record);

        // Release shard locks before ordered publication. All version data and
        // SSI records are already installed; the gate only preserves monotonic
        // snapshot visibility without burning CPU when commits finish out of
        // order.
        drop(shard_guards);
        self.publication_gate.publish(commit_seq);
        self.emit_transaction_commit(txn_id, commit_seq, write_set_size, started);

        Ok(commit_seq)
    }

    /// Commit a transaction under canonical ascending shard locking, running an
    /// external durability barrier (`on_durable`) on the exact merged write set
    /// **before** allocating a `CommitSeq` or publishing versions (`INV-MVCC-2`,
    /// `INV-MVCC-3`, `bd-rnzr5`).
    ///
    /// While `on_durable` runs, only the shards touched by `txn` (write set,
    /// plus read set when `ssi` is `true`) are write-locked; all disjoint
    /// shards remain open for concurrent reads and disjoint-shard validations.
    /// If `on_durable` returns `Err(e)`, no `CommitSeq` is consumed, no
    /// versions are installed, and `CommitPublicationGate` is never stalled.
    #[allow(clippy::result_large_err, clippy::too_many_lines)]
    pub fn commit_with_durability_hook<T, E, F>(
        &self,
        txn: Transaction,
        ssi: bool,
        on_durable: F,
    ) -> Result<(CommitSeq, T), (CommitHookError<E>, Transaction)>
    where
        F: FnOnce(&[(BlockNumber, Vec<u8>)]) -> Result<T, E>,
    {
        let txn_id = txn.id().0;
        let read_set_size = txn.read_set().len();
        let write_set_size = txn.pending_writes();
        let started = self
            .has_evidence_sink
            .load(Ordering::Relaxed)
            .then(Instant::now);

        if let Err(error) = validate_transaction_id(txn.id()) {
            self.record_commit_abort(txn_id, read_set_size, write_set_size, &error);
            return Err((CommitHookError::Commit(error), txn));
        }

        let is_empty_commit = if ssi {
            txn.write_set().is_empty() && txn.read_set().is_empty()
        } else {
            txn.write_set().is_empty()
        };
        if is_empty_commit {
            let hook_val = match on_durable(&[]) {
                Ok(val) => val,
                Err(err) => return Err((CommitHookError::Hook(err), txn)),
            };
            let commit_seq = self.current_snapshot().high;
            self.emit_transaction_commit(txn_id, commit_seq, 0, started);
            return Ok((commit_seq, hook_val));
        }

        let shard_indices = if ssi {
            self.ssi_shards_for_txn(&txn)
        } else {
            self.involved_shards(&txn)
        };
        let (effective, record_metrics) = self.commit_policy();
        let mut shard_guards = self.lock_shards(&shard_indices);

        if let Err(error) = self.preflight_fcw_locked(
            &txn,
            &shard_guards,
            if ssi {
                HoldCheck::WritesAndPivotReads
            } else {
                HoldCheck::Writes
            },
            effective,
            record_metrics,
            if ssi {
                "sharded_ssi_durability_fcw_conflict_merged"
            } else {
                "sharded_durability_fcw_conflict_merged"
            },
        ) {
            drop(shard_guards);
            self.record_commit_abort(txn_id, read_set_size, write_set_size, &error);
            return Err((CommitHookError::Commit(error), txn));
        }

        let outgoing_rw = if ssi {
            match self.validate_ssi_read_set_locked(&txn, &shard_guards) {
                Ok(outgoing) => outgoing,
                Err(error) => {
                    drop(shard_guards);
                    self.record_commit_abort(txn_id, read_set_size, write_set_size, &error);
                    return Err((CommitHookError::Commit(error), txn));
                }
            }
        } else {
            None
        };

        // The durability barrier persists the EXACT bytes that MVCC will publish.
        let resolved_writes = match self.resolve_writes_locked(&txn, &shard_guards) {
            Ok(writes) => writes,
            Err(error) => {
                drop(shard_guards);
                self.record_commit_abort(txn_id, read_set_size, write_set_size, &error);
                return Err((CommitHookError::Commit(error), txn));
            }
        };

        // Run the durability barrier BEFORE allocating CommitSeq so a barrier
        // failure never burns a sequence or stalls CommitPublicationGate.
        let hook_val = match on_durable(&resolved_writes) {
            Ok(val) => val,
            Err(err) => {
                drop(shard_guards);
                return Err((CommitHookError::Hook(err), txn));
            }
        };

        let commit_seq = match self.next_commit_seq() {
            Ok(seq) => seq,
            Err(err) => {
                drop(shard_guards);
                self.record_commit_abort(txn_id, read_set_size, write_set_size, &err);
                return Err((CommitHookError::Commit(err), txn));
            }
        };

        let install_ctx = CommitInstallContext {
            snapshot: txn.snapshot(),
            commit_seq,
            txn_id: txn.id(),
            dedup_enabled: self.compression_policy.dedup_identical,
        };
        let ssi_record = ssi.then(|| CommittedTxnRecord {
            txn_id: install_ctx.txn_id,
            commit_seq,
            snapshot: install_ctx.snapshot,
            write_set: resolved_writes.iter().map(|(block, _)| *block).collect(),
            read_set: txn.read_set().clone(),
            outgoing_rw,
        });
        self.install_resolved_writes_locked(&mut shard_guards, resolved_writes, install_ctx);
        if let Some(record) = &ssi_record {
            Self::append_ssi_record_locked(&mut shard_guards, record);
        }

        drop(shard_guards);
        self.publication_gate.publish(commit_seq);
        self.emit_transaction_commit(txn_id, commit_seq, write_set_size, started);

        Ok((commit_seq, hook_val))
    }

    /// Final merged block payloads, resolved under the locked shards.
    fn resolve_writes_locked(
        &self,
        txn: &Transaction,
        shard_guards: &[(usize, ShardWriteGuard<'_>)],
    ) -> Result<Vec<(BlockNumber, Vec<u8>)>, CommitError> {
        let mut resolved = Vec::with_capacity(txn.write_set().len());
        for &block in txn.write_set().keys() {
            let Some(staged_bytes) = txn.staged_write(block) else {
                return Err(CommitError::DurabilityFailure {
                    detail: format!("write_set key missing staged bytes for block {block:?}"),
                });
            };
            let shard_idx = self.shard_index(block);
            let Some(shard) = shard_guards
                .binary_search_by_key(&shard_idx, |(idx, _)| *idx)
                .ok()
                .map(|pos| &shard_guards[pos].1)
            else {
                return Err(CommitError::DurabilityFailure {
                    detail: format!("shard guard missing for block {block:?}"),
                });
            };
            let merged = Self::merged_write_bytes_locked(
                shard,
                block,
                txn.snapshot(),
                staged_bytes.to_vec(),
                txn.merge_proof(block),
                txn.staged_base(block),
            );
            resolved.push((block, merged));
        }
        Ok(resolved)
    }

    /// Install resolved payloads under one commit sequence. The caller holds
    /// every shard concerned and publishes the sequence afterwards.
    fn install_resolved_writes_locked(
        &self,
        shard_guards: &mut [(usize, ShardWriteGuard<'_>)],
        writes: Vec<(BlockNumber, Vec<u8>)>,
        ctx: CommitInstallContext,
    ) {
        let mut installed_writes = 0_u64;
        for (block, bytes) in writes {
            let shard_idx = self.shard_index(block);
            let Some(shard) = shard_guards
                .binary_search_by_key(&shard_idx, |(idx, _)| *idx)
                .ok()
                .map(|pos| &mut shard_guards[pos].1)
            else {
                tracing::error!("missing shard guard for block {block:?}");
                continue;
            };
            Self::install_resolved_version_locked(shard, block, bytes, ctx);
            installed_writes = installed_writes.saturating_add(1);
        }
        if installed_writes > 0 {
            let _ = self.total_committed_block_writes.try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |current| Some(current.saturating_add(installed_writes)),
            );
            if !self.any_version_installed.load(Ordering::Relaxed) {
                self.any_version_installed.store(true, Ordering::Release);
            }
        }
    }

    // ── Prepared commits: validated here, decided elsewhere ─────────────

    /// Validate a transaction and fix its final block images without
    /// publishing anything.
    ///
    /// All checks of a commit run here. On success the written blocks (and,
    /// under SSI, the blocks read) are held, so publication cannot meet a
    /// conflict later. No lock and no commit sequence is kept: the outcome may
    /// take as long as it takes, unrelated commits proceed, and readers see
    /// the state from before.
    #[allow(clippy::result_large_err)]
    pub fn prepare_commit(
        &self,
        txn: Transaction,
        ssi: bool,
    ) -> Result<PreparedCommit, (CommitError, Transaction)> {
        let shard_indices = if ssi {
            self.ssi_shards_for_txn(&txn)
        } else {
            self.involved_shards(&txn)
        };
        let (effective, record_metrics) = self.commit_policy();
        let mut shard_guards = self.lock_shards(&shard_indices);
        let validated = validate_transaction_id(txn.id())
            .and_then(|()| {
                self.preflight_fcw_locked(
                    &txn,
                    &shard_guards,
                    if ssi {
                        HoldCheck::WritesAndReads
                    } else {
                        HoldCheck::Writes
                    },
                    effective,
                    record_metrics,
                    "sharded_prepare_fcw_conflict_merged",
                )
            })
            .and_then(|()| {
                if ssi {
                    self.validate_ssi_read_set_locked(&txn, &shard_guards)
                } else {
                    Ok(None)
                }
            })
            .and_then(|outgoing_rw| {
                self.resolve_writes_locked(&txn, &shard_guards)
                    .map(|writes| (outgoing_rw, writes))
            });
        let (outgoing_rw, writes) = match validated {
            Ok(validated) => validated,
            Err(error) => {
                drop(shard_guards);
                self.record_commit_abort(
                    txn.id().0,
                    txn.read_set().len(),
                    txn.pending_writes(),
                    &error,
                );
                return Err((error, txn));
            }
        };
        let prepared = PreparedCommit {
            txn_id: txn.id(),
            snapshot: txn.snapshot(),
            ssi,
            writes,
            read_set: if ssi {
                txn.read_set().clone()
            } else {
                BTreeMap::new()
            },
            outgoing_rw,
        };
        for (block, _) in &prepared.writes {
            if let Some(shard) = self.shard_of_mut(&mut shard_guards, *block) {
                shard.holds.entry(*block).or_default().writer = Some(PreparedWriter {
                    txn_id: prepared.txn_id,
                    has_outgoing_rw: prepared.outgoing_rw.is_some(),
                });
            }
        }
        for block in prepared.read_set.keys() {
            if let Some(shard) = self.shard_of_mut(&mut shard_guards, *block) {
                shard
                    .holds
                    .entry(*block)
                    .or_default()
                    .readers
                    .push(prepared.txn_id);
            }
        }
        drop(shard_guards);
        Ok(prepared)
    }

    /// Publish a prepared transaction: all its blocks under one new commit
    /// sequence.
    ///
    /// `stamp` is one more block for whoever orders the publications, such as
    /// a watermark of the last one applied. It becomes visible in the same
    /// instant as the rest. It must belong neither to this transaction nor to
    /// another prepared one.
    ///
    /// On error nothing was published, and the transaction is still prepared.
    #[allow(clippy::result_large_err)]
    pub fn publish_prepared(
        &self,
        mut prepared: PreparedCommit,
        stamp: Option<(BlockNumber, Vec<u8>)>,
    ) -> Result<CommitSeq, (CommitError, PreparedCommit)> {
        let write_set_size = prepared.writes.len();
        let started = self
            .has_evidence_sink
            .load(Ordering::Relaxed)
            .then(Instant::now);
        if prepared.writes.is_empty() && prepared.read_set.is_empty() && stamp.is_none() {
            let commit_seq = self.current_snapshot().high;
            self.emit_transaction_commit(prepared.txn_id.0, commit_seq, 0, started);
            return Ok(commit_seq);
        }

        let shard_indices = self.prepared_shards(&prepared, stamp.as_ref().map(|stamp| stamp.0));
        let mut shard_guards = self.lock_shards(&shard_indices);
        if let Some((block, _)) = &stamp
            && let Some(hold) = self
                .shard_of_mut(&mut shard_guards, *block)
                .and_then(|shard| shard.holds.get(block))
        {
            let holder = hold
                .writer
                .map(|writer| writer.txn_id)
                .or_else(|| hold.readers.first().copied())
                .unwrap_or(prepared.txn_id);
            drop(shard_guards);
            return Err((
                CommitError::Held {
                    block: *block,
                    holder,
                },
                prepared,
            ));
        }
        let commit_seq = match self.next_commit_seq() {
            Ok(seq) => seq,
            Err(error) => {
                drop(shard_guards);
                return Err((error, prepared));
            }
        };

        self.release_holds_locked(&mut shard_guards, &prepared);
        let mut writes = std::mem::take(&mut prepared.writes);
        writes.extend(stamp);
        let ssi_record = prepared.ssi.then(|| CommittedTxnRecord {
            txn_id: prepared.txn_id,
            commit_seq,
            snapshot: prepared.snapshot,
            write_set: writes.iter().map(|(block, _)| *block).collect(),
            read_set: std::mem::take(&mut prepared.read_set),
            outgoing_rw: prepared.outgoing_rw,
        });
        self.install_resolved_writes_locked(
            &mut shard_guards,
            writes,
            CommitInstallContext {
                snapshot: prepared.snapshot,
                commit_seq,
                txn_id: prepared.txn_id,
                dedup_enabled: self.compression_policy.dedup_identical,
            },
        );
        if let Some(record) = &ssi_record {
            Self::append_ssi_record_locked(&mut shard_guards, record);
        }
        drop(shard_guards);
        self.publication_gate.publish(commit_seq);
        self.emit_transaction_commit(prepared.txn_id.0, commit_seq, write_set_size, started);
        Ok(commit_seq)
    }

    /// Give up a prepared transaction. Its blocks become free, and nothing of
    /// it was ever visible.
    pub fn discard_prepared(&self, prepared: PreparedCommit) {
        let mut shard_guards = self.lock_shards(&self.prepared_shards(&prepared, None));
        self.release_holds_locked(&mut shard_guards, &prepared);
        drop(shard_guards);
        self.emit_txn_aborted(TxnAbortedDetail {
            txn_id: prepared.txn_id.0,
            reason: TxnAbortReason::UserAbort,
            detail: Some("prepared transaction discarded".to_owned()),
            read_set_size: prepared.read_set.len(),
            write_set_size: prepared.writes.len(),
        });
    }

    /// Number of blocks held by prepared transactions.
    #[must_use]
    pub fn held_block_count(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.read().holds.len())
            .sum()
    }

    fn prepared_shards(
        &self,
        prepared: &PreparedCommit,
        stamp: Option<BlockNumber>,
    ) -> ShardIndexVec {
        let mut indices: ShardIndexVec = prepared
            .writes
            .iter()
            .map(|(block, _)| *block)
            .chain(prepared.read_set.keys().copied())
            .chain(stamp)
            .map(|block| self.shard_index(block))
            .collect();
        indices.sort_unstable();
        indices.dedup();
        indices
    }

    fn release_holds_locked(
        &self,
        shard_guards: &mut [(usize, ShardWriteGuard<'_>)],
        prepared: &PreparedCommit,
    ) {
        let blocks = prepared.writes.iter().map(|(block, _)| *block);
        for block in blocks.chain(prepared.read_set.keys().copied()) {
            let Some(shard) = self.shard_of_mut(shard_guards, block) else {
                continue;
            };
            let Some(hold) = shard.holds.get_mut(&block) else {
                continue;
            };
            if hold
                .writer
                .is_some_and(|writer| writer.txn_id == prepared.txn_id)
            {
                hold.writer = None;
            }
            hold.readers.retain(|reader| *reader != prepared.txn_id);
            if hold.writer.is_none() && hold.readers.is_empty() {
                shard.holds.remove(&block);
            }
        }
    }

    /// The locked shard that stores `block`, if the caller locked it.
    fn shard_of_mut<'g>(
        &self,
        shard_guards: &'g mut [(usize, ShardWriteGuard<'_>)],
        block: BlockNumber,
    ) -> Option<&'g mut MvccShard> {
        let shard_idx = self.shard_index(block);
        let pos = shard_guards
            .binary_search_by_key(&shard_idx, |(idx, _)| *idx)
            .ok();
        debug_assert!(pos.is_some(), "missing shard guard for block {block:?}");
        pos.map(|pos| &mut *shard_guards[pos].1)
    }

    // ── Snapshot tracking (inline, for compatibility) ────────────────────

    /// Atomically capture the current contiguous published snapshot and pin it
    /// in `SnapshotShardState` until the returned RAII guard is dropped
    /// (`INV-MVCC-5`).
    #[must_use]
    pub fn pin_current_snapshot(&self) -> ShardedSnapshotPin<'_> {
        let snapshot = self.register_current_snapshot();
        ShardedSnapshotPin {
            store: self,
            snapshot,
        }
    }

    /// Capture and pin the published head under the same lock used by GC.
    /// Capturing before acquiring this lock could let pruning discard the
    /// selected version before registration.
    #[must_use]
    pub fn register_current_snapshot(&self) -> Snapshot {
        self.active_snapshots.register_with(|| {
            let snapshot = self.current_snapshot();
            (snapshot, snapshot.high)
        })
    }

    /// Register a snapshot as active (inline tracking).
    pub fn register_snapshot(&self, snapshot: Snapshot) {
        self.active_snapshots.register(snapshot.high);
    }

    /// Release a previously registered snapshot.
    pub fn release_snapshot(&self, snapshot: Snapshot) -> bool {
        self.active_snapshots.release(snapshot.high)
    }

    /// Oldest active snapshot, or `None`.
    #[must_use]
    pub fn watermark(&self) -> Option<CommitSeq> {
        self.active_snapshots.watermark()
    }

    /// Number of active snapshot references.
    #[must_use]
    pub fn active_snapshot_count(&self) -> usize {
        self.active_snapshots.total_count()
    }

    // ── GC / pruning ────────────────────────────────────────────────────

    /// Prune versions older than `watermark` across all shards.
    pub fn prune_versions_older_than(&self, watermark: CommitSeq) {
        let mut retired_versions = Vec::new();
        for (idx, shard_lock) in self.shards.iter().enumerate() {
            let mut shard = shard_lock.write();
            // Visit only blocks whose chain has grown past 1 version (the prune
            // candidates), instead of scanning every versioned block in the shard.
            // A block that collapses back to a single version is dropped from the
            // set; one that is still multi-version (watermark not yet past its 2nd
            // version) is retained for a later cycle (bd-cc-prunecand).
            let candidates = std::mem::take(&mut shard.prune_candidates);
            let mut still: FxHashSet<BlockNumber> = FxHashSet::default();
            for block in candidates {
                let Some(versions) = shard.versions.get_mut(&block) else {
                    continue;
                };
                if versions.len() <= 1 {
                    continue;
                }
                let mut keep_from = 0_usize;
                while keep_from + 1 < versions.len() {
                    if versions[keep_from + 1].commit_seq <= watermark {
                        keep_from += 1;
                    } else {
                        break;
                    }
                }
                if keep_from > 0 {
                    Self::make_chain_head_full(versions, keep_from);
                    retired_versions.extend(versions.drain(0..keep_from));
                }
                if versions.len() > 1 {
                    still.insert(block);
                }
            }
            shard.prune_candidates = still;
            // Prune SSI log for this shard too.
            shard.ssi_log.retain(|r| r.commit_seq > watermark);
            drop(shard);
            trace!(shard_idx = idx, watermark = watermark.0, "shard_pruned");
        }
        if !retired_versions.is_empty() {
            self.ebr_reclaimer.retire_versions(retired_versions);
        }
    }

    /// Safe prune: use watermark from active snapshots.
    ///
    /// Holds the `active_snapshots` write lock while pruning to prevent a
    /// TOCTOU race where a snapshot is registered between reading the
    /// watermark and pruning versions older than it.
    pub fn prune_safe(&self) -> CommitSeq {
        let wm = self.active_snapshots.with_all_locked(|min_active| {
            let wm = min_active.unwrap_or_else(|| self.current_snapshot().high);
            // Hold all active_snapshots shard locks while pruning so no new
            // snapshot can be registered at a commit_seq that we're about to prune.
            self.prune_versions_older_than(wm);
            wm
        });
        debug!(watermark = wm.0, "prune_safe_sharded");
        wm
    }

    /// Safe prune using an external [`SnapshotRegistry`].
    ///
    /// Holds both the external registry guard and the inline snapshot locks
    /// while pruning. Internal checkpoint pins must constrain this GC path too,
    /// even when the caller tracks ordinary readers in an external registry.
    pub fn prune_safe_with_registry(&self, registry: &SnapshotRegistry) -> CommitSeq {
        let wm = registry.watermark_under_guard(|wm_opt| {
            self.active_snapshots.with_all_locked(|min_active| {
                let wm = wm_opt
                    .into_iter()
                    .chain(min_active)
                    .min()
                    .unwrap_or_else(|| self.current_snapshot().high);
                // Registration in either tracker must stay excluded until all
                // shards have been pruned using their shared oldest snapshot.
                self.prune_versions_older_than(wm);
                wm
            })
        });
        debug!(watermark = wm.0, "prune_safe_registry");
        wm
    }

    /// Total number of block versions across all shards.
    #[must_use]
    pub fn version_count(&self) -> usize {
        self.shards
            .iter()
            .map(|s| {
                s.read()
                    .versions
                    .values()
                    .map(smallvec::SmallVec::len)
                    .sum::<usize>()
            })
            .sum()
    }

    /// Number of distinct versioned blocks across all shards.
    #[must_use]
    pub fn block_count_versioned(&self) -> usize {
        self.shards.iter().map(|s| s.read().versions.len()).sum()
    }

    /// Lock-free O(1) mirror of [`Self::committed_block_writes`] updated once
    /// per commit, avoiding acquiring all shard read locks on per-op pressure checks.
    #[must_use]
    pub fn committed_block_writes_fast(&self) -> u64 {
        self.total_committed_block_writes.load(Ordering::Acquire)
    }

    /// Count distinct blocks with a committed version newer than `flushed_through`.
    ///
    /// Deduplicates repeated overwrites to the same hot metadata blocks by
    /// `BlockNumber`, matching what a journaled durability boundary writes.
    #[must_use]
    pub fn count_dirty_blocks_since(&self, flushed_through: CommitSeq) -> u64 {
        let mut count = 0_u64;
        for shard in &self.shards {
            let guard = shard.read();
            for versions in guard.versions.values() {
                if versions
                    .last()
                    .is_some_and(|newest| newest.commit_seq > flushed_through)
                {
                    count = count.saturating_add(1);
                }
            }
        }
        count
    }

    /// Blocks installed by successful commits since store creation, including
    /// repeated writes to the same block. Aborts and rejected commits add none.
    /// The per-shard counters and their aggregate saturate instead of wrapping.
    ///
    /// Installation precedes ordered publication: this can include a version
    /// newer than [`Self::current_snapshot`]. A durability caller must capture
    /// its covered count while excluding new installs and wait for publication;
    /// sampling this after a flush cannot establish a durable watermark.
    #[must_use]
    pub fn committed_block_writes(&self) -> u64 {
        self.shards.iter().fold(0_u64, |total, shard| {
            total.saturating_add(shard.read().committed_block_writes)
        })
    }

    /// Drop every block chain whose newest version is durable at its home
    /// location and visible to every registered snapshot (bd-dj725); the
    /// sharded counterpart of [`crate::MvccStore::evict_durable_chains`], with
    /// the same caller contract. This store has no physical remapping, so
    /// every chain lives at its home location. `on_evict` runs while the
    /// block's shard is exclusively held. Returns the number of blocks dropped.
    pub fn evict_durable_chains(
        &self,
        durable_through: CommitSeq,
        mut on_evict: impl FnMut(BlockNumber),
    ) -> usize {
        let bound = self
            .watermark()
            .map_or(durable_through, |wm| wm.min(durable_through));
        let mut evicted = 0_usize;
        let mut retired = Vec::new();
        for shard in &self.shards {
            let mut guard = shard.write();
            let MvccShard {
                versions,
                prune_candidates,
                ..
            } = &mut *guard;
            versions.retain(|block, chain| {
                let durable = chain
                    .last()
                    .is_some_and(|newest| newest.commit_seq <= bound);
                if durable {
                    on_evict(*block);
                    prune_candidates.remove(block);
                    retired.extend(chain.drain(..));
                    evicted += 1;
                }
                !durable
            });
        }
        if !retired.is_empty() {
            self.ebr_reclaimer.retire_versions(retired);
            self.ebr_reclaimer.collect();
        }
        evicted
    }

    // ── Internals ───────────────────────────────────────────────────────

    /// Sorted, deduplicated shard indices touched by a transaction's writes.
    fn involved_shards(&self, txn: &Transaction) -> ShardIndexVec {
        // Avoid BTreeSet and heap allocation for the common short shard lists.
        let mut indices: ShardIndexVec = txn
            .write_set()
            .keys()
            .map(|block| self.shard_index(*block))
            .collect();
        indices.sort_unstable();
        indices.dedup();
        indices
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Arc;

    #[test]
    fn publication_mode_cutover_defaults_to_wait_free_with_mutex_fallback() {
        assert_eq!(PublicationMode::default(), PublicationMode::WaitFree);
        assert_eq!(
            PublicationMode::from_env_value(None),
            PublicationMode::WaitFree
        );
        for enabled in ["1", "true", "on", "yes"] {
            assert_eq!(
                PublicationMode::from_env_value(Some(enabled)),
                PublicationMode::WaitFree
            );
        }
        for fallback in ["0", "false", "off", "no", "mutex", "invalid"] {
            assert_eq!(
                PublicationMode::from_env_value(Some(fallback)),
                PublicationMode::Mutex
            );
        }
        assert_eq!(
            PublicationMode::from_env_value(Some("nospin")),
            PublicationMode::WaitFreeNoSpin
        );
    }

    fn make_store(shards: usize) -> ShardedMvccStore {
        ShardedMvccStore::new(shards)
    }

    #[derive(Debug)]
    struct CheckpointDevice {
        blocks: RwLock<HashMap<BlockNumber, Vec<u8>>>,
        block_size: u32,
        block_count: u64,
    }

    impl CheckpointDevice {
        fn new(block_size: u32, block_count: u64) -> Self {
            Self {
                blocks: RwLock::new(HashMap::new()),
                block_size,
                block_count,
            }
        }
    }

    impl BlockDevice for CheckpointDevice {
        fn read_block(
            &self,
            _cx: &Cx,
            block: BlockNumber,
        ) -> ffs_error::Result<ffs_block::BlockBuf> {
            let data = self
                .blocks
                .read()
                .get(&block)
                .cloned()
                .unwrap_or_else(|| vec![0_u8; self.block_size as usize]);
            Ok(ffs_block::BlockBuf::new(data))
        }

        fn write_block(&self, _cx: &Cx, block: BlockNumber, data: &[u8]) -> ffs_error::Result<()> {
            self.blocks.write().insert(block, data.to_vec());
            Ok(())
        }

        fn block_size(&self) -> u32 {
            self.block_size
        }

        fn block_count(&self) -> u64 {
            self.block_count
        }

        fn sync(&self, _cx: &Cx) -> ffs_error::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn incremental_flush_writes_only_versions_after_watermark() {
        const BS: u32 = 4096;
        let cx = Cx::for_testing();
        let store = make_store(4);
        let dev = CheckpointDevice::new(BS, 64);

        let mut initial = store.begin();
        initial.stage_write(BlockNumber(10), vec![0x10; BS as usize]);
        initial.stage_write(BlockNumber(11), vec![0x11; BS as usize]);
        store.commit(initial).expect("initial commit");
        let (initial_flushed, initial_through) = store
            .flush_to_device_after(&cx, &dev, CommitSeq(0))
            .expect("initial checkpoint");
        assert_eq!(initial_flushed, 2);

        let mut changed = store.begin();
        changed.stage_write(BlockNumber(11), vec![0xBB; BS as usize]);
        changed.stage_write(BlockNumber(20), vec![0xCC; BS as usize]);
        store.commit(changed).expect("changed commit");
        let (incremental_flushed, incremental_through) = store
            .flush_to_device_after(&cx, &dev, initial_through)
            .expect("incremental checkpoint");
        assert_eq!(incremental_flushed, 2);
        assert!(incremental_through > initial_through);

        let blocks = dev.blocks.read();
        assert_eq!(
            blocks.get(&BlockNumber(10)).unwrap(),
            &vec![0x10; BS as usize],
            "unchanged durable block must remain byte-identical"
        );
        assert_eq!(
            blocks.get(&BlockNumber(11)).unwrap(),
            &vec![0xBB; BS as usize]
        );
        assert_eq!(
            blocks.get(&BlockNumber(20)).unwrap(),
            &vec![0xCC; BS as usize]
        );
        drop(blocks);

        let (repeat_flushed, repeat_through) = store
            .flush_to_device_after(&cx, &dev, incremental_through)
            .expect("idempotent checkpoint");
        assert_eq!(repeat_flushed, 0);
        assert_eq!(repeat_through, incremental_through);

        let unrelated = CheckpointDevice::new(BS, 64);
        assert_eq!(
            store.flush_to_device(&cx, &unrelated).unwrap(),
            3,
            "public full-checkpoint API must not inherit another device's cursor"
        );
    }

    const CHECKPOINT_MODES: [Option<FlushMode>; 4] = [
        None,
        Some(FlushMode::Cloned),
        Some(FlushMode::Borrowed),
        Some(FlushMode::Vectored),
    ];
    const CHECKPOINT_BLOCK_SIZE: u32 = 16;

    #[derive(Debug, Clone, Copy)]
    enum CheckpointFailure {
        None,
        Write,
        Sync,
        CancelWrite,
    }

    /// The first device write interleaves a later commit and GC between the
    /// checkpoint's noncontiguous runs, without timing-dependent worker races.
    struct PruningCheckpointDevice<'a> {
        inner: CheckpointDevice,
        store: &'a ShardedMvccStore,
        snapshot: Snapshot,
        registry: Option<SnapshotRegistry>,
        failure: CheckpointFailure,
        overwrite_performed: AtomicBool,
        pinned_during_write: AtomicBool,
        pinned_during_sync: AtomicBool,
    }

    impl<'a> PruningCheckpointDevice<'a> {
        fn new(store: &'a ShardedMvccStore, failure: CheckpointFailure) -> Self {
            Self {
                inner: CheckpointDevice::new(CHECKPOINT_BLOCK_SIZE, 64),
                store,
                snapshot: store.current_snapshot(),
                registry: None,
                failure,
                overwrite_performed: AtomicBool::new(false),
                pinned_during_write: AtomicBool::new(false),
                pinned_during_sync: AtomicBool::new(false),
            }
        }
    }

    impl BlockDevice for PruningCheckpointDevice<'_> {
        fn read_block(
            &self,
            cx: &Cx,
            block: BlockNumber,
        ) -> ffs_error::Result<ffs_block::BlockBuf> {
            self.inner.read_block(cx, block)
        }

        fn write_block(&self, cx: &Cx, block: BlockNumber, data: &[u8]) -> ffs_error::Result<()> {
            if !self.overwrite_performed.swap(true, Ordering::AcqRel) {
                self.pinned_during_write.store(
                    self.store.watermark() == Some(self.snapshot.high),
                    Ordering::Release,
                );
                let mut overwrite = self.store.begin();
                overwrite.stage_write(BlockNumber(20), vec![0xBB; CHECKPOINT_BLOCK_SIZE as usize]);
                self.store.commit(overwrite).expect("interleaved overwrite");
                if let Some(registry) = &self.registry {
                    let later = self.store.current_snapshot();
                    registry.register(later);
                    self.store.prune_safe_with_registry(registry);
                    assert!(registry.release(later));
                } else {
                    self.store.prune_safe();
                }
            }
            match self.failure {
                CheckpointFailure::Write => {
                    return Err(ffs_error::FfsError::Io(std::io::Error::other(
                        "injected checkpoint write failure",
                    )));
                }
                CheckpointFailure::CancelWrite => cx.set_cancel_requested(true),
                CheckpointFailure::None | CheckpointFailure::Sync => {}
            }
            cx.checkpoint()
                .map_err(|_| ffs_error::FfsError::Cancelled)?;
            self.inner.write_block(cx, block, data)
        }

        fn block_size(&self) -> u32 {
            self.inner.block_size()
        }

        fn block_count(&self) -> u64 {
            self.inner.block_count()
        }

        fn sync(&self, cx: &Cx) -> ffs_error::Result<()> {
            self.pinned_during_sync.store(
                self.store.watermark() == Some(self.snapshot.high),
                Ordering::Release,
            );
            if matches!(self.failure, CheckpointFailure::Sync) {
                return Err(ffs_error::FfsError::Io(std::io::Error::other(
                    "injected checkpoint sync failure",
                )));
            }
            self.inner.sync(cx)
        }
    }

    fn checkpoint_store() -> ShardedMvccStore {
        let store = make_store(4);
        let mut initial = store.begin();
        initial.stage_write(BlockNumber(10), vec![0x10; CHECKPOINT_BLOCK_SIZE as usize]);
        initial.stage_write(BlockNumber(20), vec![0x20; CHECKPOINT_BLOCK_SIZE as usize]);
        store.commit(initial).expect("initial checkpoint data");
        store
    }

    fn checkpoint_in_mode<D: BlockDevice>(
        mode: Option<FlushMode>,
        store: &ShardedMvccStore,
        cx: &Cx,
        device: &D,
        flushed_through: CommitSeq,
    ) -> FfsResult<(usize, CommitSeq)> {
        mode.map_or_else(
            || store.flush_to_device_after(cx, device, flushed_through),
            |mode| store.flush_to_device_after_with_mode(cx, device, flushed_through, mode),
        )
    }

    #[test]
    fn flush_snapshot_pin_preserves_versions_across_overwrite_and_prune() {
        for mode in CHECKPOINT_MODES {
            for external_registry in [false, true] {
                let cx = Cx::for_testing();
                let store = checkpoint_store();
                let mut device = PruningCheckpointDevice::new(&store, CheckpointFailure::None);
                if external_registry {
                    device.registry = Some(SnapshotRegistry::new());
                }
                let snapshot = store.current_snapshot();
                let (flushed, through) =
                    checkpoint_in_mode(mode, &store, &cx, &device, CommitSeq(0))
                        .expect("checkpoint");

                assert_eq!(flushed, 2, "checkpoint must retain both blocks: {mode:?}");
                assert_eq!(through, snapshot.high);
                assert!(device.overwrite_performed.load(Ordering::Acquire));
                let blocks = device.inner.blocks.read();
                assert_eq!(
                    blocks.get(&BlockNumber(10)),
                    Some(&vec![0x10; CHECKPOINT_BLOCK_SIZE as usize])
                );
                assert_eq!(
                    blocks.get(&BlockNumber(20)),
                    Some(&vec![0x20; CHECKPOINT_BLOCK_SIZE as usize]),
                    "later overwrite must not replace or erase the captured version: {mode:?}"
                );
                drop(blocks);
                assert!(device.pinned_during_write.load(Ordering::Acquire));
                assert!(device.pinned_during_sync.load(Ordering::Acquire));
                assert_eq!(store.active_snapshot_count(), 0);
                assert_eq!(store.watermark(), None);

                let later = store.current_snapshot();
                assert!(later.high > through);
                assert_eq!(store.prune_safe(), later.high);
                let (flushed, through) =
                    checkpoint_in_mode(mode, &store, &cx, &device.inner, through)
                        .expect("checkpoint later overwrite");
                assert_eq!((flushed, through), (1, later.high));
                assert_eq!(
                    device.inner.blocks.read().get(&BlockNumber(20)),
                    Some(&vec![0xBB; CHECKPOINT_BLOCK_SIZE as usize])
                );
                assert_eq!(
                    checkpoint_in_mode(mode, &store, &cx, &device.inner, through)
                        .expect("no-op checkpoint"),
                    (0, through)
                );
                assert_eq!(
                    store.active_snapshot_count(),
                    0,
                    "no-op must release its pin"
                );
            }
        }
    }

    #[test]
    fn flush_snapshot_pin_releases_on_write_sync_and_cancellation_errors() {
        for mode in CHECKPOINT_MODES {
            for failure in [
                CheckpointFailure::Write,
                CheckpointFailure::Sync,
                CheckpointFailure::CancelWrite,
            ] {
                let cx = Cx::for_testing();
                let store = checkpoint_store();
                let device = PruningCheckpointDevice::new(&store, failure);
                let error = checkpoint_in_mode(mode, &store, &cx, &device, CommitSeq(0))
                    .expect_err("injected checkpoint failure");
                if matches!(failure, CheckpointFailure::CancelWrite) {
                    assert!(matches!(error, ffs_error::FfsError::Cancelled));
                } else {
                    assert!(matches!(error, ffs_error::FfsError::Io(_)));
                }
                assert!(device.overwrite_performed.load(Ordering::Acquire));
                assert!(device.pinned_during_write.load(Ordering::Acquire));
                if matches!(failure, CheckpointFailure::Sync) {
                    assert!(device.pinned_during_sync.load(Ordering::Acquire));
                }
                assert_eq!(store.active_snapshot_count(), 0, "{mode:?}: {failure:?}");
                assert_eq!(store.watermark(), None, "{mode:?}: {failure:?}");

                let later = store.current_snapshot();
                assert_eq!(store.prune_safe(), later.high);
                let retry_cx = Cx::for_testing();
                assert_eq!(
                    checkpoint_in_mode(mode, &store, &retry_cx, &device.inner, CommitSeq(0))
                        .expect("failed checkpoint remains retryable"),
                    (2, later.high)
                );
                assert_eq!(
                    device.inner.blocks.read().get(&BlockNumber(20)),
                    Some(&vec![0xBB; CHECKPOINT_BLOCK_SIZE as usize])
                );
                assert_eq!(store.active_snapshot_count(), 0);
            }
        }
    }

    #[test]
    fn flush_snapshot_pin_releases_when_cancelled_before_device_io() {
        for mode in CHECKPOINT_MODES {
            let cx = Cx::for_testing();
            cx.set_cancel_requested(true);
            let store = checkpoint_store();
            let device = PruningCheckpointDevice::new(&store, CheckpointFailure::None);
            assert!(matches!(
                checkpoint_in_mode(mode, &store, &cx, &device, CommitSeq(0)),
                Err(ffs_error::FfsError::Cancelled)
            ));
            assert!(!device.overwrite_performed.load(Ordering::Acquire));
            assert!(device.inner.blocks.read().is_empty());
            assert_eq!(store.active_snapshot_count(), 0);
            assert_eq!(store.watermark(), None);
        }
    }

    #[test]
    fn report_hot_field_cache_line_layout() {
        use std::mem::{offset_of, size_of};
        let nt = offset_of!(ShardedMvccStore, next_txn);
        let nc = offset_of!(ShardedMvccStore, next_commit);
        let sm = offset_of!(ShardedMvccStore, shard_mask);
        let sc = offset_of!(ShardedMvccStore, shard_count);
        let av = offset_of!(ShardedMvccStore, any_version_installed);
        let pg = offset_of!(ShardedMvccStore, publication_gate);
        let asn = offset_of!(ShardedMvccStore, active_snapshots);
        // Read-hot: shard_mask/shard_count (every shard_index), any_version_installed
        // (every read). Write-hot: next_txn/next_commit (every commit).
        eprintln!(
            "FIELDLAYOUT size={} next_txn={nt} next_commit={nc} shard_mask={sm} \
             shard_count={sc} any_version_installed={av} publication_gate={pg} \
             active_snapshots={asn}",
            size_of::<ShardedMvccStore>()
        );
        eprintln!(
            "FIELDLAYOUT line64: shard_mask={} next_commit={} next_txn={} \
             any_version_installed={} publication_gate={}",
            sm / 64,
            nc / 64,
            nt / 64,
            av / 64,
            pg / 64
        );
        eprintln!(
            "FIELDLAYOUT collide shard_mask/next_commit={} shard_count/next_commit={} \
             any_version_installed/next_commit={} any_version_installed/publication_gate={}",
            sm / 64 == nc / 64,
            sc / 64 == nc / 64,
            av / 64 == nc / 64,
            av / 64 == pg / 64
        );
        let _ = (sc, asn, nt, pg);
        // Diagnostic only: `shard_mask` DOES share a cache line with next_commit
        // here, but cache-line-isolating it measured NEUTRAL (a plain read-hot
        // field is register-hoisted, so it is not re-read from the invalidated
        // line) — see the 2026-07-13 negative-ledger row. Left as documentation of
        // the layout; no isolation is enforced.
        assert_eq!(sm / 64, nc / 64);
    }

    #[test]
    fn prune_preserves_read_visible_data_after_chain_head_compaction() {
        // With dedup on, a repeated identical write becomes an `Identical`
        // version; pruning makes it the chain head, which `make_chain_head_full`
        // must MATERIALIZE to `Full` (the path bd-xmh5g.395 changed to move the
        // resolved Cow via `into_owned`). The invariant under test holds
        // regardless of that detail: pruning a version chain must never change
        // the bytes visible at any retained snapshot — the conformance guard the
        // GC compaction path previously lacked.
        let policy = CompressionPolicy {
            dedup_identical: true,
            max_chain_length: None,
            algo: compression::CompressionAlgo::None,
        };
        let store = ShardedMvccStore::with_compression_policy(8, policy);
        let block = BlockNumber(42);
        let d = vec![0xAB_u8; 100];
        let e = vec![0xCD_u8; 100];

        let mut t1 = store.begin();
        t1.stage_write(block, d.clone());
        store.commit(t1).expect("commit 1");

        let mut t2 = store.begin();
        t2.stage_write(block, d.clone()); // identical -> deduped to Identical
        let seq2 = store.commit(t2).expect("commit 2");

        let mut t3 = store.begin();
        t3.stage_write(block, e.clone());
        let seq3 = store.commit(t3).expect("commit 3");

        // Pre-prune visibility: D at seq2 (via the Identical), E at seq3.
        assert_eq!(
            store.read_visible(block, Snapshot { high: seq2 }),
            Some(d.clone())
        );
        assert_eq!(
            store.read_visible(block, Snapshot { high: seq3 }),
            Some(e.clone())
        );

        // Trim everything at or before seq2: the Identical@seq2 becomes the head
        // and is materialized by make_chain_head_full; the older Full is drained.
        store.prune_versions_older_than(seq2);

        // The visible bytes must be byte-identical after compaction.
        assert_eq!(
            store.read_visible(block, Snapshot { high: seq2 }),
            Some(d),
            "chain-head compaction must preserve the bytes visible at the retained snapshot"
        );
        assert_eq!(store.read_visible(block, Snapshot { high: seq3 }), Some(e));
    }

    #[test]
    fn sharded_store_rounds_and_bounds_shard_count() {
        assert_eq!(ShardedMvccStore::new(0).shard_count(), 1);
        assert_eq!(ShardedMvccStore::new(3).shard_count(), 4);
        assert_eq!(
            ShardedMvccStore::new(MAX_MVCC_SHARDS + 1).shard_count(),
            MAX_MVCC_SHARDS
        );

        let host_shards = ShardedMvccStore::host_parallelism_shard_count();
        assert!(host_shards.is_power_of_two());
        assert!((MIN_MVCC_SHARDS..=MAX_MVCC_SHARDS).contains(&host_shards));
        assert_eq!(
            ShardedMvccStore::for_host_parallelism().shard_count(),
            host_shards
        );
    }

    #[test]
    fn commit_publication_gate_preserves_order_without_busy_spin() {
        use std::sync::mpsc;
        use std::time::Duration;

        let gate = Arc::new(CommitPublicationGate::new());
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let worker_gate = Arc::clone(&gate);
        let worker = std::thread::spawn(move || {
            started_tx.send(()).expect("send started");
            worker_gate.publish(CommitSeq(2));
            done_tx.send(()).expect("send done");
        });

        started_rx.recv().expect("worker started");
        assert!(
            done_rx.recv_timeout(Duration::from_millis(20)).is_err(),
            "commit 2 must not publish before commit 1"
        );
        assert_eq!(gate.completed(), 0);

        gate.publish(CommitSeq(1));
        done_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("commit 2 published after predecessor");
        worker.join().expect("worker joined");
        assert_eq!(gate.completed(), 2);
    }

    #[test]
    fn commit_publication_gate_advances_ready_prefix_golden_report() {
        use std::sync::mpsc;
        use std::time::Duration;

        let gate = Arc::new(CommitPublicationGate::new());
        let (done_tx, done_rx) = mpsc::channel();
        let mut workers = Vec::new();
        for seq in [CommitSeq(3), CommitSeq(2)] {
            let worker_gate = Arc::clone(&gate);
            let done_tx = done_tx.clone();
            workers.push(std::thread::spawn(move || {
                worker_gate.publish(seq);
                done_tx.send(seq).expect("send completed seq");
            }));
        }
        drop(done_tx);

        let mut ready_count = 0_usize;
        for _ in 0..100 {
            ready_count = gate.wait_lock.lock().ready_commits.len();
            if ready_count == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(ready_count, 2, "commits 2 and 3 should be ready");
        assert_eq!(gate.completed(), 0);
        assert!(
            done_rx.recv_timeout(Duration::from_millis(20)).is_err(),
            "out-of-order commits must not publish before commit 1"
        );

        gate.publish(CommitSeq(1));
        let mut completed = [
            done_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("first waiting commit published"),
            done_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("second waiting commit published"),
        ];
        completed.sort_by_key(|seq| seq.0);
        assert_eq!(completed, [CommitSeq(2), CommitSeq(3)]);
        for worker in workers {
            worker.join().expect("worker joined");
        }
        assert_eq!(gate.completed(), 3);
        println!(
            "SHARDED_PUBLISH_GOLDEN|ready_prefix=2,3|release=1|completed={}",
            gate.completed()
        );
    }

    /// Both publication modes must be indistinguishable: every publisher returns
    /// only once its own sequence is covered, and the watermark advances over a
    /// contiguous prefix, so no snapshot taken under one mode could observe a
    /// state the other cannot produce. Shuffled concurrent publication is the
    /// adversarial case — it forces out-of-order arrivals, which is exactly where
    /// the wait-free ring and the mutex/BTreeSet gate could diverge.
    #[test]
    fn commit_publication_gate_wait_free_matches_mutex_under_shuffled_publish() {
        const SEQS: u64 = 2000;
        const THREADS: u64 = 8;

        for mode in [
            PublicationMode::Mutex,
            PublicationMode::WaitFree,
            PublicationMode::WaitFreeNoSpin,
        ] {
            let gate = Arc::new(CommitPublicationGate::with_mode(mode));
            let mut handles = Vec::new();
            for thread in 0..THREADS {
                let gate = Arc::clone(&gate);
                handles.push(std::thread::spawn(move || {
                    // Strided: each thread owns a non-contiguous subset, so
                    // within every round the arrival order is whatever the
                    // scheduler picks — the out-of-order case the ring and the
                    // BTreeSet could diverge on. Ascending per thread keeps the
                    // set collectively publishable: a thread parked on seq `s`
                    // only waits on predecessors owned by threads that are not
                    // themselves waiting on `s`.
                    let mut seq = thread.saturating_add(1);
                    while seq <= SEQS {
                        gate.publish(CommitSeq(seq));
                        // Publishing returns only when the caller's own sequence
                        // is covered — the contract both modes share.
                        assert!(
                            gate.completed() >= seq,
                            "{mode:?}: publish returned before covering {seq}"
                        );
                        seq = seq.saturating_add(THREADS);
                    }
                }));
            }
            for handle in handles {
                handle.join().expect("publisher joined");
            }
            assert_eq!(gate.completed(), SEQS, "{mode:?}: final watermark");
            assert!(
                gate.wait_lock.lock().ready_commits.is_empty(),
                "{mode:?}: buffered remnants"
            );
            assert_eq!(
                gate.parked.load(Ordering::SeqCst),
                0,
                "{mode:?}: leaked waiter"
            );
        }
    }

    /// A wait-free publisher must never expose a gap: at every observation the
    /// watermark is a contiguous prefix, so a reader resolving at `completed`
    /// sees a state in which every earlier commit is installed.
    ///
    /// White-box on purpose. `publish` BLOCKS until the caller's own sequence is
    /// covered — that is the contract — so a single thread cannot drive an
    /// out-of-order case through it. Staging the ring directly and calling the
    /// drain is the only way to observe the prefix rule without a second thread.
    #[test]
    fn commit_publication_gate_wait_free_advances_only_over_contiguous_prefix() {
        let gate = CommitPublicationGate::with_mode(PublicationMode::WaitFree);
        let slot = |seq: u64| usize::try_from(seq & PUBLICATION_RING_MASK).expect("ring slot");

        gate.ring[slot(3)].store(3, Ordering::Release);
        assert!(
            !gate.drain_ready_prefix(),
            "3 must not publish ahead of 1, 2"
        );
        assert_eq!(gate.completed(), 0);

        gate.ring[slot(2)].store(2, Ordering::Release);
        assert!(!gate.drain_ready_prefix(), "2 must not publish ahead of 1");
        assert_eq!(gate.completed(), 0);

        // 1 arrives: the whole contiguous 1..=3 prefix retires in one drain.
        gate.publish(CommitSeq(1));
        assert_eq!(gate.completed(), 3);
        assert_eq!(gate.parked.load(Ordering::SeqCst), 0);

        gate.publish(CommitSeq(1));
        assert_eq!(gate.completed(), 3, "duplicate publish is a no-op");
        gate.publish(CommitSeq(3));
        assert_eq!(gate.completed(), 3, "already-covered publish is a no-op");
    }

    #[test]
    fn commit_publication_gate_duplicate_publish_returns_promptly() {
        use std::sync::mpsc;
        use std::time::Duration;

        let gate = Arc::new(CommitPublicationGate::new());
        gate.publish(CommitSeq(1));
        assert_eq!(gate.completed(), 1);

        let (done_tx, done_rx) = mpsc::channel();
        let worker_gate = Arc::clone(&gate);
        let worker = std::thread::spawn(move || {
            worker_gate.publish(CommitSeq(1));
            done_tx.send(()).expect("send duplicate publish done");
        });

        done_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("duplicate publish should not wait for an impossible predecessor");
        worker.join().expect("worker joined");
        assert_eq!(gate.completed(), 1);
    }

    #[test]
    fn latest_commit_seq_hides_unpublished_versions() {
        use std::sync::mpsc;
        use std::time::Duration;

        let store = Arc::new(make_store(1));
        let block = BlockNumber(7);
        store.next_commit.store(2, Ordering::SeqCst);

        let (started_tx, started_rx) = mpsc::channel();
        let worker_store = Arc::clone(&store);
        let worker = std::thread::spawn(move || {
            let mut txn = worker_store.begin();
            txn.stage_write(block, vec![0xC2]);
            started_tx.send(()).expect("send started");
            worker_store.commit(txn).expect("commit 2");
        });

        started_rx.recv().expect("worker started");
        let mut installed = CommitSeq(0);
        for _ in 0..1_000 {
            {
                let shard = store.shards[store.shard_index(block)].read();
                installed = ShardedMvccStore::latest_commit_seq_in_shard(&shard, block);
            }
            if installed == CommitSeq(2) {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            installed,
            CommitSeq(2),
            "commit 2 should install before waiting on publication"
        );

        let visible_snapshot = store.current_snapshot();
        assert_eq!(visible_snapshot.high, CommitSeq(0));
        assert_eq!(store.latest_commit_seq(block), CommitSeq(0));
        assert_eq!(store.read_visible(block, visible_snapshot), None);
        assert_eq!(store.committed_block_writes(), 1);

        store.publication_gate.publish(CommitSeq(1));
        worker.join().expect("worker joined");

        let latest = store.current_snapshot();
        assert_eq!(latest.high, CommitSeq(2));
        assert_eq!(store.latest_commit_seq(block), CommitSeq(2));
        assert_eq!(store.read_visible(block, latest), Some(vec![0xC2]));
        assert_eq!(store.committed_block_writes(), 1);
    }

    #[test]
    fn basic_commit_and_read() {
        let store = make_store(4);
        let mut txn = store.begin();
        txn.stage_write(BlockNumber(1), vec![0xAA; 8]);
        let seq = store.commit(txn).expect("commit");
        assert_eq!(seq, CommitSeq(1));

        let snap = store.current_snapshot();
        let data = store.read_visible(BlockNumber(1), snap).expect("visible");
        assert_eq!(data, vec![0xAA; 8]);
    }

    #[test]
    fn committed_block_writes_count_installs_across_shards_bd_dj725() {
        let store = make_store(4);
        assert_eq!(store.committed_block_writes(), 0);
        let mut first = store.begin();
        first.stage_write(BlockNumber(0), vec![0xAA]);
        first.stage_write(BlockNumber(0), vec![0xBB]);
        first.stage_write(BlockNumber(1), vec![0xCC]);
        first.stage_write(BlockNumber(4), vec![0xDD]);
        first.stage_write(BlockNumber(7), vec![0xEE]);
        store.commit(first).expect("multi-shard commit");
        assert_eq!(store.committed_block_writes(), 4);
        assert_eq!(store.block_count_versioned(), 4);
        assert_eq!(
            store.read_visible(BlockNumber(0), store.current_snapshot()),
            Some(vec![0xBB])
        );

        let mut second = store.begin();
        second.stage_write(BlockNumber(0), vec![0xFF]);
        second.stage_write(BlockNumber(2), vec![0x42]);
        store
            .commit_ssi(second)
            .expect("SSI overwrite and new block");
        assert_eq!(store.committed_block_writes(), 6);
        assert_eq!(store.block_count_versioned(), 5);
        store.commit(store.begin()).expect("empty commit");
        assert_eq!(store.committed_block_writes(), 6);
    }

    #[test]
    fn committed_block_writes_exclude_rejected_and_aborted_transactions_bd_dj725() {
        let store = make_store(4);
        let mut winner = store.begin();
        let mut conflict = store.begin();
        winner.stage_write(BlockNumber(0), vec![1]);
        conflict.stage_write(BlockNumber(0), vec![2]);
        conflict.stage_write(BlockNumber(2), vec![3]);
        store.commit(winner).expect("winner");
        assert!(matches!(
            store.commit_ssi(conflict),
            Err((CommitError::Conflict { .. }, _))
        ));
        assert_eq!(store.committed_block_writes(), 1);

        let mut aborted = store.begin();
        aborted.stage_write(BlockNumber(1), vec![4]);
        store.abort(aborted, TxnAbortReason::Timeout, None);
        assert_eq!(store.committed_block_writes(), 1);
        assert_eq!(
            store.read_visible(BlockNumber(1), store.current_snapshot()),
            None
        );
        assert_eq!(
            store.read_visible(BlockNumber(2), store.current_snapshot()),
            None
        );

        store.next_commit.store(u64::MAX, Ordering::SeqCst);
        let mut exhausted = store.begin();
        exhausted.stage_write(BlockNumber(3), vec![5]);
        assert!(matches!(
            store.commit(exhausted),
            Err((CommitError::DurabilityFailure { .. }, _))
        ));
        assert_eq!(store.committed_block_writes(), 1);
        assert_eq!(
            store.read_visible(BlockNumber(3), store.current_snapshot()),
            None
        );
    }

    #[test]
    fn committed_block_writes_saturate_per_shard_and_in_total_bd_dj725() {
        let store = make_store(4);
        store.shards[0].write().committed_block_writes = u64::MAX - 1;
        store.shards[1].write().committed_block_writes = 1;
        assert_eq!(store.committed_block_writes(), u64::MAX);
        let mut txn = store.begin();
        txn.stage_write(BlockNumber(0), vec![1]);
        txn.stage_write(BlockNumber(4), vec![2]);
        store.commit(txn).expect("two installs in one shard");
        assert_eq!(store.shards[0].read().committed_block_writes, u64::MAX);
        assert_eq!(store.committed_block_writes(), u64::MAX);
    }

    #[test]
    fn committed_block_writes_fast_and_dirty_block_count_dedup_overwrites() {
        let store = make_store(8);
        assert_eq!(store.committed_block_writes_fast(), 0);
        assert_eq!(store.count_dirty_blocks_since(CommitSeq(0)), 0);

        let mut last_seq = CommitSeq(0);
        for round in 0..10_u8 {
            let mut txn = store.begin();
            for blk in [1_u64, 5, 13] {
                txn.stage_write(BlockNumber(blk), vec![round; 64]);
            }
            last_seq = store.commit(txn).expect("commit overwrite round");
        }
        assert_eq!(store.committed_block_writes(), 30);
        assert_eq!(store.committed_block_writes_fast(), 30);
        assert_eq!(
            store.count_dirty_blocks_since(CommitSeq(0)),
            3,
            "10 overwrites of 3 blocks must count as 3 unique dirty blocks"
        );
        assert_eq!(store.count_dirty_blocks_since(last_seq), 0);

        // Aborted commit must not bump committed_block_writes_fast.
        let mut aborted = store.begin();
        aborted.stage_write(BlockNumber(99), vec![0xAA; 64]);
        store.abort(aborted, TxnAbortReason::UserAbort, None);
        assert_eq!(store.committed_block_writes_fast(), 30);
        assert_eq!(store.count_dirty_blocks_since(last_seq), 0);

        // One more commit to a single block bumps fast writes by 1 and dirty blocks since last_seq to 1.
        let mut txn = store.begin();
        txn.stage_write(BlockNumber(5), vec![0xEE; 64]);
        store.commit(txn).expect("single block commit");
        assert_eq!(store.committed_block_writes_fast(), 31);
        assert_eq!(store.count_dirty_blocks_since(last_seq), 1);
    }

    #[test]
    fn sharded_read_visible_block_buf_shares_full_version_storage() {
        let store = make_store(8);
        let block = BlockNumber(17);
        let bytes = vec![0xBC; 4096];
        let mut txn = store.begin();
        txn.stage_write(block, bytes.clone());
        store.commit(txn).expect("commit");

        let stored = {
            let shard = store.shards[store.shard_index(block)].read();
            let versions = shard.versions.get(&block).expect("version chain");
            let compression::VersionData::Full(payload) = &versions[0].data else {
                panic!("uncompressed staged write should remain full");
            };
            let payload = Arc::clone(payload);
            // Released before building the buffer: holding a shard read lock
            // across unrelated work is what `significant_drop_tightening` is
            // pointing at, and this is a test that other shards' tests run
            // beside.
            drop(shard);
            ffs_block::BlockBuf::from_shared_aligned(payload)
        };

        let snap = store.current_snapshot();
        let read = store
            .read_visible_block_buf(block, snap)
            .expect("visible block buf");
        assert_eq!(read.as_slice(), bytes.as_slice());
        assert!(
            read.shares_storage_with(&stored),
            "sharded read_visible_block_buf should share uncompressed VersionData::Full storage"
        );
    }

    #[test]
    fn fcw_conflict_same_block() {
        let store = make_store(4);
        let mut t1 = store.begin();
        let mut t2 = store.begin();

        t1.stage_write(BlockNumber(7), vec![1]);
        t2.stage_write(BlockNumber(7), vec![2]);

        store.commit(t1).expect("t1");
        let err = store.commit(t2).expect_err("t2 should conflict");
        assert!(matches!(err, (CommitError::Conflict { .. }, _)));
    }

    #[test]
    fn fcw_append_only_merge_proof_allows_same_block_commit() {
        let store = make_store(4);
        let block = BlockNumber(9);

        let mut seed = store.begin();
        seed.stage_write(block, vec![0]);
        store.commit(seed).expect("seed");

        let mut t1 = store.begin();
        let mut t2 = store.begin();

        t1.stage_write_with_proof(
            block,
            vec![0, 1],
            crate::MergeProof::AppendOnly { base_len: 1 },
        );
        t2.stage_write_with_proof(
            block,
            vec![0, 2],
            crate::MergeProof::AppendOnly { base_len: 1 },
        );

        store.commit(t1).expect("first append");
        store
            .commit(t2)
            .expect("second append should merge instead of conflicting");

        let latest = store.current_snapshot();
        let visible = store.read_visible(block, latest).expect("visible");
        assert_eq!(visible, vec![0, 1, 2]);
    }

    #[test]
    fn disjoint_shards_no_conflict() {
        let store = make_store(4);
        let mut t1 = store.begin();
        let mut t2 = store.begin();

        // These go to different shards (0%4=0, 1%4=1).
        t1.stage_write(BlockNumber(0), vec![1]);
        t2.stage_write(BlockNumber(1), vec![2]);

        store.commit(t1).expect("t1");
        store
            .commit(t2)
            .expect("t2 should succeed (different shard)");
    }

    #[test]
    fn snapshot_isolation() {
        let store = make_store(4);

        let mut t1 = store.begin();
        t1.stage_write(BlockNumber(1), vec![1]);
        store.commit(t1).expect("commit v1");

        let snap = store.current_snapshot();

        let mut t2 = store.begin();
        t2.stage_write(BlockNumber(1), vec![2]);
        store.commit(t2).expect("commit v2");

        // Snap should still see v1.
        let data = store.read_visible(BlockNumber(1), snap).expect("visible");
        assert_eq!(data, vec![1]);

        // Latest should see v2.
        let latest = store.current_snapshot();
        let data2 = store.read_visible(BlockNumber(1), latest).expect("visible");
        assert_eq!(data2, vec![2]);
    }

    #[test]
    fn commit_sequence_advances_atomically() {
        let store = make_store(4);

        for i in 1_u64..=10 {
            let mut txn = store.begin();
            txn.stage_write(BlockNumber(i), vec![u8::try_from(i).expect("i fits in u8")]);
            let seq = store.commit(txn).expect("commit");
            assert_eq!(seq, CommitSeq(i));
        }
    }

    #[test]
    fn commit_sequence_exhaustion_returns_error() {
        let store = make_store(1);
        store.next_commit.store(u64::MAX, Ordering::SeqCst);

        let mut txn = store.begin();
        txn.stage_write(BlockNumber(1), vec![0xAA]);

        let (err, _txn) = store
            .commit(txn)
            .expect_err("commit sequence should be exhausted");
        match err {
            CommitError::DurabilityFailure { detail } => {
                assert!(detail.contains("commit sequence exhausted"));
            }
            other => assert!(
                matches!(other, CommitError::DurabilityFailure { .. }),
                "unexpected error: {other:?}"
            ),
        }

        assert_eq!(store.current_snapshot().high, CommitSeq(0));
    }

    #[test]
    fn transaction_id_exhaustion_returns_error_without_wrap() {
        let store = make_store(1);
        store.next_txn.store(u64::MAX - 1, Ordering::SeqCst);

        let txn = store.try_begin().expect("last transaction id");
        assert_eq!(txn.id(), TxnId(u64::MAX - 1));
        assert_eq!(store.next_txn.load(Ordering::SeqCst), u64::MAX);

        let err = store
            .try_begin()
            .expect_err("transaction id allocator should be exhausted");
        match err {
            CommitError::DurabilityFailure { detail } => {
                assert!(detail.contains("transaction id exhausted"));
            }
            other => assert!(
                matches!(other, CommitError::DurabilityFailure { .. }),
                "unexpected error: {other:?}"
            ),
        }
        assert_eq!(store.next_txn.load(Ordering::SeqCst), u64::MAX);

        let mut sentinel = store.begin();
        assert_eq!(sentinel.id(), TxnId(u64::MAX));
        sentinel.stage_write(BlockNumber(7), vec![0xA5]);
        let (err, _) = store
            .commit(sentinel)
            .expect_err("sentinel transaction id should not commit");
        match err {
            CommitError::DurabilityFailure { detail } => {
                assert!(detail.contains("invalid transaction id"));
            }
            other => assert!(
                matches!(other, CommitError::DurabilityFailure { .. }),
                "unexpected error: {other:?}"
            ),
        }

        let mut ssi_sentinel = store.begin();
        assert_eq!(ssi_sentinel.id(), TxnId(u64::MAX));
        ssi_sentinel.stage_write(BlockNumber(8), vec![0x5A]);
        let (err, _) = store
            .commit_ssi(ssi_sentinel)
            .expect_err("SSI must reject sentinel transaction id");
        match err {
            CommitError::DurabilityFailure { detail } => {
                assert!(detail.contains("invalid transaction id"));
            }
            other => assert!(
                matches!(other, CommitError::DurabilityFailure { .. }),
                "unexpected error: {other:?}"
            ),
        }
        assert_eq!(store.current_snapshot().high, CommitSeq(0));

        store.next_txn.store(0, Ordering::SeqCst);
        let err = store
            .try_begin()
            .expect_err("zero transaction id state should fail closed");
        match err {
            CommitError::DurabilityFailure { detail } => {
                assert!(detail.contains("transaction id exhausted"));
            }
            other => assert!(
                matches!(other, CommitError::DurabilityFailure { .. }),
                "unexpected error: {other:?}"
            ),
        }
        assert_eq!(store.next_txn.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn sharded_snapshot_ref_count_saturates_at_numeric_limit() {
        let store = make_store(4);
        let snap = Snapshot {
            high: CommitSeq(42),
        };

        store
            .active_snapshots
            .set_count_for_test(snap.high, u64::MAX);

        store.register_snapshot(snap);
        assert_eq!(store.active_snapshots.count_for_test(snap.high), u64::MAX);
        assert_eq!(store.active_snapshot_count(), usize::MAX);

        assert!(store.release_snapshot(snap));
        assert_eq!(
            store.active_snapshots.count_for_test(snap.high),
            u64::MAX - 1
        );
        assert_eq!(store.watermark(), Some(snap.high));
    }

    #[test]
    fn sharded_active_snapshots_handle_overflow_cross_thread_release_and_concurrent_prune() {
        let store = Arc::new(make_store(8));

        // 1. Overflow beyond INLINE_SNAPSHOT_SLOTS (4) on a single thread and exact drain.
        for seq in 1_u64..=12 {
            store.register_snapshot(Snapshot {
                high: CommitSeq(seq),
            });
            store.register_snapshot(Snapshot {
                high: CommitSeq(seq),
            });
        }
        assert_eq!(store.active_snapshot_count(), 24);
        assert_eq!(store.watermark(), Some(CommitSeq(1)));

        // Release in reverse order (exercises overflow + inline swap-remove).
        for seq in (1_u64..=12).rev() {
            assert!(store.release_snapshot(Snapshot {
                high: CommitSeq(seq),
            }));
            assert!(store.release_snapshot(Snapshot {
                high: CommitSeq(seq),
            }));
        }
        assert_eq!(store.active_snapshot_count(), 0);
        assert_eq!(store.watermark(), None);
        assert!(!store.release_snapshot(Snapshot { high: CommitSeq(1) }));

        // 2. Cross-thread registration on Thread A and release on Thread B.
        let cross_snap = Snapshot {
            high: CommitSeq(77),
        };
        let store_a = Arc::clone(&store);
        std::thread::spawn(move || {
            store_a.register_snapshot(cross_snap);
        })
        .join()
        .expect("register thread");
        assert_eq!(store.active_snapshot_count(), 1);
        assert_eq!(store.watermark(), Some(CommitSeq(77)));

        let store_b = Arc::clone(&store);
        let released = std::thread::spawn(move || store_b.release_snapshot(cross_snap))
            .join()
            .expect("release thread");
        assert!(released);
        assert_eq!(store.active_snapshot_count(), 0);
        assert_eq!(store.watermark(), None);

        // 3. Concurrent writers + readers + prune_safe: a pinned snapshot MUST
        //    always observe its exact version and never have it pruned away.
        let mut init = store.begin();
        init.stage_write(BlockNumber(0), vec![0_u8; 8]);
        store.commit(init).expect("initial commit");

        let done = Arc::new(AtomicBool::new(false));
        let mut readers = Vec::new();
        for _ in 0..4 {
            let s = Arc::clone(&store);
            let done_flag = Arc::clone(&done);
            readers.push(std::thread::spawn(move || {
                while !done_flag.load(Ordering::Relaxed) {
                    let snap = s.register_current_snapshot();
                    let bytes = s
                        .read_visible(BlockNumber(0), snap)
                        .expect("pinned snapshot version must survive concurrent prune_safe");
                    assert_eq!(bytes.len(), 8);
                    assert_eq!(
                        u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes")),
                        snap.high.0 - 1,
                        "pinned snapshot must read exact version matching its commit_seq"
                    );
                    assert!(s.release_snapshot(snap));
                }
            }));
        }
        let s_prune = Arc::clone(&store);
        let done_prune = Arc::clone(&done);
        let pruner = std::thread::spawn(move || {
            while !done_prune.load(Ordering::Relaxed) {
                let _ = s_prune.prune_safe();
            }
        });

        for v in 1_u64..=200 {
            let mut txn = store.begin_registered();
            let snap = txn.snapshot();
            txn.stage_write(BlockNumber(0), v.to_le_bytes().to_vec());
            store.commit(txn).expect("commit version");
            assert!(store.release_snapshot(snap));
        }
        done.store(true, Ordering::Relaxed);
        for h in readers {
            h.join().expect("reader thread");
        }
        pruner.join().expect("pruner thread");
        assert_eq!(store.active_snapshot_count(), 0);
        assert_eq!(store.watermark(), None);
    }

    #[test]
    fn adaptive_conflict_free_commit_sets_strict_incumbent() {
        let mut store = make_store(4);
        store.adaptive_config = AdaptivePolicyConfig {
            warmup_commits: 0,
            ..AdaptivePolicyConfig::default()
        };
        store.set_conflict_policy(ConflictPolicy::Adaptive);

        let mut txn = store.begin();
        txn.stage_write(BlockNumber(1), vec![0xAA; 8]);
        store.commit(txn).expect("commit");

        let metrics = store.contention_metrics();
        assert_eq!(metrics.last_selected, Some(ConflictPolicy::Strict));
        assert_eq!(store.effective_policy(), ConflictPolicy::Strict);
    }

    #[test]
    fn fixed_policy_skips_contention_metrics_but_force_records() {
        // Default (SafeMerge) fixed policy: the commit succeeds but the global
        // contention_metrics write lock is skipped, so counters stay at default.
        let store = make_store(4);
        let mut txn = store.begin();
        txn.stage_write(BlockNumber(1), vec![0xAA; 8]);
        store.commit(txn).expect("commit");
        assert_eq!(
            store.contention_metrics().total_commits,
            0,
            "fixed policy must not record per-commit contention metrics"
        );

        // The bench/test force hook reproduces the pre-gate per-commit recording.
        let store = make_store(4);
        store.set_force_metrics_record(true);
        let mut txn = store.begin();
        txn.stage_write(BlockNumber(1), vec![0xAA; 8]);
        store.commit(txn).expect("commit");
        assert_eq!(
            store.contention_metrics().total_commits,
            1,
            "force hook must reproduce per-commit recording"
        );
    }

    #[test]
    fn adaptive_hysteresis_blocks_non_convincing_flip_in_sharded_store() {
        let mut store = make_store(4);
        store.adaptive_config = AdaptivePolicyConfig {
            warmup_commits: 0,
            hysteresis_ratio: 1.5,
            ..AdaptivePolicyConfig::default()
        };
        store.set_conflict_policy(ConflictPolicy::Adaptive);
        *store.contention_metrics.write() = ContentionMetrics {
            conflict_rate: 0.0012,
            merge_success_rate: 0.95,
            abort_rate: 0.001,
            total_commits: 100,
            total_conflicts: 1,
            total_merges: 1,
            total_aborts: 0,
            last_selected: Some(ConflictPolicy::Strict),
        };

        assert_eq!(store.effective_policy(), ConflictPolicy::Strict);
    }

    #[test]
    fn adaptive_hysteresis_allows_convincing_flip_in_sharded_store() {
        let mut store = make_store(4);
        store.adaptive_config = AdaptivePolicyConfig {
            warmup_commits: 0,
            hysteresis_ratio: 1.5,
            ..AdaptivePolicyConfig::default()
        };
        store.set_conflict_policy(ConflictPolicy::Adaptive);
        *store.contention_metrics.write() = ContentionMetrics {
            conflict_rate: 0.001,
            merge_success_rate: 0.0,
            abort_rate: 0.001,
            total_commits: 100,
            total_conflicts: 1,
            total_merges: 0,
            total_aborts: 0,
            last_selected: Some(ConflictPolicy::SafeMerge),
        };

        assert_eq!(store.effective_policy(), ConflictPolicy::Strict);
    }

    #[test]
    fn adaptive_hysteresis_disabled_switches_on_any_improvement_in_sharded_store() {
        let mut store = make_store(4);
        store.adaptive_config = AdaptivePolicyConfig {
            warmup_commits: 0,
            hysteresis_ratio: 1.0,
            ..AdaptivePolicyConfig::default()
        };
        store.set_conflict_policy(ConflictPolicy::Adaptive);
        *store.contention_metrics.write() = ContentionMetrics {
            conflict_rate: 0.0012,
            merge_success_rate: 0.95,
            abort_rate: 0.001,
            total_commits: 100,
            total_conflicts: 1,
            total_merges: 1,
            total_aborts: 0,
            last_selected: Some(ConflictPolicy::Strict),
        };

        assert_eq!(store.effective_policy(), ConflictPolicy::SafeMerge);
    }

    #[test]
    fn ssi_detects_write_skew() {
        let store = make_store(4);
        let block_a = BlockNumber(100);
        let block_b = BlockNumber(200);

        // Seed.
        let mut seed = store.begin();
        seed.stage_write(block_a, vec![1]);
        seed.stage_write(block_b, vec![1]);
        store.commit_ssi(seed).expect("seed");

        // T1: reads A, writes B.
        let mut t1 = store.begin();
        let a_ver = store.latest_commit_seq(block_a);
        t1.record_read(block_a, a_ver);
        t1.stage_write(block_b, vec![2]);

        // T2: reads B, writes A.
        let mut t2 = store.begin();
        let b_ver = store.latest_commit_seq(block_b);
        t2.record_read(block_b, b_ver);
        t2.stage_write(block_a, vec![2]);

        store.commit_ssi(t1).expect("T1 succeeds");
        let result = store.commit_ssi(t2);
        assert!(
            matches!(result, Err((CommitError::SsiConflict { .. }, _))),
            "SSI should reject T2"
        );
    }

    #[test]
    fn ssi_rejects_cycle_through_committed_pivot() {
        for shards in [1, 4] {
            for read_only in [false, true] {
                for prune_history in [false, true] {
                    let store = make_store(shards);
                    let x = BlockNumber(10);
                    let y = BlockNumber(20);
                    let z = BlockNumber(30);
                    let mut seed = store.begin();
                    for block in [x, y, z] {
                        seed.stage_write(block, vec![0]);
                    }
                    let initial = store.commit_ssi(seed).expect("seed");

                    let mut pivot = store.begin();
                    pivot.record_read(x, initial);
                    pivot.stage_write(y, vec![1]);
                    let mut outgoing = store.begin();
                    outgoing.stage_write(x, vec![1]);
                    let outgoing_seq = store.commit_ssi(outgoing).expect("outgoing");

                    let mut incoming = store.begin();
                    incoming.record_read(x, outgoing_seq);
                    incoming.record_read(y, initial);
                    if !read_only {
                        incoming.stage_write(z, vec![1]);
                    }
                    let incoming_id = incoming.id();
                    let incoming_snapshot = incoming.snapshot();
                    assert_eq!(store.read_visible(x, incoming_snapshot).unwrap(), vec![1]);
                    assert_eq!(store.read_visible(y, incoming_snapshot).unwrap(), vec![0]);
                    store.commit_ssi(pivot).expect("pivot");
                    if prune_history {
                        store.prune_versions_older_than(incoming_snapshot.high);
                    }

                    let before = store.current_snapshot();
                    let versions_before = store.version_count();
                    let (error, rejected) = store
                        .commit_ssi(incoming)
                        .expect_err("I -> P -> O -> I must not commit");
                    assert!(matches!(error, CommitError::SsiConflict { .. }));
                    assert_eq!(rejected.id(), incoming_id);
                    assert_eq!(rejected.pending_writes(), usize::from(!read_only));
                    assert_eq!(store.current_snapshot(), before);
                    assert_eq!(store.version_count(), versions_before);
                    assert_eq!(store.read_visible(z, before).unwrap(), vec![0]);
                    assert_eq!(store.read_visible(x, before).unwrap(), vec![1]);
                    assert_eq!(store.read_visible(y, before).unwrap(), vec![1]);
                }
            }
        }
    }

    #[test]
    fn ssi_read_only_history_participates_in_pivot_validation() {
        for reader_started_early in [false, true] {
            for reader_commits_first in [false, true] {
                let store = make_store(4);
                let x = BlockNumber(10);
                let y = BlockNumber(20);
                let mut seed = store.begin();
                seed.stage_write(x, vec![0]);
                seed.stage_write(y, vec![0]);
                let initial = store.commit_ssi(seed).expect("seed");

                let mut pivot = store.begin();
                pivot.record_read(x, initial);
                pivot.stage_write(y, vec![1]);
                let early_reader = reader_started_early.then(|| store.begin());
                let mut outgoing = store.begin();
                outgoing.stage_write(x, vec![1]);
                let outgoing_seq = store.commit_ssi(outgoing).expect("outgoing");
                let mut reader = early_reader.unwrap_or_else(|| store.begin());
                reader.record_read(
                    x,
                    if reader_started_early {
                        initial
                    } else {
                        outgoing_seq
                    },
                );
                reader.record_read(y, initial);

                // A reader that sees x=1,y=0 closes the cycle through P and
                // O, whichever of reader/P commits last. An earlier reader
                // seeing x=0,y=0 is serializable before both writers.
                let result = if reader_commits_first {
                    store.commit_ssi(reader).expect("first reader");
                    store.commit_ssi(pivot)
                } else {
                    store.commit_ssi(pivot).expect("first pivot");
                    store.commit_ssi(reader)
                };
                if reader_started_early {
                    result.expect("safe read-only snapshot must not abort");
                } else {
                    assert!(matches!(result, Err((CommitError::SsiConflict { .. }, _))));
                }
            }
        }
    }

    fn txn_writing(store: &ShardedMvccStore, writes: &[(u64, u8)]) -> Transaction {
        let mut txn = store.begin();
        for &(block, byte) in writes {
            txn.stage_write(BlockNumber(block), vec![byte; 8]);
        }
        txn
    }

    fn visible_byte(store: &ShardedMvccStore, block: u64) -> Option<u8> {
        store
            .read_visible(BlockNumber(block), store.current_snapshot())
            .map(|bytes| bytes[0])
    }

    #[test]
    fn prepared_commit_is_invisible_holds_its_blocks_and_publishes_at_once() {
        let store = ShardedMvccStore::new(4);
        store
            .commit(txn_writing(&store, &[(1, 10), (2, 20)]))
            .expect("seed");
        let seeded = store.current_snapshot();

        let prepared = store
            .prepare_commit(txn_writing(&store, &[(1, 11), (2, 21), (9, 91)]), false)
            .expect("prepare");
        assert_eq!(
            prepared.writes(),
            [
                (BlockNumber(1), vec![11; 8]),
                (BlockNumber(2), vec![21; 8]),
                (BlockNumber(9), vec![91; 8]),
            ]
        );
        assert_eq!(
            store.current_snapshot(),
            seeded,
            "preparing publishes nothing"
        );
        assert_eq!(visible_byte(&store, 1), Some(10));
        assert_eq!(visible_byte(&store, 9), None);
        assert_eq!(store.held_block_count(), 3);

        // An unrelated commit goes through, a conflicting one is told who holds
        // the block, whichever way it commits.
        store
            .commit(txn_writing(&store, &[(3, 30)]))
            .expect("unrelated commit while an outcome is open");
        let held = CommitError::Held {
            block: BlockNumber(2),
            holder: prepared.txn_id(),
        };
        let conflicting = || txn_writing(&store, &[(2, 99), (4, 40)]);
        assert_eq!(store.commit(conflicting()).expect_err("fcw").0, held);
        assert_eq!(store.commit_ssi(conflicting()).expect_err("ssi").0, held);
        assert!(matches!(
            store.commit_with_durability_hook(conflicting(), false, |_| Ok::<(), ()>(())),
            Err((CommitHookError::Commit(error), _)) if error == held
        ));
        assert_eq!(
            store
                .prepare_commit(conflicting(), false)
                .expect_err("prepare")
                .0,
            held
        );
        assert_eq!(
            visible_byte(&store, 4),
            None,
            "a refused commit leaves nothing"
        );

        let before = store.current_snapshot();
        let seq = store.publish_prepared(prepared, None).expect("publish");
        assert_eq!(seq.0, before.high.0 + 1, "one sequence for all blocks");
        assert_eq!(
            [1, 2, 9].map(|block| visible_byte(&store, block)),
            [Some(11), Some(21), Some(91)]
        );
        assert_eq!(
            store.read_visible(BlockNumber(1), before),
            Some(vec![10; 8]),
            "an older snapshot keeps its view"
        );
        assert_eq!(store.held_block_count(), 0);
        store.commit(conflicting()).expect("the hold is gone");
    }

    #[test]
    fn discarded_preparation_leaves_no_version_sequence_or_hold() {
        let store = ShardedMvccStore::new(4);
        store.commit(txn_writing(&store, &[(1, 10)])).expect("seed");
        let head = store.current_snapshot();
        let versions = store.version_count();
        let next = store.next_commit_seq_peek();

        let prepared = store
            .prepare_commit(txn_writing(&store, &[(1, 11), (5, 50)]), false)
            .expect("prepare");
        store.discard_prepared(prepared);

        assert_eq!(store.current_snapshot(), head);
        assert_eq!(store.version_count(), versions);
        assert_eq!(store.next_commit_seq_peek(), next);
        assert_eq!(store.held_block_count(), 0);
        assert_eq!(visible_byte(&store, 1), Some(10));
        assert_eq!(visible_byte(&store, 5), None);
        assert_eq!(store.transaction_outcome_stats().aborted_transactions, 1);
        store
            .commit(txn_writing(&store, &[(1, 12), (5, 51)]))
            .expect("the blocks are free again");
    }

    #[test]
    fn a_merge_proof_does_not_lift_a_hold() {
        // Both writers change their own byte range, which commits merge.
        let slot = |store: &ShardedMvccStore, start: usize, byte: u8| {
            let mut txn = store.begin();
            let mut bytes = store
                .read_visible(BlockNumber(1), store.current_snapshot())
                .expect("seeded");
            bytes[start..start + 4].fill(byte);
            txn.stage_write_with_proof(
                BlockNumber(1),
                bytes,
                MergeProof::independent_key_range(start, 4),
            );
            txn
        };
        let store = ShardedMvccStore::new(4);
        store.commit(txn_writing(&store, &[(1, 0)])).expect("seed");

        // Control: without a preparation the second writer merges.
        let (first, second) = (slot(&store, 0, 1), slot(&store, 4, 2));
        store.commit(first).expect("first slot");
        store.commit(second).expect("disjoint slots merge");

        let (first, second) = (slot(&store, 0, 3), slot(&store, 4, 4));
        let prepared = store.prepare_commit(first, false).expect("prepare");
        let (error, second) = store.commit(second).expect_err("held");
        assert!(matches!(error, CommitError::Held { .. }));
        store.publish_prepared(prepared, None).expect("publish");
        store
            .commit(second)
            .expect("merges with the published image");
        assert_eq!(
            store.read_visible(BlockNumber(1), store.current_snapshot()),
            Some(vec![3, 3, 3, 3, 4, 4, 4, 4])
        );
    }

    #[test]
    fn a_preparation_resolves_merges_before_it_is_decided() {
        let store = ShardedMvccStore::new(4);
        store.commit(txn_writing(&store, &[(1, 0)])).expect("seed");
        let mut late = store.begin();
        late.stage_write_with_proof(
            BlockNumber(1),
            vec![0, 0, 0, 0, 7, 7, 7, 7],
            MergeProof::independent_key_range(4, 4),
        );
        let mut early = store.begin();
        early.stage_write_with_proof(
            BlockNumber(1),
            vec![5, 5, 5, 5, 0, 0, 0, 0],
            MergeProof::independent_key_range(0, 4),
        );
        store.commit(early).expect("early");

        let prepared = store.prepare_commit(late, false).expect("prepare");
        let merged = vec![5, 5, 5, 5, 7, 7, 7, 7];
        assert_eq!(prepared.writes(), [(BlockNumber(1), merged.clone())]);
        store.publish_prepared(prepared, None).expect("publish");
        assert_eq!(
            store.read_visible(BlockNumber(1), store.current_snapshot()),
            Some(merged)
        );
    }

    #[test]
    fn a_stamp_is_published_with_the_transaction_or_not_at_all() {
        let store = ShardedMvccStore::new(4);
        let first = store
            .prepare_commit(txn_writing(&store, &[(1, 11)]), false)
            .expect("first");
        let second = store
            .prepare_commit(txn_writing(&store, &[(2, 22)]), false)
            .expect("second");
        let head = store.current_snapshot();

        // The stamp may hit neither the transaction itself nor another one.
        for (block, holder) in [(1, first.txn_id()), (2, second.txn_id())] {
            let (error, _still_prepared) = store
                .publish_prepared(
                    PreparedCommit {
                        txn_id: first.txn_id,
                        snapshot: first.snapshot,
                        ssi: first.ssi,
                        writes: first.writes.clone(),
                        read_set: first.read_set.clone(),
                        outgoing_rw: first.outgoing_rw,
                    },
                    Some((BlockNumber(block), vec![1; 8])),
                )
                .expect_err("held stamp block");
            assert_eq!(
                error,
                CommitError::Held {
                    block: BlockNumber(block),
                    holder
                }
            );
        }
        assert_eq!(store.current_snapshot(), head);
        assert_eq!(store.held_block_count(), 2, "both are still prepared");

        let seq = store
            .publish_prepared(second, Some((BlockNumber(7), vec![1; 8])))
            .expect("second first");
        let at = |high| Snapshot { high };
        assert_eq!(store.read_visible(BlockNumber(7), at(head.high)), None);
        assert_eq!(
            store.read_visible(BlockNumber(7), at(seq)),
            Some(vec![1; 8])
        );
        assert_eq!(
            store.read_visible(BlockNumber(2), at(seq)),
            Some(vec![22; 8])
        );
        store
            .publish_prepared(first, Some((BlockNumber(7), vec![2; 8])))
            .expect("the order is the caller's");
        assert_eq!(visible_byte(&store, 7), Some(2));
    }

    #[test]
    fn open_outcomes_cannot_complete_a_serialization_cycle() {
        const X: BlockNumber = BlockNumber(1);
        const Y: BlockNumber = BlockNumber(2);
        const Z: BlockNumber = BlockNumber(3);
        let seeded = || {
            let store = ShardedMvccStore::new(4);
            store
                .commit_ssi(txn_writing(&store, &[(1, 50), (2, 50), (3, 50)]))
                .expect("seed");
            store
        };
        let step = |store: &ShardedMvccStore, read: BlockNumber, write: BlockNumber| {
            let mut txn = store.begin();
            txn.record_read(read, store.latest_commit_seq(read));
            txn.stage_write(write, vec![0; 8]);
            txn
        };

        // Write skew: each reads what the other writes.
        let store = seeded();
        let (left, right) = (step(&store, X, Y), step(&store, Y, X));
        let prepared = store.prepare_commit(left, true).expect("left");
        let (error, right) = store.commit_ssi(right).expect_err("skew");
        assert!(matches!(error, CommitError::Held { block: X, .. }));
        let (error, _right) = store.prepare_commit(right, true).expect_err("skew");
        assert!(matches!(error, CommitError::Held { block: X, .. }));
        store.publish_prepared(prepared, None).expect("publish");

        // Control: first-committer-wins alone lets the same skew through.
        let store = seeded();
        let (left, right) = (step(&store, X, Y), step(&store, Y, X));
        let prepared = store.prepare_commit(left, false).expect("left");
        store.commit(right).expect("snapshot isolation permits it");
        store.publish_prepared(prepared, None).expect("publish");

        // A preparation that already has an outgoing edge must not gain an
        // incoming one.
        let store = seeded();
        let (pivot, incoming) = (step(&store, X, Y), step(&store, Y, Z));
        store.commit_ssi(step(&store, Z, X)).expect("outgoing");
        let prepared = store.prepare_commit(pivot, true).expect("pivot");
        let (error, _) = store.commit_ssi(incoming).expect_err("closes the cycle");
        assert!(matches!(error, CommitError::Held { block: Y, .. }));
        store.discard_prepared(prepared);

        // Control: without that edge a reader of the old version commits, but
        // a second open outcome may not depend on the first.
        let store = seeded();
        let (plain, reader) = (step(&store, X, Y), step(&store, Y, Z));
        let prepared = store.prepare_commit(plain, true).expect("plain");
        let (error, reader) = store
            .prepare_commit(reader, true)
            .expect_err("two open outcomes with an edge between them");
        assert!(matches!(error, CommitError::Held { block: Y, .. }));
        store.commit_ssi(reader).expect("reads the old version");
        store.publish_prepared(prepared, None).expect("publish");
        assert_eq!(store.held_block_count(), 0);
    }

    /// Random schedules against a model that knows nothing of shards, holds or
    /// version chains: the last committed bytes, when each block was last
    /// written, and which open preparation owns a block.
    #[test]
    fn prepared_commits_match_a_sequential_model() {
        const BLOCKS: u64 = 6;

        struct Active {
            txn: Transaction,
            begun_at: u64,
            writes: BTreeMap<u64, u8>,
        }
        let mut outcomes = [0_u32; 5];
        for seed in 1..=200_u64 {
            let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut pick = |bound: u64| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state % bound
            };
            let store = ShardedMvccStore::new(4);
            let mut clock = 0_u64;
            let mut visible: BTreeMap<u64, u8> = BTreeMap::new();
            let mut written_at: BTreeMap<u64, u64> = BTreeMap::new();
            let mut active: Vec<Active> = Vec::new();
            let mut open: Vec<(PreparedCommit, BTreeMap<u64, u8>)> = Vec::new();

            for _ in 0..60 {
                let choice = pick(10);
                match choice {
                    0..=3 => {
                        let mut writes = BTreeMap::new();
                        let mut txn = store.begin();
                        for _ in 0..=pick(3) {
                            let block = pick(BLOCKS);
                            let byte = u8::try_from(pick(250)).expect("byte");
                            txn.stage_write(BlockNumber(block), vec![byte; 8]);
                            writes.insert(block, byte);
                        }
                        active.push(Active {
                            txn,
                            begun_at: clock,
                            writes,
                        });
                    }
                    4..=7 if !active.is_empty() => {
                        let index = usize::try_from(pick(active.len() as u64)).expect("index");
                        let Active {
                            txn,
                            begun_at,
                            writes,
                        } = active.swap_remove(index);
                        let owned = writes
                            .keys()
                            .any(|block| open.iter().any(|(_, held)| held.contains_key(block)));
                        let overtaken = writes
                            .keys()
                            .any(|block| written_at.get(block).is_some_and(|at| *at > begun_at));
                        let error = if choice < 6 {
                            match store.commit(txn) {
                                Ok(_) => {
                                    clock += 1;
                                    written_at.extend(writes.keys().map(|block| (*block, clock)));
                                    visible.extend(writes);
                                    outcomes[0] += 1;
                                    None
                                }
                                Err((error, _)) => Some(error),
                            }
                        } else {
                            match store.prepare_commit(txn, false) {
                                Ok(prepared) => {
                                    open.push((prepared, writes));
                                    None
                                }
                                Err((error, _)) => Some(error),
                            }
                        };
                        match error {
                            None => assert!(!owned && !overtaken, "seed {seed}: must be refused"),
                            Some(CommitError::Held { .. }) => {
                                assert!(owned, "seed {seed}: nobody holds these blocks");
                                outcomes[1] += 1;
                            }
                            Some(CommitError::Conflict { .. }) => {
                                assert!(overtaken && !owned, "seed {seed}: no newer version");
                                outcomes[2] += 1;
                            }
                            Some(other) => panic!("seed {seed}: unexpected {other}"),
                        }
                    }
                    8..=9 if !open.is_empty() => {
                        let index = usize::try_from(pick(open.len() as u64)).expect("index");
                        let (prepared, writes) = open.swap_remove(index);
                        if choice == 8 {
                            store
                                .publish_prepared(prepared, None)
                                .expect("a prepared transaction cannot conflict");
                            clock += 1;
                            written_at.extend(writes.keys().map(|block| (*block, clock)));
                            visible.extend(writes);
                            outcomes[3] += 1;
                        } else {
                            store.discard_prepared(prepared);
                            outcomes[4] += 1;
                        }
                    }
                    _ => {}
                }
                for block in 0..BLOCKS {
                    assert_eq!(
                        visible_byte(&store, block),
                        visible.get(&block).copied(),
                        "seed {seed}: block {block}"
                    );
                }
                assert_eq!(
                    store.held_block_count(),
                    open.iter().map(|(_, held)| held.len()).sum::<usize>(),
                    "seed {seed}: holds"
                );
            }
        }
        // Commit, held, conflict, publish, discard: the schedules met them all.
        assert!(outcomes.iter().all(|count| *count > 100), "{outcomes:?}");
    }

    #[test]
    fn concurrent_readers_never_see_part_of_a_prepared_transfer() {
        const ACCOUNTS: u64 = 8;
        const START: u64 = 1000;
        let store = Arc::new(ShardedMvccStore::new(4));
        let mut seed = store.begin();
        for account in 0..ACCOUNTS {
            seed.stage_write(BlockNumber(account), START.to_le_bytes().to_vec());
        }
        store.commit(seed).expect("seed");
        let balance = |store: &ShardedMvccStore, account: u64, at: Snapshot| {
            let bytes = store
                .read_visible(BlockNumber(account), at)
                .expect("account");
            u64::from_le_bytes(bytes.try_into().expect("eight bytes"))
        };
        let done = Arc::new(AtomicBool::new(false));

        std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let mut checked = 0_u64;
                while !done.load(Ordering::Acquire) || checked == 0 {
                    let at = store.current_snapshot();
                    let total: u64 = (0..ACCOUNTS)
                        .map(|account| balance(&store, account, at))
                        .sum();
                    assert_eq!(total, ACCOUNTS * START, "torn transfer at {at:?}");
                    checked += 1;
                }
            });
            let writers: Vec<_> = (0..4_u64)
                .map(|writer| {
                    let (store, balance) = (&store, &balance);
                    scope.spawn(move || {
                        let mut published = 0_u32;
                        for round in 0..400_u64 {
                            let from = (writer * 3 + round) % ACCOUNTS;
                            let to = (from + 1 + round % (ACCOUNTS - 1)) % ACCOUNTS;
                            let mut txn = store.begin();
                            let at = txn.snapshot();
                            let (rich, poor) = (balance(store, from, at), balance(store, to, at));
                            if rich == 0 {
                                continue;
                            }
                            for (account, amount) in [(from, rich - 1), (to, poor + 1)] {
                                txn.stage_write(
                                    BlockNumber(account),
                                    amount.to_le_bytes().to_vec(),
                                );
                            }
                            if writer % 2 == 0 {
                                published += u32::from(store.commit(txn).is_ok());
                            } else if let Ok(prepared) = store.prepare_commit(txn, false) {
                                std::thread::yield_now();
                                if round % 3 == 0 {
                                    store.discard_prepared(prepared);
                                } else {
                                    store.publish_prepared(prepared, None).expect("publish");
                                    published += 1;
                                }
                            }
                        }
                        published
                    })
                })
                .collect();
            let published: Vec<u32> = writers
                .into_iter()
                .map(|writer| writer.join().expect("writer"))
                .collect();
            done.store(true, Ordering::Release);
            reader.join().expect("reader");
            assert!(published.iter().all(|count| *count > 0), "{published:?}");
        });
        assert_eq!(store.held_block_count(), 0);
    }

    #[test]
    fn prune_across_shards() {
        let store = make_store(4);

        // Write to 4 different shards.
        for i in 0_u64..4 {
            let mut txn = store.begin();
            txn.stage_write(BlockNumber(i), vec![1]);
            store.commit(txn).expect("commit");
        }
        // Write second version to all.
        for i in 0_u64..4 {
            let mut txn = store.begin();
            txn.stage_write(BlockNumber(i), vec![2]);
            store.commit(txn).expect("commit");
        }

        assert_eq!(store.version_count(), 8);

        store.prune_safe();

        // Should keep only latest version per block.
        assert!(store.version_count() <= 4);
    }

    #[test]
    fn concurrent_writes_different_shards() {
        let store = Arc::new(ShardedMvccStore::new(8));
        let num_threads = 8_usize;
        let barrier = Arc::new(std::sync::Barrier::new(num_threads));

        let handles: Vec<_> = (0..num_threads)
            .map(|i| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    // Each thread writes to its own block (different shard).
                    let block = BlockNumber(u64::try_from(i).unwrap());
                    let mut txn = store.begin();
                    let val = u8::try_from(i % 256).unwrap();
                    txn.stage_write(block, vec![val; 64]);
                    store.commit(txn).expect("commit should succeed");
                })
            })
            .collect();

        for h in handles {
            h.join().expect("thread panicked");
        }

        let snap = store.current_snapshot();
        for i in 0..num_threads {
            let block = BlockNumber(u64::try_from(i).unwrap());
            let val = u8::try_from(i % 256).unwrap();
            let data = store.read_visible(block, snap).expect("visible");
            assert_eq!(data, vec![val; 64]);
        }
    }

    #[test]
    fn concurrent_writes_same_shard_serialize() {
        let store = Arc::new(ShardedMvccStore::new(1)); // Single shard forces serialization.
        let num_threads = 8_usize;
        let barrier = Arc::new(std::sync::Barrier::new(num_threads));

        let handles: Vec<_> = (0..num_threads)
            .map(|i| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    // All write to different blocks but same shard.
                    let block = BlockNumber(u64::try_from(i).unwrap());
                    let mut txn = store.begin();
                    let value = u8::try_from(i).expect("i fits in u8");
                    txn.stage_write(block, vec![value; 8]);
                    store
                        .commit(txn)
                        .expect("should succeed (different blocks)");
                })
            })
            .collect();

        for h in handles {
            h.join().expect("thread panicked");
        }

        // All writes should be visible.
        let snap = store.current_snapshot();
        for i in 0..num_threads {
            let block = BlockNumber(u64::try_from(i).unwrap());
            let data = store.read_visible(block, snap).expect("visible");
            let value = u8::try_from(i).expect("i fits in u8");
            assert_eq!(data, vec![value; 8]);
        }
    }

    #[test]
    fn concurrent_disjoint_slot_writes_same_block_all_merge() {
        // bd-bhh0i slices 2b/4: the shared-metadata merge under REAL concurrency.
        // N threads each read-modify-write a DISJOINT fixed-size slot of the SAME
        // block — exactly what `FsMvccBlockDevice::rmw_block` does per sharded
        // create (an inode-table slot / a GDT descriptor): begin, read at the txn
        // snapshot, patch one slot, stage under a range-overlay proof, commit. A
        // barrier makes all N txns begin at the SAME (stale) snapshot, so every
        // commit but the first takes the concurrent MERGE path. All must commit
        // (disjoint ranges never truly conflict) and the final block must carry
        // EVERY thread's slot — a stale-base clobber (the bug the read-at-snapshot
        // RMW prevents) would leave some slot at its base value. Needs no mke2fs,
        // so it validates REMOTELY what the local cutover otherwise exercises.
        fn run_case(proof_of: fn(usize, usize) -> MergeProof) {
            let store = Arc::new(ShardedMvccStore::new(8));
            let block = BlockNumber(4242);
            let block_size = 4096_usize;
            let slot = 32_usize;
            let threads = 16_usize;
            assert!(threads * slot <= block_size);

            let mut seed = store.begin();
            seed.stage_write(block, vec![0_u8; block_size]);
            store.commit(seed).expect("seed base version");

            let barrier = Arc::new(std::sync::Barrier::new(threads));
            let handles: Vec<_> = (0..threads)
                .map(|i| {
                    let store = Arc::clone(&store);
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        let marker = u8::try_from(i + 1).expect("marker fits u8");
                        let off = i * slot;
                        // Begin + read at THIS txn's own snapshot BEFORE the barrier,
                        // so all txns share the pre-writes snapshot and every commit
                        // after the first hits the concurrent merge path.
                        let mut txn = store.begin();
                        let snap = txn.snapshot();
                        let mut data = store
                            .read_visible(block, snap)
                            .expect("base version visible at snapshot");
                        data[off..off + slot].fill(marker);
                        txn.stage_write_with_proof(block, data, proof_of(off, slot));
                        barrier.wait();
                        store
                            .commit(txn)
                            .expect("disjoint-slot write must merge, not FCW-conflict");
                    })
                })
                .collect();
            for h in handles {
                h.join().expect("worker thread panicked");
            }

            let final_block = store
                .read_visible(block, store.current_snapshot())
                .expect("committed version");
            assert_eq!(final_block.len(), block_size);
            for i in 0..threads {
                let marker = u8::try_from(i + 1).expect("marker fits u8");
                let off = i * slot;
                assert!(
                    final_block[off..off + slot].iter().all(|&b| b == marker),
                    "thread {i}'s slot was clobbered by a concurrent merge: {:?}",
                    &final_block[off..off + slot]
                );
            }
            for &b in &final_block[threads * slot..] {
                assert_eq!(b, 0, "bytes outside every written slot must stay at base");
            }
        }

        // Both range-overlay proof families the two slices emit.
        run_case(MergeProof::independent_key_range); // GDT descriptor (slice 4)
        run_case(MergeProof::timestamp_only_inode_range); // inode-table slot (slice 2b)
    }

    #[test]
    fn snapshot_reads_consistent_across_shards() {
        let store = ShardedMvccStore::new(4);

        // Write to 4 different shards in one commit.
        let mut txn = store.begin();
        for i in 0_u64..4 {
            txn.stage_write(BlockNumber(i), vec![1; 8]);
        }
        store.commit(txn).expect("commit");

        let snap = store.current_snapshot();

        // Write v2 to all.
        let mut txn2 = store.begin();
        for i in 0_u64..4 {
            txn2.stage_write(BlockNumber(i), vec![2; 8]);
        }
        store.commit(txn2).expect("commit");

        // Snap should see v1 across all shards.
        for i in 0_u64..4 {
            let data = store.read_visible(BlockNumber(i), snap).expect("visible");
            assert_eq!(data, vec![1; 8], "block {i} should see v1 at old snapshot");
        }
    }

    #[test]
    fn stress_16_threads_10000_ops() {
        let store = Arc::new(ShardedMvccStore::new(8));
        let num_threads = 16_usize;
        let ops_per_thread = 10_000_usize;
        let barrier = Arc::new(std::sync::Barrier::new(num_threads));

        let handles: Vec<_> = (0..num_threads)
            .map(|thread_id| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let mut committed = 0_usize;
                    for j in 0..ops_per_thread {
                        let block_num = u64::try_from(thread_id * ops_per_thread + j).unwrap() % 64;
                        let block = BlockNumber(block_num);
                        let mut txn = store.begin();
                        let value = u8::try_from(j % 256).expect("j % 256 always fits in u8");
                        txn.stage_write(block, vec![value; 8]);
                        match store.commit(txn) {
                            Ok(_) => committed += 1,
                            Err((err, _)) => assert!(
                                matches!(err, CommitError::Conflict { .. }),
                                "unexpected error: {err}"
                            ),
                        }
                    }
                    committed
                })
            })
            .collect();

        let mut total_committed = 0_usize;
        for handle in handles {
            total_committed += handle.join().expect("thread panicked");
        }

        // At least some should have committed.
        assert!(total_committed > 0, "at least some commits should succeed");

        // Version store should be consistent.
        let snap = store.current_snapshot();
        for b in 0_u64..64 {
            // Every block that has a version should be readable.
            if let Some(data) = store.read_visible(BlockNumber(b), snap) {
                assert_eq!(data.len(), 8);
            }
        }
    }

    #[test]
    fn prune_with_external_registry() {
        let store = ShardedMvccStore::new(4);
        let registry = Arc::new(SnapshotRegistry::new());

        // Write 3 versions to block 0.
        for v in 1_u8..=3 {
            let mut txn = store.begin();
            txn.stage_write(BlockNumber(0), vec![v]);
            store.commit(txn).expect("commit");
        }

        // Register a snapshot at commit 2.
        let snap2 = Snapshot { high: CommitSeq(2) };
        let _handle = SnapshotRegistry::acquire(&registry, snap2);

        // Prune using registry watermark.
        let wm = store.prune_safe_with_registry(&registry);
        assert_eq!(wm, CommitSeq(2));

        // v2 should still be visible.
        let data = store.read_visible(BlockNumber(0), snap2).expect("visible");
        assert_eq!(data, vec![2]);
    }

    #[test]
    fn multi_shard_transaction() {
        let store = ShardedMvccStore::new(4);

        // Write to blocks that span all 4 shards in a single transaction.
        let mut txn = store.begin();
        txn.stage_write(BlockNumber(0), vec![10]); // shard 0
        txn.stage_write(BlockNumber(1), vec![11]); // shard 1
        txn.stage_write(BlockNumber(2), vec![12]); // shard 2
        txn.stage_write(BlockNumber(3), vec![13]); // shard 3
        let seq = store.commit(txn).expect("multi-shard commit");

        let snap = store.current_snapshot();
        assert_eq!(store.read_visible(BlockNumber(0), snap).unwrap(), vec![10]);
        assert_eq!(store.read_visible(BlockNumber(3), snap).unwrap(), vec![13]);
        assert_eq!(seq, CommitSeq(1));
    }

    // ── Property-based tests (proptest) ────────────────────────────────────

    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Shard index is always in [0, shard_count).
        #[test]
        fn proptest_shard_index_in_range(
            shard_count in 1_usize..64,
            block_num in any::<u64>(),
        ) {
            let store = make_store(shard_count);
            let effective_shard_count = store.shard_count();
            let idx = store.shard_index(BlockNumber(block_num));
            let expected = usize::try_from(
                block_num % u64::try_from(effective_shard_count).expect("fits"),
            )
            .expect("modulo result fits");
            prop_assert!(
                idx < effective_shard_count,
                "shard_index {} >= effective shard count {}",
                idx,
                effective_shard_count
            );
            prop_assert_eq!(idx, expected);
        }

        /// Committed writes are visible in ShardedMvccStore.
        #[test]
        fn proptest_sharded_committed_writes_visible(
            shard_count in 1_usize..8,
            ops in proptest::collection::vec((0_u16..64, any::<u8>()), 1..16),
        ) {
            let store = make_store(shard_count);
            let mut expected = std::collections::BTreeMap::<u16, u8>::new();
            let mut txn = store.begin();
            for &(block, byte) in &ops {
                txn.stage_write(BlockNumber(u64::from(block)), vec![byte; 8]);
                expected.insert(block, byte);
            }
            store.commit(txn).expect("commit");

            let snap = store.current_snapshot();
            for (&block, &byte) in &expected {
                let data = store
                    .read_visible(BlockNumber(u64::from(block)), snap)
                    .expect("visible");
                prop_assert_eq!(data[0], byte, "block {} data mismatch", block);
            }
        }

        /// FCW conflict detection in ShardedMvccStore.
        #[test]
        fn proptest_sharded_fcw_conflict(
            shard_count in 1_usize..8,
            block_id in 0_u64..64,
            byte_a in any::<u8>(),
            byte_b in any::<u8>(),
        ) {
            let store = make_store(shard_count);
            let block = BlockNumber(block_id);
            let mut t1 = store.begin();
            let mut t2 = store.begin();
            t1.stage_write(block, vec![byte_a; 8]);
            t2.stage_write(block, vec![byte_b; 8]);
            store.commit(t1).expect("t1 first");
            let result = store.commit(t2);
            prop_assert!(result.is_err(), "FCW should reject t2 for block {}", block_id);
        }

        /// Snapshot isolation in ShardedMvccStore.
        #[test]
        fn proptest_sharded_snapshot_isolation(
            shard_count in 1_usize..8,
            block_id in 0_u64..32,
            byte_v1 in any::<u8>(),
            byte_v2 in any::<u8>(),
        ) {
            let store = make_store(shard_count);
            let block = BlockNumber(block_id);

            let mut t1 = store.begin();
            t1.stage_write(block, vec![byte_v1; 8]);
            store.commit(t1).expect("commit v1");

            let snap = store.current_snapshot();

            let mut t2 = store.begin();
            t2.stage_write(block, vec![byte_v2; 8]);
            store.commit(t2).expect("commit v2");

            // snap must still see v1
            let data = store.read_visible(block, snap).expect("visible");
            prop_assert_eq!(data[0], byte_v1);
        }

        /// Snapshot register/release ref-counting in ShardedMvccStore.
        #[test]
        fn proptest_sharded_snapshot_refcount(
            register_count in 1_usize..8,
        ) {
            let store = make_store(4);
            let mut txn = store.begin();
            txn.stage_write(BlockNumber(0), vec![1]);
            store.commit(txn).expect("commit");

            let snap = store.current_snapshot();
            for _ in 0..register_count {
                store.register_snapshot(snap);
            }
            prop_assert_eq!(store.active_snapshot_count(), register_count);
            prop_assert_eq!(store.watermark(), Some(snap.high));

            for _ in 0..register_count {
                prop_assert!(store.release_snapshot(snap));
            }
            prop_assert_eq!(store.active_snapshot_count(), 0);
            prop_assert_eq!(store.watermark(), None);
        }

        /// Unwritten blocks return None in ShardedMvccStore.
        #[test]
        fn proptest_sharded_unwritten_returns_none(
            shard_count in 1_usize..8,
            block_id in 0_u64..1024,
        ) {
            let store = make_store(shard_count);
            let snap = store.current_snapshot();
            prop_assert!(store.read_visible(BlockNumber(block_id), snap).is_none());
        }
    }

    fn assert_policy_wait_does_not_pin_shard<F>(label: &'static str, commit: F)
    where
        F: FnOnce(Arc<ShardedMvccStore>, BlockNumber) + Send + 'static,
    {
        use std::sync::mpsc;
        use std::thread;
        use std::time::{Duration, Instant};

        let store = Arc::new(make_store(4));
        store.set_conflict_policy(ConflictPolicy::Adaptive);
        let block = BlockNumber(0);
        let shard_idx = store.shard_index(block);
        let policy_guard = store.conflict_policy.write();
        let (started_tx, started_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = mpsc::channel();

        let worker_store = Arc::clone(&store);
        let worker = thread::spawn(move || {
            started_tx.send(()).expect("send start");
            commit(worker_store, block);
            finished_tx.send(()).expect("send finish");
        });

        started_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("worker started");
        thread::sleep(Duration::from_millis(20));
        let finished_while_policy_held = finished_rx.try_recv().is_ok();

        let deadline = Instant::now() + Duration::from_secs(1);
        let mut shard_available = false;
        while Instant::now() < deadline {
            if let Some(shard_guard) = store.shards[shard_idx].try_write() {
                drop(shard_guard);
                shard_available = true;
                break;
            }
            thread::yield_now();
        }

        drop(policy_guard);
        if !finished_while_policy_held {
            finished_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("worker finished after policy lock released");
        }
        worker.join().expect("worker panicked");

        assert!(
            !finished_while_policy_held,
            "{label}: commit path did not wait on the held conflict_policy lock"
        );
        assert!(
            shard_available,
            "{label}: commit path held a shard write lock while waiting on conflict_policy"
        );
    }

    #[test]
    fn commit_snapshots_policy_before_shard_locks() {
        assert_policy_wait_does_not_pin_shard("commit", |store, block| {
            let mut txn = store.begin();
            txn.stage_write(block, vec![0xA5; 8]);
            store.commit(txn).expect("commit after policy unlock");
        });
    }

    #[test]
    fn commit_ssi_snapshots_policy_before_shard_locks() {
        assert_policy_wait_does_not_pin_shard("commit_ssi", |store, block| {
            let mut txn = store.begin();
            txn.stage_write(block, vec![0x5A; 8]);
            store
                .commit_ssi(txn)
                .expect("SSI commit after policy unlock");
        });
    }

    /// bd-bky2f / bd-c1yn6 — regression guard for the canonical
    /// lock-ordering invariant on `ShardedMvccStore`
    /// (active_snapshots → shards → contention_metrics, with
    /// conflict_policy as a leaf-only lock). Spawns concurrent workers
    /// that exercise the nested-lock and leaf-lock code paths
    /// simultaneously: commit (shards.W → contention_metrics.W),
    /// commit_ssi (shards.W → contention_metrics.W), prune_safe
    /// (active_snapshots.W → shards.W), register/release_snapshot
    /// (active_snapshots.W), and conflict-policy updates/effective
    /// reads (conflict_policy alone, then contention_metrics alone for
    /// Adaptive). A watchdog thread fails the test with a tagged panic
    /// if the workers do not finish within 15s; any future AB-BA
    /// introduced by a refactor surfaces as a clear failure rather than
    /// a silent stall.
    #[test]
    fn lock_ordering_under_concurrent_commit_prune_and_register() {
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
        use std::thread;
        use std::time::{Duration, Instant};

        const LOCK_ORDERING_WATCHDOG_POLL_INTERVAL: Duration = Duration::from_millis(10);

        let store = Arc::new(make_store(4));

        let done = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now() + Duration::from_secs(15);

        // Watchdog: prove no worker is stuck after the timeout elapses.
        let watchdog_done = Arc::clone(&done);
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
                thread::sleep(LOCK_ORDERING_WATCHDOG_POLL_INTERVAL.min(remaining));
            }
            assert!(
                watchdog_done.load(AtomicOrdering::Acquire),
                "bd-bky2f: ShardedMvccStore lock-ordering watchdog tripped - \
                 commit/ssi/prune/register/policy workers did not finish within 15s, \
                 indicating a likely AB-BA deadlock",
            );
        });

        // Worker A: commit pipeline (conflict_policy.R alone, then
        // shards.W → contention_metrics.W).
        let store_a = Arc::clone(&store);
        let worker_a = thread::spawn(move || {
            for i in 0..64_u64 {
                let mut txn = store_a.begin();
                txn.stage_write(BlockNumber(i), vec![(i & 0xFF) as u8; 16]);
                let _ = store_a.commit(txn).expect("commit must not block");
            }
        });

        // Worker B: SSI commit pipeline (conflict_policy.R alone, then
        // shards.W → contention_metrics.W).
        let store_b = Arc::clone(&store);
        let worker_b = thread::spawn(move || {
            for i in 0..64_u64 {
                let block = BlockNumber(1024 + i);
                let mut txn = store_b.begin();
                txn.stage_write(block, vec![(i & 0xFF) as u8; 16]);
                let _ = store_b.commit_ssi(txn).expect("SSI commit must not block");
            }
        });

        // Worker C: prune_safe (active_snapshots.W → shards.W per shard).
        let store_c = Arc::clone(&store);
        let worker_c = thread::spawn(move || {
            for _ in 0..32 {
                let _ = store_c.prune_safe();
            }
        });

        // Worker D: register/release_snapshot (active_snapshots.W only).
        let store_d = Arc::clone(&store);
        let worker_d = thread::spawn(move || {
            for _ in 0..64 {
                let snap = store_d.current_snapshot();
                store_d.register_snapshot(snap);
                let _ = store_d.release_snapshot(snap);
            }
        });

        // Worker E: conflict_policy leaf updates and effective-policy reads.
        let store_e = Arc::clone(&store);
        let worker_e = thread::spawn(move || {
            let policies = [
                ConflictPolicy::Adaptive,
                ConflictPolicy::Strict,
                ConflictPolicy::SafeMerge,
            ];
            for i in 0..96 {
                store_e.set_conflict_policy(policies[i % policies.len()]);
                let _ = store_e.effective_policy();
            }
        });

        worker_a.join().expect("worker A panicked");
        worker_b.join().expect("worker B panicked");
        worker_c.join().expect("worker C panicked");
        worker_d.join().expect("worker D panicked");
        worker_e.join().expect("worker E panicked");
        let watchdog_join_started = Instant::now();
        done.store(true, AtomicOrdering::Release);
        watchdog.join().expect("watchdog panicked");
        assert!(
            watchdog_join_started.elapsed() <= LOCK_ORDERING_WATCHDOG_POLL_INTERVAL * 25,
            "watchdog should observe completion promptly after workers finish"
        );
    }

    #[test]
    fn sharded_evidence_ledger_stats_and_repeated_rmw_coalescing() {
        use crate::{MergeByteRange, MergeProof};
        use ffs_repair::evidence::{EvidenceEventType, EvidenceRecord, TxnAbortReason};
        use smallvec::smallvec;

        let dir = tempfile::tempdir().expect("tempdir");
        let ledger_path = dir.path().join("sharded-mvcc-evidence.jsonl");

        let store = make_store(4);
        store.set_conflict_policy(ConflictPolicy::SafeMerge);
        store
            .enable_evidence_ledger(&ledger_path)
            .expect("enable evidence ledger");
        assert!(store.has_evidence_ledger());

        let block = BlockNumber(99);
        let initial = vec![0_u8; 64];

        // Commit initial block state.
        let mut t0 = store.begin();
        t0.stage_write(block, initial.clone());
        let seq0 = store.commit(t0).expect("t0 commit");
        assert_eq!(seq0, CommitSeq(1));

        // Begin two concurrent transactions at snapshot seq0.
        let mut t1 = store.begin();
        let mut t2 = store.begin();

        // t1 updates bytes 0..8 and commits.
        let mut d1 = initial.clone();
        d1[0..8].fill(0xAA);
        t1.stage_write_with_proof_and_base(
            block,
            d1,
            MergeProof::IndependentKeys {
                touched_ranges: smallvec![MergeByteRange::new(0, 8)],
            },
            Some(initial.clone()),
        );
        let seq1 = store.commit(t1).expect("t1 commit");
        assert_eq!(seq1, CommitSeq(2));

        // t2 performs TWO in-transaction RMWs to the same block with overlapping
        // ranges (16..24 then 20..32), passing an intermediate buffer as
        // the second RMW's base. `insert_staged_write` must coalesce the ranges
        // into [16..32] and preserve the original snapshot `initial` base!
        let mut d2_step1 = initial.clone();
        d2_step1[16..24].fill(0xBB);
        t2.stage_write_with_proof_and_base(
            block,
            d2_step1.clone(),
            MergeProof::IndependentKeys {
                touched_ranges: smallvec![MergeByteRange::new(16, 8)],
            },
            Some(initial),
        );

        let mut d2_step2 = d2_step1;
        d2_step2[20..32].fill(0xCC);
        t2.stage_write_with_proof_and_base(
            block,
            d2_step2,
            MergeProof::IndependentKeys {
                touched_ranges: smallvec![MergeByteRange::new(16, 8), MergeByteRange::new(20, 12)],
            },
            Some(vec![0xFF; 64]), // intermediate base must NOT overwrite initial base
        );

        let seq2 = store
            .commit(t2)
            .expect("t2 safe-merge should succeed with coalesced ranges and preserved base");
        assert_eq!(seq2, CommitSeq(3));

        // Verify merged block contents: bytes 0..8 from t1 (0xAA), 16..20 (0xBB), 20..32 (0xCC).
        let merged = store
            .read_visible(block, store.current_snapshot())
            .expect("merged block visible");
        assert_eq!(&merged[0..8], &[0xAA; 8]);
        assert_eq!(&merged[8..16], &[0; 8]);
        assert_eq!(&merged[16..20], &[0xBB; 4]);
        assert_eq!(&merged[20..32], &[0xCC; 12]);
        assert_eq!(&merged[32..64], &[0; 32]);

        // Abort a transaction and verify outcome stats + evidence ledger.
        let mut t_abort = store.begin();
        t_abort.stage_write(block, vec![0xEE; 64]);
        store.abort(
            t_abort,
            TxnAbortReason::UserAbort,
            Some("test abort".to_string()),
        );

        let outcome = store.transaction_outcome_stats();
        assert_eq!(outcome.aborted_transactions, 1);

        let vstats = store.block_version_stats();
        assert_eq!(vstats.tracked_blocks, 1);
        assert_eq!(vstats.max_chain_length, 3);

        // Prune and verify EBR stats update.
        store.prune_versions_older_than(seq2);
        store.ebr_collect();
        let ebr = store.ebr_stats();
        assert_eq!(ebr.retired_versions, 2);
        assert_eq!(ebr.reclaimed_versions, 2);

        store.disable_evidence_ledger();
        let raw_ledger = std::fs::read_to_string(&ledger_path).expect("read evidence ledger");
        let records: Vec<EvidenceRecord> = raw_ledger
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("parse evidence record"))
            .collect();
        assert!(
            records
                .iter()
                .any(|r| r.event_type == EvidenceEventType::MergeProofChecked),
            "expected MergeProofChecked in sharded evidence ledger"
        );
        assert!(
            records
                .iter()
                .any(|r| r.event_type == EvidenceEventType::MergeApplied),
            "expected MergeApplied in sharded evidence ledger"
        );
        assert!(
            records
                .iter()
                .any(|r| r.event_type == EvidenceEventType::TransactionCommit),
            "expected TransactionCommit in sharded evidence ledger"
        );
        assert!(
            records
                .iter()
                .any(|r| r.event_type == EvidenceEventType::TxnAborted),
            "expected TxnAborted in sharded evidence ledger"
        );
    }
}
