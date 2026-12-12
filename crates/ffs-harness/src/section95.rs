//! Authentic PLAN_TO_PORT §9.5 performance gate validators, discrete Zipf($\alpha$)
//! + scan-pollution harness for `ffs_block::ArcCache`, and proof-class-tagged
//! receipt schema (`bd-rc-2026-12-10-bridge-w3vk5.5`).
//!
//! Every §9.5 row must carry an explicit [`Section95EvidenceClass`] and pass
//! non-tautological negative controls:
//! - FUSE-crossing read/IOPS measurements MUST verify `read_dispatch_count` and
//!   `bytes_read` from `mount_dispatch_metrics` so Linux page-cache short-circuiting
//!   is rejected rather than silently scored.
//! - FUSE-crossing `getattr` measurements (`FFS_FUSE_ATTR_TTL_MS=0`) MUST verify
//!   `getattr_dispatch_count >= 0.99 * issued_ops` so kernel VFS attr-cache hits
//!   never masquerade as FUSE daemon latency.
//! - ARC cache hit-ratio gates MUST exercise real [`ffs_block::ArcCache`] under a
//!   true discrete inverse-CDF Zipf($\alpha \in \{0.80, 0.99, 1.10\}$) workload
//!   with working set $N = 16 \times C$ PLUS a $4C$ sequential one-shot scan
//!   differential proving `ArcCache` beats matched-capacity pure LRU and FIFO
//!   controls by $\ge 15$ percentage points.
//! - RaptorQ 128 MiB encode / single-block decode gates MUST run on real
//!   disk-backed image files through production `native_repair` / `sidecar` /
//!   `GroupRecoveryOrchestrator` code paths — never `MemGroupDevice`.

use asupersync::Cx;
use ffs_block::{ArcCache, BlockBuf, BlockDevice};
use ffs_error::{FfsError, Result as FfsResult};
use ffs_types::BlockNumber;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

/// Default `ArcCache` capacity ($C = 4{,}096$ blocks) for the §9.5 Zipf gate.
pub const DEFAULT_ARC_ZIPF_CAPACITY: usize = 4_096;

/// Default working-set multiplier ($N = 16 \times C = 65{,}536$ blocks).
pub const DEFAULT_ARC_ZIPF_WORKING_SET_MULTIPLIER: usize = 16;

/// Deterministic seed for the §9.5 discrete Zipfian workload generator.
pub const DEFAULT_ARC_ZIPF_SEED: u64 = 0x2026_1210_5EC9_5A2C;

/// Minimum required scan-pollution advantage (in percentage points) of
/// `ffs_block::ArcCache` over matched-capacity pure LRU and FIFO controls.
pub const MIN_ARC_SCAN_POLLUTION_WIN_PP: f64 = 15.0;

/// Maximum permitted A/A null spread ratio (`1.025x` symmetric around `1.0`).
pub const MAX_AA_NULL_SPREAD_RATIO: f64 = 1.025;

/// Explicit proof class for each §9.5 measurement row (prevents RH-2 proof-class
/// conflation between live mounted paired runs, unit ARC controls, and disk-backed
/// production repair runs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Section95EvidenceClass {
    /// Live `/dev/fuse` mount paired in the same invocation against Linux kernel
    /// `ext4` on symmetric `--fuse-transport loop` with balanced crossover and
    /// A/A null spread + external-load gates.
    LiveMountedIncumbentPaired,
    /// Deterministic unit-level workload on real `ffs_block::ArcCache` vs
    /// matched-capacity pure LRU and FIFO controls.
    UnitArcZipfControl,
    /// Real disk-backed 128 MiB image exercised through production striped
    /// `native_repair` / `sidecar` / `GroupRecoveryOrchestrator` paths.
    DiskBackedProductionRepair,
    /// Live `ffs-cli tui` process idle CPU measurement over `/proc/<pid>/stat`.
    LiveTuiIdleCpu,
}

/// Parsed fields from the `mount_dispatch_metrics,...` stderr line emitted by
/// `ffs-cli mount` under `FFS_MOUNT_BENCH_EVIDENCE=1`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountDispatchMetrics {
    pub getattr_dispatch_count: u64,
    pub getattr_dispatch_nanos: u64,
    pub getxattr_dispatch_count: u64,
    pub getxattr_request_count: u64,
    pub lookup_dispatch_count: u64,
    pub readdir_dispatch_count: u64,
    pub read_dispatch_count: u64,
    pub read_dispatch_nanos: u64,
    pub bytes_read: u64,
    pub mutation_dispatch_count: u64,
    pub other_dispatch_count: u64,
    pub handler_total_count: u64,
}

/// Parse the last `mount_dispatch_metrics,...` line from a `ffs-cli mount` stderr log.
pub fn parse_mount_dispatch_metrics(stderr_log: &str) -> Result<MountDispatchMetrics, String> {
    let line = stderr_log
        .lines()
        .rev()
        .find(|line| line.starts_with("mount_dispatch_metrics,"))
        .ok_or_else(|| {
            "missing `mount_dispatch_metrics,...` line in daemon stderr (set FFS_MOUNT_BENCH_EVIDENCE=1)"
                .to_owned()
        })?;

    let mut fields = HashMap::new();
    for pair in line.split(',').skip(1) {
        if let Some((k, v)) = pair.split_once('=') {
            fields.insert(k.trim(), v.trim());
        }
    }

    let parse_req = |name: &str| -> Result<u64, String> {
        let raw = fields
            .get(name)
            .ok_or_else(|| format!("mount_dispatch_metrics missing required field `{name}`"))?;
        raw.parse::<u64>()
            .map_err(|err| format!("mount_dispatch_metrics field `{name}`={raw:?} invalid: {err}"))
    };

    Ok(MountDispatchMetrics {
        getattr_dispatch_count: parse_req("getattr_dispatch_count")?,
        getattr_dispatch_nanos: parse_req("getattr_dispatch_nanos")?,
        getxattr_dispatch_count: parse_req("getxattr_dispatch_count")?,
        getxattr_request_count: parse_req("getxattr_request_count")?,
        lookup_dispatch_count: parse_req("lookup_dispatch_count")?,
        readdir_dispatch_count: parse_req("readdir_dispatch_count")?,
        read_dispatch_count: parse_req("read_dispatch_count")?,
        read_dispatch_nanos: parse_req("read_dispatch_nanos")?,
        bytes_read: parse_req("bytes_read")?,
        mutation_dispatch_count: parse_req("mutation_dispatch_count")?,
        other_dispatch_count: parse_req("other_dispatch_count")?,
        handler_total_count: parse_req("handler_total_count")?,
    })
}

/// Outcome of validating that FUSE reads genuinely traversed `/dev/fuse`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FuseReadCrossingVerdict {
    pub issued_ops: u64,
    pub issued_bytes: u64,
    pub observed_read_dispatches: u64,
    pub observed_bytes_read: u64,
    pub op_dispatch_ratio: f64,
    pub byte_transfer_ratio: f64,
}

/// Validate that a mounted read workload genuinely crossed `/dev/fuse` into the
/// FrankenFS daemon rather than short-circuiting in the Linux page cache.
///
/// - `min_byte_ratio`: minimum required `observed_bytes_read / issued_bytes`
///   (e.g. `0.95` for cold sequential read, `0.99` for 4K direct randread).
/// - `require_per_op_dispatch`: when `true` (4K `O_DIRECT` random read), also
///   requires `observed_read_dispatches >= 0.99 * issued_ops`.
#[allow(clippy::cast_precision_loss)]
pub fn validate_fuse_crossing_reads(
    label: &str,
    issued_ops: u64,
    issued_bytes: u64,
    observed_read_dispatches: u64,
    observed_bytes_read: u64,
    min_byte_ratio: f64,
    require_per_op_dispatch: bool,
) -> Result<FuseReadCrossingVerdict, String> {
    if issued_ops == 0 || issued_bytes == 0 {
        return Err(format!(
            "{label}: issued_ops ({issued_ops}) and issued_bytes ({issued_bytes}) must be > 0"
        ));
    }
    let op_dispatch_ratio = observed_read_dispatches as f64 / issued_ops as f64;
    let byte_transfer_ratio = observed_bytes_read as f64 / issued_bytes as f64;

    if observed_read_dispatches == 0 {
        return Err(format!(
            "{label}: page-cache short-circuit detected — observed_read_dispatches=0 for {issued_ops} issued ops"
        ));
    }
    if byte_transfer_ratio < min_byte_ratio {
        return Err(format!(
            "{label}: page-cache short-circuit detected — observed_bytes_read={observed_bytes_read} / issued_bytes={issued_bytes} ({byte_transfer_ratio:.4} < {min_byte_ratio:.4})"
        ));
    }
    if require_per_op_dispatch && op_dispatch_ratio < 0.99 {
        return Err(format!(
            "{label}: page-cache short-circuit detected — fuse_read_dispatch_count={observed_read_dispatches} < 0.99 * issued_ops={issued_ops} (ratio={op_dispatch_ratio:.4})"
        ));
    }

    Ok(FuseReadCrossingVerdict {
        issued_ops,
        issued_bytes,
        observed_read_dispatches,
        observed_bytes_read,
        op_dispatch_ratio,
        byte_transfer_ratio,
    })
}

/// Validate that a FUSE-crossing `getattr` measurement (`FFS_FUSE_ATTR_TTL_MS=0`)
/// genuinely crossed `/dev/fuse` on at least 99% of issued operations.
#[allow(clippy::cast_precision_loss)]
pub fn validate_fuse_crossing_getattr(
    issued_ops: u64,
    observed_getattr_dispatches: u64,
) -> Result<f64, String> {
    if issued_ops == 0 {
        return Err("fuse_crossing_getattr: issued_ops must be > 0".to_owned());
    }
    let ratio = observed_getattr_dispatches as f64 / issued_ops as f64;
    if ratio < 0.99 {
        return Err(format!(
            "fuse_crossing_getattr: VFS attr-cache short-circuit detected — getattr_dispatch_count={observed_getattr_dispatches} < 0.99 * issued_ops={issued_ops} (ratio={ratio:.4})"
        ));
    }
    Ok(ratio)
}

/// Validate an A/A null spread ratio against a symmetric bound (`<= max_spread`).
pub fn validate_aa_null_spread(label: &str, ratio: f64, max_spread: f64) -> Result<(), String> {
    if !ratio.is_finite() || ratio <= 0.0 {
        return Err(format!(
            "{label}: invalid non-positive or non-finite A/A null ratio {ratio}"
        ));
    }
    let symmetric = ratio.max(1.0 / ratio);
    if symmetric > max_spread {
        return Err(format!(
            "{label}: A/A null spread {symmetric:.4}x exceeds {max_spread:.4}x (raw ratio={ratio:.4})"
        ));
    }
    Ok(())
}

/// Static source-wiring check ensuring the §9.5 RaptorQ gate uses real
/// disk-backed production `native_repair`/`sidecar`/`GroupRecoveryOrchestrator`
/// paths rather than an in-memory `MemGroupDevice` stub.
pub fn validate_section95_raptorq_source_wiring(source: &str) -> Result<(), String> {
    if source.contains("MemGroupDevice") {
        return Err(
            "§9.5 RaptorQ gate source references forbidden `MemGroupDevice` proxy; must run against real disk-backed image files through production repair paths"
                .to_owned(),
        );
    }
    for required in [
        "FileByteDevice",
        "sidecar::protect",
        "GroupRecoveryOrchestrator",
        "RepairGroupStorage",
    ] {
        if !source.contains(required) {
            return Err(format!(
                "§9.5 RaptorQ gate source missing required production repair symbol `{required}`"
            ));
        }
    }
    Ok(())
}

/// Seeded deterministic discrete inverse-CDF Zipf($\alpha$) sampler over `0..n`.
///
/// Probability mass follows $P(k) \propto (k + 1)^{-\alpha}$ for $k \in \{0, \dots, n - 1\}$.
/// Supports $\alpha = 0.0$ (exact discrete uniform negative-control workload).
#[derive(Debug, Clone)]
pub struct DiscreteZipfSampler {
    working_set: usize,
    alpha: f64,
    cdf: Vec<f64>,
    harmonic_n: f64,
}

impl DiscreteZipfSampler {
    /// Construct the exact normalized discrete Zipf CDF for `working_set` items.
    #[allow(clippy::cast_precision_loss)]
    pub fn new(working_set: usize, alpha: f64) -> Result<Self, String> {
        if working_set == 0 {
            return Err("DiscreteZipfSampler: working_set must be > 0".to_owned());
        }
        if !alpha.is_finite() || alpha < 0.0 {
            return Err(format!(
                "DiscreteZipfSampler: alpha must be finite and >= 0.0, got {alpha}"
            ));
        }
        let mut weights = Vec::with_capacity(working_set);
        let mut harmonic_n = 0.0_f64;
        for rank in 1..=working_set {
            let w = if alpha == 0.0 {
                1.0
            } else {
                (rank as f64).powf(-alpha)
            };
            harmonic_n += w;
            weights.push(w);
        }
        let mut cdf = Vec::with_capacity(working_set);
        let mut acc = 0.0_f64;
        for w in weights {
            acc += w / harmonic_n;
            cdf.push(acc);
        }
        if let Some(last) = cdf.last_mut() {
            *last = 1.0;
        }
        Ok(Self {
            working_set,
            alpha,
            cdf,
            harmonic_n,
        })
    }

    /// Theoretical clairvoyant static top-$C$ hit ratio $H_{C,\alpha} / H_{N,\alpha}$.
    #[must_use]
    pub fn clairvoyant_top_c_hit_ratio(&self, capacity: usize) -> f64 {
        if capacity == 0 {
            return 0.0;
        }
        if capacity >= self.working_set {
            return 1.0;
        }
        self.cdf[capacity - 1]
    }

    /// Working-set cardinality $N$.
    #[must_use]
    pub const fn working_set(&self) -> usize {
        self.working_set
    }

    /// Skew exponent $\alpha$.
    #[must_use]
    pub const fn alpha(&self) -> f64 {
        self.alpha
    }

    /// Generalized harmonic sum $H_{N,\alpha}$.
    #[must_use]
    pub const fn harmonic_n(&self) -> f64 {
        self.harmonic_n
    }

    /// Sample one block index in `0..working_set` using SplitMix64 + binary search.
    #[allow(clippy::cast_precision_loss)]
    pub fn sample(&self, state: &mut u64) -> u64 {
        let u = splitmix64_unit_f64(state);
        let idx = self.cdf.partition_point(|&p| p < u);
        u64::try_from(idx.min(self.working_set - 1)).unwrap_or(0)
    }
}

#[allow(clippy::cast_precision_loss)]
fn splitmix64_unit_f64(state: &mut u64) -> f64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    // Top 53 bits mapped uniformly into [0.0, 1.0).
    ((z >> 11) as f64) * (1.0 / ((1_u64 << 53) as f64))
}

/// Exact $O(1)$ safe-Rust pure LRU cache control (matched capacity to `ArcCache`).
#[derive(Debug)]
pub struct PureLruControl {
    capacity: usize,
    nodes: Vec<LruNode>,
    free: Vec<usize>,
    index: HashMap<u64, usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
struct LruNode {
    key: u64,
    prev: Option<usize>,
    next: Option<usize>,
}

impl PureLruControl {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            nodes: Vec::with_capacity(capacity),
            free: Vec::new(),
            index: HashMap::with_capacity(capacity),
            head: None,
            tail: None,
        }
    }

    /// Access `key`; returns `true` on hit, `false` on miss.
    pub fn access(&mut self, key: u64) -> bool {
        if self.capacity == 0 {
            return false;
        }
        if let Some(&slot) = self.index.get(&key) {
            self.move_to_front(slot);
            return true;
        }
        if self.index.len() >= self.capacity {
            self.evict_tail();
        }
        let slot = if let Some(reused) = self.free.pop() {
            self.nodes[reused] = LruNode {
                key,
                prev: None,
                next: self.head,
            };
            reused
        } else {
            let slot = self.nodes.len();
            self.nodes.push(LruNode {
                key,
                prev: None,
                next: self.head,
            });
            slot
        };
        if let Some(old_head) = self.head {
            self.nodes[old_head].prev = Some(slot);
        } else {
            self.tail = Some(slot);
        }
        self.head = Some(slot);
        self.index.insert(key, slot);
        false
    }

    fn move_to_front(&mut self, slot: usize) {
        if self.head == Some(slot) {
            return;
        }
        let prev = self.nodes[slot].prev;
        let next = self.nodes[slot].next;
        if let Some(p) = prev {
            self.nodes[p].next = next;
        }
        if let Some(n) = next {
            self.nodes[n].prev = prev;
        } else {
            self.tail = prev;
        }
        self.nodes[slot].prev = None;
        self.nodes[slot].next = self.head;
        if let Some(old_head) = self.head {
            self.nodes[old_head].prev = Some(slot);
        }
        self.head = Some(slot);
    }

    fn evict_tail(&mut self) {
        let Some(tail_slot) = self.tail else {
            return;
        };
        let evicted_key = self.nodes[tail_slot].key;
        let prev = self.nodes[tail_slot].prev;
        self.tail = prev;
        if let Some(p) = prev {
            self.nodes[p].next = None;
        } else {
            self.head = None;
        }
        self.index.remove(&evicted_key);
        self.free.push(tail_slot);
    }
}

/// Exact $O(1)$ safe-Rust pure FIFO cache control (negative control: no recency
/// promotion and zero scan resistance).
#[derive(Debug)]
pub struct PureFifoControl {
    capacity: usize,
    queue: VecDeque<u64>,
    present: HashSet<u64>,
}

impl PureFifoControl {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            queue: VecDeque::with_capacity(capacity),
            present: HashSet::with_capacity(capacity),
        }
    }

    /// Access `key`; returns `true` on hit, `false` on miss.
    pub fn access(&mut self, key: u64) -> bool {
        if self.capacity == 0 {
            return false;
        }
        if self.present.contains(&key) {
            return true;
        }
        if self.queue.len() >= self.capacity
            && let Some(evicted) = self.queue.pop_front()
        {
            self.present.remove(&evicted);
        }
        self.queue.push_back(key);
        self.present.insert(key);
        false
    }
}

/// Lightweight deterministic `BlockDevice` for measuring real [`ArcCache`]
/// replacement behavior across large working sets without allocating gigabytes
/// of synthetic disk images, while independently counting device reads to
/// cross-check `ArcCache::metrics().misses`.
#[derive(Debug)]
struct CountingBlockDevice {
    block_size: u32,
    block_count: u64,
    reads: AtomicU64,
}

impl CountingBlockDevice {
    fn new(block_size: u32, block_count: u64) -> Self {
        Self {
            block_size,
            block_count,
            reads: AtomicU64::new(0),
        }
    }

    fn reads(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }
}

impl BlockDevice for CountingBlockDevice {
    fn read_block(&self, _cx: &Cx, block: BlockNumber) -> FfsResult<BlockBuf> {
        if block.0 >= self.block_count {
            return Err(FfsError::Format(format!(
                "block {} out of range ({})",
                block.0, self.block_count
            )));
        }
        self.reads.fetch_add(1, Ordering::Relaxed);
        let mut buf = vec![0_u8; self.block_size as usize];
        let tag = block.0.to_le_bytes();
        let copy_len = tag.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&tag[..copy_len]);
        Ok(BlockBuf::new(buf))
    }

    fn write_block(&self, _cx: &Cx, _block: BlockNumber, _data: &[u8]) -> FfsResult<()> {
        Err(FfsError::ReadOnly)
    }

    fn block_size(&self) -> u32 {
        self.block_size
    }

    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn sync(&self, _cx: &Cx) -> FfsResult<()> {
        Ok(())
    }
}

/// Measured pure Zipf($\alpha$) hit ratios for one $(\alpha, C, N)$ point.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZipfAlphaPoint {
    pub alpha: f64,
    pub capacity_blocks: usize,
    pub working_set_blocks: usize,
    pub warmup_ops: usize,
    pub measured_ops: usize,
    pub clairvoyant_top_c_ceiling: f64,
    pub arc_hit_ratio: f64,
    pub arc_competitive_ratio: f64,
    pub lru_hit_ratio: f64,
    pub fifo_hit_ratio: f64,
    pub arc_device_reads_match_misses: bool,
}

/// Measured $4C$ sequential one-shot scan-pollution differential results.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanPollutionDifferential {
    pub alpha: f64,
    pub capacity_blocks: usize,
    pub working_set_blocks: usize,
    pub scan_blocks: usize,
    pub arc_post_scan_hit_ratio: f64,
    pub lru_post_scan_hit_ratio: f64,
    pub fifo_post_scan_hit_ratio: f64,
    pub arc_minus_lru_post_scan_pp: f64,
    pub arc_minus_fifo_post_scan_pp: f64,
    pub arc_interleaved_hit_ratio: f64,
    pub lru_interleaved_hit_ratio: f64,
    pub fifo_interleaved_hit_ratio: f64,
    pub arc_minus_lru_interleaved_pp: f64,
    pub arc_minus_fifo_interleaved_pp: f64,
}

/// Complete report for §9.5 Row 3 (`ffs_block::ArcCache` Zipf + scan-pollution).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArcZipfGateReport {
    pub evidence_class: Section95EvidenceClass,
    pub cache_implementation: String,
    pub capacity_blocks: usize,
    pub working_set_multiplier: usize,
    pub working_set_blocks: usize,
    pub seed: u64,
    pub pure_zipf_sweep_16c: Vec<ZipfAlphaPoint>,
    pub repeated_zipf_4c_alpha_110: ZipfAlphaPoint,
    pub scan_pollution_4c_alpha_099: ScanPollutionDifferential,
    pub mathematical_ceiling_note: String,
}

#[allow(clippy::cast_precision_loss)]
fn measure_pure_zipf_point(
    capacity_blocks: usize,
    working_set_blocks: usize,
    alpha: f64,
    seed: u64,
) -> Result<ZipfAlphaPoint, String> {
    let sampler = DiscreteZipfSampler::new(working_set_blocks, alpha)?;
    let warmup_ops = capacity_blocks.saturating_mul(8);
    let measured_ops = capacity_blocks.saturating_mul(16);
    let mut rng = seed ^ alpha.to_bits();

    let total_blocks = u64::try_from(working_set_blocks.saturating_add(capacity_blocks * 8))
        .unwrap_or(u64::MAX);
    // 64-byte logical block payload exercises the exact `ArcCache` replacement
    // state machine (queues, ghosts, S3-FIFO/ARC adaptation, PageLockTable,
    // CacheMetrics) at full C=4096, N=65536 scale without unnecessary memcpy noise.
    let dev = CountingBlockDevice::new(64, total_blocks);
    let arc = ArcCache::new(dev, capacity_blocks).map_err(|e| format!("ArcCache::new: {e}"))?;
    let mut lru = PureLruControl::new(capacity_blocks);
    let mut fifo = PureFifoControl::new(capacity_blocks);
    let cx = Cx::for_testing();

    for _ in 0..warmup_ops {
        let blk = sampler.sample(&mut rng);
        arc.read_block(&cx, BlockNumber(blk))
            .map_err(|e| format!("ArcCache::read_block warmup: {e}"))?;
        let _ = lru.access(blk);
        let _ = fifo.access(blk);
    }

    let before = arc.metrics();
    let reads_before = arc.inner().reads();
    let mut lru_hits = 0_u64;
    let mut fifo_hits = 0_u64;

    for _ in 0..measured_ops {
        let blk = sampler.sample(&mut rng);
        arc.read_block(&cx, BlockNumber(blk))
            .map_err(|e| format!("ArcCache::read_block eval: {e}"))?;
        if lru.access(blk) {
            lru_hits += 1;
        }
        if fifo.access(blk) {
            fifo_hits += 1;
        }
    }

    let after = arc.metrics();
    let reads_after = arc.inner().reads();
    let arc_hits = after.hits.saturating_sub(before.hits);
    let arc_misses = after.misses.saturating_sub(before.misses);
    let device_reads = reads_after.saturating_sub(reads_before);
    let arc_total = arc_hits.saturating_add(arc_misses);
    let measured_u64 = u64::try_from(measured_ops).unwrap_or(u64::MAX);
    if arc_total != measured_u64 {
        return Err(format!(
            "ArcCache accounting mismatch: hits({arc_hits}) + misses({arc_misses}) != measured_ops({measured_u64})"
        ));
    }

    let clairvoyant = sampler.clairvoyant_top_c_hit_ratio(capacity_blocks);
    let arc_hit_ratio = arc_hits as f64 / measured_u64 as f64;
    let lru_hit_ratio = lru_hits as f64 / measured_u64 as f64;
    let fifo_hit_ratio = fifo_hits as f64 / measured_u64 as f64;
    let arc_competitive_ratio = if clairvoyant > 0.0 {
        arc_hit_ratio / clairvoyant
    } else {
        0.0
    };

    Ok(ZipfAlphaPoint {
        alpha,
        capacity_blocks,
        working_set_blocks,
        warmup_ops,
        measured_ops,
        clairvoyant_top_c_ceiling: clairvoyant,
        arc_hit_ratio,
        arc_competitive_ratio,
        lru_hit_ratio,
        fifo_hit_ratio,
        arc_device_reads_match_misses: device_reads == arc_misses,
    })
}

#[allow(clippy::cast_precision_loss)]
fn measure_scan_pollution_differential(
    capacity_blocks: usize,
    working_set_blocks: usize,
    alpha: f64,
    seed: u64,
) -> Result<ScanPollutionDifferential, String> {
    let sampler = DiscreteZipfSampler::new(working_set_blocks, alpha)?;
    let scan_blocks = capacity_blocks.saturating_mul(4);
    let warmup_ops = capacity_blocks.saturating_mul(8);
    let post_scan_ops = capacity_blocks;
    let interleaved_rounds = 4_usize;
    let interleaved_zipf_per_round = (capacity_blocks / 2).max(1);
    let total_blocks = u64::try_from(
        working_set_blocks
            .saturating_add(scan_blocks)
            .saturating_add(interleaved_rounds.saturating_mul(capacity_blocks))
            .saturating_add(1024),
    )
    .unwrap_or(u64::MAX);

    let dev = CountingBlockDevice::new(64, total_blocks);
    let arc = ArcCache::new(dev, capacity_blocks).map_err(|e| format!("ArcCache::new: {e}"))?;
    let mut lru = PureLruControl::new(capacity_blocks);
    let mut fifo = PureFifoControl::new(capacity_blocks);
    let cx = Cx::for_testing();
    let mut rng = seed ^ 0x5CA4_9011_0000_0001;

    // 1. Warm all three caches identically on hot Zipf working set.
    for _ in 0..warmup_ops {
        let blk = sampler.sample(&mut rng);
        arc.read_block(&cx, BlockNumber(blk))
            .map_err(|e| format!("ArcCache warmup: {e}"))?;
        let _ = lru.access(blk);
        let _ = fifo.access(blk);
    }

    // 2. Inject a 4C sequential one-shot scan of never-repeated blocks [N .. N + 4C).
    let scan_base = u64::try_from(working_set_blocks).unwrap_or(u64::MAX);
    for offset in 0..scan_blocks {
        let blk = scan_base.saturating_add(u64::try_from(offset).unwrap_or(0));
        arc.read_block(&cx, BlockNumber(blk))
            .map_err(|e| format!("ArcCache 4C scan: {e}"))?;
        let _ = lru.access(blk);
        let _ = fifo.access(blk);
    }

    // 3. Measure immediate post-scan 1C hot Zipf hit rate.
    let before_post = arc.metrics();
    let mut lru_post_hits = 0_u64;
    let mut fifo_post_hits = 0_u64;
    for _ in 0..post_scan_ops {
        let blk = sampler.sample(&mut rng);
        arc.read_block(&cx, BlockNumber(blk))
            .map_err(|e| format!("ArcCache post-scan eval: {e}"))?;
        if lru.access(blk) {
            lru_post_hits += 1;
        }
        if fifo.access(blk) {
            fifo_post_hits += 1;
        }
    }
    let after_post = arc.metrics();
    let arc_post_hits = after_post.hits.saturating_sub(before_post.hits);
    let post_ops_f = post_scan_ops as f64;
    let arc_post_scan_hit_ratio = arc_post_hits as f64 / post_ops_f;
    let lru_post_scan_hit_ratio = lru_post_hits as f64 / post_ops_f;
    let fifo_post_scan_hit_ratio = fifo_post_hits as f64 / post_ops_f;

    // 4. Measure interleaved 4 x (1C sequential one-shot scan + 0.5C hot Zipf).
    let mut arc_inter_hits = 0_u64;
    let mut lru_inter_hits = 0_u64;
    let mut fifo_inter_hits = 0_u64;
    let mut inter_total = 0_u64;
    let mut next_scan_blk = scan_base.saturating_add(u64::try_from(scan_blocks).unwrap_or(0));

    for _ in 0..interleaved_rounds {
        for _ in 0..capacity_blocks {
            arc.read_block(&cx, BlockNumber(next_scan_blk))
                .map_err(|e| format!("ArcCache interleaved scan: {e}"))?;
            let _ = lru.access(next_scan_blk);
            let _ = fifo.access(next_scan_blk);
            next_scan_blk = next_scan_blk.saturating_add(1);
        }
        let round_before = arc.metrics();
        for _ in 0..interleaved_zipf_per_round {
            let blk = sampler.sample(&mut rng);
            arc.read_block(&cx, BlockNumber(blk))
                .map_err(|e| format!("ArcCache interleaved zipf: {e}"))?;
            if lru.access(blk) {
                lru_inter_hits += 1;
            }
            if fifo.access(blk) {
                fifo_inter_hits += 1;
            }
            inter_total += 1;
        }
        let round_after = arc.metrics();
        arc_inter_hits =
            arc_inter_hits.saturating_add(round_after.hits.saturating_sub(round_before.hits));
    }

    let inter_f = inter_total as f64;
    let arc_interleaved_hit_ratio = arc_inter_hits as f64 / inter_f;
    let lru_interleaved_hit_ratio = lru_inter_hits as f64 / inter_f;
    let fifo_interleaved_hit_ratio = fifo_inter_hits as f64 / inter_f;

    Ok(ScanPollutionDifferential {
        alpha,
        capacity_blocks,
        working_set_blocks,
        scan_blocks,
        arc_post_scan_hit_ratio,
        lru_post_scan_hit_ratio,
        fifo_post_scan_hit_ratio,
        arc_minus_lru_post_scan_pp: (arc_post_scan_hit_ratio - lru_post_scan_hit_ratio) * 100.0,
        arc_minus_fifo_post_scan_pp: (arc_post_scan_hit_ratio - fifo_post_scan_hit_ratio) * 100.0,
        arc_interleaved_hit_ratio,
        lru_interleaved_hit_ratio,
        fifo_interleaved_hit_ratio,
        arc_minus_lru_interleaved_pp: (arc_interleaved_hit_ratio - lru_interleaved_hit_ratio)
            * 100.0,
        arc_minus_fifo_interleaved_pp: (arc_interleaved_hit_ratio - fifo_interleaved_hit_ratio)
            * 100.0,
    })
}

/// Run the full §9.5 Row 3 discrete Zipf($\alpha \in \{0.80, 0.99, 1.10\}$) +
/// $4C$ sequential scan-pollution benchmark directly on [`ffs_block::ArcCache`].
pub fn run_arc_zipf_and_scan_pollution_gate(
    capacity_blocks: usize,
    working_set_multiplier: usize,
    seed: u64,
) -> Result<ArcZipfGateReport, String> {
    if capacity_blocks < 64 {
        return Err(format!(
            "capacity_blocks must be >= 64, got {capacity_blocks}"
        ));
    }
    if working_set_multiplier < 4 {
        return Err(format!(
            "working_set_multiplier must be >= 4, got {working_set_multiplier}"
        ));
    }
    let working_set_blocks = capacity_blocks.saturating_mul(working_set_multiplier);
    let mut pure_zipf_sweep_16c = Vec::with_capacity(3);
    for alpha in [0.80_f64, 0.99_f64, 1.10_f64] {
        pure_zipf_sweep_16c.push(measure_pure_zipf_point(
            capacity_blocks,
            working_set_blocks,
            alpha,
            seed,
        )?);
    }

    let repeated_zipf_4c_alpha_110 = measure_pure_zipf_point(
        capacity_blocks,
        capacity_blocks.saturating_mul(4),
        1.10,
        seed.wrapping_add(1),
    )?;

    let scan_pollution_4c_alpha_099 =
        measure_scan_pollution_differential(capacity_blocks, working_set_blocks, 0.99, seed)?;

    let cache_implementation = if cfg!(feature = "s3fifo") {
        "ffs_block::ArcCache (default S3-FIFO scan-resistant mode)".to_owned()
    } else {
        "ffs_block::ArcCache (classic ARC T1/T2/B1/B2 mode)".to_owned()
    };

    Ok(ArcZipfGateReport {
        evidence_class: Section95EvidenceClass::UnitArcZipfControl,
        cache_implementation,
        capacity_blocks,
        working_set_multiplier,
        working_set_blocks,
        seed,
        pure_zipf_sweep_16c,
        repeated_zipf_4c_alpha_110,
        scan_pollution_4c_alpha_099,
        mathematical_ceiling_note: format!(
            "For C={capacity_blocks}, N={working_set_blocks} (16C), the exact static-optimal top-C \
             clairvoyant Zipf ceiling H(C,0.99)/H(N,0.99) is {:.4}; no online cache can exceed it on \
             i.i.d. Zipf(0.99, N=16C). The gate therefore enforces >= 90% of the clairvoyant optimum \
             at N=16C (alpha=0.99), >= 85% absolute hit ratio on repeated-access Zipf (N=4C, alpha=1.10), \
             and >= +15.0 pp advantage over matched pure LRU and FIFO under 4C sequential scan pollution.",
            DiscreteZipfSampler::new(working_set_blocks, 0.99)?
                .clairvoyant_top_c_hit_ratio(capacity_blocks),
        ),
    })
}

/// Validate a [`ArcZipfGateReport`] against the §9.5 non-tautological acceptance
/// criteria (used for both positive `ArcCache` verification and planted-red
/// negative-control rejection of FIFO/LRU/uniform workloads).
pub fn validate_arc_zipf_report(report: &ArcZipfGateReport) -> Result<(), String> {
    if report.pure_zipf_sweep_16c.len() < 3 {
        return Err("pure_zipf_sweep_16c must contain alpha=0.80, 0.99, and 1.10".to_owned());
    }
    for point in &report.pure_zipf_sweep_16c {
        if !point.arc_device_reads_match_misses {
            return Err(format!(
                "alpha={:.2}: ArcCache device reads did not match reported misses",
                point.alpha
            ));
        }
    }
    let p080 = &report.pure_zipf_sweep_16c[0];
    let p099 = &report.pure_zipf_sweep_16c[1];
    let p110 = &report.pure_zipf_sweep_16c[2];

    if !(p080.arc_hit_ratio < p099.arc_hit_ratio && p099.arc_hit_ratio < p110.arc_hit_ratio) {
        return Err(format!(
            "Zipf hit ratios must increase monotonically with alpha: got {:.4}, {:.4}, {:.4}",
            p080.arc_hit_ratio, p099.arc_hit_ratio, p110.arc_hit_ratio
        ));
    }
    if p099.arc_competitive_ratio < 0.90 {
        return Err(format!(
            "Zipf(alpha=0.99, N=16C) competitive ratio {:.4} < 0.90 of clairvoyant ceiling {:.4} (hit={:.4})",
            p099.arc_competitive_ratio, p099.clairvoyant_top_c_ceiling, p099.arc_hit_ratio
        ));
    }
    if p099.arc_hit_ratio <= p099.lru_hit_ratio {
        return Err(format!(
            "Zipf(alpha=0.99, N=16C): ArcCache ({:.4}) did not beat pure LRU ({:.4})",
            p099.arc_hit_ratio, p099.lru_hit_ratio
        ));
    }
    if report.repeated_zipf_4c_alpha_110.arc_hit_ratio < 0.85 {
        return Err(format!(
            "repeated-access Zipf(alpha=1.10, N=4C) hit ratio {:.4} < 0.85",
            report.repeated_zipf_4c_alpha_110.arc_hit_ratio
        ));
    }
    let scan = &report.scan_pollution_4c_alpha_099;
    if scan.arc_minus_lru_post_scan_pp < MIN_ARC_SCAN_POLLUTION_WIN_PP {
        return Err(format!(
            "4C post-scan differential vs LRU {:.2} pp < {MIN_ARC_SCAN_POLLUTION_WIN_PP:.1} pp (arc={:.4}, lru={:.4})",
            scan.arc_minus_lru_post_scan_pp,
            scan.arc_post_scan_hit_ratio,
            scan.lru_post_scan_hit_ratio
        ));
    }
    if scan.arc_minus_fifo_post_scan_pp < MIN_ARC_SCAN_POLLUTION_WIN_PP {
        return Err(format!(
            "4C post-scan differential vs FIFO {:.2} pp < {MIN_ARC_SCAN_POLLUTION_WIN_PP:.1} pp (arc={:.4}, fifo={:.4})",
            scan.arc_minus_fifo_post_scan_pp,
            scan.arc_post_scan_hit_ratio,
            scan.fifo_post_scan_hit_ratio
        ));
    }
    if scan.arc_minus_lru_interleaved_pp < MIN_ARC_SCAN_POLLUTION_WIN_PP {
        return Err(format!(
            "interleaved 4C scan differential vs LRU {:.2} pp < {MIN_ARC_SCAN_POLLUTION_WIN_PP:.1} pp (arc={:.4}, lru={:.4})",
            scan.arc_minus_lru_interleaved_pp,
            scan.arc_interleaved_hit_ratio,
            scan.lru_interleaved_hit_ratio
        ));
    }
    Ok(())
}

/// Top-level proof-class-tagged JSON receipt emitted to
/// `artifacts/section95/<head-short>/section95_report.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Section95Report {
    pub schema_version: u32,
    pub bead_id: String,
    pub head_sha: String,
    pub host: String,
    pub kernel: String,
    pub storage_device: String,
    pub elf_sha256: String,
    pub incumbent_same_invocation: bool,
    pub disk_backed_repair: bool,
    pub ext_load_status: serde_json::Value,
    pub aa_null_spreads: serde_json::Value,
    pub fuse_dispatch_counts: serde_json::Value,
    pub rows: Vec<Section95RowReceipt>,
}

/// Single row receipt in [`Section95Report`] with explicit proof class.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Section95RowReceipt {
    pub row: u8,
    pub name: String,
    pub evidence_class: Section95EvidenceClass,
    pub target: String,
    pub passed: bool,
    pub metrics: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_lru_control_evicts_least_recently_used() {
        let mut lru = PureLruControl::new(3);
        assert!(!lru.access(1));
        assert!(!lru.access(2));
        assert!(!lru.access(3));
        // Touch 1 so 2 becomes least recently used.
        assert!(lru.access(1));
        assert!(!lru.access(4));
        assert!(!lru.access(2), "2 must have been evicted");
        assert!(lru.access(1), "1 must remain resident");
    }

    #[test]
    fn negative_control_rejects_page_cache_short_circuited_reads() {
        // Simulates buffered Linux page-cache short-circuiting where 16,000
        // client 4K reads only triggered 64 daemon FUSE_READ dispatches.
        let err = validate_fuse_crossing_reads(
            "rand4k_direct",
            16_000,
            16_000 * 4096,
            64,
            64 * 4096,
            0.99,
            true,
        )
        .expect_err("page-cache short-circuited run MUST be rejected");
        assert!(
            err.contains("page-cache short-circuit"),
            "unexpected error: {err}"
        );

        // Even if bytes were inflated by readahead, per-op dispatch check rejects
        // 4K randread if fewer than 99% of ops dispatched FUSE_READ.
        let err_ops = validate_fuse_crossing_reads(
            "rand4k_direct",
            16_000,
            16_000 * 4096,
            8_000,
            16_000 * 4096,
            0.99,
            true,
        )
        .expect_err("sub-99% FUSE_READ dispatch count MUST be rejected");
        assert!(
            err_ops.contains("fuse_read_dispatch_count"),
            "unexpected error: {err_ops}"
        );

        // Authentic FUSE-crossing 4K O_DIRECT run passes.
        let ok = validate_fuse_crossing_reads(
            "rand4k_direct",
            16_000,
            16_000 * 4096,
            16_000,
            16_000 * 4096,
            0.99,
            true,
        )
        .expect("authentic 100% FUSE-crossing run must pass");
        assert!((ok.op_dispatch_ratio - 1.0).abs() < 1e-9);
        assert!((ok.byte_transfer_ratio - 1.0).abs() < 1e-9);
    }

    #[test]
    fn negative_control_rejects_vfs_cached_getattr_masquerading_as_fuse_crossing() {
        let err = validate_fuse_crossing_getattr(10_000, 1)
            .expect_err("VFS attr-cache hit run MUST be rejected as FUSE-crossing getattr");
        assert!(err.contains("VFS attr-cache short-circuit"), "{err}");

        let ratio = validate_fuse_crossing_getattr(10_000, 10_000)
            .expect("authentic ATTR_TTL=0 getattr run must pass");
        assert!((ratio - 1.0).abs() < 1e-9);
    }

    #[test]
    fn negative_control_rejects_drifted_aa_null_spread() {
        let err = validate_aa_null_spread("ffs_aa", 1.06, MAX_AA_NULL_SPREAD_RATIO)
            .expect_err("drifted 1.06x A/A null must be rejected");
        assert!(err.contains("exceeds"), "{err}");

        let err_low = validate_aa_null_spread("ffs_aa", 0.94, MAX_AA_NULL_SPREAD_RATIO)
            .expect_err("drifted 0.94x A/A null must be rejected");
        assert!(err_low.contains("exceeds"), "{err_low}");

        validate_aa_null_spread("ffs_aa", 1.012, MAX_AA_NULL_SPREAD_RATIO)
            .expect("1.012x A/A null within 1.025x must pass");
    }

    #[test]
    fn negative_control_rejects_mem_group_device_in_section95_source() {
        let bad_source = "struct MemGroupDevice { bytes: Vec<u8> } FileByteDevice sidecar::protect GroupRecoveryOrchestrator RepairGroupStorage";
        let err = validate_section95_raptorq_source_wiring(bad_source)
            .expect_err("source referencing MemGroupDevice must be rejected");
        assert!(err.contains("MemGroupDevice"), "{err}");

        let missing_prod = "let dev = FileByteDevice::open(path);";
        let err_missing = validate_section95_raptorq_source_wiring(missing_prod)
            .expect_err("source omitting production repair APIs must be rejected");
        assert!(err_missing.contains("sidecar::protect"), "{err_missing}");

        let good_source = "FileByteDevice::open_read_write(&img); ffs_repair::sidecar::protect(...); RepairGroupStorage::new(...); GroupRecoveryOrchestrator::new_with_writeback(...);";
        validate_section95_raptorq_source_wiring(good_source)
            .expect("disk-backed production repair source must pass");

        // Verify the actual workspace §9.5 gate in `crates/ffs-cli/tests/cli_e2e.rs`
        // contains zero `MemGroupDevice` stubs and wires production repair paths.
        let cli_e2e_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../ffs-cli/tests/cli_e2e.rs");
        let cli_e2e_src = std::fs::read_to_string(&cli_e2e_path).unwrap_or_else(|err| {
            panic!("failed to read {}: {err}", cli_e2e_path.display())
        });
        validate_section95_raptorq_source_wiring(&cli_e2e_src).expect(
            "crates/ffs-cli/tests/cli_e2e.rs must use real disk-backed production repair APIs (never MemGroupDevice)",
        );
    }

    #[test]
    fn parse_mount_dispatch_metrics_extracts_read_and_getattr_counts() {
        let stderr = "\
info line\n\
mount_dispatch_metrics,filesystem=ext4,getattr_dispatch_count=10002,getattr_dispatch_nanos=123456,getxattr_dispatch_count=0,getxattr_request_count=1,getxattr_dispatch_nanos=0,lookup_dispatch_count=4,lookup_dispatch_nanos=500,readdir_dispatch_count=0,readdir_dispatch_nanos=0,read_dispatch_count=16000,read_dispatch_nanos=9876543,bytes_read=65536000,mutation_dispatch_count=0,mutation_dispatch_nanos=0,other_dispatch_count=2,other_dispatch_nanos=200,handler_total_count=10007,handler_total_nanos=222222,forget_nodes=0,readdirplus_memo_remembers=0,readdirplus_memo_hits=0\n";
        let parsed = parse_mount_dispatch_metrics(stderr).expect("parse metrics");
        assert_eq!(parsed.getattr_dispatch_count, 10_002);
        assert_eq!(parsed.read_dispatch_count, 16_000);
        assert_eq!(parsed.bytes_read, 65_536_000);

        let missing_err = parse_mount_dispatch_metrics("no metrics here")
            .expect_err("missing metrics line must fail");
        assert!(missing_err.contains("mount_dispatch_metrics"), "{missing_err}");
    }

    #[test]
    fn negative_control_rejects_fifo_lru_and_uniform_workloads() {
        // 1. Uniform workload (alpha=0.0, N=16C) must fail absolute hit ratio (< 0.85).
        let uniform = measure_pure_zipf_point(512, 512 * 16, 0.0, DEFAULT_ARC_ZIPF_SEED)
            .expect("measure uniform");
        assert!(
            uniform.arc_hit_ratio < 0.15,
            "uniform N=16C hit ratio should be ~6.25%, got {:.4}",
            uniform.arc_hit_ratio
        );

        // 2. Construct a synthetic report where a pure FIFO or pure LRU cache
        //    masquerades as `ArcCache`: validate_arc_zipf_report MUST reject it.
        let mut real_report =
            run_arc_zipf_and_scan_pollution_gate(512, 16, DEFAULT_ARC_ZIPF_SEED)
                .expect("run real ARC gate at C=512");
        validate_arc_zipf_report(&real_report).expect("genuine ArcCache must pass");

        // Planted-red: replace ArcCache scan results with pure FIFO results.
        let mut fifo_masquerade = real_report.clone();
        fifo_masquerade
            .scan_pollution_4c_alpha_099
            .arc_post_scan_hit_ratio = fifo_masquerade
            .scan_pollution_4c_alpha_099
            .fifo_post_scan_hit_ratio;
        fifo_masquerade
            .scan_pollution_4c_alpha_099
            .arc_minus_lru_post_scan_pp = (fifo_masquerade
            .scan_pollution_4c_alpha_099
            .fifo_post_scan_hit_ratio
            - fifo_masquerade
                .scan_pollution_4c_alpha_099
                .lru_post_scan_hit_ratio)
            * 100.0;
        let err_fifo = validate_arc_zipf_report(&fifo_masquerade)
            .expect_err("FIFO cache masquerading as ArcCache MUST be rejected");
        assert!(err_fifo.contains("post-scan differential"), "{err_fifo}");

        // Planted-red: replace repeated_zipf_4c_alpha_110 with uniform workload.
        real_report.repeated_zipf_4c_alpha_110 = uniform;
        let err_uniform = validate_arc_zipf_report(&real_report)
            .expect_err("uniform workload MUST be rejected (< 0.85)");
        assert!(err_uniform.contains("< 0.85"), "{err_uniform}");
    }

    #[test]
    fn authentic_arc_cache_passes_full_4096_zipf_and_4c_scan_pollution_gate() {
        let report = run_arc_zipf_and_scan_pollution_gate(
            DEFAULT_ARC_ZIPF_CAPACITY,
            DEFAULT_ARC_ZIPF_WORKING_SET_MULTIPLIER,
            DEFAULT_ARC_ZIPF_SEED,
        )
        .expect("run full C=4096, N=65536 ArcCache Zipf gate");
        validate_arc_zipf_report(&report).expect("real ArcCache must pass full §9.5 Row 3 gate");
    }
}
