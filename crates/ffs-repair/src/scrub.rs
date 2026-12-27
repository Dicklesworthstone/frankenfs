//! Block-level scrub pipeline for detecting corruption signals.
//!
//! The scrub pipeline iterates over blocks in a device, running pluggable
//! validators to detect checksum mismatches, structural invariant violations,
//! and other corruption signals. Findings are collected into a [`ScrubReport`]
//! with per-block detail and summary statistics.
//!
//! # Design
//!
//! The scrub does not interpret filesystem-specific formats directly. Instead,
//! callers provide a [`BlockValidator`] implementation that knows how to check
//! a block's integrity (e.g., ext4 metadata_csum, btrfs csum tree). This keeps
//! the scrub engine format-agnostic while allowing precise corruption detection.
//!
//! # Usage
//!
//! ```text
//! let report = Scrubber::new(&device, &validator)
//!     .scrub_range(&cx, BlockNumber(0), 1000)?;
//! for finding in &report.findings {
//!     eprintln!("block {}: {:?} - {}", finding.block, finding.kind, finding.detail);
//! }
//! ```

use asupersync::Cx;
use ffs_block::{BlockBuf, BlockDevice};
use ffs_error::{FfsError, Result};
use ffs_ondisk::{
    BtrfsHeader, BtrfsSuperblock, Ext4Superblock, verify_btrfs_superblock_checksum,
    verify_btrfs_tree_block_checksum,
};
use ffs_types::{
    BTRFS_SUPER_INFO_OFFSET, BTRFS_SUPER_INFO_SIZE, BlockNumber, EXT4_SUPERBLOCK_OFFSET,
    EXT4_SUPERBLOCK_SIZE, ParseError,
};
use std::fmt;

const SCRUB_READ_BATCH_BLOCKS: usize = 64;

// ── Corruption taxonomy ─────────────────────────────────────────────────────

/// Category of corruption detected during a scrub pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CorruptionKind {
    /// Stored checksum does not match computed checksum (CRC32C, BLAKE3, etc.).
    ChecksumMismatch,
    /// A structural field is out of its valid range (e.g., block pointer beyond
    /// device bounds, negative free count, impossible inode size).
    StructuralInvariant,
    /// Magic number or signature bytes are wrong.
    BadMagic,
    /// Block is entirely zeroed when it should contain data.
    UnexpectedZeroes,
    /// Read I/O error (device returned an error for this block).
    IoError,
}

impl fmt::Display for CorruptionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChecksumMismatch => write!(f, "checksum_mismatch"),
            Self::StructuralInvariant => write!(f, "structural_invariant"),
            Self::BadMagic => write!(f, "bad_magic"),
            Self::UnexpectedZeroes => write!(f, "unexpected_zeroes"),
            Self::IoError => write!(f, "io_error"),
        }
    }
}

/// Severity of a scrub finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Informational — potential issue but not necessarily corruption.
    Info,
    /// Possible corruption that may affect data integrity.
    Warning,
    /// Confirmed corruption that affects data integrity.
    Error,
    /// Critical corruption in metadata essential for filesystem operation
    /// (superblock, group descriptors, journal).
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Info => write!(f, "info"),
            Self::Warning => write!(f, "warning"),
            Self::Error => write!(f, "error"),
            Self::Critical => write!(f, "critical"),
        }
    }
}

// ── Findings ────────────────────────────────────────────────────────────────

/// A single corruption finding for one block.
#[derive(Debug, Clone)]
pub struct ScrubFinding {
    /// Block where corruption was detected.
    pub block: BlockNumber,
    /// Category of corruption.
    pub kind: CorruptionKind,
    /// How severe the finding is.
    pub severity: Severity,
    /// Human-readable detail (e.g., "CRC32C expected 0xABCD, got 0x1234").
    pub detail: String,
}

impl fmt::Display for ScrubFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "block {} [{}] {}: {}",
            self.block, self.severity, self.kind, self.detail
        )
    }
}

// ── Report ──────────────────────────────────────────────────────────────────

/// Aggregated results from a scrub pass.
#[derive(Debug, Clone)]
pub struct ScrubReport {
    /// All findings, ordered by block number.
    pub findings: Vec<ScrubFinding>,
    /// Total blocks scanned (including clean ones).
    pub blocks_scanned: u64,
    /// Blocks that had at least one finding.
    pub blocks_corrupt: u64,
    /// Blocks that returned I/O errors during read.
    pub blocks_io_error: u64,
}

impl ScrubReport {
    /// True if no corruption was found.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// Count of findings at or above the given severity.
    #[must_use]
    pub fn count_at_severity(&self, min: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity >= min).count()
    }
}

impl fmt::Display for ScrubReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "scanned {} blocks: {} corrupt, {} io_errors, {} findings",
            self.blocks_scanned,
            self.blocks_corrupt,
            self.blocks_io_error,
            self.findings.len(),
        )
    }
}

// ── Validator trait ─────────────────────────────────────────────────────────

/// Result of validating a single block.
#[derive(Debug)]
pub enum BlockVerdict {
    /// Block passes all checks.
    Clean,
    /// Block has one or more issues.
    Corrupt(Vec<(CorruptionKind, Severity, String)>),
    /// Validator does not know how to check this block (skip it).
    Skip,
}

/// Pluggable block validation strategy.
///
/// Implementations inspect raw block data and return a verdict. The scrub
/// engine calls `validate` for every block in the scan range and collects
/// non-clean verdicts into the report.
pub trait BlockValidator: Send + Sync {
    /// Validate a single block.
    ///
    /// `block` is the block number, `data` is the raw block content.
    /// Implementations should never panic on malformed data — return
    /// `BlockVerdict::Corrupt` with details instead.
    fn validate(&self, block: BlockNumber, data: &BlockBuf) -> BlockVerdict;
}

// ── Scrubber ────────────────────────────────────────────────────────────────

/// Per-chunk scan result: `(findings, blocks_scanned, blocks_corrupt,
/// blocks_io_error)`. The parallel `scrub_range` merges these in block order.
type ChunkScan = (Vec<ScrubFinding>, u64, u64, u64);

/// Block-level scrub engine.
///
/// Iterates over a range of blocks on a [`BlockDevice`], validates each using
/// a [`BlockValidator`], and collects findings into a [`ScrubReport`].
pub struct Scrubber<'a> {
    device: &'a dyn BlockDevice,
    validator: &'a dyn BlockValidator,
}

impl<'a> Scrubber<'a> {
    pub fn new(device: &'a dyn BlockDevice, validator: &'a dyn BlockValidator) -> Self {
        Self { device, validator }
    }

    fn record_verdict(
        findings: &mut Vec<ScrubFinding>,
        blocks_corrupt: &mut u64,
        block: BlockNumber,
        verdict: BlockVerdict,
    ) {
        match verdict {
            BlockVerdict::Clean | BlockVerdict::Skip => {}
            BlockVerdict::Corrupt(issues) => {
                *blocks_corrupt += 1;
                for (kind, severity, detail) in issues {
                    findings.push(ScrubFinding {
                        block,
                        kind,
                        severity,
                        detail,
                    });
                }
            }
        }
    }

    fn record_io_error(
        findings: &mut Vec<ScrubFinding>,
        blocks_corrupt: &mut u64,
        blocks_io_error: &mut u64,
        block: BlockNumber,
        error: FfsError,
    ) -> Result<()> {
        // A cancelled or expired snapshot is an incomplete observation, not
        // evidence that a block is damaged. Discard the partial scan before
        // any caller can use its findings to authorize recovery.
        if matches!(error, FfsError::Cancelled | FfsError::MvccConflict { .. }) {
            return Err(error);
        }
        *blocks_corrupt += 1;
        *blocks_io_error += 1;
        findings.push(ScrubFinding {
            block,
            kind: CorruptionKind::IoError,
            severity: Severity::Error,
            detail: format!("read failed: {error}"),
        });
        Ok(())
    }

    /// Scrub a range of blocks `[start, start + count)`.
    ///
    /// Returns a report with all findings. Does not panic on I/O errors or
    /// corrupted data — those are recorded as findings.
    ///
    /// The range is partitioned into chunks scanned in parallel across the
    /// rayon pool (bd-tyym4). A whole-device scrub is dominated by the per-batch
    /// device reads; running chunks concurrently overlaps those read latencies
    /// (a blocking read parks its worker, so the overlap is bounded by the pool
    /// size, not the CPU core count — the same I/O-overlap that drives the
    /// read-path levers bd-307e4/bd-strse/bd-yg6tk), and the pure-CPU
    /// per-block validation parallelizes for free. Each chunk scans a disjoint
    /// sub-range with the identical serial batch loop, and the per-chunk reports
    /// are merged in ascending block order, so the findings list and the
    /// scanned/corrupt/io-error counters are byte-identical to a single serial
    /// pass. Checkpoints still occur at the same 256-block cadence measured
    /// from the caller's start block.
    pub fn scrub_range(&self, cx: &Cx, start: BlockNumber, count: u64) -> Result<ScrubReport> {
        use rayon::prelude::{IntoParallelIterator, ParallelIterator};

        let device_blocks = self.device.block_count();
        let end = start.0.saturating_add(count).min(device_blocks);
        if start.0 >= end {
            return Ok(ScrubReport {
                findings: Vec::new(),
                blocks_scanned: 0,
                blocks_corrupt: 0,
                blocks_io_error: 0,
            });
        }
        let total = end - start.0;

        // Partition into ~one chunk per pool thread (not 8) so each chunk spans
        // MANY read batches and its reusable `bufs` pool is actually reused
        // across them. The previous ~8-chunks-per-thread split produced, on a
        // typical image, chunks of exactly one `SCRUB_READ_BATCH_BLOCKS` batch
        // (`total / (threads*8)` fell below the batch floor), so every chunk
        // re-allocated + re-zeroed its read buffers on its first (and only)
        // batch and never reached the fast vectored read path — profiling put
        // ~76% of scrub self-time in buffer alloc/zero/free (memset, AlignedVec,
        // mprotect/madvise), not validation. Targeting one chunk per thread
        // keeps every worker busy (scrub work is uniform per block, so no
        // load-balancing slack is needed) while letting each chunk amortize one
        // buffer-pool allocation over all its batches. Each chunk still covers
        // at least one read batch; a range that fits in a single chunk is
        // scanned inline to skip the rayon fan-out entirely.
        let parallelism = rayon::current_num_threads().max(1) as u64;
        let chunk = (total / parallelism)
            .max(SCRUB_READ_BATCH_BLOCKS as u64)
            .max(1);
        let num_chunks = usize::try_from(total.div_ceil(chunk)).unwrap_or(usize::MAX);

        if num_chunks <= 1 {
            let (findings, blocks_scanned, blocks_corrupt, blocks_io_error) =
                self.scan_subrange(cx, start.0, start.0, end)?;
            return Ok(ScrubReport {
                findings,
                blocks_scanned,
                blocks_corrupt,
                blocks_io_error,
            });
        }

        // `(0..num_chunks)` is an indexed range, so `collect` preserves chunk
        // order; chunks are disjoint and ascending, so concatenating their
        // findings yields the same block order as the serial scan.
        let chunk_results: Vec<Result<ChunkScan>> = (0..num_chunks)
            .into_par_iter()
            .map(|ci| {
                let ci = ci as u64;
                let sub_start = start.0 + ci * chunk;
                let sub_end = (sub_start + chunk).min(end);
                self.scan_subrange(cx, start.0, sub_start, sub_end)
            })
            .collect();

        let mut findings = Vec::new();
        let mut blocks_scanned: u64 = 0;
        let mut blocks_corrupt: u64 = 0;
        let mut blocks_io_error: u64 = 0;
        for result in chunk_results {
            let (chunk_findings, scanned, corrupt, io_error) = result?;
            findings.extend(chunk_findings);
            blocks_scanned += scanned;
            blocks_corrupt += corrupt;
            blocks_io_error += io_error;
        }

        Ok(ScrubReport {
            findings,
            blocks_scanned,
            blocks_corrupt,
            blocks_io_error,
        })
    }

    /// Scan a disjoint sub-range `[sub_start, sub_end)` with the serial
    /// batch-read + validate loop, returning `(findings, scanned, corrupt,
    /// io_error)`. This is the per-chunk unit of work parallelized by
    /// [`Self::scrub_range`]; in isolation it is identical to the previous
    /// single-pass scrub loop.
    fn scan_subrange(
        &self,
        cx: &Cx,
        range_start: u64,
        sub_start: u64,
        sub_end: u64,
    ) -> Result<ChunkScan> {
        let mut findings = Vec::new();
        let mut blocks_scanned: u64 = 0;
        let mut blocks_corrupt: u64 = 0;
        let mut blocks_io_error: u64 = 0;

        // Reused across batches: read_contiguous_blocks fills every buffer
        // (or errors and leaves them unused), so a single allocation that is
        // re-overwritten each batch avoids re-allocating + re-zeroing ~one
        // block per scanned block on the hot scrub loop (bd-xmh5g.7).
        let mut bufs: Vec<BlockBuf> = Vec::new();

        let mut next_block = sub_start;
        while next_block < sub_end {
            if (next_block - range_start).is_multiple_of(256) {
                cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
            }

            if !self.device.supports_contiguous_reads() {
                let block = BlockNumber(next_block);
                blocks_scanned += 1;
                match self.device.read_block(cx, block) {
                    Ok(buf) => Self::record_verdict(
                        &mut findings,
                        &mut blocks_corrupt,
                        block,
                        self.validator.validate(block, &buf),
                    ),
                    Err(error) => Self::record_io_error(
                        &mut findings,
                        &mut blocks_corrupt,
                        &mut blocks_io_error,
                        block,
                        error,
                    )?,
                }
                next_block += 1;
                continue;
            }

            let remaining_blocks = sub_end - next_block;
            let remaining = usize::try_from(remaining_blocks).unwrap_or(usize::MAX);
            let batch_len = remaining.min(SCRUB_READ_BATCH_BLOCKS);
            let batch_len_u64 = u64::try_from(batch_len)
                .map_err(|_| FfsError::Format("scrub batch length does not fit u64".to_owned()))?;
            let batch_start = BlockNumber(next_block);
            let batch_end = next_block
                .checked_add(batch_len_u64)
                .ok_or_else(|| FfsError::Format("scrub batch range overflow".to_owned()))?;
            let batch_blocks: Vec<BlockNumber> = (next_block..batch_end).map(BlockNumber).collect();
            // Grow the reusable buffer pool to cover this batch; existing
            // entries keep their block-sized allocations and are reused.
            if bufs.len() < batch_len {
                bufs.resize_with(batch_len, || BlockBuf::new(Vec::new()));
            }

            let batch_result =
                self.device
                    .read_contiguous_blocks(cx, batch_start, &mut bufs[..batch_len]);
            if let Err(error @ (FfsError::Cancelled | FfsError::MvccConflict { .. })) = batch_result
            {
                // Retrying individual blocks could mix views or hide a
                // cancellation if the following scalar reads happened to work.
                return Err(error);
            }
            if batch_result.is_ok() {
                for (block, buf) in batch_blocks.iter().copied().zip(bufs[..batch_len].iter()) {
                    blocks_scanned += 1;
                    Self::record_verdict(
                        &mut findings,
                        &mut blocks_corrupt,
                        block,
                        self.validator.validate(block, buf),
                    );
                }
            } else {
                for block in batch_blocks {
                    blocks_scanned += 1;
                    match self.device.read_block(cx, block) {
                        Ok(buf) => Self::record_verdict(
                            &mut findings,
                            &mut blocks_corrupt,
                            block,
                            self.validator.validate(block, &buf),
                        ),
                        Err(error) => Self::record_io_error(
                            &mut findings,
                            &mut blocks_corrupt,
                            &mut blocks_io_error,
                            block,
                            error,
                        )?,
                    }
                }
            }

            next_block = batch_end;
        }

        Ok((findings, blocks_scanned, blocks_corrupt, blocks_io_error))
    }

    /// Scrub the entire device.
    pub fn scrub_all(&self, cx: &Cx) -> Result<ScrubReport> {
        self.scrub_range(cx, BlockNumber(0), self.device.block_count())
    }
}

// ── Built-in validators ─────────────────────────────────────────────────────

/// A validator that checks whether a block is entirely zeroed.
///
/// Useful as a baseline or for detecting zeroed-out metadata blocks that
/// should contain data (e.g., superblock backups).
#[derive(Debug, Clone, Copy)]
pub struct ZeroCheckValidator;

fn unexpected_zeroes_issue() -> (CorruptionKind, Severity, String) {
    (
        CorruptionKind::UnexpectedZeroes,
        Severity::Warning,
        "block is entirely zeroed".to_owned(),
    )
}

impl BlockValidator for ZeroCheckValidator {
    fn validate(&self, _block: BlockNumber, data: &BlockBuf) -> BlockVerdict {
        if is_all_zero(data.as_slice()) {
            BlockVerdict::Corrupt(vec![unexpected_zeroes_issue()])
        } else {
            BlockVerdict::Clean
        }
    }
}

/// Word-wise all-zeros test: scan `u64` chunks (8× fewer loop iterations than a
/// byte-by-byte `iter().all(|&b| b == 0)`, and the compiler can widen the fold to
/// SIMD) while preserving the same first-non-zero early-exit. Hot on the scrub path
/// where `ZeroCheckValidator::validate` was ~7% self-time re-scanning whole 4 KiB
/// blocks (bd-cc-scrub-zerocheck). Behaviour-identical: true iff every byte is 0.
#[inline]
pub(crate) fn is_all_zero(data: &[u8]) -> bool {
    // OR-reduce 4 u64s (256 bits) per iteration with one early-exit branch. The
    // compiler does not auto-vectorize the single-u64 `.all(== 0)` scan, so this
    // is ~2.1x on the full-scan (all-zero / free block) case with NO regression
    // on the common non-zero data block that exits at word 0 — both are ~1.1 ns
    // (bench `zero_scan_width`). Identical result to the per-word scan.
    let (chunks, chunks_remainder) = data.as_chunks::<32>();
    for block in chunks {
        let w0 = u64::from_ne_bytes(block[0..8].try_into().unwrap());
        let w1 = u64::from_ne_bytes(block[8..16].try_into().unwrap());
        let w2 = u64::from_ne_bytes(block[16..24].try_into().unwrap());
        let w3 = u64::from_ne_bytes(block[24..32].try_into().unwrap());
        if (w0 | w1 | w2 | w3) != 0 {
            return false;
        }
    }
    let (tail_words, tail_bytes) = chunks_remainder.as_chunks::<8>();
    tail_words
        .iter()
        .all(|chunk| u64::from_ne_bytes(*chunk) == 0)
        && tail_bytes.iter().all(|&b| b == 0)
}

/// Validator for the canonical ext4 primary superblock.
///
/// Checks parseability, basic geometry sanity, and metadata checksum integrity
/// (when `METADATA_CSUM` is enabled).
#[derive(Debug, Clone, Copy)]
pub struct Ext4SuperblockValidator {
    block_size: u32,
}

impl Ext4SuperblockValidator {
    #[must_use]
    pub fn new(block_size: u32) -> Self {
        Self { block_size }
    }

    fn target_block_and_offset(self) -> (u64, usize) {
        if self.block_size == 1024 {
            (1, 0)
        } else {
            (0, EXT4_SUPERBLOCK_OFFSET)
        }
    }
}

impl BlockValidator for Ext4SuperblockValidator {
    fn validate(&self, block: BlockNumber, data: &BlockBuf) -> BlockVerdict {
        let (target_block, offset) = self.target_block_and_offset();
        if block.0 != target_block {
            return BlockVerdict::Skip;
        }

        let end = offset.saturating_add(EXT4_SUPERBLOCK_SIZE);
        let Some(region) = data.as_slice().get(offset..end) else {
            return BlockVerdict::Corrupt(vec![(
                CorruptionKind::StructuralInvariant,
                Severity::Critical,
                format!(
                    "ext4 superblock region out of bounds in block {block}: need bytes {offset}..{end}, got {}",
                    data.as_slice().len()
                ),
            )]);
        };

        let sb = match Ext4Superblock::parse_superblock_region(region) {
            Ok(sb) => sb,
            Err(err) => {
                return BlockVerdict::Corrupt(vec![parse_error_issue(
                    "ext4 superblock parse failed",
                    &err,
                )]);
            }
        };

        let mut issues = Vec::new();
        if let Err(err) = sb.validate_geometry() {
            issues.push(parse_error_issue("ext4 superblock geometry invalid", &err));
        }
        if let Err(err) = sb.validate_checksum(region) {
            issues.push(parse_error_issue("ext4 superblock checksum invalid", &err));
        }

        if issues.is_empty() {
            BlockVerdict::Clean
        } else {
            BlockVerdict::Corrupt(issues)
        }
    }
}

/// A checksummed ext4 metadata block owned by an inode, found by walking the
/// inodes of a static image (bd-jufod).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ext4OwnedBlock {
    /// An extent-tree index or leaf block (checksum seeded by owner ino + generation).
    ExtentNode { ino: u32, generation: u32 },
    /// A directory data block: a leaf ending in the checksum-tail dirent, or an
    /// htree interior node (one inode-0 dirent spanning the block, `dx_tail`).
    DirLeaf { ino: u32, generation: u32 },
    /// Logical block 0 of an htree (`EXT4_INDEX_FL`) directory: the dx_root.
    DxRoot { ino: u32, generation: u32 },
    /// An external extended-attribute block (checksum seeded by block number).
    Xattr,
    /// Logical block 0 of the internal JBD2 journal inode (`s_journal_inum`).
    Jbd2Superblock,
    /// Active JBD2 descriptor (`1`) or revoke (`5`) block (4-byte tail CRC32C).
    Jbd2DescriptorOrRevoke { seed: u32 },
    /// Active JBD2 commit (`2`) block (CRC32C at offset 16).
    Jbd2Commit { seed: u32 },
    /// Active JBD2 journaled data block with tag checksum (`CsumV2` 16-bit or `CsumV3` 32-bit).
    Jbd2DataBlock {
        seed: u32,
        sequence: u32,
        escaped: bool,
        expected_csum: u32,
        mask: u32,
    },
}

/// What a fixed-location ext4 metadata block holds (bd-jufod).
#[derive(Debug, Clone)]
enum Ext4MetaBlock {
    /// Group descriptors: `(group, byte offset of its descriptor in the block)`.
    GroupDescriptors(Vec<(u32, usize)>),
    /// A group's block bitmap, checked against that group's descriptor.
    BlockBitmap(ffs_ondisk::Ext4GroupDesc),
    /// A group's inode bitmap, checked against that group's descriptor.
    InodeBitmap(ffs_ondisk::Ext4GroupDesc),
    /// A metadata block owned by an inode (extent node, directory, xattr).
    Owned(Ext4OwnedBlock),
    /// One block of a group's inode table. Only slots whose inode-bitmap bit is
    /// set are checksum-verified; free slots carry no valid checksum.
    InodeTable {
        group: u32,
        first_index: u32,
        inode_bitmap: std::sync::Arc<Vec<u8>>,
    },
}

/// Thread-safe live predicate reporting blocks modified by an active RW mount (`bd-jufod`).
pub trait RwModifiedLookup: std::fmt::Debug + Send + Sync {
    /// Returns `true` when `block` has been modified by the active RW mount.
    fn is_modified(&self, block: u64) -> bool;
}

/// Checksum validator for ext4's metadata and generation-bound source digests (`bd-jufod`):
/// superblock, group descriptors, initialized block/inode bitmaps, inode tables,
/// inode-owned metadata (extent nodes, directories, htree roots, xattr blocks,
/// JBD2 superblock + active JBD2 log-ring transactions), and optional `FFSCDG01`
/// BLAKE3 source-block digests for non-metadata blocks.
#[derive(Debug, Clone)]
pub struct Ext4MetadataValidator {
    superblock: Ext4SuperblockValidator,
    sb: Ext4Superblock,
    blocks: std::collections::HashMap<u64, Ext4MetaBlock>,
    data_digests: std::collections::HashMap<u64, [u8; 32]>,
    journal_blocks: std::collections::HashSet<u64>,
    rw_mode: bool,
    rw_modified_blocks: std::collections::HashSet<u64>,
    rw_modified_live: Option<std::sync::Arc<dyn RwModifiedLookup>>,
}

impl Ext4MetadataValidator {
    /// Build from the superblock and every group's descriptor, in group order.
    #[must_use]
    pub fn new(sb: &Ext4Superblock, groups: &[Option<ffs_ondisk::Ext4GroupDesc>]) -> Self {
        let block_size = u64::from(sb.block_size);
        let mut blocks = std::collections::HashMap::new();
        for (index, gd) in groups.iter().enumerate() {
            let Ok(group) = u32::try_from(index) else {
                break;
            };
            if let Some(byte) = sb.group_desc_offset(ffs_types::GroupNumber(group)) {
                let entry = blocks
                    .entry(byte / block_size)
                    .or_insert_with(|| Ext4MetaBlock::GroupDescriptors(Vec::new()));
                if let Ext4MetaBlock::GroupDescriptors(list) = entry
                    && let Ok(off) = usize::try_from(byte % block_size)
                {
                    list.push((group, off));
                }
            }
            let Some(gd) = gd else {
                continue;
            };
            if !sb.has_metadata_csum() {
                continue;
            }
            if gd.flags & ffs_ondisk::ext4::EXT4_BG_BLOCK_UNINIT == 0 && gd.block_bitmap != 0 {
                blocks.insert(gd.block_bitmap, Ext4MetaBlock::BlockBitmap(gd.clone()));
            }
            if gd.flags & ffs_ondisk::ext4::EXT4_BG_INODE_UNINIT == 0 && gd.inode_bitmap != 0 {
                blocks.insert(gd.inode_bitmap, Ext4MetaBlock::InodeBitmap(gd.clone()));
            }
        }
        Self {
            superblock: Ext4SuperblockValidator::new(sb.block_size),
            sb: sb.clone(),
            blocks,
            data_digests: std::collections::HashMap::new(),
            journal_blocks: std::collections::HashSet::new(),
            rw_mode: false,
            rw_modified_blocks: std::collections::HashSet::new(),
            rw_modified_live: None,
        }
    }

    /// Build by reading every group descriptor from `device`, WITHOUT verifying
    /// them — verification is the scrub's job, and a descriptor with a bad
    /// checksum must be reported, not make construction fail. A descriptor that
    /// does not even parse contributes no bitmap entries; its GDT block is still
    /// checksum-validated.
    ///
    /// # Errors
    /// Device read failure on a GDT block.
    pub fn from_device(cx: &Cx, device: &dyn BlockDevice, sb: &Ext4Superblock) -> Result<Self> {
        let block_size = u64::from(sb.block_size);
        let desc_size = sb.group_desc_size();
        let mut cached: Option<(u64, BlockBuf)> = None;
        let mut groups = Vec::new();
        for group in 0..sb.groups_count() {
            let Some(byte) = sb.group_desc_offset(ffs_types::GroupNumber(group)) else {
                break;
            };
            let block = byte / block_size;
            if cached.as_ref().is_none_or(|(b, _)| *b != block) {
                cached = Some((block, device.read_block(cx, BlockNumber(block))?));
            }
            let data = cached
                .as_ref()
                .map(|(_, d)| d.as_slice())
                .unwrap_or_default();
            let off = usize::try_from(byte % block_size).unwrap_or(usize::MAX);
            let gd = data
                .get(off..off.saturating_add(usize::from(desc_size)))
                .and_then(|raw| ffs_ondisk::Ext4GroupDesc::parse_from_bytes(raw, desc_size).ok());
            groups.push(gd);
        }
        let mut validator = Self::new(sb, &groups);
        if !sb.has_metadata_csum() || sb.inode_size < 128 {
            return Ok(validator);
        }
        // Inode tables: snapshot each initialized group's inode bitmap so the
        // per-block check knows which slots are live, and discover inode-owned
        // metadata blocks (`ExtentNode`, `DirLeaf`, `DxRoot`, `Xattr`, and
        // `Jbd2Superblock`) directly from `device` so both scrub and post-decode
        // `DecodedBlockView` verification validate them without needing an
        // external `OpenFs` handle (bd-jufod).
        let inode_size = u64::from(sb.inode_size);
        let inode_size_usize = usize::from(sb.inode_size);
        let table_bytes = u64::from(sb.inodes_per_group).saturating_mul(inode_size);
        let table_blocks = table_bytes.div_ceil(block_size);
        let slots_per_block = block_size / inode_size;
        let seed = sb.csum_seed();
        let has_journal = sb.has_compat(ffs_ondisk::ext4::Ext4CompatFeatures::HAS_JOURNAL)
            && sb.journal_inum != 0;
        let mut owned = Vec::new();
        for (index, gd) in groups.iter().enumerate() {
            let (Ok(group), Some(gd)) = (u32::try_from(index), gd) else {
                continue;
            };
            if gd.flags & ffs_ondisk::ext4::EXT4_BG_INODE_UNINIT != 0
                || gd.inode_bitmap == 0
                || gd.inode_table == 0
            {
                continue;
            }
            let bitmap = match device.read_block(cx, BlockNumber(gd.inode_bitmap)) {
                Ok(bitmap) => bitmap,
                Err(error @ (FfsError::Cancelled | FfsError::MvccConflict { .. })) => {
                    return Err(error);
                }
                Err(_) => continue,
            };
            let bitmap = std::sync::Arc::new(bitmap.as_slice().to_vec());
            for n in 0..table_blocks {
                let Ok(first_index) = u32::try_from(n.saturating_mul(slots_per_block)) else {
                    break;
                };
                let table_block = gd.inode_table.saturating_add(n);
                validator.blocks.insert(
                    table_block,
                    Ext4MetaBlock::InodeTable {
                        group,
                        first_index,
                        inode_bitmap: std::sync::Arc::clone(&bitmap),
                    },
                );
                let end_index = first_index
                    .saturating_add(u32::try_from(slots_per_block).unwrap_or(u32::MAX))
                    .min(sb.inodes_per_group);
                let has_relevant_inode = (first_index..end_index).any(|slot_index| {
                    let Ok(bit) = usize::try_from(slot_index) else {
                        return false;
                    };
                    if bitmap
                        .get(bit / 8)
                        .is_none_or(|byte| byte & (1 << (bit % 8)) == 0)
                    {
                        return false;
                    }
                    let ino = group
                        .saturating_mul(sb.inodes_per_group)
                        .saturating_add(slot_index)
                        .saturating_add(1);
                    ino == 2 || ino >= sb.first_ino || (has_journal && ino == sb.journal_inum)
                });
                if !has_relevant_inode {
                    continue;
                }
                let table_buf = match device.read_block(cx, BlockNumber(table_block)) {
                    Ok(table_buf) => table_buf,
                    Err(error @ (FfsError::Cancelled | FfsError::MvccConflict { .. })) => {
                        return Err(error);
                    }
                    Err(_) => continue,
                };
                for (slot, raw) in table_buf
                    .as_slice()
                    .chunks_exact(inode_size_usize.max(1))
                    .enumerate()
                {
                    let Some(slot_index) = u32::try_from(slot)
                        .ok()
                        .and_then(|s| first_index.checked_add(s))
                    else {
                        break;
                    };
                    if slot_index >= sb.inodes_per_group {
                        break;
                    }
                    let Ok(bit) = usize::try_from(slot_index) else {
                        break;
                    };
                    if bitmap
                        .get(bit / 8)
                        .is_none_or(|byte| byte & (1 << (bit % 8)) == 0)
                    {
                        continue;
                    }
                    let ino = group
                        .saturating_mul(sb.inodes_per_group)
                        .saturating_add(slot_index)
                        .saturating_add(1);
                    if ino < sb.first_ino && ino != 2 && !(has_journal && ino == sb.journal_inum) {
                        continue;
                    }
                    let Ok(inode) = ffs_ondisk::Ext4Inode::parse_from_bytes(raw) else {
                        continue;
                    };
                    if inode.mode == 0 {
                        continue;
                    }
                    // Do not let a damaged inode redirect metadata ownership
                    // onto unrelated blocks. Its table block is already a scrub
                    // target; a decoded-view rebuild can discover its children
                    // after the inode itself has been recovered.
                    if ffs_ondisk::ext4::verify_inode_checksum(raw, seed, ino, sb.inode_size)
                        .is_err()
                    {
                        continue;
                    }
                    if inode.file_acl != 0 && inode.file_acl < sb.blocks_count {
                        owned.push((inode.file_acl, Ext4OwnedBlock::Xattr));
                    }
                    let is_journal = has_journal && ino == sb.journal_inum;
                    if inode.flags & ffs_types::EXT4_EXTENTS_FL != 0 {
                        let is_dir = inode.is_dir();
                        let indexed = inode.has_htree_index();
                        Self::collect_ext4_inode_owned_from_tree(
                            cx,
                            device,
                            sb,
                            ino,
                            inode.generation,
                            is_dir,
                            indexed,
                            is_journal,
                            &inode.extent_bytes,
                            0,
                            &mut owned,
                        )?;
                    } else {
                        Self::collect_ext4_legacy_inode_owned(
                            cx, device, sb, &inode, ino, is_journal, &mut owned,
                        )?;
                    }
                    if is_journal {
                        Self::collect_ext4_journal_owned(
                            cx,
                            device,
                            sb,
                            &inode,
                            &mut validator.journal_blocks,
                            &mut owned,
                        )?;
                    }
                }
            }
        }
        validator.add_owned_blocks(owned);
        Ok(validator)
    }

    /// Build an [`Ext4MetadataValidator`] from `device` and additionally load
    /// generation-bound [`crate::storage::SourceBlockDigestManifest`] (`FFSCDG01`)
    /// BLAKE3 digests for non-metadata source blocks in `groups` (`bd-jufod`).
    ///
    /// When `enforce_all_digests` is `false` (offline/RO scan pass), a group whose
    /// own checksummed allocation/inode metadata (`BlockBitmap`, `InodeBitmap`, or
    /// `InodeTable`) carries a valid ext4 CRC32C while differing from the stored
    /// `FFSCDG01` digest was cleanly mutated by an uncoordinated external writer
    /// after symbols were built, so stale data digests for that group are skipped.
    /// When `enforce_all_digests` is `true` (post-decode `DecodedOverlay` check),
    /// every committed `FFSCDG01` digest is enforced so stale or forged parity
    /// decodes are refused before writeback.
    pub fn from_device_with_group_layouts(
        cx: &Cx,
        device: &dyn BlockDevice,
        sb: &Ext4Superblock,
        groups: &[(BlockNumber, u32, crate::storage::RepairGroupLayout)],
        enforce_all_digests: bool,
    ) -> Result<Self> {
        Self::from_device_with_group_layouts_and_rw_live(
            cx,
            device,
            sb,
            groups,
            enforce_all_digests,
            None,
        )
    }

    /// Like [`Self::from_device_with_group_layouts`], attaching `rw_live` before
    /// evaluating per-group stale-digest suppression so live RW-mount writes
    /// tracked by `rw_live` keep `FFSCDG01` digests armed on untouched blocks in
    /// the same block group (`bd-jufod`).
    pub fn from_device_with_group_layouts_and_rw_live(
        cx: &Cx,
        device: &dyn BlockDevice,
        sb: &Ext4Superblock,
        groups: &[(BlockNumber, u32, crate::storage::RepairGroupLayout)],
        enforce_all_digests: bool,
        rw_live: Option<std::sync::Arc<dyn RwModifiedLookup>>,
    ) -> Result<Self> {
        let mut validator = Self::from_device(cx, device, sb)?;
        if let Some(live) = rw_live {
            validator = validator.with_rw_modified_live(live);
        }
        for &(source_first_block, source_block_count, layout) in groups {
            cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
            if source_block_count == 0 || layout.validation_block_count == 0 {
                continue;
            }
            let storage = crate::storage::RepairGroupStorage::new(device, layout);
            let desc = match storage.read_group_desc_ext(cx) {
                Ok(desc) => desc,
                Err(error @ (FfsError::Cancelled | FfsError::MvccConflict { .. })) => {
                    return Err(error);
                }
                Err(_) => continue,
            };
            if desc.repair_generation == 0 {
                continue;
            }
            let Some(digests) = storage.read_source_digests_for_generation(
                cx,
                source_first_block,
                source_block_count,
                desc.repair_generation,
            )?
            else {
                if enforce_all_digests {
                    let first_val = device.read_block(cx, layout.validation_start_block())?;
                    if first_val.as_slice().iter().any(|&b| b != 0) {
                        return Err(FfsError::RepairFailed(format!(
                            "group {} source digest manifest at block {} failed integrity check for generation {}",
                            layout.group.0,
                            layout.validation_start_block().0,
                            desc.repair_generation
                        )));
                    }
                }
                continue;
            };
            if !enforce_all_digests
                && validator.group_metadata_cleanly_advanced(
                    cx,
                    device,
                    source_first_block,
                    &digests,
                )?
            {
                continue;
            }
            for (idx, digest) in digests.into_iter().enumerate() {
                let block = source_first_block.0.saturating_add(idx as u64);
                if validator.blocks.contains_key(&block) {
                    continue;
                }
                let (sb_block, _) = validator.superblock.target_block_and_offset();
                if block == sb_block {
                    continue;
                }
                validator.data_digests.insert(block, digest);
            }
        }
        Ok(validator)
    }

    /// Configure RW-mount exemptions (`bd-jufod`): exempts blocks modified by
    /// the active RW mount (and active JBD2 ring blocks) from pre-mount
    /// `FFSCDG01` digests and deferred-GDT bitmap checksum lag, while keeping
    /// live CRC32C validation on superblock, GDT, inode tables, extent nodes,
    /// directories, xattrs, JBD2 superblock, untouched bitmaps, and `FFSCDG01`
    /// BLAKE3 digests on all untouched non-metadata blocks.
    #[must_use]
    pub fn with_rw_modified_blocks(mut self, mut modified: std::collections::HashSet<u64>) -> Self {
        modified.extend(self.journal_blocks.iter().copied());
        self.blocks.retain(|_, meta| {
            !matches!(
                meta,
                Ext4MetaBlock::Owned(
                    Ext4OwnedBlock::Jbd2DescriptorOrRevoke { .. }
                        | Ext4OwnedBlock::Jbd2Commit { .. }
                        | Ext4OwnedBlock::Jbd2DataBlock { .. }
                )
            )
        });
        self.rw_mode = true;
        self.rw_modified_blocks = modified;
        self
    }

    /// Configure live RW-mount modified-block lookup (`bd-jufod`).
    #[must_use]
    pub fn with_rw_modified_live(mut self, live: std::sync::Arc<dyn RwModifiedLookup>) -> Self {
        self.blocks.retain(|_, meta| {
            !matches!(
                meta,
                Ext4MetaBlock::Owned(
                    Ext4OwnedBlock::Jbd2DescriptorOrRevoke { .. }
                        | Ext4OwnedBlock::Jbd2Commit { .. }
                        | Ext4OwnedBlock::Jbd2DataBlock { .. }
                )
            )
        });
        self.rw_mode = true;
        self.rw_modified_live = Some(live);
        self
    }

    fn is_rw_modified(&self, block: u64) -> bool {
        self.rw_mode
            && (self.rw_modified_blocks.contains(&block)
                || self.journal_blocks.contains(&block)
                || self
                    .rw_modified_live
                    .as_ref()
                    .is_some_and(|live| live.is_modified(block)))
    }

    fn group_metadata_cleanly_advanced(
        &self,
        cx: &Cx,
        device: &dyn BlockDevice,
        source_first_block: BlockNumber,
        digests: &[[u8; 32]],
    ) -> Result<bool> {
        for (idx, expected_digest) in digests.iter().enumerate() {
            let block = source_first_block.0.saturating_add(idx as u64);
            if self.is_rw_modified(block) {
                continue;
            }
            let is_per_group_meta = matches!(
                self.blocks.get(&block),
                Some(
                    Ext4MetaBlock::BlockBitmap(_)
                        | Ext4MetaBlock::InodeBitmap(_)
                        | Ext4MetaBlock::InodeTable { .. }
                )
            );
            if !is_per_group_meta {
                continue;
            }
            cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
            let buf = match device.read_block(cx, BlockNumber(block)) {
                Ok(buf) => buf,
                Err(error @ (FfsError::Cancelled | FfsError::MvccConflict { .. })) => {
                    return Err(error);
                }
                Err(_) => continue,
            };
            if blake3::hash(buf.as_slice()).as_bytes() != expected_digest
                && matches!(self.validate(BlockNumber(block), &buf), BlockVerdict::Clean)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn collect_ext4_journal_owned(
        cx: &Cx,
        device: &dyn BlockDevice,
        sb: &Ext4Superblock,
        inode: &ffs_ondisk::Ext4Inode,
        journal_blocks: &mut std::collections::HashSet<u64>,
        out: &mut Vec<(u64, Ext4OwnedBlock)>,
    ) -> Result<()> {
        const JBD2_MAGIC: u32 = 0xC03B_3998;
        const JBD2_BLOCKTYPE_DESCRIPTOR: u32 = 1;
        const JBD2_BLOCKTYPE_COMMIT: u32 = 2;
        const JBD2_BLOCKTYPE_SUPERBLOCK_V1: u32 = 3;
        const JBD2_BLOCKTYPE_SUPERBLOCK_V2: u32 = 4;
        const JBD2_BLOCKTYPE_REVOKE: u32 = 5;
        const JBD2_COMPAT_CHECKSUM: u32 = 0x0000_0001;
        const JBD2_INCOMPAT_64BIT: u32 = 0x0000_0002;
        const JBD2_INCOMPAT_ASYNC_COMMIT: u32 = 0x0000_0004;
        const JBD2_INCOMPAT_CSUM_V2: u32 = 0x0000_0008;
        const JBD2_INCOMPAT_CSUM_V3: u32 = 0x0000_0010;
        const JBD2_INCOMPAT_FAST_COMMIT: u32 = 0x0000_0020;

        let mut logical_map = std::collections::BTreeMap::new();
        let block_count = sb.blocks_count.min(device.block_count());
        let logical_limit = inode.size.div_ceil(u64::from(sb.block_size));
        if inode.flags & ffs_types::EXT4_EXTENTS_FL != 0 {
            Self::collect_ext4_journal_extent_map(
                cx,
                device,
                &inode.extent_bytes,
                0,
                block_count,
                logical_limit,
                &mut logical_map,
            )?;
        } else {
            Self::collect_ext4_journal_legacy_map(
                cx,
                device,
                sb,
                inode,
                block_count,
                logical_limit,
                &mut logical_map,
            )?;
        }
        journal_blocks.extend(logical_map.values().copied());
        let Some(&jb0) = logical_map.get(&0) else {
            return Ok(());
        };
        out.push((jb0, Ext4OwnedBlock::Jbd2Superblock));
        let jb0_buf = match device.read_block(cx, BlockNumber(jb0)) {
            Ok(buf) => buf,
            Err(error @ (FfsError::Cancelled | FfsError::MvccConflict { .. })) => {
                return Err(error);
            }
            Err(_) => return Ok(()),
        };
        let jb = jb0_buf.as_slice();
        if jb.len() < 1024 {
            return Ok(());
        }
        let be32 = |slice: &[u8], off: usize| -> Option<u32> {
            let b = slice.get(off..off + 4)?;
            Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        };
        let magic = be32(jb, 0).unwrap_or(0);
        let block_type = be32(jb, 4).unwrap_or(0);
        let jbd2_bs = be32(jb, 12).unwrap_or(0);
        let max_len = be32(jb, 16).unwrap_or(0);
        let first_log = be32(jb, 20).unwrap_or(1).max(1);
        let start_seq = be32(jb, 24).unwrap_or(0);
        let start_block = be32(jb, 28).unwrap_or(0);
        let feat_compat = be32(jb, 36).unwrap_or(0);
        let feat_incompat = be32(jb, 40).unwrap_or(0);
        let num_fc_blocks = be32(jb, 84).unwrap_or(0);
        if magic != JBD2_MAGIC
            || (block_type != JBD2_BLOCKTYPE_SUPERBLOCK_V1
                && block_type != JBD2_BLOCKTYPE_SUPERBLOCK_V2)
            || jbd2_bs != sb.block_size
            || max_len == 0
            || start_block == 0
        {
            return Ok(());
        }
        let has_checksum = (feat_compat & JBD2_COMPAT_CHECKSUM) != 0
            || (feat_incompat
                & (JBD2_INCOMPAT_ASYNC_COMMIT | JBD2_INCOMPAT_CSUM_V2 | JBD2_INCOMPAT_CSUM_V3))
                != 0;
        if !has_checksum {
            return Ok(());
        }
        let seed = if (feat_incompat & (JBD2_INCOMPAT_CSUM_V2 | JBD2_INCOMPAT_CSUM_V3)) != 0 {
            !crc32c::crc32c_append(0, &jb[48..64])
        } else {
            0
        };
        let is_64bit = (feat_incompat & JBD2_INCOMPAT_64BIT) != 0;
        let csum_v3 = (feat_incompat & JBD2_INCOMPAT_CSUM_V3) != 0;
        let csum_v2 = !csum_v3 && (feat_incompat & JBD2_INCOMPAT_CSUM_V2) != 0;
        let log_first = u64::from(first_log);
        let mut log_last = u64::from(max_len).min(logical_limit);
        if (feat_incompat & JBD2_INCOMPAT_FAST_COMMIT) != 0 {
            log_last = log_last
                .saturating_sub(u64::from(ffs_types::jbd2_fast_commit_blocks(num_fc_blocks)));
        }
        if log_first >= log_last || u64::from(start_block) < log_first {
            return Ok(());
        }
        let span = log_last - log_first;
        let wrap_idx = |raw: u64| -> u64 {
            if raw < log_last {
                raw
            } else {
                log_first + (raw - log_first) % span
            }
        };

        let mut idx = u64::from(start_block);
        let mut expected_seq = start_seq;
        let mut scanned = 0_u64;
        while scanned < span {
            cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
            let cur_idx = wrap_idx(idx);
            let Some(&phys) = logical_map.get(&cur_idx) else {
                break;
            };
            let raw = match device.read_block(cx, BlockNumber(phys)) {
                Ok(buf) => buf,
                Err(error @ (FfsError::Cancelled | FfsError::MvccConflict { .. })) => {
                    return Err(error);
                }
                Err(_) => break,
            };
            scanned = scanned.saturating_add(1);
            let slice = raw.as_slice();
            if be32(slice, 0) != Some(JBD2_MAGIC) {
                break;
            }
            let Some(btype) = be32(slice, 4) else {
                break;
            };
            let Some(seq) = be32(slice, 8) else {
                break;
            };
            if seq != expected_seq {
                break;
            }
            match btype {
                JBD2_BLOCKTYPE_DESCRIPTOR => {
                    out.push((phys, Ext4OwnedBlock::Jbd2DescriptorOrRevoke { seed }));
                    if !Self::verify_jbd2_tail_checksum(slice, seed) {
                        break;
                    }
                    let Some(tags) =
                        Self::parse_jbd2_descriptor_tags(slice, is_64bit, csum_v2, csum_v3)
                    else {
                        break;
                    };
                    let tag_count = u64::try_from(tags.len()).unwrap_or(u64::MAX);
                    if tag_count >= span {
                        break;
                    }
                    for (tag_i, (flags, expected_csum, mask)) in tags.into_iter().enumerate() {
                        if mask != 0 {
                            let data_idx = wrap_idx(idx.saturating_add(1 + tag_i as u64));
                            if let Some(&data_phys) = logical_map.get(&data_idx) {
                                out.push((
                                    data_phys,
                                    Ext4OwnedBlock::Jbd2DataBlock {
                                        seed,
                                        sequence: seq,
                                        escaped: (flags & 0x01) != 0,
                                        expected_csum,
                                        mask,
                                    },
                                ));
                            }
                        }
                    }
                    idx = idx.saturating_add(1).saturating_add(tag_count);
                    scanned = scanned.saturating_add(tag_count);
                }
                JBD2_BLOCKTYPE_REVOKE => {
                    out.push((phys, Ext4OwnedBlock::Jbd2DescriptorOrRevoke { seed }));
                    if !Self::verify_jbd2_tail_checksum(slice, seed) {
                        break;
                    }
                    idx = idx.saturating_add(1);
                }
                JBD2_BLOCKTYPE_COMMIT => {
                    out.push((phys, Ext4OwnedBlock::Jbd2Commit { seed }));
                    if !Self::verify_jbd2_commit_checksum(slice, seed) {
                        break;
                    }
                    expected_seq = expected_seq.wrapping_add(1);
                    idx = idx.saturating_add(1);
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn collect_ext4_journal_extent_map(
        cx: &Cx,
        device: &dyn BlockDevice,
        node: &[u8],
        level: u32,
        block_count: u64,
        logical_limit: u64,
        out: &mut std::collections::BTreeMap<u64, u64>,
    ) -> Result<()> {
        if level > 5 {
            return Ok(());
        }
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        let Ok((_header, tree)) = ffs_ondisk::ext4::parse_extent_tree(node) else {
            return Ok(());
        };
        match tree {
            ffs_ondisk::ext4::ExtentTree::Leaf(extents) => {
                for extent in extents {
                    if extent.is_unwritten() {
                        continue;
                    }
                    let len = u64::from(extent.actual_len());
                    if len == 0
                        || extent.physical_start == 0
                        || extent.physical_start.saturating_add(len) > block_count
                    {
                        continue;
                    }
                    for n in 0..len {
                        let logical = u64::from(extent.logical_block).saturating_add(n);
                        if logical < logical_limit {
                            out.insert(logical, extent.physical_start.saturating_add(n));
                        }
                    }
                }
            }
            ffs_ondisk::ext4::ExtentTree::Index(indices) => {
                for idx in indices {
                    let child = idx.leaf_block;
                    if child == 0 || child >= block_count {
                        continue;
                    }
                    match device.read_block(cx, BlockNumber(child)) {
                        Ok(buf) => {
                            Self::collect_ext4_journal_extent_map(
                                cx,
                                device,
                                buf.as_slice(),
                                level + 1,
                                block_count,
                                logical_limit,
                                out,
                            )?;
                        }
                        Err(error @ (FfsError::Cancelled | FfsError::MvccConflict { .. })) => {
                            return Err(error);
                        }
                        Err(_) => {}
                    }
                }
            }
        }
        Ok(())
    }

    fn collect_ext4_journal_legacy_map(
        cx: &Cx,
        device: &dyn BlockDevice,
        sb: &Ext4Superblock,
        inode: &ffs_ondisk::Ext4Inode,
        block_count: u64,
        logical_limit: u64,
        out: &mut std::collections::BTreeMap<u64, u64>,
    ) -> Result<()> {
        let read_pointer =
            |raw: &[u8]| u64::from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]));
        let valid_pointer = |block: u64| block != 0 && block < block_count;
        let (inode_pointers, _) = inode.extent_bytes.as_chunks::<4>();
        for (raw, logical) in inode_pointers.iter().take(12).zip(0_u64..) {
            let block = read_pointer(raw);
            if logical < logical_limit && valid_pointer(block) {
                out.insert(logical, block);
            }
        }
        let pointers_per_block = u64::from(sb.block_size / 4);
        let mut stack = Vec::new();
        let mut logical_start = 12_u64;
        for (raw, depth) in inode_pointers.iter().skip(12).zip(1_u32..=3) {
            let block = read_pointer(raw);
            if logical_start < logical_limit && valid_pointer(block) {
                stack.push((block, depth, logical_start));
            }
            let Some(span) = pointers_per_block.checked_pow(depth) else {
                break;
            };
            let Some(next) = logical_start.checked_add(span) else {
                break;
            };
            logical_start = next;
        }
        let mut visited = std::collections::HashSet::new();
        while let Some((block, depth, logical_start)) = stack.pop() {
            cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
            if !visited.insert(block) {
                continue;
            }
            let bytes = match device.read_block(cx, BlockNumber(block)) {
                Ok(bytes) => bytes,
                Err(error @ (FfsError::Cancelled | FfsError::MvccConflict { .. })) => {
                    return Err(error);
                }
                Err(_) => continue,
            };
            let child_span = pointers_per_block.pow(depth - 1);
            let (pointers, _) = bytes.as_slice().as_chunks::<4>();
            for (raw, index) in pointers.iter().zip(0..pointers_per_block) {
                let logical = logical_start + index * child_span;
                if logical >= logical_limit {
                    break;
                }
                let child = read_pointer(raw);
                if !valid_pointer(child) {
                    continue;
                }
                if depth == 1 {
                    out.insert(logical, child);
                } else {
                    stack.push((child, depth - 1, logical));
                }
            }
        }
        Ok(())
    }

    fn verify_jbd2_tail_checksum(block: &[u8], seed: u32) -> bool {
        if block.len() < 16 {
            return false;
        }
        let tail = block.len() - 4;
        let stored = u32::from_be_bytes([
            block[tail],
            block[tail + 1],
            block[tail + 2],
            block[tail + 3],
        ]);
        let csum = crc32c::crc32c_append(!seed, &block[..tail]);
        let computed = !crc32c::crc32c_append(csum, &[0; 4]);
        stored == computed
    }

    fn verify_jbd2_commit_checksum(block: &[u8], seed: u32) -> bool {
        if block.len() < 20 {
            return false;
        }
        let stored = u32::from_be_bytes([block[16], block[17], block[18], block[19]]);
        let csum = crc32c::crc32c_append(!seed, &block[..16]);
        let csum = crc32c::crc32c_append(csum, &[0; 4]);
        let computed = !crc32c::crc32c_append(csum, &block[20..]);
        stored == computed
    }

    fn verify_jbd2_data_checksum(
        block: &[u8],
        seed: u32,
        sequence: u32,
        escaped: bool,
        expected_csum: u32,
        mask: u32,
    ) -> bool {
        if block.len() < 4 {
            return false;
        }
        let seq_bytes = sequence.to_be_bytes();
        let csum = crc32c::crc32c_append(!seed, &seq_bytes);
        let computed = if escaped {
            let csum = crc32c::crc32c_append(csum, &0xC03B_3998_u32.to_be_bytes());
            !crc32c::crc32c_append(csum, &block[4..])
        } else {
            !crc32c::crc32c_append(csum, block)
        };
        (computed & mask) == (expected_csum & mask)
    }

    fn parse_jbd2_descriptor_tags(
        block: &[u8],
        is_64bit: bool,
        csum_v2: bool,
        csum_v3: bool,
    ) -> Option<Vec<(u32, u32, u32)>> {
        let base_size = if csum_v3 {
            16_usize
        } else if is_64bit {
            12_usize
        } else {
            8_usize
        };
        let limit = block.len().checked_sub(4)?;
        let mut offset = 12_usize;
        let mut tags = Vec::new();
        while offset.checked_add(base_size)? <= limit {
            let (flags, csum, mask) = if csum_v3 {
                let f = u32::from_be_bytes([
                    block[offset + 4],
                    block[offset + 5],
                    block[offset + 6],
                    block[offset + 7],
                ]);
                let c = u32::from_be_bytes([
                    block[offset + 12],
                    block[offset + 13],
                    block[offset + 14],
                    block[offset + 15],
                ]);
                (f, c, u32::MAX)
            } else {
                let f = u32::from(u16::from_be_bytes([block[offset + 6], block[offset + 7]]));
                let c = if csum_v2 {
                    u32::from(u16::from_be_bytes([block[offset + 4], block[offset + 5]]))
                } else {
                    0
                };
                (f, c, if csum_v2 { 0xFFFF } else { 0 })
            };
            let full_size = if (flags & 0x02) == 0 {
                base_size.checked_add(16)?
            } else {
                base_size
            };
            if offset.checked_add(full_size)? > limit {
                return None;
            }
            tags.push((flags, csum, mask));
            if (flags & 0x08) != 0 {
                return Some(tags);
            }
            offset = offset.checked_add(full_size)?;
        }
        None
    }

    /// Legacy ext2/ext3-style block maps remain valid on metadata_csum ext4.
    /// Their pointer blocks have no checksum, but their directory blocks and
    /// journal superblock do. Discover those targets from the supplied device
    /// (including a decoded overlay), without depending on an `OpenFs` walk.
    fn collect_ext4_legacy_inode_owned(
        cx: &Cx,
        device: &dyn BlockDevice,
        sb: &Ext4Superblock,
        inode: &ffs_ondisk::Ext4Inode,
        ino: u32,
        is_journal: bool,
        out: &mut Vec<(u64, Ext4OwnedBlock)>,
    ) -> Result<()> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        if inode.flags & ffs_types::EXT4_INLINE_DATA_FL != 0 || (!inode.is_dir() && !is_journal) {
            return Ok(());
        }
        let block_count = sb.blocks_count.min(device.block_count());
        let logical_blocks = inode.size.div_ceil(u64::from(sb.block_size));
        let read_pointer =
            |raw: &[u8]| u64::from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]));
        let valid_pointer = |block: u64| block != 0 && block < block_count;

        // Logical journal block zero is always the first direct pointer.
        // Its remaining log blocks require transaction-aware validation, not
        // directory checksums or speculative magic-number recognition.
        if is_journal {
            if logical_blocks != 0
                && let Some(raw) = inode.extent_bytes.get(..4)
            {
                let block = read_pointer(raw);
                if valid_pointer(block) {
                    out.push((block, Ext4OwnedBlock::Jbd2Superblock));
                }
            }
            return Ok(());
        }

        let mut seen_data = std::collections::HashSet::new();
        let mut record_directory = |block, logical| {
            if valid_pointer(block) && logical < logical_blocks && seen_data.insert(block) {
                let kind = if logical == 0 && inode.has_htree_index() {
                    Ext4OwnedBlock::DxRoot {
                        ino,
                        generation: inode.generation,
                    }
                } else {
                    Ext4OwnedBlock::DirLeaf {
                        ino,
                        generation: inode.generation,
                    }
                };
                out.push((block, kind));
            }
        };
        let (inode_pointers, _) = inode.extent_bytes.as_chunks::<4>();
        for (raw, logical) in inode_pointers.iter().take(12).zip(0_u64..) {
            record_directory(read_pointer(raw), logical);
        }

        let pointers_per_block = u64::from(sb.block_size / 4);
        let mut stack = Vec::new();
        let mut logical_start = 12_u64;
        for (raw, depth) in inode_pointers.iter().skip(12).zip(1_u32..=3) {
            let block = read_pointer(raw);
            if logical_start < logical_blocks && valid_pointer(block) {
                stack.push((block, depth, logical_start));
            }
            let span = pointers_per_block.checked_pow(depth).ok_or_else(|| {
                FfsError::Format("ext4 indirect block-map span overflows".to_owned())
            })?;
            logical_start = logical_start.checked_add(span).ok_or_else(|| {
                FfsError::Format("ext4 indirect block-map offset overflows".to_owned())
            })?;
        }

        // At most three pointer levels, and each physical pointer block is
        // read once. Corrupt cycles/repeated references cannot multiply the
        // walk's I/O or memory use. Holes keep their logical span, and pointers
        // past EOF or either the filesystem/device end are never followed.
        let mut visited = std::collections::HashSet::new();
        while let Some((block, depth, logical_start)) = stack.pop() {
            cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
            if !visited.insert(block) {
                continue;
            }
            let bytes = match device.read_block(cx, BlockNumber(block)) {
                Ok(bytes) => bytes,
                Err(error @ (FfsError::Cancelled | FfsError::MvccConflict { .. })) => {
                    return Err(error);
                }
                Err(_) => continue, // The scrub scan reports unreadable blocks.
            };
            let child_span = pointers_per_block.pow(depth - 1);
            let (pointers, _) = bytes.as_slice().as_chunks::<4>();
            for (raw, index) in pointers.iter().zip(0..pointers_per_block) {
                let logical = logical_start + index * child_span;
                if logical >= logical_blocks {
                    break;
                }
                let child = read_pointer(raw);
                if !valid_pointer(child) {
                    continue;
                }
                if depth == 1 {
                    record_directory(child, logical);
                } else {
                    stack.push((child, depth - 1, logical));
                }
            }
        }
        Ok(())
    }

    #[expect(clippy::too_many_arguments)]
    fn collect_ext4_inode_owned_from_tree(
        cx: &Cx,
        device: &dyn BlockDevice,
        sb: &Ext4Superblock,
        ino: u32,
        generation: u32,
        is_dir: bool,
        indexed: bool,
        is_journal: bool,
        node: &[u8],
        level: u32,
        out: &mut Vec<(u64, Ext4OwnedBlock)>,
    ) -> Result<()> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        if level > 5 {
            return Ok(());
        }
        let Ok((header, tree)) = ffs_ondisk::ext4::parse_extent_tree(node) else {
            return Ok(());
        };
        match tree {
            ffs_ondisk::ext4::ExtentTree::Leaf(extents) => {
                if !is_dir && !is_journal {
                    return Ok(());
                }
                for extent in extents {
                    if extent.is_unwritten() {
                        continue;
                    }
                    let len = u64::from(extent.actual_len());
                    if len == 0
                        || extent.physical_start == 0
                        || extent.physical_start.saturating_add(len) > sb.blocks_count
                    {
                        continue;
                    }
                    if is_journal {
                        if extent.logical_block == 0 {
                            out.push((extent.physical_start, Ext4OwnedBlock::Jbd2Superblock));
                        }
                        continue;
                    }
                    for n in 0..len {
                        let logical = u64::from(extent.logical_block).saturating_add(n);
                        let kind = if indexed && logical == 0 {
                            Ext4OwnedBlock::DxRoot { ino, generation }
                        } else {
                            Ext4OwnedBlock::DirLeaf { ino, generation }
                        };
                        out.push((extent.physical_start.saturating_add(n), kind));
                    }
                }
            }
            ffs_ondisk::ext4::ExtentTree::Index(indices) => {
                let need_child_read = header.depth > 1 || is_dir || is_journal;
                for idx in indices {
                    let child = idx.leaf_block;
                    if child == 0 || child >= sb.blocks_count {
                        continue;
                    }
                    out.push((child, Ext4OwnedBlock::ExtentNode { ino, generation }));
                    if need_child_read {
                        let buf = match device.read_block(cx, BlockNumber(child)) {
                            Ok(buf) => buf,
                            Err(error @ (FfsError::Cancelled | FfsError::MvccConflict { .. })) => {
                                return Err(error);
                            }
                            Err(_) => continue,
                        };
                        Self::collect_ext4_inode_owned_from_tree(
                            cx,
                            device,
                            sb,
                            ino,
                            generation,
                            is_dir,
                            indexed,
                            is_journal,
                            buf.as_slice(),
                            level + 1,
                            out,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Add inode-owned metadata blocks (from an inode walk of a static image).
    /// Blocks already mapped as fixed metadata keep their fixed meaning. No-op
    /// without `metadata_csum`, since these blocks then carry no checksum.
    pub fn add_owned_blocks(&mut self, blocks: impl IntoIterator<Item = (u64, Ext4OwnedBlock)>) {
        if !self.sb.has_metadata_csum() {
            return;
        }
        for (block, kind) in blocks {
            self.blocks
                .entry(block)
                .or_insert(Ext4MetaBlock::Owned(kind));
        }
    }

    fn checksum_issue(what: String) -> BlockVerdict {
        BlockVerdict::Corrupt(vec![(
            CorruptionKind::ChecksumMismatch,
            Severity::Error,
            what,
        )])
    }
}

impl BlockValidator for Ext4MetadataValidator {
    fn validate(&self, block: BlockNumber, data: &BlockBuf) -> BlockVerdict {
        let sb_verdict = self.superblock.validate(block, data);
        let Some(kind) = self.blocks.get(&block.0) else {
            if matches!(sb_verdict, BlockVerdict::Skip)
                && let Some(expected_digest) = self.data_digests.get(&block.0)
                && !self.is_rw_modified(block.0)
            {
                let actual = blake3::hash(data.as_slice());
                if actual.as_bytes() != expected_digest {
                    return Self::checksum_issue(format!(
                        "ext4 source block BLAKE3 digest mismatch in block {block}"
                    ));
                }
                return BlockVerdict::Clean;
            }
            return sb_verdict;
        };
        let bytes = data.as_slice();
        let desc_size = self.sb.group_desc_size();
        let seed = self.sb.csum_seed();
        let verdict = match kind {
            Ext4MetaBlock::GroupDescriptors(list) => {
                let mut bad = Vec::new();
                for &(group, off) in list {
                    let Some(raw) = bytes.get(off..off + usize::from(desc_size)) else {
                        bad.push(group);
                        continue;
                    };
                    if ffs_ondisk::ext4::verify_group_desc_checksum(
                        raw,
                        &self.sb.uuid,
                        seed,
                        group,
                        desc_size,
                        self.sb.group_desc_checksum_kind(),
                    )
                    .is_err()
                    {
                        bad.push(group);
                    }
                }
                if bad.is_empty() {
                    BlockVerdict::Clean
                } else {
                    Self::checksum_issue(format!(
                        "ext4 group descriptor checksum mismatch in block {block} for groups {bad:?}"
                    ))
                }
            }
            Ext4MetaBlock::BlockBitmap(gd) => {
                if self.is_rw_modified(block.0) {
                    BlockVerdict::Clean
                } else {
                    match ffs_ondisk::ext4::verify_block_bitmap_checksum(
                        bytes,
                        seed,
                        self.sb.clusters_per_group,
                        gd,
                        desc_size,
                    ) {
                        Ok(()) => BlockVerdict::Clean,
                        Err(_) => Self::checksum_issue(format!(
                            "ext4 block bitmap checksum mismatch in block {block}"
                        )),
                    }
                }
            }
            Ext4MetaBlock::InodeTable {
                group,
                first_index,
                inode_bitmap,
            } => {
                let inode_size = usize::from(self.sb.inode_size);
                let mut bad = Vec::new();
                for (slot, raw) in bytes.chunks_exact(inode_size.max(1)).enumerate() {
                    let Some(index) = u32::try_from(slot)
                        .ok()
                        .and_then(|slot| first_index.checked_add(slot))
                    else {
                        break;
                    };
                    if index >= self.sb.inodes_per_group {
                        break;
                    }
                    let Ok(bit) = usize::try_from(index) else {
                        break;
                    };
                    let live = inode_bitmap
                        .get(bit / 8)
                        .is_some_and(|byte| byte & (1 << (bit % 8)) != 0);
                    if !live {
                        continue;
                    }
                    let ino = group
                        .saturating_mul(self.sb.inodes_per_group)
                        .saturating_add(index)
                        .saturating_add(1);
                    // Reserved inodes below s_first_ino are marked in-use by
                    // mkfs, but the unused ones (i_mode == 0) carry no valid
                    // checksum; e2fsck does not check them either. At or above
                    // first_ino every live slot is verified.
                    if ino < self.sb.first_ino && raw.get(..2).is_some_and(|mode| mode == [0, 0]) {
                        continue;
                    }
                    if ffs_ondisk::ext4::verify_inode_checksum(raw, seed, ino, self.sb.inode_size)
                        .is_err()
                    {
                        bad.push(ino);
                    }
                }
                if bad.is_empty() {
                    BlockVerdict::Clean
                } else {
                    Self::checksum_issue(format!(
                        "ext4 inode checksum mismatch in block {block} for inodes {bad:?}"
                    ))
                }
            }
            Ext4MetaBlock::Owned(Ext4OwnedBlock::ExtentNode { ino, generation }) => {
                match ffs_ondisk::ext4::verify_extent_block_checksum(bytes, seed, *ino, *generation)
                {
                    Ok(()) => BlockVerdict::Clean,
                    Err(_) => Self::checksum_issue(format!(
                        "ext4 extent block checksum mismatch in block {block} (inode {ino})"
                    )),
                }
            }
            Ext4MetaBlock::Owned(Ext4OwnedBlock::DirLeaf { ino, generation }) => {
                // On metadata_csum every directory block is checksummed: a leaf
                // ends in the 12-byte tail dirent (inode 0, rec_len 12, name_len
                // 0, type 0xDE); an htree interior node is one inode-0 dirent
                // spanning the whole block with a dx_tail. A block that is
                // neither lost its checksum — damage, not an exemption.
                let tail = bytes.len().checked_sub(12).and_then(|t| bytes.get(t..));
                let has_tail = tail.is_some_and(|t| {
                    t[0..4] == [0, 0, 0, 0] && t[4..6] == [12, 0] && t[6] == 0 && t[7] == 0xDE
                });
                let dx_node = bytes.len() >= 12
                    && bytes[0..4] == [0, 0, 0, 0]
                    && usize::from(u16::from_le_bytes([bytes[4], bytes[5]])) == bytes.len()
                    && bytes[6] == 0;
                if has_tail {
                    if ffs_ondisk::ext4::verify_dir_block_checksum(bytes, seed, *ino, *generation)
                        .is_ok()
                    {
                        BlockVerdict::Clean
                    } else {
                        Self::checksum_issue(format!(
                            "ext4 directory block checksum mismatch in block {block} (inode {ino})"
                        ))
                    }
                } else if dx_node {
                    if ffs_ondisk::ext4::verify_dx_block_checksum(
                        bytes,
                        seed,
                        *ino,
                        *generation,
                        ffs_ondisk::ext4::DX_NODE_COUNT_OFFSET,
                    ) {
                        BlockVerdict::Clean
                    } else {
                        Self::checksum_issue(format!(
                            "ext4 htree node checksum mismatch in block {block} (inode {ino})"
                        ))
                    }
                } else {
                    Self::checksum_issue(format!(
                        "ext4 directory block {block} (inode {ino}) has no checksum tail"
                    ))
                }
            }
            Ext4MetaBlock::Owned(Ext4OwnedBlock::DxRoot { ino, generation }) => {
                if ffs_ondisk::ext4::verify_dx_block_checksum(
                    bytes,
                    seed,
                    *ino,
                    *generation,
                    ffs_ondisk::ext4::DX_ROOT_COUNT_OFFSET,
                ) {
                    BlockVerdict::Clean
                } else {
                    Self::checksum_issue(format!(
                        "ext4 htree root checksum mismatch in block {block} (inode {ino})"
                    ))
                }
            }
            Ext4MetaBlock::Owned(Ext4OwnedBlock::Xattr) => {
                if ffs_ondisk::ext4::verify_xattr_block_checksum(bytes, seed, block.0) {
                    BlockVerdict::Clean
                } else {
                    Self::checksum_issue(format!(
                        "ext4 xattr block checksum mismatch in block {block}"
                    ))
                }
            }
            Ext4MetaBlock::Owned(Ext4OwnedBlock::Jbd2Superblock) => {
                const JBD2_MAGIC: u32 = 0xC03B_3998;
                const JBD2_BLOCKTYPE_SUPERBLOCK_V1: u32 = 3;
                const JBD2_BLOCKTYPE_SUPERBLOCK_V2: u32 = 4;
                const JBD2_FEATURE_INCOMPAT_CSUM_V2: u32 = 0x0000_0008;
                const JBD2_FEATURE_INCOMPAT_CSUM_V3: u32 = 0x0000_0010;
                const JBD2_SB_STRUCT_SIZE: usize = 1024;
                const JBD2_SB_CHECKSUM_OFFSET: usize = 0xFC;
                const JBD2_CRC32C_CHKSUM: u8 = 4;

                if bytes.len() < JBD2_SB_STRUCT_SIZE {
                    Self::checksum_issue(format!(
                        "ext4 jbd2 superblock in block {block} shorter than {JBD2_SB_STRUCT_SIZE} bytes"
                    ))
                } else {
                    let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                    let block_type = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                    let jbd2_block_size =
                        u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
                    let max_len = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
                    let feature_incompat =
                        u32::from_be_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]);
                    if magic != JBD2_MAGIC
                        || (block_type != JBD2_BLOCKTYPE_SUPERBLOCK_V1
                            && block_type != JBD2_BLOCKTYPE_SUPERBLOCK_V2)
                        || jbd2_block_size != self.sb.block_size
                        || max_len == 0
                    {
                        BlockVerdict::Corrupt(vec![(
                            CorruptionKind::BadMagic,
                            Severity::Error,
                            format!("ext4 jbd2 superblock header invalid in block {block}"),
                        )])
                    } else if block_type == JBD2_BLOCKTYPE_SUPERBLOCK_V2
                        && (feature_incompat
                            & (JBD2_FEATURE_INCOMPAT_CSUM_V2 | JBD2_FEATURE_INCOMPAT_CSUM_V3))
                            != 0
                    {
                        let stored = u32::from_be_bytes([
                            bytes[JBD2_SB_CHECKSUM_OFFSET],
                            bytes[JBD2_SB_CHECKSUM_OFFSET + 1],
                            bytes[JBD2_SB_CHECKSUM_OFFSET + 2],
                            bytes[JBD2_SB_CHECKSUM_OFFSET + 3],
                        ]);
                        let mut csum_buf = [0u8; JBD2_SB_STRUCT_SIZE];
                        csum_buf.copy_from_slice(&bytes[..JBD2_SB_STRUCT_SIZE]);
                        csum_buf[JBD2_SB_CHECKSUM_OFFSET..JBD2_SB_CHECKSUM_OFFSET + 4].fill(0);
                        let computed = ffs_ondisk::ext4::ext4_chksum(!0, &csum_buf);
                        if bytes[0x50] != JBD2_CRC32C_CHKSUM || stored != computed {
                            Self::checksum_issue(format!(
                                "ext4 jbd2 superblock checksum mismatch in block {block}"
                            ))
                        } else {
                            BlockVerdict::Clean
                        }
                    } else {
                        BlockVerdict::Clean
                    }
                }
            }
            Ext4MetaBlock::Owned(Ext4OwnedBlock::Jbd2DescriptorOrRevoke { seed: j_seed }) => {
                let magic_ok = bytes.get(..8).is_some_and(|h| {
                    u32::from_be_bytes([h[0], h[1], h[2], h[3]]) == 0xC03B_3998
                        && matches!(u32::from_be_bytes([h[4], h[5], h[6], h[7]]), 1 | 5)
                });
                if magic_ok && Self::verify_jbd2_tail_checksum(bytes, *j_seed) {
                    BlockVerdict::Clean
                } else {
                    Self::checksum_issue(format!(
                        "ext4 jbd2 descriptor/revoke checksum mismatch in block {block}"
                    ))
                }
            }
            Ext4MetaBlock::Owned(Ext4OwnedBlock::Jbd2Commit { seed: j_seed }) => {
                let magic_ok = bytes.get(..8).is_some_and(|h| {
                    u32::from_be_bytes([h[0], h[1], h[2], h[3]]) == 0xC03B_3998
                        && u32::from_be_bytes([h[4], h[5], h[6], h[7]]) == 2
                });
                if magic_ok && Self::verify_jbd2_commit_checksum(bytes, *j_seed) {
                    BlockVerdict::Clean
                } else {
                    Self::checksum_issue(format!(
                        "ext4 jbd2 commit checksum mismatch in block {block}"
                    ))
                }
            }
            Ext4MetaBlock::Owned(Ext4OwnedBlock::Jbd2DataBlock {
                seed: j_seed,
                sequence,
                escaped,
                expected_csum,
                mask,
            }) => {
                if Self::verify_jbd2_data_checksum(
                    bytes,
                    *j_seed,
                    *sequence,
                    *escaped,
                    *expected_csum,
                    *mask,
                ) {
                    BlockVerdict::Clean
                } else {
                    Self::checksum_issue(format!(
                        "ext4 jbd2 data block checksum mismatch in block {block} (seq {sequence})"
                    ))
                }
            }
            Ext4MetaBlock::InodeBitmap(gd) => {
                if self.is_rw_modified(block.0) {
                    BlockVerdict::Clean
                } else {
                    match ffs_ondisk::ext4::verify_inode_bitmap_checksum(
                        bytes,
                        seed,
                        self.sb.inodes_per_group,
                        gd,
                        desc_size,
                    ) {
                        Ok(()) => BlockVerdict::Clean,
                        Err(_) => Self::checksum_issue(format!(
                            "ext4 inode bitmap checksum mismatch in block {block}"
                        )),
                    }
                }
            }
        };
        match (sb_verdict, verdict) {
            (BlockVerdict::Corrupt(mut a), BlockVerdict::Corrupt(b)) => {
                a.extend(b);
                BlockVerdict::Corrupt(a)
            }
            (BlockVerdict::Corrupt(a), _) => BlockVerdict::Corrupt(a),
            (_, v) => v,
        }
    }
}

/// Validator for the canonical btrfs primary superblock.
///
/// Checks parseability and superblock checksum integrity.
#[derive(Debug, Clone, Copy)]
pub struct BtrfsSuperblockValidator {
    /// Precomputed target for the primary superblock and for every mirror the
    /// filesystem is large enough to contain. `validate` runs on EVERY scanned
    /// block, so hoisting the `byte_offset / block_size` division out of the
    /// per-block path (it is a compile-time-opaque method call under `dyn
    /// BlockValidator`, so LLVM cannot lift it) into `new()` leaves the hot path
    /// a handful of block-number compares.
    targets: [Option<SuperblockTarget>; BTRFS_SUPER_MIRROR_OFFSETS.len()],
}

/// Where one superblock copy lives: its block, its offset inside that block, and
/// its absolute byte offset (which a valid copy stores in its own `bytenr`).
#[derive(Debug, Clone, Copy)]
struct SuperblockTarget {
    block: u64,
    offset: usize,
    byte_offset: u64,
}

impl BtrfsSuperblockValidator {
    /// `total_bytes` is the filesystem size taken from the superblock (NOT the
    /// image file size). btrfs writes a superblock mirror only where the
    /// filesystem actually spans it, so a mirror offset beyond `total_bytes` is
    /// legitimately absent and must not be reported.
    #[must_use]
    pub fn new(block_size: u32, total_bytes: u64) -> Self {
        let mut targets = [None; BTRFS_SUPER_MIRROR_OFFSETS.len()];
        if block_size == 0 {
            return Self { targets };
        }
        let block_size = u64::from(block_size);
        for (slot, byte_offset) in targets.iter_mut().zip(BTRFS_SUPER_MIRROR_OFFSETS) {
            // The primary is always a target: it is where the superblock was
            // read from, so its absence is corruption, not a size artifact.
            let is_primary = byte_offset == BTRFS_SUPER_INFO_OFFSET as u64;
            let spanned = byte_offset
                .checked_add(BTRFS_SUPER_INFO_SIZE as u64)
                .is_some_and(|end| end <= total_bytes);
            if is_primary || spanned {
                *slot = Some(SuperblockTarget {
                    block: byte_offset / block_size,
                    offset: usize::try_from(byte_offset % block_size).unwrap_or(0),
                    byte_offset,
                });
            }
        }
        Self { targets }
    }
}

impl BlockValidator for BtrfsSuperblockValidator {
    fn validate(&self, block: BlockNumber, data: &BlockBuf) -> BlockVerdict {
        let Some(target) = self
            .targets
            .iter()
            .flatten()
            .find(|target| target.block == block.0)
        else {
            return BlockVerdict::Skip;
        };
        let offset = target.offset;

        let end = offset.saturating_add(BTRFS_SUPER_INFO_SIZE);
        let Some(region) = data.as_slice().get(offset..end) else {
            return BlockVerdict::Corrupt(vec![(
                CorruptionKind::StructuralInvariant,
                Severity::Critical,
                format!(
                    "btrfs superblock region out of bounds in block {block}: need bytes {offset}..{end}, got {}",
                    data.as_slice().len()
                ),
            )]);
        };

        let mut issues = Vec::new();
        match BtrfsSuperblock::parse_superblock_region(region) {
            Ok(superblock) => {
                // Unlike a tree block's `bytenr` (a chunk-mapped LOGICAL address
                // — see bd-5vb36), a superblock copy stores its own PHYSICAL byte
                // offset, so this comparison is well-founded: the primary holds
                // 65536, the 64 MiB mirror holds 67108864, and so on.
                if superblock.bytenr != target.byte_offset {
                    issues.push((
                        CorruptionKind::StructuralInvariant,
                        Severity::Critical,
                        format!(
                            "btrfs superblock bytenr {} does not match its own offset {}",
                            superblock.bytenr, target.byte_offset
                        ),
                    ));
                }
            }
            Err(err) => issues.push(parse_error_issue("btrfs superblock parse failed", &err)),
        }
        if let Err(err) = verify_btrfs_superblock_checksum(region) {
            issues.push(parse_error_issue("btrfs superblock checksum invalid", &err));
        }

        if issues.is_empty() {
            BlockVerdict::Clean
        } else {
            BlockVerdict::Corrupt(issues)
        }
    }
}

/// Validator for btrfs tree block metadata integrity.
///
/// Applies to blocks that look like btrfs tree blocks for the current
/// filesystem (`fsid` match). For candidate blocks, validates header geometry
/// and tree-block checksum.
#[derive(Debug, Clone, Copy)]
pub struct BtrfsTreeBlockValidator {
    fsid: [u8; 16],
    csum_type: u16,
    /// Precomputed block numbers of the superblock and its mirrors. `validate`
    /// runs on EVERY scanned block and checked `BTRFS_SUPER_INFO_OFFSET /
    /// block_size` per call (a division, uninlinable under `dyn
    /// BlockValidator`); hoisting it into `new()` leaves the hot path a handful
    /// of block-number compares.
    superblock_blocks: [u64; BTRFS_SUPER_MIRROR_OFFSETS.len()],
}

/// Byte offsets btrfs reserves for the superblock and its mirrors.
///
/// A tree block never lives at one of these, so [`BtrfsTreeBlockValidator`]
/// skips them all. That matters to a *physical* scrub because a superblock
/// carries its `fsid` at `0x20..0x30` — exactly where a tree block does — so the
/// cheap `fsid` pre-check would otherwise misclassify a backup superblock as a
/// tree block and checksum the whole block instead of the 4096-byte superblock
/// region, yielding a spurious `ChecksumMismatch` (bd-scrub-btrfs-false-corrupt).
///
/// [`BtrfsSuperblockValidator`] instead validates each of these *as a
/// superblock*, but only where the filesystem's `total_bytes` actually spans the
/// offset — btrfs writes a mirror only when the device covers it (bd-xqzgy).
const BTRFS_SUPER_MIRROR_OFFSETS: [u64; 3] = [
    BTRFS_SUPER_INFO_OFFSET as u64, // 64 KiB — primary
    0x0400_0000,                    // 64 MiB
    0x40_0000_0000,                 // 256 GiB
];

impl BtrfsTreeBlockValidator {
    #[must_use]
    pub fn new(block_size: u32, fsid: [u8; 16], csum_type: u16) -> Self {
        let mut superblock_blocks = [0_u64; BTRFS_SUPER_MIRROR_OFFSETS.len()];
        if block_size != 0 {
            for (slot, offset) in superblock_blocks.iter_mut().zip(BTRFS_SUPER_MIRROR_OFFSETS) {
                *slot = offset / u64::from(block_size);
            }
        }
        Self {
            fsid,
            csum_type,
            superblock_blocks,
        }
    }
}

impl BlockValidator for BtrfsTreeBlockValidator {
    fn validate(&self, block: BlockNumber, data: &BlockBuf) -> BlockVerdict {
        // Skip the superblock and every mirror: btrfs reserves those offsets, so
        // no tree block lives there, and a superblock's `fsid` sits at the same
        // `0x20..0x30` a tree block's does — without this the `fsid` pre-check
        // below misclassifies a backup superblock as a tree block and checksums
        // the whole block instead of its 4096-byte superblock region.
        if self.superblock_blocks.contains(&block.0) {
            return BlockVerdict::Skip;
        }

        let slice = data.as_slice();

        // Cheap fsid pre-check before the full header parse. Only blocks whose
        // fsid (16 bytes at offset 0x20) matches THIS filesystem are btrfs
        // metadata candidates; the vast majority of a device (data + free
        // blocks) will not match, and on a data-heavy image the ZeroCheck ahead
        // of this validator early-exits at the first non-zero byte, leaving the
        // ~64-byte header copy + field parse as the dominant per-block cost. A
        // 16-byte fsid compare skips that parse for every non-metadata block.
        // Behaviour-identical: `parse_from_block` also rejects on fsid mismatch,
        // and a slice too short for the fsid (< 0x30) already parsed to Skip.
        if slice.get(0x20..0x30) != Some(&self.fsid[..]) {
            return BlockVerdict::Skip;
        }

        let Ok(header) = BtrfsHeader::parse_from_block(slice) else {
            return BlockVerdict::Skip;
        };

        // fsid already confirmed above; retained for defence in depth (the parse
        // re-reads the same bytes, so this is always true here).
        if header.fsid != self.fsid {
            return BlockVerdict::Skip;
        }

        // No `expected_bytenr`: `header.bytenr` is a btrfs **logical** address,
        // resolved to a physical offset through the chunk tree, whereas this is a
        // *physical* whole-image scrub that only knows `block * block_size`. The
        // two coincide only under an identity chunk map, so comparing them flags
        // every valid tree block on a real image (measured: a constant -8 MiB
        // delta across independent blocks on btr_571421.img — the chunk mapping,
        // not corruption). See bd-5vb36.
        //
        // Nothing is lost. The btrfs metadata checksum covers bytes `0x20..`,
        // which includes `bytenr` at `0x30..0x38`, so a *corrupted* bytenr still
        // fails `verify_btrfs_tree_block_checksum` below. The equality check was
        // only ever a *placement* check, and placement is unverifiable without
        // the chunk map. `header.validate` still enforces the map-independent
        // structural invariants (`level <= BTRFS_MAX_LEVEL`, `nritems` fits the
        // block).
        let mut issues = Vec::new();
        if let Err(err) = header.validate(slice.len(), None) {
            issues.push(parse_error_issue("btrfs tree header invalid", &err));
        }
        if let Err(err) = verify_btrfs_tree_block_checksum(slice, self.csum_type) {
            issues.push(parse_error_issue("btrfs tree block checksum invalid", &err));
        }

        if issues.is_empty() {
            BlockVerdict::Clean
        } else {
            BlockVerdict::Corrupt(issues)
        }
    }
}

fn parse_error_issue(prefix: &str, err: &ParseError) -> (CorruptionKind, Severity, String) {
    let (kind, severity) = match err {
        ParseError::InvalidMagic { .. } => (CorruptionKind::BadMagic, Severity::Critical),
        ParseError::InvalidField { field, .. }
            if field.contains("checksum") || field.contains("csum") =>
        {
            (CorruptionKind::ChecksumMismatch, Severity::Critical)
        }
        ParseError::InsufficientData { .. }
        | ParseError::InvalidField { .. }
        | ParseError::IntegerConversion { .. } => {
            (CorruptionKind::StructuralInvariant, Severity::Critical)
        }
    };
    (kind, severity, format!("{prefix}: {err}"))
}

/// A composite validator that runs multiple validators and merges their findings.
pub struct CompositeValidator {
    validators: Vec<Box<dyn BlockValidator>>,
}

impl CompositeValidator {
    #[must_use]
    pub fn new(validators: Vec<Box<dyn BlockValidator>>) -> Self {
        Self { validators }
    }
}

impl BlockValidator for CompositeValidator {
    fn validate(&self, block: BlockNumber, data: &BlockBuf) -> BlockVerdict {
        let mut all_issues = Vec::new();
        let mut any_checked = false;

        for v in &self.validators {
            match v.validate(block, data) {
                BlockVerdict::Clean => {
                    any_checked = true;
                }
                BlockVerdict::Corrupt(issues) => {
                    any_checked = true;
                    all_issues.extend(issues);
                }
                BlockVerdict::Skip => {}
            }
        }

        if all_issues.is_empty() {
            if any_checked {
                BlockVerdict::Clean
            } else {
                BlockVerdict::Skip
            }
        } else {
            BlockVerdict::Corrupt(all_issues)
        }
    }
}

/// Monomorphic btrfs scrub validator.
///
/// Fuses the canonical btrfs configuration (`BtrfsSuperblock` +
/// `BtrfsTreeBlock`) into one concrete type that **short-circuits the common
/// non-metadata block** instead of materialising two `BlockVerdict`s and merging
/// them like `CompositeValidator` does.
///
/// On a real image the vast majority of scanned blocks are non-superblock and
/// have a non-matching `fsid` — for those, both composite validators return
/// `Skip` with no real parse work, yet `CompositeValidator` still pays a
/// `dyn`-indirect call each, two enum returns, and a merge loop per block. This
/// type does the cheap gating inline (a 16-byte `fsid` compare gated on the
/// superblock block number) and returns `Clean` directly for that common case,
/// only falling through to the real superblock / tree-block validators for the
/// rare metadata candidate (the superblock block, or a block whose `fsid`
/// matches this filesystem).
///
/// Report-equivalent to the composite by construction: the fast path is taken
/// only when both metadata validators would have `Skip`ped, and `Skip` vs
/// `Clean` is indistinguishable to [`Scrubber::record_verdict`]. Every other
/// block runs the exact same sub-validator logic and merge.
///
/// It deliberately runs no blind all-zero check: unallocated space is
/// legitimately zeroed, and a whole-image scrub has no allocation map to tell
/// free blocks from wrongly-zeroed metadata (bd-scrub-btrfs-false-corrupt).
///
/// Measured ~3.5x faster than the equivalent `CompositeValidator` on a data-heavy
/// block set (bench `scrub_composite_mono`).
#[derive(Debug, Clone, Copy)]
pub struct BtrfsScrubValidator {
    superblock: BtrfsSuperblockValidator,
    tree_block: BtrfsTreeBlockValidator,
    /// Precomputed block numbers of the superblock and its mirrors (the blocks
    /// both metadata validators special-case). Used by the inline fast-path gate.
    superblock_blocks: [u64; BTRFS_SUPER_MIRROR_OFFSETS.len()],
    /// This filesystem's `fsid` — the tree-block validator's Skip key.
    fsid: [u8; 16],
}

impl BtrfsScrubValidator {
    /// `total_bytes` is the filesystem size from the superblock; it decides which
    /// superblock mirrors are expected to exist. See [`BtrfsSuperblockValidator::new`].
    #[must_use]
    pub fn new(block_size: u32, fsid: [u8; 16], csum_type: u16, total_bytes: u64) -> Self {
        let mut superblock_blocks = [0_u64; BTRFS_SUPER_MIRROR_OFFSETS.len()];
        if block_size != 0 {
            for (slot, offset) in superblock_blocks.iter_mut().zip(BTRFS_SUPER_MIRROR_OFFSETS) {
                *slot = offset / u64::from(block_size);
            }
        }
        Self {
            superblock: BtrfsSuperblockValidator::new(block_size, total_bytes),
            tree_block: BtrfsTreeBlockValidator::new(block_size, fsid, csum_type),
            superblock_blocks,
            fsid,
        }
    }

    /// Cold path: reproduce `CompositeValidator`'s run-both-and-merge exactly
    /// for the rare metadata-candidate block.
    #[cold]
    #[inline(never)]
    fn validate_metadata(&self, block: BlockNumber, data: &BlockBuf) -> BlockVerdict {
        let mut all_issues = Vec::new();
        for verdict in [
            self.superblock.validate(block, data),
            self.tree_block.validate(block, data),
        ] {
            match verdict {
                BlockVerdict::Clean | BlockVerdict::Skip => {}
                BlockVerdict::Corrupt(issues) => all_issues.extend(issues),
            }
        }
        if all_issues.is_empty() {
            BlockVerdict::Clean
        } else {
            BlockVerdict::Corrupt(all_issues)
        }
    }
}

impl BlockValidator for BtrfsScrubValidator {
    fn validate(&self, block: BlockNumber, data: &BlockBuf) -> BlockVerdict {
        let slice = data.as_slice();

        // Fast path: a block that is neither a superblock/mirror block nor an
        // fsid-matching tree-block candidate is `Skip`ped by BOTH metadata
        // validators → verdict Clean.
        // (`BtrfsSuperblockValidator` Skips when the block is not one of its
        // targets; `BtrfsTreeBlockValidator` Skips on any superblock mirror block
        // or on fsid mismatch — mirrored here without any dyn call or enum
        // materialisation.)
        //
        // The mirror blocks must be gated on the BLOCK NUMBER, not the fsid: a
        // superblock copy that was wrongly zeroed has no fsid to match, so an
        // fsid-only gate would short-circuit it to Clean and never validate it.
        //
        // This deliberately does NOT run a blind all-zero check. Unallocated
        // space is legitimately all zeroes, and a whole-image scrub has no
        // allocation map to distinguish "free" from "metadata that was wrongly
        // zeroed". Flagging every zero block made `blocks_corrupt` meaningless
        // (99.9% on a valid, kernel-mountable image) and poisoned the repair
        // autopilot's Beta posterior, which is fed `blocks_corrupt`. A zeroed
        // *superblock* is still caught below: it is reached by block number, and
        // `BtrfsSuperblockValidator` rejects it on the failed magic/parse.
        // `ZeroCheckValidator` remains available for scoped, known-metadata use.
        if !self.superblock_blocks.contains(&block.0)
            && slice.get(0x20..0x30) != Some(&self.fsid[..])
        {
            return BlockVerdict::Clean;
        }

        // Cold: metadata candidate — run the real validators and merge.
        self.validate_metadata(block, data)
    }
}

// ── Anytime-valid Ville/Wald scrub monitor (`bd-11a8t`) ─────────────────────

/// Configuration for a per-group Ville/Wald sequential e-process testing the
/// healthy-media null hypothesis `H_0: p <= p_0` via
/// `E_t = prod_{i=1}^t (1 + lambda * (X_i - p_0))`, rejecting `H_0` iff
/// `E_t >= 1 / alpha`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VilleWaldConfig {
    /// Null upper bound on per-block corruption probability `p_0 in (0, 1)`.
    pub p0: f64,
    /// Betting multiplier `lambda in (0, 1 / p_0)`.
    pub lambda: f64,
    /// Anytime Type-I false-alarm bound `alpha in (0, 1)`.
    pub alpha: f64,
}

impl Default for VilleWaldConfig {
    fn default() -> Self {
        // With p0 = 1e-6, lambda = 50.0 (lambda * p0 = 5e-5 << 1), alpha = 1e-3
        // (threshold = 1000.0):
        // - Under p <= p0, E_p[1 + lambda * (X - p0)] <= 1 (exact Ville supermartingale).
        // - One corrupt block enters the warning band (>= sqrt(1000)) and two corrupt
        //   blocks yield ~2601 >= 1000, rejecting H_0, while a clean 32,768-block scan
        //   drifts gently by ~-1.64 nats without upward clamping.
        Self {
            p0: 1e-6,
            lambda: 50.0,
            alpha: 1e-3,
        }
    }
}

impl VilleWaldConfig {
    /// Validate that `(p0, lambda, alpha)` defines a non-negative Ville supermartingale.
    pub fn validate(self) -> Result<()> {
        if !self.p0.is_finite() || self.p0 <= 0.0 || self.p0 >= 1.0 {
            return Err(FfsError::InvalidGeometry(format!(
                "VilleWaldConfig.p0 ({}) must be finite in (0, 1)",
                self.p0
            )));
        }
        let max_lambda = 1.0 / self.p0;
        if !self.lambda.is_finite() || self.lambda <= 0.0 || self.lambda >= max_lambda {
            return Err(FfsError::InvalidGeometry(format!(
                "VilleWaldConfig.lambda ({}) must be finite in (0, 1/p0 = {max_lambda})",
                self.lambda
            )));
        }
        if !self.alpha.is_finite() || self.alpha <= 0.0 || self.alpha >= 1.0 {
            return Err(FfsError::InvalidGeometry(format!(
                "VilleWaldConfig.alpha ({}) must be finite in (0, 1)",
                self.alpha
            )));
        }
        Ok(())
    }

    #[must_use]
    pub fn threshold(self) -> f64 {
        1.0 / self.alpha
    }
}

/// Per-group anytime-valid Ville/Wald e-process monitor (`bd-11a8t`).
#[derive(Debug, Clone)]
pub struct VilleWaldScrubMonitor {
    config: VilleWaldConfig,
    log_e_value: f64,
    cumulative_blocks: u64,
    cumulative_corrupt: u64,
    null_rejected: bool,
}

impl Default for VilleWaldScrubMonitor {
    fn default() -> Self {
        Self::with_default_config()
    }
}

impl VilleWaldScrubMonitor {
    /// Construct a monitor with validated configuration.
    pub fn new(config: VilleWaldConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            log_e_value: 0.0,
            cumulative_blocks: 0,
            cumulative_corrupt: 0,
            null_rejected: false,
        })
    }

    /// Construct a monitor with [`VilleWaldConfig::default()`].
    #[must_use]
    pub fn with_default_config() -> Self {
        Self {
            config: VilleWaldConfig::default(),
            log_e_value: 0.0,
            cumulative_blocks: 0,
            cumulative_corrupt: 0,
            null_rejected: false,
        }
    }

    #[must_use]
    pub const fn config(&self) -> VilleWaldConfig {
        self.config
    }

    #[must_use]
    pub const fn log_e_value(&self) -> f64 {
        self.log_e_value
    }

    #[must_use]
    pub fn e_value(&self) -> f64 {
        self.log_e_value.exp().min(f64::MAX)
    }

    #[must_use]
    pub const fn null_rejected(&self) -> bool {
        self.null_rejected
    }

    #[must_use]
    pub fn recommended_interval_divisor(&self) -> u32 {
        let threshold = self.config.threshold();
        let e_val = self.e_value();
        if self.null_rejected || e_val >= threshold {
            4
        } else if e_val >= threshold.sqrt() {
            2
        } else {
            1
        }
    }

    #[must_use]
    pub fn recommended_overhead_bps(&self) -> u32 {
        let threshold = self.config.threshold();
        let e_val = self.e_value();
        if self.null_rejected || e_val >= threshold {
            1000
        } else if e_val >= threshold.sqrt() {
            750
        } else {
            500
        }
    }

    /// Observe `blocks_scanned` block outcomes (`blocks_corrupt` with `X_i = 1`,
    /// the remainder with `X_i = 0`) in `O(1)` log-space without upward clamping,
    /// preserving Ville's inequality `sup_{p <= p_0} P_p(exists t: E_t >= 1/alpha) <= alpha`.
    pub fn observe_counts(
        &mut self,
        blocks_scanned: u64,
        blocks_corrupt: u64,
    ) -> crate::evidence::AnytimeScrubMonitorDetail {
        let corrupt = blocks_corrupt.min(blocks_scanned);
        let clean = blocks_scanned - corrupt;
        let hit_step = (self.config.lambda * (1.0 - self.config.p0)).ln_1p();
        let clean_step = (-self.config.lambda * self.config.p0).ln_1p();
        self.log_e_value += (clean as f64).mul_add(clean_step, (corrupt as f64) * hit_step);
        self.cumulative_blocks = self.cumulative_blocks.saturating_add(blocks_scanned);
        self.cumulative_corrupt = self.cumulative_corrupt.saturating_add(corrupt);
        let threshold = self.config.threshold();
        let e_value = self.e_value();
        if e_value >= threshold {
            self.null_rejected = true;
        }
        crate::evidence::AnytimeScrubMonitorDetail {
            p0: self.config.p0,
            lambda: self.config.lambda,
            alpha: self.config.alpha,
            threshold,
            log_e_value: self.log_e_value,
            e_value,
            blocks_scanned,
            blocks_corrupt: corrupt,
            cumulative_blocks: self.cumulative_blocks,
            cumulative_corrupt: self.cumulative_corrupt,
            null_rejected: self.null_rejected,
            recommended_interval_divisor: self.recommended_interval_divisor(),
            recommended_overhead_bps: self.recommended_overhead_bps(),
        }
    }

    /// Convenience wrapper observing a completed [`ScrubReport`].
    pub fn observe_report(
        &mut self,
        report: &ScrubReport,
    ) -> crate::evidence::AnytimeScrubMonitorDetail {
        self.observe_counts(report.blocks_scanned, report.blocks_corrupt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ffs_block::BlockBuf;
    use ffs_ondisk::{Ext4IncompatFeatures, Ext4RoCompatFeatures};
    use ffs_types::EXT4_SB_CHECKSUM_OFFSET;
    use parking_lot::RwLock;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // ── Test block device ───────────────────────────────────────────────

    #[derive(Debug)]
    struct MemBlockDevice {
        blocks: RwLock<HashMap<BlockNumber, Vec<u8>>>,
        block_size: u32,
        block_count: u64,
    }

    impl MemBlockDevice {
        fn new(block_size: u32, block_count: u64) -> Self {
            Self {
                blocks: RwLock::new(HashMap::new()),
                block_size,
                block_count,
            }
        }

        fn write(&self, block: BlockNumber, data: Vec<u8>) {
            self.blocks.write().insert(block, data);
        }
    }

    impl BlockDevice for MemBlockDevice {
        fn read_block(&self, _cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
            let bs = self.block_size as usize;
            let data = self
                .blocks
                .read()
                .get(&block)
                .cloned()
                .unwrap_or_else(|| vec![0_u8; bs]);
            Ok(BlockBuf::new(data))
        }

        fn write_block(&self, _cx: &Cx, block: BlockNumber, data: &[u8]) -> Result<()> {
            self.blocks.write().insert(block, data.to_vec());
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

    /// Block device that returns I/O errors for specific blocks.
    #[derive(Debug)]
    struct FaultyBlockDevice {
        inner: MemBlockDevice,
        faulty_blocks: Vec<BlockNumber>,
    }

    impl FaultyBlockDevice {
        fn new(inner: MemBlockDevice, faulty_blocks: Vec<BlockNumber>) -> Self {
            Self {
                inner,
                faulty_blocks,
            }
        }
    }

    impl BlockDevice for FaultyBlockDevice {
        fn read_block(&self, cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
            if self.faulty_blocks.contains(&block) {
                Err(FfsError::Io(std::io::Error::other(format!(
                    "simulated I/O error at block {}",
                    block.0
                ))))
            } else {
                self.inner.read_block(cx, block)
            }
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

    struct InterruptedScrubDevice<'a> {
        inner: &'a dyn BlockDevice,
        block: BlockNumber,
        cancelled: bool,
        batch: bool,
        batch_only: bool,
        scalar_reads: AtomicUsize,
    }

    impl InterruptedScrubDevice<'_> {
        fn error(&self) -> FfsError {
            if self.cancelled {
                FfsError::Cancelled
            } else {
                FfsError::MvccConflict {
                    tx: 73,
                    block: self.block.0,
                }
            }
        }
    }

    impl BlockDevice for InterruptedScrubDevice<'_> {
        fn read_block(&self, cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
            self.scalar_reads.fetch_add(1, Ordering::Relaxed);
            if block == self.block && !self.batch_only {
                return Err(self.error());
            }
            self.inner.read_block(cx, block)
        }

        fn supports_contiguous_reads(&self) -> bool {
            self.batch
        }

        fn read_contiguous_blocks(
            &self,
            _cx: &Cx,
            _start: BlockNumber,
            _bufs: &mut [BlockBuf],
        ) -> Result<()> {
            if self.batch_only {
                Err(self.error())
            } else {
                Err(std::io::Error::other("use scalar fallback").into())
            }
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
    struct BatchCountingBlockDevice {
        inner: MemBlockDevice,
        batch_reads: AtomicUsize,
        scalar_reads: AtomicUsize,
        fail_batches: bool,
    }

    impl BatchCountingBlockDevice {
        fn new(block_size: u32, block_count: u64) -> Self {
            Self {
                inner: MemBlockDevice::new(block_size, block_count),
                batch_reads: AtomicUsize::new(0),
                scalar_reads: AtomicUsize::new(0),
                fail_batches: false,
            }
        }

        fn with_failing_batches(mut self) -> Self {
            self.fail_batches = true;
            self
        }

        fn write(&self, block: BlockNumber, data: Vec<u8>) {
            self.inner.write(block, data);
        }

        fn batch_read_count(&self) -> usize {
            self.batch_reads.load(Ordering::Relaxed)
        }

        fn scalar_read_count(&self) -> usize {
            self.scalar_reads.load(Ordering::Relaxed)
        }
    }

    impl BlockDevice for BatchCountingBlockDevice {
        fn read_block(&self, cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
            self.scalar_reads.fetch_add(1, Ordering::Relaxed);
            self.inner.read_block(cx, block)
        }

        fn supports_contiguous_reads(&self) -> bool {
            true
        }

        fn read_contiguous_blocks(
            &self,
            cx: &Cx,
            start: BlockNumber,
            bufs: &mut [BlockBuf],
        ) -> Result<()> {
            self.batch_reads.fetch_add(1, Ordering::Relaxed);
            if self.fail_batches {
                return Err(FfsError::Io(std::io::Error::other(
                    "simulated batch read failure",
                )));
            }
            for (idx, buf) in bufs.iter_mut().enumerate() {
                let delta = u64::try_from(idx)
                    .map_err(|_| FfsError::Format("batch index overflow".into()))?;
                let block = BlockNumber(
                    start
                        .0
                        .checked_add(delta)
                        .ok_or_else(|| FfsError::Format("batch range overflow".into()))?,
                );
                *buf = self.inner.read_block(cx, block)?;
            }
            Ok(())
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

    fn test_cx() -> Cx {
        Cx::for_testing()
    }

    // ── Test validator: CRC32C of block data stored in first 4 bytes ────

    /// A simple validator that checks a CRC32C stored in the first 4 bytes
    /// of each block against the computed CRC of the remaining bytes.
    struct Crc32cBlockValidator;

    impl BlockValidator for Crc32cBlockValidator {
        fn validate(&self, _block: BlockNumber, data: &BlockBuf) -> BlockVerdict {
            let slice = data.as_slice();
            if slice.len() < 4 {
                return BlockVerdict::Skip;
            }
            let stored = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
            let computed = crc32c::crc32c(&slice[4..]);
            if stored == computed {
                BlockVerdict::Clean
            } else {
                BlockVerdict::Corrupt(vec![(
                    CorruptionKind::ChecksumMismatch,
                    Severity::Error,
                    format!("CRC32C expected {stored:#010x}, got {computed:#010x}"),
                )])
            }
        }
    }

    /// Create a block with CRC32C in first 4 bytes, payload in remainder.
    fn make_checksummed_block(block_size: u32, payload_byte: u8) -> Vec<u8> {
        let bs = block_size as usize;
        let mut block = vec![0_u8; bs];
        // Fill payload area (bytes 4..)
        for b in &mut block[4..] {
            *b = payload_byte;
        }
        // Compute and store CRC32C of payload
        let crc = crc32c::crc32c(&block[4..]);
        block[..4].copy_from_slice(&crc.to_le_bytes());
        block
    }

    fn make_valid_ext4_superblock_region() -> [u8; EXT4_SUPERBLOCK_SIZE] {
        let mut sb = [0_u8; EXT4_SUPERBLOCK_SIZE];
        sb[0x38..0x3A].copy_from_slice(&ffs_types::EXT4_SUPER_MAGIC.to_le_bytes()); // magic
        sb[0x18..0x1C].copy_from_slice(&2_u32.to_le_bytes()); // 4KiB blocks
        sb[0x1C..0x20].copy_from_slice(&2_u32.to_le_bytes()); // 4KiB clusters
        sb[0x00..0x04].copy_from_slice(&8192_u32.to_le_bytes()); // inodes_count
        sb[0x04..0x08].copy_from_slice(&32768_u32.to_le_bytes()); // blocks_count_lo
        sb[0x14..0x18].copy_from_slice(&0_u32.to_le_bytes()); // first_data_block
        sb[0x20..0x24].copy_from_slice(&32768_u32.to_le_bytes()); // blocks_per_group
        sb[0x24..0x28].copy_from_slice(&32768_u32.to_le_bytes()); // clusters_per_group
        sb[0x28..0x2C].copy_from_slice(&8192_u32.to_le_bytes()); // inodes_per_group
        sb[0x58..0x5A].copy_from_slice(&256_u16.to_le_bytes()); // inode_size
        let incompat =
            (Ext4IncompatFeatures::FILETYPE.0 | Ext4IncompatFeatures::EXTENTS.0).to_le_bytes();
        sb[0x60..0x64].copy_from_slice(&incompat);
        sb[0x64..0x68].copy_from_slice(&Ext4RoCompatFeatures::METADATA_CSUM.0.to_le_bytes());
        sb[0x175] = 1; // checksum_type=crc32c

        let checksum = ffs_ondisk::ext4_chksum(!0_u32, &sb[..EXT4_SB_CHECKSUM_OFFSET]);
        sb[EXT4_SB_CHECKSUM_OFFSET..EXT4_SB_CHECKSUM_OFFSET + 4]
            .copy_from_slice(&checksum.to_le_bytes());
        sb
    }

    /// Filesystem size of the 8-block × 16 KiB devices these tests build. Too
    /// small to span any superblock mirror, so only the primary is a target.
    const TEST_FS_BYTES: u64 = 8 * 16384;

    fn make_valid_btrfs_superblock_region() -> Vec<u8> {
        make_valid_btrfs_superblock_region_at(BTRFS_SUPER_INFO_OFFSET as u64)
    }

    /// A valid superblock copy that lives at `bytenr` (each btrfs superblock copy
    /// records its own physical byte offset).
    fn make_valid_btrfs_superblock_region_at(bytenr: u64) -> Vec<u8> {
        let mut sb = vec![0_u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x30..0x38].copy_from_slice(&bytenr.to_le_bytes());
        sb[0x40..0x48].copy_from_slice(&ffs_types::BTRFS_MAGIC.to_le_bytes());
        sb[0x48..0x50].copy_from_slice(&1_u64.to_le_bytes()); // generation
        sb[0x50..0x58].copy_from_slice(&4096_u64.to_le_bytes()); // root
        sb[0x58..0x60].copy_from_slice(&8192_u64.to_le_bytes()); // chunk_root
        sb[0x70..0x78].copy_from_slice(&1_000_000_u64.to_le_bytes()); // total_bytes
        sb[0x78..0x80].copy_from_slice(&123_456_u64.to_le_bytes()); // bytes_used
        sb[0x80..0x88].copy_from_slice(&6_u64.to_le_bytes()); // root_dir_objectid
        sb[0x88..0x90].copy_from_slice(&1_u64.to_le_bytes()); // num_devices
        sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes()); // sectorsize
        sb[0x94..0x98].copy_from_slice(&16384_u32.to_le_bytes()); // nodesize
        sb[0x9C..0xA0].copy_from_slice(&4096_u32.to_le_bytes()); // stripesize
        sb[0xC4..0xC6].copy_from_slice(&0_u16.to_le_bytes()); // csum_type=CRC32C
        let csum = crc32c::crc32c(&sb[0x20..BTRFS_SUPER_INFO_SIZE]);
        sb[0..4].copy_from_slice(&csum.to_le_bytes());
        sb
    }

    fn make_valid_btrfs_tree_block(block_size: usize, fsid: [u8; 16], bytenr: u64) -> Vec<u8> {
        let mut block = vec![0_u8; block_size];
        block[0x20..0x30].copy_from_slice(&fsid); // fsid
        block[0x30..0x38].copy_from_slice(&bytenr.to_le_bytes()); // bytenr
        block[0x50..0x58].copy_from_slice(&1_u64.to_le_bytes()); // generation
        block[0x58..0x60].copy_from_slice(&5_u64.to_le_bytes()); // owner (tree id)
        block[0x60..0x64].copy_from_slice(&0_u32.to_le_bytes()); // nritems
        block[0x64] = 0; // leaf level

        let csum = crc32c::crc32c(&block[0x20..]);
        block[0..4].copy_from_slice(&csum.to_le_bytes());
        block
    }

    // ── Tests ───────────────────────────────────────────────────────────

    #[test]
    fn clean_device_produces_clean_report() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(4096, 16);
        // Write valid checksummed blocks
        for i in 0..16 {
            dev.write(BlockNumber(i), make_checksummed_block(4096, 0xAA));
        }

        let report = Scrubber::new(&dev, &Crc32cBlockValidator)
            .scrub_all(&cx)
            .expect("scrub should succeed");

        assert!(report.is_clean());
        assert_eq!(report.blocks_scanned, 16);
        assert_eq!(report.blocks_corrupt, 0);
        assert_eq!(report.blocks_io_error, 0);
    }

    #[test]
    fn bit_flip_detected_deterministically() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(4096, 16);
        // Write valid checksummed blocks
        for i in 0..16 {
            dev.write(BlockNumber(i), make_checksummed_block(4096, 0xBB));
        }
        // Inject bit flip in block 7 (flip a bit in the payload area)
        let mut corrupted = make_checksummed_block(4096, 0xBB);
        corrupted[100] ^= 0x01; // flip one bit
        dev.write(BlockNumber(7), corrupted);

        let report = Scrubber::new(&dev, &Crc32cBlockValidator)
            .scrub_all(&cx)
            .expect("scrub should succeed");

        assert!(!report.is_clean());
        assert_eq!(report.blocks_scanned, 16);
        assert_eq!(report.blocks_corrupt, 1);
        assert_eq!(report.findings.len(), 1);

        let finding = &report.findings[0];
        assert_eq!(finding.block, BlockNumber(7));
        assert_eq!(finding.kind, CorruptionKind::ChecksumMismatch);
        assert_eq!(finding.severity, Severity::Error);
        assert!(finding.detail.contains("CRC32C"));

        // Run again — deterministic
        let report2 = Scrubber::new(&dev, &Crc32cBlockValidator)
            .scrub_all(&cx)
            .expect("second scrub should succeed");
        assert_eq!(report2.findings.len(), 1);
        assert_eq!(report2.findings[0].block, BlockNumber(7));
    }

    #[test]
    fn multiple_corrupt_blocks() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(4096, 32);
        for i in 0..32 {
            dev.write(BlockNumber(i), make_checksummed_block(4096, 0xCC));
        }
        // Corrupt blocks 3, 15, 31
        for &b in &[3, 15, 31] {
            let mut data = make_checksummed_block(4096, 0xCC);
            data[200] ^= 0xFF;
            dev.write(BlockNumber(b), data);
        }

        let report = Scrubber::new(&dev, &Crc32cBlockValidator)
            .scrub_all(&cx)
            .expect("scrub should succeed");

        assert_eq!(report.blocks_corrupt, 3);
        assert_eq!(report.findings.len(), 3);
        let corrupt_blocks: Vec<u64> = report.findings.iter().map(|f| f.block.0).collect();
        assert_eq!(corrupt_blocks, vec![3, 15, 31]);
    }

    #[test]
    fn io_error_recorded_as_finding() {
        let cx = test_cx();
        let inner = MemBlockDevice::new(4096, 16);
        for i in 0..16 {
            inner.write(BlockNumber(i), make_checksummed_block(4096, 0xDD));
        }
        let dev = FaultyBlockDevice::new(inner, vec![BlockNumber(5), BlockNumber(10)]);

        let report = Scrubber::new(&dev, &Crc32cBlockValidator)
            .scrub_all(&cx)
            .expect("scrub should succeed");

        assert_eq!(report.blocks_scanned, 16);
        assert_eq!(report.blocks_corrupt, 2);
        assert_eq!(report.blocks_io_error, 2);
        let io_findings: Vec<&ScrubFinding> = report
            .findings
            .iter()
            .filter(|f| f.kind == CorruptionKind::IoError)
            .collect();
        assert_eq!(io_findings.len(), 2);
        assert_eq!(io_findings[0].block, BlockNumber(5));
        assert_eq!(io_findings[1].block, BlockNumber(10));
    }

    #[test]
    fn scrub_interruption_discards_partial_findings_in_all_read_paths() {
        let cx = test_cx();
        let inner = MemBlockDevice::new(4096, 8);
        // Leave zeroed blocks that this validator regards as corrupt: even
        // findings preceding the interruption must never authorize recovery.
        for cancelled in [false, true] {
            for (batch, batch_only) in [(false, false), (true, true), (true, false)] {
                let device = InterruptedScrubDevice {
                    inner: &inner,
                    block: BlockNumber(3),
                    cancelled,
                    batch,
                    batch_only,
                    scalar_reads: AtomicUsize::new(0),
                };
                let error = Scrubber::new(&device, &Crc32cBlockValidator)
                    .scrub_all(&cx)
                    .expect_err("interruption is not block-corruption evidence");
                if cancelled {
                    assert!(matches!(error, FfsError::Cancelled));
                } else {
                    assert!(matches!(error, FfsError::MvccConflict { tx: 73, block: 3 }));
                }
                assert_eq!(
                    device.scalar_reads.load(Ordering::Relaxed),
                    if batch_only { 0 } else { 4 },
                    "interrupted batches cannot fall through to a different scalar view"
                );
            }
        }
    }

    #[test]
    fn scrub_range_respects_bounds() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(4096, 100);
        // Write valid blocks
        for i in 0..100 {
            dev.write(BlockNumber(i), make_checksummed_block(4096, 0xEE));
        }
        // Corrupt block 50
        let mut bad = make_checksummed_block(4096, 0xEE);
        bad[500] ^= 0x80;
        dev.write(BlockNumber(50), bad);

        // Scrub only blocks 0..10 — should be clean
        let report = Scrubber::new(&dev, &Crc32cBlockValidator)
            .scrub_range(&cx, BlockNumber(0), 10)
            .expect("scrub should succeed");
        assert!(report.is_clean());
        assert_eq!(report.blocks_scanned, 10);

        // Scrub blocks 45..55 — should find block 50
        let report = Scrubber::new(&dev, &Crc32cBlockValidator)
            .scrub_range(&cx, BlockNumber(45), 10)
            .expect("scrub should succeed");
        assert_eq!(report.blocks_corrupt, 1);
        assert_eq!(report.findings[0].block, BlockNumber(50));
    }

    #[test]
    fn scrub_range_clamps_to_device_size() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(4096, 8);
        for i in 0..8 {
            dev.write(BlockNumber(i), make_checksummed_block(4096, 0xFF));
        }

        // Request more blocks than exist
        let report = Scrubber::new(&dev, &Crc32cBlockValidator)
            .scrub_range(&cx, BlockNumber(0), 1000)
            .expect("scrub should succeed");
        assert_eq!(report.blocks_scanned, 8);
        assert!(report.is_clean());
    }

    #[test]
    fn scrub_range_uses_contiguous_read_batches() {
        let cx = test_cx();
        let dev = BatchCountingBlockDevice::new(4096, 130);
        for i in 0..130 {
            dev.write(BlockNumber(i), make_checksummed_block(4096, 0x42));
        }

        let report = Scrubber::new(&dev, &Crc32cBlockValidator)
            .scrub_all(&cx)
            .expect("scrub should succeed");

        assert!(report.is_clean());
        assert_eq!(report.blocks_scanned, 130);
        assert_eq!(dev.batch_read_count(), 3);
        assert_eq!(dev.scalar_read_count(), 0);
    }

    #[test]
    fn scrub_range_falls_back_to_scalar_reads_after_batch_error() {
        let cx = test_cx();
        let dev = BatchCountingBlockDevice::new(4096, 4).with_failing_batches();
        for i in 0..4 {
            dev.write(BlockNumber(i), make_checksummed_block(4096, 0x24));
        }

        let report = Scrubber::new(&dev, &Crc32cBlockValidator)
            .scrub_all(&cx)
            .expect("scrub should succeed");

        assert!(report.is_clean());
        assert_eq!(report.blocks_scanned, 4);
        assert_eq!(dev.batch_read_count(), 1);
        assert_eq!(dev.scalar_read_count(), 4);
    }

    #[test]
    fn ext4_superblock_validator_accepts_valid_primary_superblock() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(4096, 8);
        let mut block0 = vec![0_u8; 4096];
        let sb = make_valid_ext4_superblock_region();
        block0[1024..2048].copy_from_slice(&sb);
        dev.write(BlockNumber(0), block0);

        let report = Scrubber::new(&dev, &Ext4SuperblockValidator::new(4096))
            .scrub_all(&cx)
            .expect("scrub should succeed");
        assert!(report.is_clean());
    }

    #[test]
    fn ext4_superblock_validator_detects_checksum_corruption() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(4096, 8);
        let mut block0 = vec![0_u8; 4096];
        let mut sb = make_valid_ext4_superblock_region();
        sb[0x50] ^= 0x01; // invalidate checksum without touching checksum field
        block0[1024..2048].copy_from_slice(&sb);
        dev.write(BlockNumber(0), block0);

        let report = Scrubber::new(&dev, &Ext4SuperblockValidator::new(4096))
            .scrub_all(&cx)
            .expect("scrub should succeed");

        assert_eq!(report.blocks_corrupt, 1);
        assert_eq!(report.findings.len(), 1);
        let finding = &report.findings[0];
        assert_eq!(finding.block, BlockNumber(0));
        assert_eq!(finding.kind, CorruptionKind::ChecksumMismatch);
    }

    #[test]
    fn ext4_superblock_validator_handles_1k_block_layout() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(1024, 4);
        let mut sb = make_valid_ext4_superblock_region();
        sb[0x18..0x1C].copy_from_slice(&0_u32.to_le_bytes()); // log_block_size=0 -> 1KiB
        sb[0x1C..0x20].copy_from_slice(&0_u32.to_le_bytes()); // log_cluster_size=0 -> 1KiB
        sb[0x14..0x18].copy_from_slice(&1_u32.to_le_bytes()); // first_data_block=1 for 1KiB
        sb[0x20..0x24].copy_from_slice(&8192_u32.to_le_bytes()); // blocks_per_group
        sb[0x24..0x28].copy_from_slice(&8192_u32.to_le_bytes()); // clusters_per_group
        sb[0x04..0x08].copy_from_slice(&8193_u32.to_le_bytes()); // blocks_count_lo
        let checksum = ffs_ondisk::ext4_chksum(!0_u32, &sb[..EXT4_SB_CHECKSUM_OFFSET]);
        sb[EXT4_SB_CHECKSUM_OFFSET..EXT4_SB_CHECKSUM_OFFSET + 4]
            .copy_from_slice(&checksum.to_le_bytes());
        dev.write(BlockNumber(1), sb.to_vec());

        let report = Scrubber::new(&dev, &Ext4SuperblockValidator::new(1024))
            .scrub_all(&cx)
            .expect("scrub should succeed");
        assert!(
            report.is_clean(),
            "unexpected findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn btrfs_superblock_validator_accepts_valid_superblock() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(16384, 8);
        let mut block4 = vec![0_u8; 16384];
        let sb = make_valid_btrfs_superblock_region();
        block4[..BTRFS_SUPER_INFO_SIZE].copy_from_slice(&sb);
        dev.write(BlockNumber(4), block4);

        let report = Scrubber::new(&dev, &BtrfsSuperblockValidator::new(16384, TEST_FS_BYTES))
            .scrub_all(&cx)
            .expect("scrub should succeed");
        assert!(report.is_clean());
    }

    #[test]
    fn btrfs_superblock_validator_detects_checksum_corruption() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(16384, 8);
        let mut block4 = vec![0_u8; 16384];
        let mut sb = make_valid_btrfs_superblock_region();
        sb[0x50] ^= 0x01;
        block4[..BTRFS_SUPER_INFO_SIZE].copy_from_slice(&sb);
        dev.write(BlockNumber(4), block4);

        let report = Scrubber::new(&dev, &BtrfsSuperblockValidator::new(16384, TEST_FS_BYTES))
            .scrub_all(&cx)
            .expect("scrub should succeed");

        assert_eq!(report.blocks_corrupt, 1);
        assert_eq!(report.findings.len(), 1);
        let finding = &report.findings[0];
        assert_eq!(finding.block, BlockNumber(4));
        assert_eq!(finding.kind, CorruptionKind::ChecksumMismatch);
    }

    #[test]
    fn btrfs_tree_block_validator_accepts_valid_tree_block() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(16384, 8);

        let fsid = [0x11_u8; 16];
        let mut sb = make_valid_btrfs_superblock_region();
        sb[0x20..0x30].copy_from_slice(&fsid);
        let sb_csum = crc32c::crc32c(&sb[0x20..BTRFS_SUPER_INFO_SIZE]);
        sb[0..4].copy_from_slice(&sb_csum.to_le_bytes());

        let mut block4 = vec![0_u8; 16384];
        block4[..BTRFS_SUPER_INFO_SIZE].copy_from_slice(&sb);
        dev.write(BlockNumber(4), block4);

        let block5_bytenr = 5_u64 * 16384_u64;
        let tree_block = make_valid_btrfs_tree_block(16384, fsid, block5_bytenr);
        dev.write(BlockNumber(5), tree_block);

        let report = Scrubber::new(
            &dev,
            &CompositeValidator::new(vec![
                Box::new(BtrfsSuperblockValidator::new(16384, TEST_FS_BYTES)),
                Box::new(BtrfsTreeBlockValidator::new(16384, fsid, 0)),
            ]),
        )
        .scrub_all(&cx)
        .expect("scrub should succeed");
        assert!(
            report.is_clean(),
            "unexpected findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn btrfs_scrub_validator_matches_composite_on_fast_and_metadata_paths() {
        let fsid = [0x11_u8; 16];
        let dev = MemBlockDevice::new(16384, 8);

        let mut foreign_data = vec![0x55_u8; 16384];
        foreign_data[0x20..0x30].copy_from_slice(&[0x22_u8; 16]);
        dev.write(BlockNumber(0), foreign_data);

        // Block 1 stays all zeroes: unallocated space, must produce no finding.
        // Block 4 stays all zeroes too, but is the btrfs superblock block;
        // the optimized validator must still run metadata validators there.

        let block5_bytenr = 5_u64 * 16384_u64;
        dev.write(
            BlockNumber(5),
            make_valid_btrfs_tree_block(16384, fsid, block5_bytenr),
        );

        let block6_bytenr = 6_u64 * 16384_u64;
        let mut corrupt_tree = make_valid_btrfs_tree_block(16384, fsid, block6_bytenr);
        corrupt_tree[0x80] ^= 0x01;
        dev.write(BlockNumber(6), corrupt_tree);

        let composite = CompositeValidator::new(vec![
            Box::new(BtrfsSuperblockValidator::new(16384, TEST_FS_BYTES)),
            Box::new(BtrfsTreeBlockValidator::new(16384, fsid, 0)),
        ]);
        let optimized = BtrfsScrubValidator::new(16384, fsid, 0, TEST_FS_BYTES);

        let composite_report = Scrubber::new(&dev, &composite)
            .scrub_all(&test_cx())
            .expect("composite scrub should succeed");
        let optimized_report = Scrubber::new(&dev, &optimized)
            .scrub_all(&test_cx())
            .expect("optimized scrub should succeed");

        let signature = |report: &ScrubReport| {
            report
                .findings
                .iter()
                .map(|finding| (finding.block, finding.kind, finding.severity))
                .collect::<Vec<_>>()
        };

        assert_eq!(
            optimized_report.blocks_scanned,
            composite_report.blocks_scanned
        );
        assert_eq!(
            optimized_report.blocks_corrupt,
            composite_report.blocks_corrupt
        );
        assert_eq!(signature(&optimized_report), signature(&composite_report));
        assert!(
            optimized_report
                .findings
                .iter()
                .any(|finding| finding.block == BlockNumber(4)
                    && finding.kind != CorruptionKind::UnexpectedZeroes),
            "zeroed superblock candidate must retain metadata-validator findings"
        );
    }

    #[test]
    fn btrfs_tree_block_validator_detects_checksum_corruption() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(16384, 8);
        let fsid = [0x22_u8; 16];

        let block5_bytenr = 5_u64 * 16384_u64;
        let mut tree_block = make_valid_btrfs_tree_block(16384, fsid, block5_bytenr);
        tree_block[0x80] ^= 0x01;
        dev.write(BlockNumber(5), tree_block);

        let report = Scrubber::new(&dev, &BtrfsTreeBlockValidator::new(16384, fsid, 0))
            .scrub_all(&cx)
            .expect("scrub should succeed");

        assert_eq!(report.blocks_corrupt, 1);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].block, BlockNumber(5));
        assert_eq!(report.findings[0].kind, CorruptionKind::ChecksumMismatch);
    }

    #[test]
    fn btrfs_tree_block_validator_skips_foreign_fsid_blocks() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(16384, 8);

        let block5_bytenr = 5_u64 * 16384_u64;
        let mut tree_block = make_valid_btrfs_tree_block(16384, [0x33_u8; 16], block5_bytenr);
        tree_block[0x80] ^= 0x01; // invalidate checksum, but fsid won't match validator
        dev.write(BlockNumber(5), tree_block);

        let report = Scrubber::new(&dev, &BtrfsTreeBlockValidator::new(16384, [0x44_u8; 16], 0))
            .scrub_all(&cx)
            .expect("scrub should succeed");

        assert!(report.is_clean());
    }

    #[test]
    fn btrfs_scrub_validator_matches_composite_on_representative_blocks() {
        let fsid = [0x55_u8; 16];
        let block_size = 16384_u32;
        let block_size_usize = block_size as usize;
        let superblock = BlockNumber(4);
        let tree = BlockNumber(5);
        let foreign = BlockNumber(6);
        let zero = BlockNumber(7);

        let mut sb = make_valid_btrfs_superblock_region();
        sb[0x20..0x30].copy_from_slice(&fsid);
        let sb_csum = crc32c::crc32c(&sb[0x20..BTRFS_SUPER_INFO_SIZE]);
        sb[0..4].copy_from_slice(&sb_csum.to_le_bytes());
        let mut sb_block = vec![0_u8; block_size_usize];
        sb_block[..BTRFS_SUPER_INFO_SIZE].copy_from_slice(&sb);

        let tree_bytenr = tree.0 * u64::from(block_size);
        let tree_block = make_valid_btrfs_tree_block(block_size_usize, fsid, tree_bytenr);

        let mut foreign_block = make_valid_btrfs_tree_block(
            block_size_usize,
            [0x66_u8; 16],
            foreign.0 * u64::from(block_size),
        );
        foreign_block[0x80] ^= 0x01;

        let zero_block = vec![0_u8; block_size_usize];

        let composite = CompositeValidator::new(vec![
            Box::new(BtrfsSuperblockValidator::new(block_size, TEST_FS_BYTES)),
            Box::new(BtrfsTreeBlockValidator::new(block_size, fsid, 0)),
        ]);
        let mono = BtrfsScrubValidator::new(block_size, fsid, 0, TEST_FS_BYTES);

        for (block, data) in [
            (superblock, sb_block),
            (tree, tree_block),
            (foreign, foreign_block),
            (zero, zero_block),
        ] {
            let buf = BlockBuf::new(data);
            let composite_verdict = composite.validate(block, &buf);
            let mono_verdict = mono.validate(block, &buf);
            assert_eq!(
                verdict_signature(&composite_verdict),
                verdict_signature(&mono_verdict),
                "concrete btrfs scrub validator must match composite at block {block}",
            );
        }
    }

    /// Build an 8-block btrfs device: a valid superblock at block 4 (the
    /// `BTRFS_SUPER_INFO_OFFSET / 16384` block) and a valid tree block at 5.
    /// Blocks 0-3, 6, 7 stay all-zero — i.e. unallocated free space.
    fn sparse_valid_btrfs_device(block_size: u32, fsid: [u8; 16]) -> MemBlockDevice {
        let block_size_usize = block_size as usize;
        let dev = MemBlockDevice::new(block_size, 8);

        let mut sb = make_valid_btrfs_superblock_region();
        sb[0x20..0x30].copy_from_slice(&fsid);
        let sb_csum = crc32c::crc32c(&sb[0x20..BTRFS_SUPER_INFO_SIZE]);
        sb[0..4].copy_from_slice(&sb_csum.to_le_bytes());
        let mut sb_block = vec![0_u8; block_size_usize];
        sb_block[..BTRFS_SUPER_INFO_SIZE].copy_from_slice(&sb);
        dev.write(BlockNumber(4), sb_block);

        dev.write(
            BlockNumber(5),
            make_valid_btrfs_tree_block(block_size_usize, fsid, 5 * u64::from(block_size)),
        );
        dev
    }

    /// Regression (bd-scrub-btrfs-false-corrupt): a btrfs backup superblock must
    /// not be validated as a tree block. It carries its `fsid` at `0x20..0x30`,
    /// exactly where a tree block does, so the cheap `fsid` pre-check used to
    /// misclassify it and checksum the whole 16 KiB block instead of the
    /// 4096-byte superblock region — a spurious `ChecksumMismatch` on block 4096
    /// (the 64 MiB mirror) of every real btrfs image.
    #[test]
    fn btrfs_tree_block_validator_skips_superblock_mirrors() {
        let fsid = [0x55_u8; 16];
        let validator = BtrfsTreeBlockValidator::new(16384, fsid, 0);

        // Shaped like a real backup superblock: fsid at 0x20, btrfs magic at 0x40.
        let mut block = vec![0_u8; 16384];
        block[0x20..0x30].copy_from_slice(&fsid);
        block[0x40..0x48].copy_from_slice(b"_BHRfS_M");
        let buf = BlockBuf::new(block);

        // 64 KiB / 64 MiB / 256 GiB mirrors at a 16 KiB block size.
        for mirror_block in [4_u64, 4096, 16_777_216] {
            assert!(
                matches!(
                    validator.validate(BlockNumber(mirror_block), &buf),
                    BlockVerdict::Skip
                ),
                "superblock mirror at block {mirror_block} must be skipped by the tree-block validator",
            );
        }
    }

    /// A 16 KiB block holding a superblock copy for `bytenr` at its start.
    fn mirror_block_at(bytenr: u64) -> Vec<u8> {
        let mut block = vec![0_u8; 16384];
        block[..BTRFS_SUPER_INFO_SIZE]
            .copy_from_slice(&make_valid_btrfs_superblock_region_at(bytenr));
        block
    }

    /// Issues carried by a `Corrupt` verdict; empty for `Clean`/`Skip`, so callers
    /// assert non-emptiness with a message instead of panicking.
    fn corrupt_issues(verdict: BlockVerdict) -> Vec<(CorruptionKind, Severity, String)> {
        match verdict {
            BlockVerdict::Corrupt(issues) => issues,
            BlockVerdict::Clean | BlockVerdict::Skip => Vec::new(),
        }
    }

    /// A filesystem large enough to span the 64 MiB mirror but not the 256 GiB one.
    const ONE_GIB: u64 = 1 << 30;
    /// Block number of the 64 MiB mirror at a 16 KiB block size.
    const MIRROR_64MIB_BLOCK: u64 = 0x0400_0000 / 16384;

    /// bd-xqzgy: a valid backup superblock is now VALIDATED as a superblock
    /// (previously it was skipped outright, so a corrupt one went unreported).
    #[test]
    fn btrfs_superblock_validator_accepts_valid_backup_mirror() {
        let validator = BtrfsSuperblockValidator::new(16384, ONE_GIB);
        let buf = BlockBuf::new(mirror_block_at(0x0400_0000));

        assert!(matches!(
            validator.validate(BlockNumber(MIRROR_64MIB_BLOCK), &buf),
            BlockVerdict::Clean
        ));
    }

    /// bd-xqzgy: the detection the skip was costing us — a corrupt backup
    /// superblock is now reported instead of silently ignored.
    #[test]
    fn btrfs_superblock_validator_detects_corrupt_backup_mirror() {
        let validator = BtrfsSuperblockValidator::new(16384, ONE_GIB);

        let mut block = mirror_block_at(0x0400_0000);
        block[0x100] ^= 0x01; // inside the checksummed region
        let buf = BlockBuf::new(block);

        let issues = corrupt_issues(validator.validate(BlockNumber(MIRROR_64MIB_BLOCK), &buf));
        assert!(
            !issues.is_empty(),
            "a corrupt backup superblock must be reported"
        );
        assert!(
            issues
                .iter()
                .any(|(kind, _, _)| *kind == CorruptionKind::ChecksumMismatch)
        );
    }

    /// bd-xqzgy: a superblock copy records its OWN physical offset in `bytenr`
    /// (unlike a tree block's chunk-mapped logical bytenr, see bd-5vb36), so a
    /// mirror carrying the primary's bytenr is structurally wrong. Checksum is
    /// recomputed, so only the bytenr check can catch this.
    #[test]
    fn btrfs_superblock_validator_detects_mirror_with_wrong_bytenr() {
        let validator = BtrfsSuperblockValidator::new(16384, ONE_GIB);
        // A well-formed, correctly-checksummed superblock — but it claims to live
        // at the primary offset while sitting at the 64 MiB mirror.
        let buf = BlockBuf::new(mirror_block_at(BTRFS_SUPER_INFO_OFFSET as u64));

        let issues = corrupt_issues(validator.validate(BlockNumber(MIRROR_64MIB_BLOCK), &buf));
        assert!(
            !issues.is_empty(),
            "a mirror whose bytenr is not its own offset must be reported"
        );
        assert!(
            issues
                .iter()
                .any(|(kind, _, _)| *kind == CorruptionKind::StructuralInvariant)
        );
    }

    /// bd-xqzgy: btrfs writes a mirror only where the filesystem spans it, so a
    /// mirror offset beyond `total_bytes` is legitimately absent and must be
    /// skipped — not reported. (Measured: `btr2_572550.img` is a 2 GiB file whose
    /// 64 MiB region is all-zero because it holds no filesystem at all.)
    #[test]
    fn btrfs_superblock_validator_skips_mirror_outside_filesystem() {
        // 32 MiB filesystem: the 64 MiB mirror was never written.
        let validator = BtrfsSuperblockValidator::new(16384, 32 * 1024 * 1024);
        let buf = BlockBuf::new(vec![0_u8; 16384]);

        assert!(matches!(
            validator.validate(BlockNumber(MIRROR_64MIB_BLOCK), &buf),
            BlockVerdict::Skip
        ));
    }

    /// The fused validator must reach a wrongly-ZEROED mirror. Its `fsid` is
    /// zeroes, so an fsid-only fast-path gate would short-circuit it to `Clean`
    /// and never validate it; the gate keys on the block number instead.
    #[test]
    fn btrfs_scrub_validator_reports_zeroed_backup_mirror() {
        let fsid = [0x55_u8; 16];
        let validator = BtrfsScrubValidator::new(16384, fsid, 0, ONE_GIB);
        let buf = BlockBuf::new(vec![0_u8; 16384]); // mirror expected, but zeroed

        let issues = corrupt_issues(validator.validate(BlockNumber(MIRROR_64MIB_BLOCK), &buf));
        assert!(
            !issues.is_empty(),
            "an expected-but-zeroed backup superblock must be reported"
        );
        assert!(
            issues
                .iter()
                .all(|(_, severity, _)| *severity >= Severity::Error)
        );
    }

    /// Regression (bd-5vb36): a valid tree block whose logical `bytenr` differs
    /// from its physical offset must scrub Clean. That is the *normal* case — the
    /// chunk tree maps logical→physical — yet the validator used to compare
    /// `header.bytenr` against `block * block_size` and flag every such block
    /// `StructuralInvariant`/Critical.
    #[test]
    fn btrfs_tree_block_valid_under_non_identity_chunk_map() {
        let fsid = [0x55_u8; 16];
        let dev = MemBlockDevice::new(16384, 8);

        // Physical block 5, but the chunk map places it 8 MiB up in logical space
        // (the exact shape measured on btr_571421.img).
        let logical = 5 * 16384_u64 + 8 * 1024 * 1024;
        dev.write(
            BlockNumber(5),
            make_valid_btrfs_tree_block(16384, fsid, logical),
        );

        let report = Scrubber::new(&dev, &BtrfsTreeBlockValidator::new(16384, fsid, 0))
            .scrub_all(&test_cx())
            .expect("scrub should succeed");

        assert_eq!(
            report.blocks_corrupt, 0,
            "a chunk-mapped tree block is not corruption: {:?}",
            report.findings
        );
    }

    /// The counterpart guarantee for bd-5vb36: dropping the `bytenr` equality
    /// check loses no detection, because the metadata checksum covers bytes
    /// `0x20..` — which includes `bytenr` at `0x30..0x38`. A tampered `bytenr`
    /// therefore still fails the checksum.
    #[test]
    fn btrfs_tree_block_corrupted_bytenr_is_caught_by_checksum() {
        let fsid = [0x55_u8; 16];
        let dev = MemBlockDevice::new(16384, 8);

        let mut block = make_valid_btrfs_tree_block(16384, fsid, 5 * 16384);
        block[0x30] ^= 0x01; // flip a bytenr byte AFTER the checksum was computed
        dev.write(BlockNumber(5), block);

        let report = Scrubber::new(&dev, &BtrfsTreeBlockValidator::new(16384, fsid, 0))
            .scrub_all(&test_cx())
            .expect("scrub should succeed");

        assert_eq!(report.blocks_corrupt, 1);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == CorruptionKind::ChecksumMismatch),
            "a tampered bytenr must still be caught by the checksum: {:?}",
            report.findings
        );
    }

    /// Regression (bd-scrub-btrfs-false-corrupt): a valid image whose free space
    /// is all zeroes must scrub clean. Before the fix a blind `ZeroCheck` flagged
    /// every unallocated block, reporting 99.9% of a healthy image as "corrupt"
    /// and poisoning the repair autopilot's posterior (fed `blocks_corrupt`).
    #[test]
    fn btrfs_scrub_does_not_flag_unallocated_zero_blocks() {
        let fsid = [0x55_u8; 16];
        let dev = sparse_valid_btrfs_device(16384, fsid);

        let report = Scrubber::new(
            &dev,
            &BtrfsScrubValidator::new(16384, fsid, 0, TEST_FS_BYTES),
        )
        .scrub_all(&test_cx())
        .expect("scrub should succeed");

        assert_eq!(report.blocks_scanned, 8);
        assert_eq!(
            report.blocks_corrupt, 0,
            "unallocated zero blocks must not be reported as corruption: {:?}",
            report.findings
        );
        assert!(report.is_clean(), "findings: {:?}", report.findings);
    }

    /// The counterpart guarantee: dropping the blind `ZeroCheck` must not lose
    /// the one detection it legitimately provided. A zeroed superblock is still
    /// caught, because `BtrfsSuperblockValidator` rejects the failed magic/parse.
    #[test]
    fn btrfs_scrub_still_detects_zeroed_superblock() {
        let fsid = [0x55_u8; 16];
        // Every block all-zero, including block 4 (the superblock block).
        let dev = MemBlockDevice::new(16384, 8);

        let report = Scrubber::new(
            &dev,
            &BtrfsScrubValidator::new(16384, fsid, 0, TEST_FS_BYTES),
        )
        .scrub_all(&test_cx())
        .expect("scrub should succeed");

        assert_eq!(
            report.blocks_corrupt, 1,
            "exactly the zeroed superblock block is corrupt: {:?}",
            report.findings
        );
        assert!(!report.findings.is_empty());
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.block == BlockNumber(4) && f.severity >= Severity::Error),
            "zeroed superblock must be reported at error+ severity on block 4: {:?}",
            report.findings
        );
    }

    /// Signature at the granularity the scrub report actually observes.
    ///
    /// `Scrubber::record_verdict` treats `Skip` and `Clean` identically (neither
    /// yields a finding nor increments `blocks_corrupt`), so they collapse to the
    /// same signature here. They differ only in whether *any* validator claimed
    /// the block: the fused `BtrfsScrubValidator` answers `Clean` for a block it
    /// short-circuits, while `CompositeValidator` answers `Skip` when every
    /// member skipped. That distinction is invisible to the report.
    fn verdict_signature(verdict: &BlockVerdict) -> (u8, Vec<(CorruptionKind, Severity)>) {
        match verdict {
            BlockVerdict::Skip | BlockVerdict::Clean => (0, Vec::new()),
            BlockVerdict::Corrupt(issues) => (
                1,
                issues
                    .iter()
                    .map(|(kind, severity, _)| (*kind, *severity))
                    .collect(),
            ),
        }
    }

    #[test]
    fn zero_check_validator_detects_zeroed_blocks() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(4096, 4);
        // Block 0 and 2 have data, block 1 and 3 are all-zeroes (default)
        dev.write(BlockNumber(0), vec![1; 4096]);
        dev.write(BlockNumber(2), vec![2; 4096]);

        let report = Scrubber::new(&dev, &ZeroCheckValidator)
            .scrub_all(&cx)
            .expect("scrub should succeed");

        assert_eq!(report.blocks_corrupt, 2);
        let zeroed: Vec<u64> = report.findings.iter().map(|f| f.block.0).collect();
        assert_eq!(zeroed, vec![1, 3]);
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.kind == CorruptionKind::UnexpectedZeroes)
        );
    }

    #[test]
    fn composite_validator_merges_findings() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(4096, 4);
        // Block 0: all zeroes (caught by zero-check) + bad CRC (caught by crc32c check)
        // Block 1: valid checksummed, non-zero (clean for both)
        dev.write(BlockNumber(1), make_checksummed_block(4096, 0x42));

        let composite = CompositeValidator::new(vec![
            Box::new(ZeroCheckValidator),
            Box::new(Crc32cBlockValidator),
        ]);

        let report = Scrubber::new(&dev, &composite)
            .scrub_all(&cx)
            .expect("scrub should succeed");

        // Block 0 should have findings from both validators (zeroed + bad crc)
        let block_0_findings: Vec<&ScrubFinding> = report
            .findings
            .iter()
            .filter(|f| f.block == BlockNumber(0))
            .collect();
        assert!(block_0_findings.len() >= 2);

        let kinds: Vec<CorruptionKind> = block_0_findings.iter().map(|f| f.kind).collect();
        assert!(kinds.contains(&CorruptionKind::UnexpectedZeroes));
        assert!(kinds.contains(&CorruptionKind::ChecksumMismatch));
    }

    #[test]
    fn severity_ordering() {
        assert!(Severity::Info < Severity::Warning);
        assert!(Severity::Warning < Severity::Error);
        assert!(Severity::Error < Severity::Critical);
    }

    #[test]
    fn count_at_severity_filters_correctly() {
        let report = ScrubReport {
            findings: vec![
                ScrubFinding {
                    block: BlockNumber(0),
                    kind: CorruptionKind::UnexpectedZeroes,
                    severity: Severity::Warning,
                    detail: "zeroed".into(),
                },
                ScrubFinding {
                    block: BlockNumber(1),
                    kind: CorruptionKind::ChecksumMismatch,
                    severity: Severity::Error,
                    detail: "bad crc".into(),
                },
                ScrubFinding {
                    block: BlockNumber(2),
                    kind: CorruptionKind::BadMagic,
                    severity: Severity::Critical,
                    detail: "bad magic".into(),
                },
            ],
            blocks_scanned: 10,
            blocks_corrupt: 3,
            blocks_io_error: 0,
        };

        assert_eq!(report.count_at_severity(Severity::Info), 3);
        assert_eq!(report.count_at_severity(Severity::Warning), 3);
        assert_eq!(report.count_at_severity(Severity::Error), 2);
        assert_eq!(report.count_at_severity(Severity::Critical), 1);
    }

    #[test]
    fn display_formatting() {
        let finding = ScrubFinding {
            block: BlockNumber(42),
            kind: CorruptionKind::ChecksumMismatch,
            severity: Severity::Error,
            detail: "CRC32C expected 0xDEAD, got 0xBEEF".into(),
        };
        assert_eq!(
            finding.to_string(),
            "block 42 [error] checksum_mismatch: CRC32C expected 0xDEAD, got 0xBEEF"
        );

        let report = ScrubReport {
            findings: vec![finding],
            blocks_scanned: 100,
            blocks_corrupt: 1,
            blocks_io_error: 0,
        };
        assert_eq!(
            report.to_string(),
            "scanned 100 blocks: 1 corrupt, 0 io_errors, 1 findings"
        );
    }

    #[test]
    fn scrub_report_human_output_snapshot() {
        use std::fmt::Write as _;

        let report = ScrubReport {
            findings: vec![
                ScrubFinding {
                    block: BlockNumber(7),
                    kind: CorruptionKind::ChecksumMismatch,
                    severity: Severity::Error,
                    detail: "CRC32C expected 0x5a17beef, got 0x1cedcafe".into(),
                },
                ScrubFinding {
                    block: BlockNumber(9),
                    kind: CorruptionKind::UnexpectedZeroes,
                    severity: Severity::Warning,
                    detail: "block payload is entirely zeroed".into(),
                },
                ScrubFinding {
                    block: BlockNumber(12),
                    kind: CorruptionKind::BadMagic,
                    severity: Severity::Critical,
                    detail: "expected ext4 magic 0xef53".into(),
                },
            ],
            blocks_scanned: 64,
            blocks_corrupt: 3,
            blocks_io_error: 1,
        };

        let mut rendered = report.to_string();
        for finding in &report.findings {
            writeln!(&mut rendered).expect("write to String cannot fail");
            write!(&mut rendered, "{finding}").expect("write to String cannot fail");
        }

        insta::assert_snapshot!("scrub_report_human_output", rendered);
    }

    // ── Edge-case hardening tests ──────────────────────────────────────

    #[test]
    fn corruption_kind_display_all_variants() {
        assert_eq!(
            CorruptionKind::ChecksumMismatch.to_string(),
            "checksum_mismatch"
        );
        assert_eq!(
            CorruptionKind::StructuralInvariant.to_string(),
            "structural_invariant"
        );
        assert_eq!(CorruptionKind::BadMagic.to_string(), "bad_magic");
        assert_eq!(
            CorruptionKind::UnexpectedZeroes.to_string(),
            "unexpected_zeroes"
        );
        assert_eq!(CorruptionKind::IoError.to_string(), "io_error");
    }

    #[test]
    fn severity_display_all_variants() {
        assert_eq!(Severity::Info.to_string(), "info");
        assert_eq!(Severity::Warning.to_string(), "warning");
        assert_eq!(Severity::Error.to_string(), "error");
        assert_eq!(Severity::Critical.to_string(), "critical");
    }

    #[test]
    fn scrub_report_empty_is_clean() {
        let report = ScrubReport {
            findings: vec![],
            blocks_scanned: 0,
            blocks_corrupt: 0,
            blocks_io_error: 0,
        };
        assert!(report.is_clean());
        assert_eq!(report.count_at_severity(Severity::Info), 0);
    }

    #[test]
    fn corruption_kind_hash_consistent() {
        use std::collections::HashSet;
        let set: HashSet<CorruptionKind> = [
            CorruptionKind::ChecksumMismatch,
            CorruptionKind::ChecksumMismatch,
            CorruptionKind::BadMagic,
        ]
        .into_iter()
        .collect();
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn severity_hash_consistent() {
        use std::collections::HashSet;
        let set: HashSet<Severity> = [Severity::Info, Severity::Info, Severity::Critical]
            .into_iter()
            .collect();
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn scrub_finding_display_includes_all_parts() {
        let finding = ScrubFinding {
            block: BlockNumber(999),
            kind: CorruptionKind::BadMagic,
            severity: Severity::Critical,
            detail: "expected 0xEF53".into(),
        };
        assert_eq!(
            finding.to_string(),
            "block 999 [critical] bad_magic: expected 0xEF53"
        );
    }

    #[test]
    fn scrub_report_display_with_io_errors() {
        let report = ScrubReport {
            findings: vec![],
            blocks_scanned: 50,
            blocks_corrupt: 0,
            blocks_io_error: 3,
        };
        assert_eq!(
            report.to_string(),
            "scanned 50 blocks: 0 corrupt, 3 io_errors, 0 findings"
        );
    }

    #[test]
    fn severity_total_ordering_equality() {
        assert_eq!(
            Severity::Info.cmp(&Severity::Info),
            std::cmp::Ordering::Equal
        );
        assert!(Severity::Critical >= Severity::Info);
    }

    #[test]
    fn corruption_kind_copy_semantics() {
        let a = CorruptionKind::IoError;
        let b = a; // Copy
        assert_eq!(a, b);
    }

    struct AlwaysCorruptValidator;
    impl BlockValidator for AlwaysCorruptValidator {
        fn validate(&self, _block: BlockNumber, _data: &BlockBuf) -> BlockVerdict {
            BlockVerdict::Corrupt(vec![(
                CorruptionKind::StructuralInvariant,
                Severity::Error,
                "always corrupt".to_owned(),
            )])
        }
    }

    #[test]
    fn scrub_does_not_panic_on_corrupted_data() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(4096, 8);

        // Write various garbage patterns
        dev.write(BlockNumber(0), vec![0xFF; 4096]); // all 0xFF
        dev.write(BlockNumber(1), vec![0x00; 4096]); // all zeroes
        dev.write(BlockNumber(2), vec![0xDE, 0xAD]); // short (but MemBlockDevice pads)
        dev.write(BlockNumber(3), (0..=255).cycle().take(4096).collect()); // ramp pattern

        let report = Scrubber::new(&dev, &AlwaysCorruptValidator)
            .scrub_all(&cx)
            .expect("scrub must not panic");
        assert_eq!(report.blocks_scanned, 8);
        assert_eq!(report.blocks_corrupt, 8);
        assert_eq!(report.findings.len(), 8);
    }

    #[test]
    fn ext4_metadata_validator_from_device_discovers_inode_owned_and_jbd2_blocks_bd_jufod() {
        let cx = test_cx();
        let dev = MemBlockDevice::new(4096, 16);

        let mut sb_region = make_valid_ext4_superblock_region();
        // 16 inodes in group 0 (1 inode-table block at block 4) so blocks 5..=8
        // sit past the inode table.
        sb_region[0x00..0x04].copy_from_slice(&16_u32.to_le_bytes()); // s_inodes_count = 16
        sb_region[0x28..0x2C].copy_from_slice(&16_u32.to_le_bytes()); // s_inodes_per_group = 16
        // Enable HAS_JOURNAL and set journal_inum = 8, first_ino = 11.
        sb_region[0x5C..0x60].copy_from_slice(
            &ffs_ondisk::ext4::Ext4CompatFeatures::HAS_JOURNAL
                .0
                .to_le_bytes(),
        );
        sb_region[0x54..0x58].copy_from_slice(&11_u32.to_le_bytes()); // s_first_ino = 11
        sb_region[0xE0..0xE4].copy_from_slice(&8_u32.to_le_bytes()); // s_journal_inum = 8
        let sb_csum = ffs_ondisk::ext4_chksum(!0_u32, &sb_region[..EXT4_SB_CHECKSUM_OFFSET]);
        sb_region[EXT4_SB_CHECKSUM_OFFSET..EXT4_SB_CHECKSUM_OFFSET + 4]
            .copy_from_slice(&sb_csum.to_le_bytes());
        let mut block0 = vec![0_u8; 4096];
        block0[1024..2048].copy_from_slice(&sb_region);
        dev.write(BlockNumber(0), block0);

        let sb = Ext4Superblock::parse_superblock_region(&sb_region).expect("parse sb");
        let seed = sb.csum_seed();
        let desc_size = sb.group_desc_size();

        // Block 2: block bitmap; Block 3: inode bitmap (bits for ino 2, 8, 11 -> indices 1, 7, 10).
        let block_bitmap = vec![0xFF_u8; 4096];
        let mut inode_bitmap = vec![0_u8; 4096];
        inode_bitmap[0] = (1 << 1) | (1 << 7); // ino 2 (bit 1), ino 8 (bit 7)
        inode_bitmap[1] = 1 << (10 - 8); // ino 11 (bit 10)
        dev.write(BlockNumber(2), block_bitmap.clone());
        dev.write(BlockNumber(3), inode_bitmap.clone());

        // Block 1: Group 0 descriptor pointing to block_bitmap=2, inode_bitmap=3, inode_table=4.
        let mut raw_gd = vec![0_u8; usize::from(desc_size)];
        raw_gd[0x00..0x04].copy_from_slice(&2_u32.to_le_bytes()); // bg_block_bitmap_lo
        raw_gd[0x04..0x08].copy_from_slice(&3_u32.to_le_bytes()); // bg_inode_bitmap_lo
        raw_gd[0x08..0x0C].copy_from_slice(&4_u32.to_le_bytes()); // bg_inode_table_lo
        let mut gd =
            ffs_ondisk::Ext4GroupDesc::parse_from_bytes(&raw_gd, desc_size).expect("parse gd");
        ffs_ondisk::ext4::stamp_block_bitmap_checksum(
            &block_bitmap,
            seed,
            sb.clusters_per_group,
            &mut gd,
            desc_size,
        );
        ffs_ondisk::ext4::stamp_inode_bitmap_checksum(
            &inode_bitmap,
            seed,
            sb.inodes_per_group,
            &mut gd,
            desc_size,
        );
        gd.write_to_bytes(&mut raw_gd, desc_size).expect("write gd");
        ffs_ondisk::ext4::stamp_group_desc_checksum(
            &mut raw_gd,
            &sb.uuid,
            seed,
            0,
            desc_size,
            sb.group_desc_checksum_kind(),
        );
        let mut gdt_block = vec![0_u8; 4096];
        gdt_block[..usize::from(desc_size)].copy_from_slice(&raw_gd);
        dev.write(BlockNumber(1), gdt_block);

        // Block 4: first inode-table block (slots 0..16, inodes 1..16).
        let mut itab = vec![0_u8; 4096];
        let write_extent_root_leaf = |slot: &mut [u8], phys_block: u64| {
            let iblock = &mut slot[0x28..0x64];
            iblock[0..2].copy_from_slice(&0xF30A_u16.to_le_bytes()); // magic
            iblock[2..4].copy_from_slice(&1_u16.to_le_bytes()); // entries = 1
            iblock[4..6].copy_from_slice(&4_u16.to_le_bytes()); // max = 4
            iblock[6..8].copy_from_slice(&0_u16.to_le_bytes()); // depth = 0
            iblock[12..16].copy_from_slice(&0_u32.to_le_bytes()); // logical = 0
            iblock[16..18].copy_from_slice(&1_u16.to_le_bytes()); // len = 1
            iblock[18..20].copy_from_slice(&((phys_block >> 32) as u16).to_le_bytes());
            iblock[20..24].copy_from_slice(&(phys_block as u32).to_le_bytes());
        };

        // Slot 1 (ino 2): root directory -> DirLeaf at block 5, Xattr at block 6.
        {
            let slot = &mut itab[256..512];
            slot[0x00..0x02].copy_from_slice(&(0x4000_u16 | 0o755).to_le_bytes());
            slot[0x04..0x08].copy_from_slice(&4096_u32.to_le_bytes());
            slot[0x1A..0x1C].copy_from_slice(&2_u16.to_le_bytes());
            slot[0x20..0x24].copy_from_slice(&ffs_types::EXT4_EXTENTS_FL.to_le_bytes());
            slot[0x64..0x68].copy_from_slice(&7_u32.to_le_bytes()); // generation = 7
            slot[0x68..0x6C].copy_from_slice(&6_u32.to_le_bytes()); // file_acl_lo = 6
            slot[0x80..0x82].copy_from_slice(&32_u16.to_le_bytes()); // extra_isize
            write_extent_root_leaf(slot, 5);
            ffs_ondisk::ext4::stamp_inode_checksum(slot, seed, 2, 256).expect("stamp ino 2");
        }
        // Slot 7 (ino 8): journal inode -> Jbd2Superblock at block 7.
        {
            let slot = &mut itab[7 * 256..8 * 256];
            slot[0x00..0x02].copy_from_slice(&(0x8000_u16 | 0o600).to_le_bytes());
            slot[0x04..0x08].copy_from_slice(&4096_u32.to_le_bytes());
            slot[0x1A..0x1C].copy_from_slice(&1_u16.to_le_bytes());
            slot[0x20..0x24].copy_from_slice(&ffs_types::EXT4_EXTENTS_FL.to_le_bytes());
            slot[0x64..0x68].copy_from_slice(&1_u32.to_le_bytes());
            slot[0x80..0x82].copy_from_slice(&32_u16.to_le_bytes());
            write_extent_root_leaf(slot, 7);
            ffs_ondisk::ext4::stamp_inode_checksum(slot, seed, 8, 256).expect("stamp ino 8");
        }
        // Slot 10 (ino 11): regular file with depth=1 extent root -> ExtentNode at block 8.
        {
            let slot = &mut itab[10 * 256..11 * 256];
            slot[0x00..0x02].copy_from_slice(&(0x8000_u16 | 0o644).to_le_bytes());
            slot[0x04..0x08].copy_from_slice(&4096_u32.to_le_bytes());
            slot[0x1A..0x1C].copy_from_slice(&1_u16.to_le_bytes());
            slot[0x20..0x24].copy_from_slice(&ffs_types::EXT4_EXTENTS_FL.to_le_bytes());
            slot[0x64..0x68].copy_from_slice(&9_u32.to_le_bytes()); // generation = 9
            slot[0x80..0x82].copy_from_slice(&32_u16.to_le_bytes());
            let iblock = &mut slot[0x28..0x64];
            iblock[0..2].copy_from_slice(&0xF30A_u16.to_le_bytes()); // magic
            iblock[2..4].copy_from_slice(&1_u16.to_le_bytes()); // entries = 1
            iblock[4..6].copy_from_slice(&4_u16.to_le_bytes()); // max = 4
            iblock[6..8].copy_from_slice(&1_u16.to_le_bytes()); // depth = 1 (index)
            iblock[12..16].copy_from_slice(&0_u32.to_le_bytes()); // ei_block = 0
            iblock[16..20].copy_from_slice(&8_u32.to_le_bytes()); // ei_leaf_lo = 8
            iblock[20..22].copy_from_slice(&0_u16.to_le_bytes()); // ei_leaf_hi = 0
            ffs_ondisk::ext4::stamp_inode_checksum(slot, seed, 11, 256).expect("stamp ino 11");
        }
        dev.write(BlockNumber(4), itab.clone());

        // Block 5: valid directory leaf block for ino 2 (gen 7).
        let mut dir_block = vec![0_u8; 4096];
        dir_block[0..4].copy_from_slice(&2_u32.to_le_bytes());
        dir_block[4..6].copy_from_slice(&(4096_u16 - 12).to_le_bytes());
        dir_block[6] = 1;
        dir_block[7] = 2;
        dir_block[8] = b'.';
        let tail_off = 4096 - 12;
        dir_block[tail_off + 4..tail_off + 6].copy_from_slice(&12_u16.to_le_bytes());
        dir_block[tail_off + 7] = 0xDE;
        ffs_ondisk::ext4::stamp_dir_block_checksum(&mut dir_block, seed, 2, 7);
        dev.write(BlockNumber(5), dir_block.clone());

        // Block 6: valid external xattr block.
        let mut xattr_block = vec![0_u8; 4096];
        xattr_block[0..4].copy_from_slice(&0xEA02_0000_u32.to_le_bytes());
        xattr_block[4..8].copy_from_slice(&1_u32.to_le_bytes());
        ffs_ondisk::ext4::stamp_xattr_block_checksum(&mut xattr_block, seed, 6);
        dev.write(BlockNumber(6), xattr_block.clone());

        // Block 7: valid JBD2 v2 superblock with CSUM_V3.
        let mut jbd2_sb = vec![0_u8; 4096];
        jbd2_sb[0..4].copy_from_slice(&0xC03B_3998_u32.to_be_bytes());
        jbd2_sb[4..8].copy_from_slice(&4_u32.to_be_bytes()); // SUPERBLOCK_V2
        jbd2_sb[12..16].copy_from_slice(&4096_u32.to_be_bytes()); // block_size
        jbd2_sb[16..20].copy_from_slice(&64_u32.to_be_bytes()); // max_len
        jbd2_sb[20..24].copy_from_slice(&1_u32.to_be_bytes()); // first_log_block
        jbd2_sb[40..44].copy_from_slice(&0x0000_0010_u32.to_be_bytes()); // CSUM_V3
        jbd2_sb[0x50] = 4; // JBD2_CRC32C_CHKSUM
        let jbd2_csum = ffs_ondisk::ext4::ext4_chksum(!0, &jbd2_sb[..1024]);
        jbd2_sb[0xFC..0x100].copy_from_slice(&jbd2_csum.to_be_bytes());
        dev.write(BlockNumber(7), jbd2_sb.clone());

        // Block 8: valid extent leaf node block for ino 11 (gen 9).
        let mut extent_block = vec![0_u8; 4096];
        extent_block[0..2].copy_from_slice(&0xF30A_u16.to_le_bytes());
        extent_block[2..4].copy_from_slice(&1_u16.to_le_bytes());
        extent_block[4..6].copy_from_slice(&340_u16.to_le_bytes()); // eh_max = 340
        extent_block[6..8].copy_from_slice(&0_u16.to_le_bytes()); // depth = 0
        extent_block[12..16].copy_from_slice(&0_u32.to_le_bytes());
        extent_block[16..18].copy_from_slice(&1_u16.to_le_bytes());
        extent_block[20..24].copy_from_slice(&9_u32.to_le_bytes());
        ffs_ondisk::ext4::stamp_extent_block_checksum(&mut extent_block, seed, 11, 9);
        dev.write(BlockNumber(8), extent_block.clone());

        // Both extent and legacy block maps must be discovered purely from
        // `device` (no `add_owned_blocks` call), including when the device is a
        // decoded overlay used to validate a pending repair.
        for legacy in [false, true] {
            if legacy {
                for (slot_index, ino, block) in [(1, 2, 5_u32), (7, 8, 7_u32)] {
                    let slot = &mut itab[slot_index * 256..(slot_index + 1) * 256];
                    slot[0x20..0x24].fill(0); // no EXT4_EXTENTS_FL
                    slot[0x28..0x64].fill(0);
                    slot[0x28..0x2C].copy_from_slice(&block.to_le_bytes());
                    ffs_ondisk::ext4::stamp_inode_checksum(slot, seed, ino, 256)
                        .expect("stamp legacy inode");
                }
                dev.write(BlockNumber(4), itab.clone());
            }
            let validator = Ext4MetadataValidator::from_device(&cx, &dev, &sb)
                .expect("from_device must build validator");
            let clean_report = Scrubber::new(&dev, &validator)
                .scrub_all(&cx)
                .expect("clean scrub");
            assert!(
                clean_report.is_clean(),
                "all valid blocks must scrub clean (legacy={legacy}): {:?}",
                clean_report.findings
            );

            // GDT, inode allocation, inode ownership and journal discovery
            // must agree on a view. Skipping an expired read would construct
            // a partial validator that could silently omit damaged children.
            for block in [1, 3, 4, 7] {
                for cancelled in [false, true] {
                    let interrupted = InterruptedScrubDevice {
                        inner: &dev,
                        block: BlockNumber(block),
                        cancelled,
                        batch: false,
                        batch_only: false,
                        scalar_reads: AtomicUsize::new(0),
                    };
                    let error = Ext4MetadataValidator::from_device(&cx, &interrupted, &sb)
                        .expect_err("incomplete metadata discovery must propagate");
                    if cancelled {
                        assert!(matches!(error, FfsError::Cancelled));
                    } else {
                        assert!(matches!(error, FfsError::MvccConflict { tx: 73, .. }));
                    }
                }
            }

            for cancelled in [false, true] {
                let interrupted = InterruptedScrubDevice {
                    inner: &dev,
                    block: BlockNumber(8),
                    cancelled,
                    batch: false,
                    batch_only: false,
                    scalar_reads: AtomicUsize::new(0),
                };
                let root = &itab[10 * 256 + 0x28..10 * 256 + 0x64];
                let error = Ext4MetadataValidator::collect_ext4_inode_owned_from_tree(
                    &cx,
                    &interrupted,
                    &sb,
                    11,
                    9,
                    true,
                    false,
                    false,
                    root,
                    0,
                    &mut Vec::new(),
                )
                .expect_err("extent-child discovery cannot discard an expired read");
                if cancelled {
                    assert!(matches!(error, FfsError::Cancelled));
                } else {
                    assert!(matches!(error, FfsError::MvccConflict { tx: 73, block: 8 }));
                }
            }

            // Flip 1 byte in each discovered inode-owned / JBD2 block.
            for (blk_no, mut raw, flip_off, label) in [
                (5_u64, dir_block.clone(), 24_usize, "DirLeaf"),
                (6_u64, xattr_block.clone(), 64_usize, "Xattr"),
                (7_u64, jbd2_sb.clone(), 28_usize, "Jbd2Superblock"),
                (8_u64, extent_block.clone(), 16_usize, "ExtentNode"),
            ] {
                raw[flip_off] ^= 0x01;
                let verdict = validator.validate(BlockNumber(blk_no), &BlockBuf::new(raw));
                assert!(
                    matches!(verdict, BlockVerdict::Corrupt(_)),
                    "from_device validator must reject corrupted {label} at block {blk_no} \
                     (legacy={legacy}), got {verdict:?}"
                );
            }
        }

        // Invalid owner checksums must not redirect either legacy or extent
        // discovery. The inode-table block still reports the corruption.
        for slot_index in [1, 7, 10] {
            itab[slot_index * 256 + 0x28] ^= 0x01;
        }
        dev.write(BlockNumber(4), itab);
        let validator = Ext4MetadataValidator::from_device(&cx, &dev, &sb).expect("damaged owners");
        assert!(matches!(
            validator.validate(
                BlockNumber(4),
                &dev.read_block(&cx, BlockNumber(4)).unwrap()
            ),
            BlockVerdict::Corrupt(_)
        ));
        for block in 5..=8 {
            assert!(
                matches!(
                    validator.validate(
                        BlockNumber(block),
                        &dev.read_block(&cx, BlockNumber(block)).unwrap()
                    ),
                    BlockVerdict::Skip
                ),
                "a corrupt owner must not assign checksum authority to block {block}"
            );
        }
    }

    #[test]
    fn ext4_legacy_scrub_discovers_direct_and_three_indirect_levels_bd_jufod() {
        let cx = test_cx();
        let dev = BatchCountingBlockDevice::new(4096, 32);
        let sb = Ext4Superblock::parse_superblock_region(&make_valid_ext4_superblock_region())
            .expect("superblock");
        let mut inode = ffs_ondisk::Ext4Inode::parse_from_bytes(&[0; 256]).expect("inode");
        inode.mode = ffs_types::S_IFDIR | 0o755;
        inode.flags = ffs_types::EXT4_INDEX_FL;
        inode.generation = 7;
        // Include one block at the start of the triple-indirect range; holes
        // must retain their full logical span when classifying the dx_root.
        let pointers = 1024_u64;
        inode.size = (12 + pointers + pointers * pointers + 1) * 4096;
        for (slot, block) in [(0, 5_u32), (2, 6), (12, 7), (13, 9), (14, 12)] {
            inode.extent_bytes[slot * 4..slot * 4 + 4].copy_from_slice(&block.to_le_bytes());
        }
        for (block, slot, child) in [
            (7, 3, 8_u32), // single indirect: logical 15
            (9, 2, 10),
            (10, 4, 11), // double indirect: logical 3088
            (12, 0, 13),
            (13, 0, 14),
            (14, 0, 15), // triple indirect: logical 1049612
        ] {
            let mut bytes = vec![0; 4096];
            bytes[slot * 4..slot * 4 + 4].copy_from_slice(&child.to_le_bytes());
            dev.write(BlockNumber(block), bytes);
        }
        let mut owned = Vec::new();
        Ext4MetadataValidator::collect_ext4_legacy_inode_owned(
            &cx, &dev, &sb, &inode, 2, false, &mut owned,
        )
        .expect("legacy walk");
        owned.sort_by_key(|(block, _)| *block);
        assert_eq!(
            owned,
            vec![
                (
                    5,
                    Ext4OwnedBlock::DxRoot {
                        ino: 2,
                        generation: 7
                    }
                ),
                (
                    6,
                    Ext4OwnedBlock::DirLeaf {
                        ino: 2,
                        generation: 7
                    }
                ),
                (
                    8,
                    Ext4OwnedBlock::DirLeaf {
                        ino: 2,
                        generation: 7
                    }
                ),
                (
                    11,
                    Ext4OwnedBlock::DirLeaf {
                        ino: 2,
                        generation: 7
                    }
                ),
                (
                    15,
                    Ext4OwnedBlock::DirLeaf {
                        ino: 2,
                        generation: 7
                    }
                ),
            ]
        );
        assert_eq!(dev.scalar_read_count(), 6, "read each pointer block once");
        // Pointer blocks are not checksummed by legacy ext4 and must never be
        // presented as checksum-verified metadata.
        let mut validator = Ext4MetadataValidator::new(&sb, &[]);
        validator.add_owned_blocks(owned);
        for block in [7, 9, 10, 12, 13, 14] {
            assert!(matches!(
                validator.validate(
                    BlockNumber(block),
                    &dev.read_block(&cx, BlockNumber(block)).unwrap()
                ),
                BlockVerdict::Skip
            ));
        }
    }

    #[test]
    fn ext4_legacy_scrub_bounds_cycles_eof_device_and_inline_data_bd_jufod() {
        let cx = test_cx();
        let dev = BatchCountingBlockDevice::new(4096, 32);
        let mut sb = Ext4Superblock::parse_superblock_region(&make_valid_ext4_superblock_region())
            .expect("superblock");
        let mut inode = ffs_ondisk::Ext4Inode::parse_from_bytes(&[0; 256]).expect("inode");
        inode.mode = ffs_types::S_IFDIR | 0o755;
        inode.size = u64::MAX;
        for (slot, block) in [
            (0, 5_u32),
            (1, 32),
            (2, u32::MAX),
            (12, 6),
            (13, 6),
            (14, 6),
        ] {
            inode.extent_bytes[slot * 4..slot * 4 + 4].copy_from_slice(&block.to_le_bytes());
        }
        let mut cyclic = vec![0; 4096];
        let (pointers, _) = cyclic.as_chunks_mut::<4>();
        for pointer in pointers {
            pointer.copy_from_slice(&6_u32.to_le_bytes());
        }
        dev.write(BlockNumber(6), cyclic);
        let mut owned = Vec::new();
        Ext4MetadataValidator::collect_ext4_legacy_inode_owned(
            &cx, &dev, &sb, &inode, 2, false, &mut owned,
        )
        .expect("bounded cyclic walk");
        assert_eq!(
            dev.scalar_read_count(),
            1,
            "a repeated cyclic block is read once"
        );
        assert_eq!(
            owned,
            vec![(
                5,
                Ext4OwnedBlock::DirLeaf {
                    ino: 2,
                    generation: 0
                }
            )]
        );

        // A valid pointer beyond EOF must not be registered or read, and the
        // filesystem bound also applies when the backing device is longer.
        inode.size = 4096;
        sb.blocks_count = 5;
        owned.clear();
        Ext4MetadataValidator::collect_ext4_legacy_inode_owned(
            &cx, &dev, &sb, &inode, 2, false, &mut owned,
        )
        .expect("filesystem bound");
        assert_eq!(owned, Vec::<(u64, Ext4OwnedBlock)>::new());
        assert_eq!(dev.scalar_read_count(), 1);

        // Inline directory bytes are not an indirect block map.
        sb.blocks_count = 32;
        inode.flags = ffs_types::EXT4_INLINE_DATA_FL;
        Ext4MetadataValidator::collect_ext4_legacy_inode_owned(
            &cx, &dev, &sb, &inode, 2, false, &mut owned,
        )
        .expect("inline directory");
        assert_eq!(owned, Vec::<(u64, Ext4OwnedBlock)>::new());
        assert_eq!(dev.scalar_read_count(), 1);
    }

    #[test]
    fn ext4_metadata_legacy_scrub_checks_native_mke2fs_images_bd_jufod() {
        use ffs_block::{ByteBlockDevice, ByteDevice, FileByteDevice};
        use ffs_types::{ByteOffset, GroupNumber, InodeNumber};

        let cx = test_cx();
        for block_size in [1024, 4096] {
            let dir = tempfile::tempdir().expect("temporary image directory");
            let path = dir.path().join("legacy.ext4");
            std::fs::File::create(&path)
                .and_then(|file| file.set_len(32 * 1024 * 1024))
                .expect("create image");
            let formatted = {
                // Hold `TEST_CHILD_PROCESS_GATE` exclusively while spawning and
                // running `mke2fs`: otherwise a forked child can transiently
                // inherit a sibling `sidecar::live` test's flocked image/archive
                // descriptor before `exec` and trigger `WouldBlock` on reopen.
                let _no_flock_holders = crate::sidecar::TEST_CHILD_PROCESS_GATE
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                std::process::Command::new("mke2fs")
                    .args([
                        "-q",
                        "-F",
                        "-t",
                        "ext4",
                        "-O",
                        "metadata_csum,^extent,^64bit",
                        "-b",
                        &block_size.to_string(),
                    ])
                    .arg(&path)
                    .output()
            };
            let formatted = match formatted {
                Ok(output) => output,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    assert!(
                        std::env::var_os("FFS_REQUIRE_ORACLES").is_none_or(|value| value != "1"),
                        "FFS_REQUIRE_ORACLES=1 but mke2fs is unavailable"
                    );
                    eprintln!("SKIP bd-jufod legacy ext4 images: mke2fs unavailable");
                    return;
                }
                Err(error) => panic!("run mke2fs: {error}"),
            };
            assert!(
                formatted.status.success(),
                "mke2fs failed: {}",
                String::from_utf8_lossy(&formatted.stderr)
            );

            let byte_dev = FileByteDevice::open_read_only(&path).expect("read-only image");
            let raw_sb = ffs_block::read_ext4_superblock_region(&cx, &byte_dev).expect("read sb");
            let sb = Ext4Superblock::parse_superblock_region(&raw_sb).expect("parse sb");
            let mut raw_gd = vec![0; usize::from(sb.group_desc_size())];
            byte_dev
                .read_exact_at(
                    &cx,
                    ByteOffset(sb.group_desc_offset(GroupNumber(0)).expect("group zero")),
                    &mut raw_gd,
                )
                .expect("read group descriptor");
            let gd = ffs_ondisk::Ext4GroupDesc::parse_from_bytes(&raw_gd, sb.group_desc_size())
                .expect("group descriptor");
            assert_ne!(sb.journal_inum, 0, "fixture must contain a journal");
            let mut targets = Vec::new();
            for (ino, label) in [
                (2, "root directory"),
                (sb.journal_inum, "journal superblock"),
            ] {
                let (group, _, offset) = sb.inode_table_offset(InodeNumber(u64::from(ino)));
                assert_eq!(group, GroupNumber(0));
                let mut raw_inode = vec![0; usize::from(sb.inode_size)];
                byte_dev
                    .read_exact_at(
                        &cx,
                        ByteOffset(gd.inode_table * u64::from(sb.block_size) + offset),
                        &mut raw_inode,
                    )
                    .expect("read inode");
                let inode = ffs_ondisk::Ext4Inode::parse_from_bytes(&raw_inode).expect("inode");
                assert_eq!(inode.flags & ffs_types::EXT4_EXTENTS_FL, 0, "{label}");
                let first = &inode.extent_bytes[..4];
                let block = u64::from(u32::from_le_bytes([first[0], first[1], first[2], first[3]]));
                assert_ne!(block, 0, "{label} must have a first direct block");
                targets.push((BlockNumber(block), label));
            }
            let dev = ByteBlockDevice::new(byte_dev, sb.block_size).expect("block device");
            let validator = Ext4MetadataValidator::from_device(&cx, &dev, &sb).expect("validator");
            let report = Scrubber::new(&dev, &validator)
                .scrub_all(&cx)
                .expect("scrub");
            assert!(
                report.is_clean(),
                "native image must be clean: {:?}",
                report.findings
            );
            for (block, label) in targets {
                let clean = dev.read_block(&cx, block).expect("target block");
                assert!(
                    matches!(validator.validate(block, &clean), BlockVerdict::Clean),
                    "{label} must be verified, not skipped (block size {block_size})"
                );
                let mut corrupt = clean.into_inner();
                corrupt[0] ^= 0x01;
                assert!(
                    matches!(
                        validator.validate(block, &BlockBuf::new(corrupt)),
                        BlockVerdict::Corrupt(_)
                    ),
                    "damaged {label} must be detected (block size {block_size})"
                );
            }
        }
    }

    #[test]
    fn source_block_digest_manifest_roundtrip_and_tamper_detection_bd_jufod() {
        use crate::storage::{RepairGroupLayout, RepairGroupStorage, SourceBlockDigestManifest};
        use crate::symbol::RepairGroupDescExt;

        let cx = test_cx();
        // 200 source blocks * 32B + 64B header = 6464B -> spans 2 validation blocks (4096B each).
        let source_block_count = 200_u32;
        let val_blocks =
            SourceBlockDigestManifest::required_validation_blocks(source_block_count, 4096);
        assert_eq!(val_blocks, 2);

        let blocks_per_group = 220_u32;
        let repair_blocks = 16_u32;
        let dev = MemBlockDevice::new(4096, u64::from(blocks_per_group));
        let sb_region = make_valid_ext4_superblock_region();
        let mut block0 = vec![0_u8; 4096];
        block0[ffs_types::EXT4_SUPERBLOCK_OFFSET
            ..ffs_types::EXT4_SUPERBLOCK_OFFSET + sb_region.len()]
            .copy_from_slice(&sb_region);
        dev.write(BlockNumber(0), block0);
        let sb = Ext4Superblock::parse_superblock_region(&sb_region).expect("parse sb");

        for b in 1..source_block_count {
            let mut payload = vec![0_u8; 4096];
            payload[0..4].copy_from_slice(&b.to_le_bytes());
            payload[100] = (b & 0xFF) as u8;
            dev.write(BlockNumber(u64::from(b)), payload);
        }

        let layout = RepairGroupLayout::new(
            ffs_types::GroupNumber(0),
            BlockNumber(0),
            blocks_per_group,
            val_blocks,
            repair_blocks,
        )
        .expect("layout");
        let storage = RepairGroupStorage::new(&dev, layout);
        let bootstrap = RepairGroupDescExt {
            transfer_length: u64::from(source_block_count) * 4096,
            symbol_size: 4096,
            source_block_count: u16::try_from(source_block_count).expect("fits u16"),
            sub_blocks: 1,
            symbol_alignment: 4,
            repair_start_block: layout.repair_start_block(),
            repair_block_count: repair_blocks,
            repair_generation: 0,
            checksum: 0,
        };
        let dummy_symbols: Vec<(u32, Vec<u8>)> = (0..repair_blocks)
            .map(|i| (source_block_count + i, vec![0x5A_u8; 4096]))
            .collect();
        let source_digests: Vec<_> = (0..source_block_count)
            .map(|i| {
                let source = dev.read_block(&cx, BlockNumber(u64::from(i))).unwrap();
                *blake3::hash(source.as_slice()).as_bytes()
            })
            .collect();
        storage
            .write_source_digests(&cx, BlockNumber(0), &source_digests, 1)
            .expect("write source digests");
        storage
            .initialize_raw_repair_symbols(&cx, &bootstrap, &dummy_symbols, 1)
            .expect("init raw generation");

        // 1. Round-trip verification across 2 validation blocks.
        let read_back = storage
            .read_source_digests_for_generation(&cx, BlockNumber(0), source_block_count, 1)
            .expect("read digests")
            .expect("manifest present");
        assert_eq!(read_back.len(), source_block_count as usize);
        assert!(
            storage
                .read_source_digests_for_generation(&cx, BlockNumber(0), source_block_count, 2)
                .expect("wrong generation")
                .is_none()
        );

        // 2. Validator detects 1-byte corruption in non-metadata source block 77.
        let groups = vec![(BlockNumber(0), source_block_count, layout)];
        let validator =
            Ext4MetadataValidator::from_device_with_group_layouts(&cx, &dev, &sb, &groups, false)
                .expect("validator with digests");
        let clean_77 = dev.read_block(&cx, BlockNumber(77)).expect("read 77");
        assert!(matches!(
            validator.validate(BlockNumber(77), &clean_77),
            BlockVerdict::Clean
        ));
        let mut bad_77 = clean_77.into_inner();
        bad_77[512] ^= 0x80;
        assert!(matches!(
            validator.validate(BlockNumber(77), &BlockBuf::new(bad_77)),
            BlockVerdict::Corrupt(_)
        ));

        // 3. Tampering with the second validation block fails MAC: scan mode skips,
        // while enforce_all_digests (post-decode overlay) fails closed.
        let val_second = BlockNumber(layout.validation_start_block().0 + 1);
        let mut raw_val2 = dev
            .read_block(&cx, val_second)
            .expect("val block 2")
            .into_inner();
        raw_val2[16] ^= 0x01;
        dev.write(val_second, raw_val2);
        assert!(
            storage
                .read_source_digests_for_generation(&cx, BlockNumber(0), source_block_count, 1)
                .expect("tampered scan read")
                .is_none()
        );
        let overlay_err =
            Ext4MetadataValidator::from_device_with_group_layouts(&cx, &dev, &sb, &groups, true)
                .expect_err("tampered manifest must fail closed in post-decode overlay check");
        assert!(
            overlay_err.to_string().contains("source digest manifest"),
            "unexpected error: {overlay_err}"
        );
    }

    #[test]
    fn ext4_jbd2_active_transaction_descriptor_commit_and_data_validation_bd_jufod() {
        const JBD2_MAGIC: u32 = 0xC03B_3998;
        let cx = test_cx();
        let dev = MemBlockDevice::new(4096, 64);
        let sb_region = make_valid_ext4_superblock_region();
        let sb = Ext4Superblock::parse_superblock_region(&sb_region).expect("superblock");

        // Build journal inode mapping logical blocks 0..6 -> physical blocks 20..26.
        let mut inode = ffs_ondisk::Ext4Inode::parse_from_bytes(&[0; 256]).expect("inode");
        inode.mode = 0o100_600;
        inode.flags = ffs_types::EXT4_EXTENTS_FL;
        inode.size = 6 * 4096;
        inode.extent_bytes[0..2].copy_from_slice(&0xF30A_u16.to_le_bytes());
        inode.extent_bytes[2..4].copy_from_slice(&1_u16.to_le_bytes());
        inode.extent_bytes[4..6].copy_from_slice(&4_u16.to_le_bytes());
        inode.extent_bytes[6..8].copy_from_slice(&0_u16.to_le_bytes());
        inode.extent_bytes[12..16].copy_from_slice(&0_u32.to_le_bytes());
        inode.extent_bytes[16..18].copy_from_slice(&6_u16.to_le_bytes());
        inode.extent_bytes[18..20].copy_from_slice(&0_u16.to_le_bytes());
        inode.extent_bytes[20..24].copy_from_slice(&20_u32.to_le_bytes());

        let j_uuid = [0xAB_u8; 16];
        let j_seed = !crc32c::crc32c_append(0, &j_uuid);
        let seq = 42_u32;

        // Block 22: normal journaled data block.
        let mut data_norm = vec![0x33_u8; 4096];
        data_norm[0..4].copy_from_slice(&0x1122_3344_u32.to_be_bytes());
        let csum_norm = {
            let c = crc32c::crc32c_append(!j_seed, &seq.to_be_bytes());
            !crc32c::crc32c_append(c, &data_norm)
        };
        dev.write(BlockNumber(22), data_norm);

        // Block 23: escaped journaled data block (original started with JBD2_MAGIC,
        // stored zeroed on disk at [0..4], checksummed over unescaped bytes).
        let mut data_esc_orig = vec![0x77_u8; 4096];
        data_esc_orig[0..4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
        let csum_esc = {
            let c = crc32c::crc32c_append(!j_seed, &seq.to_be_bytes());
            !crc32c::crc32c_append(c, &data_esc_orig)
        };
        let mut data_esc_disk = data_esc_orig;
        data_esc_disk[0..4].fill(0);
        dev.write(BlockNumber(23), data_esc_disk);

        // Block 21 (ring slot 1): Descriptor block with 2 CsumV3 64-bit tags + tail CRC.
        let mut desc = vec![0_u8; 4096];
        desc[0..4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
        desc[4..8].copy_from_slice(&1_u32.to_be_bytes()); // DESCRIPTOR
        desc[8..12].copy_from_slice(&seq.to_be_bytes());
        // Tag 0 at offset 12 (32 bytes: 16B tag3 + 16B uuid): flags = 0
        desc[12..16].copy_from_slice(&50_u32.to_be_bytes());
        desc[16..20].copy_from_slice(&0_u32.to_be_bytes());
        desc[24..28].copy_from_slice(&csum_norm.to_be_bytes());
        desc[28..44].copy_from_slice(&j_uuid);
        // Tag 1 at offset 44 (16 bytes: ESCAPED | SAME_UUID | LAST_TAG = 0x0B)
        desc[44..48].copy_from_slice(&51_u32.to_be_bytes());
        desc[48..52].copy_from_slice(&0x0B_u32.to_be_bytes());
        desc[56..60].copy_from_slice(&csum_esc.to_be_bytes());
        let desc_crc = !crc32c::crc32c_append(!j_seed, &desc[..4092]);
        let desc_crc = !crc32c::crc32c_append(!desc_crc, &[0_u8; 4]);
        desc[4092..4096].copy_from_slice(&desc_crc.to_be_bytes());
        dev.write(BlockNumber(21), desc);

        // Block 24 (ring slot 4): Revoke block (type 5) with tail CRC.
        let mut revoke = vec![0_u8; 4096];
        revoke[0..4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
        revoke[4..8].copy_from_slice(&5_u32.to_be_bytes()); // REVOKE
        revoke[8..12].copy_from_slice(&seq.to_be_bytes());
        revoke[12..16].copy_from_slice(&16_u32.to_be_bytes()); // r_count = header only
        let rev_crc = !crc32c::crc32c_append(!j_seed, &revoke[..4092]);
        let rev_crc = !crc32c::crc32c_append(!rev_crc, &[0_u8; 4]);
        revoke[4092..4096].copy_from_slice(&rev_crc.to_be_bytes());
        dev.write(BlockNumber(24), revoke);

        // Block 25 (ring slot 5): Commit block (type 2) with commit CRC at [16..20].
        let mut commit = vec![0_u8; 4096];
        commit[0..4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
        commit[4..8].copy_from_slice(&2_u32.to_be_bytes()); // COMMIT
        commit[8..12].copy_from_slice(&seq.to_be_bytes());
        let com_crc = !crc32c::crc32c_append(!j_seed, &commit);
        commit[16..20].copy_from_slice(&com_crc.to_be_bytes());
        dev.write(BlockNumber(25), commit);

        // Block 20 (logical 0): JBD2 superblock v2 with s_start = 1, CSUM_V3 | 64BIT.
        let write_jsb = |s_start: u32| {
            let mut jsb = vec![0_u8; 4096];
            jsb[0..4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
            jsb[4..8].copy_from_slice(&4_u32.to_be_bytes()); // SUPERBLOCK_V2
            jsb[12..16].copy_from_slice(&4096_u32.to_be_bytes()); // s_blocksize
            jsb[16..20].copy_from_slice(&6_u32.to_be_bytes()); // s_maxlen
            jsb[20..24].copy_from_slice(&1_u32.to_be_bytes()); // s_first
            jsb[24..28].copy_from_slice(&seq.to_be_bytes()); // s_sequence
            jsb[28..32].copy_from_slice(&s_start.to_be_bytes()); // s_start
            jsb[40..44].copy_from_slice(&(0x10_u32 | 0x02_u32).to_be_bytes()); // CSUM_V3 | 64BIT
            jsb[48..64].copy_from_slice(&j_uuid);
            jsb[0x50] = 4; // JBD2_CRC32C_CHKSUM
            let csum = ffs_ondisk::ext4::ext4_chksum(!0, &jsb[..1024]);
            jsb[0xFC..0x100].copy_from_slice(&csum.to_be_bytes());
            dev.write(BlockNumber(20), jsb);
        };
        write_jsb(1);

        let mut j_blocks = std::collections::HashSet::new();
        let mut owned = Vec::new();
        Ext4MetadataValidator::collect_ext4_journal_owned(
            &cx,
            &dev,
            &sb,
            &inode,
            &mut j_blocks,
            &mut owned,
        )
        .expect("collect journal owned");
        assert_eq!(j_blocks.len(), 6);

        let mut validator = Ext4MetadataValidator::new(&sb, &[]);
        validator.add_owned_blocks([(20_u64, Ext4OwnedBlock::Jbd2Superblock)]);
        validator.add_owned_blocks(owned);

        for blk in 20..=25_u64 {
            let clean = dev
                .read_block(&cx, BlockNumber(blk))
                .expect("read jbd2 block");
            assert!(
                matches!(
                    validator.validate(BlockNumber(blk), &clean),
                    BlockVerdict::Clean
                ),
                "healthy JBD2 block {blk} must validate Clean"
            );
            let mut damaged = clean.into_inner();
            damaged[32] ^= 0x01;
            assert!(
                matches!(
                    validator.validate(BlockNumber(blk), &BlockBuf::new(damaged)),
                    BlockVerdict::Corrupt(_)
                ),
                "corrupted JBD2 block {blk} must be detected"
            );
        }

        // Clean inactive journal (s_start = 0) must not flag stale ring blocks 21..=25.
        write_jsb(0);
        let mut bad_ring = dev
            .read_block(&cx, BlockNumber(22))
            .expect("read 22")
            .into_inner();
        bad_ring[10] ^= 0xFF;
        dev.write(BlockNumber(22), bad_ring);
        let mut inactive_owned = Vec::new();
        let mut inactive_set = std::collections::HashSet::new();
        Ext4MetadataValidator::collect_ext4_journal_owned(
            &cx,
            &dev,
            &sb,
            &inode,
            &mut inactive_set,
            &mut inactive_owned,
        )
        .expect("collect inactive journal");
        assert_eq!(
            inactive_owned.len(),
            1,
            "inactive ring (s_start=0) owns only Jbd2Superblock, no active tx blocks"
        );
        assert!(matches!(
            inactive_owned[0],
            (20, Ext4OwnedBlock::Jbd2Superblock)
        ));
    }

    /// The blocks of one JBD2 transaction with checksums v3 and 64-bit tags:
    /// its descriptor, a data block filled with each of `data`, its commit.
    fn jbd2_transaction(uuid: [u8; 16], sequence: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let seed = !crc32c::crc32c_append(0, &uuid);
        let block = |kind: u32| {
            let mut block = vec![0_u8; 4096];
            block[0..4].copy_from_slice(&0xC03B_3998_u32.to_be_bytes());
            block[4..8].copy_from_slice(&kind.to_be_bytes());
            block[8..12].copy_from_slice(&sequence.to_be_bytes());
            block
        };
        let seal = |mut block: Vec<u8>, at: usize| {
            let crc = !crc32c::crc32c_append(!seed, &block);
            block[at..at + 4].copy_from_slice(&crc.to_be_bytes());
            block
        };
        let mut descriptor = block(1);
        let mut blocks = Vec::new();
        for (nth, &fill) in data.iter().enumerate() {
            let content = vec![fill; 4096];
            let crc = crc32c::crc32c_append(!seed, &sequence.to_be_bytes());
            let crc = !crc32c::crc32c_append(crc, &content);
            // Every tag says SAME_UUID, the last one LAST_TAG as well.
            let flags = if nth + 1 == data.len() {
                0x0A
            } else {
                0x02_u32
            };
            let tag = &mut descriptor[12 + nth * 16..][..16];
            tag[0..4].copy_from_slice(&u32::from(fill).to_be_bytes());
            tag[4..8].copy_from_slice(&flags.to_be_bytes());
            tag[12..16].copy_from_slice(&crc.to_be_bytes());
            blocks.push(content);
        }
        blocks.insert(0, seal(descriptor, 4092));
        blocks.push(seal(block(2), 16));
        blocks
    }

    /// `tune2fs -O fast_commit` leaves the size of the fast-commit area at 0,
    /// which means 256 blocks. The log ends in front of them, wherever it wraps.
    #[test]
    fn ext4_jbd2_log_wraps_before_a_fast_commit_area_without_a_size_bd_ntlt0() {
        const JOURNAL: u64 = 20;
        // Two transactions fill the log, blocks 1 to 7 of the journal.
        const LOG: u32 = 7;
        const JOURNAL_BLOCKS: u32 = 1 + LOG + 256;
        let cx = test_cx();
        let sb = Ext4Superblock::parse_superblock_region(&make_valid_ext4_superblock_region())
            .expect("superblock");
        let mut inode = ffs_ondisk::Ext4Inode::parse_from_bytes(&[0; 256]).expect("inode");
        inode.mode = 0o100_600;
        inode.flags = ffs_types::EXT4_EXTENTS_FL;
        inode.size = u64::from(JOURNAL_BLOCKS) * 4096;
        inode.extent_bytes[0..2].copy_from_slice(&0xF30A_u16.to_le_bytes());
        inode.extent_bytes[2..4].copy_from_slice(&1_u16.to_le_bytes());
        inode.extent_bytes[4..6].copy_from_slice(&4_u16.to_le_bytes());
        inode.extent_bytes[16..18].copy_from_slice(&264_u16.to_le_bytes());
        inode.extent_bytes[20..24].copy_from_slice(&20_u32.to_le_bytes());
        let uuid = [0xAB_u8; 16];

        for (size, start) in [256_u32, 0]
            .into_iter()
            .flat_map(|size| (1..=LOG).map(move |start| (size, start)))
        {
            let dev = MemBlockDevice::new(4096, 300);
            let mut journal_sb = vec![0_u8; 4096];
            for (at, value) in [
                (0, 0xC03B_3998),
                (4, 4), // SUPERBLOCK_V2
                (12, 4096),
                (16, JOURNAL_BLOCKS),
                (20, 1),
                (24, 42),
                (28, start),
                (40, 0x32), // FAST_COMMIT | CSUM_V3 | 64BIT
                (84, size),
            ] {
                journal_sb[at..at + 4].copy_from_slice(&u32::to_be_bytes(value));
            }
            journal_sb[48..64].copy_from_slice(&uuid);
            journal_sb[0x50] = 4; // CRC32C
            let csum = ffs_ondisk::ext4::ext4_chksum(!0, &journal_sb[..1024]);
            journal_sb[0xFC..0x100].copy_from_slice(&csum.to_be_bytes());
            dev.write(BlockNumber(JOURNAL), journal_sb);
            let mut log = jbd2_transaction(uuid, 42, &[0x33, 0x44]);
            log.extend(jbd2_transaction(uuid, 43, &[0x55]));
            assert_eq!(log.len(), LOG as usize);
            for (block, index) in log.into_iter().zip((start..=LOG).chain(1..start)) {
                dev.write(BlockNumber(JOURNAL + u64::from(index)), block);
            }

            let mut owned = Vec::new();
            Ext4MetadataValidator::collect_ext4_journal_owned(
                &cx,
                &dev,
                &sb,
                &inode,
                &mut std::collections::HashSet::new(),
                &mut owned,
            )
            .expect("collect journal owned");
            let mut blocks = owned.iter().map(|&(block, _)| block).collect::<Vec<_>>();
            blocks.sort_unstable();
            let log_blocks = JOURNAL..=JOURNAL + u64::from(LOG);
            assert_eq!(
                blocks,
                log_blocks.clone().collect::<Vec<_>>(),
                "size {size}, start {start}: the superblock and the log, nothing of the area"
            );

            let mut validator = Ext4MetadataValidator::new(&sb, &[]);
            validator.add_owned_blocks(owned);
            for block in log_blocks {
                let clean = dev.read_block(&cx, BlockNumber(block)).expect("read");
                let verdict = validator.validate(BlockNumber(block), &clean);
                assert!(
                    matches!(verdict, BlockVerdict::Clean),
                    "size {size}, start {start}: healthy block {block}: {verdict:?}"
                );
                let mut damaged = clean.into_inner();
                damaged[32] ^= 0x01;
                assert!(
                    matches!(
                        validator.validate(BlockNumber(block), &BlockBuf::new(damaged)),
                        BlockVerdict::Corrupt(_)
                    ),
                    "size {size}, start {start}: damage in block {block} must be found"
                );
            }
        }
    }

    #[test]
    fn ville_wald_monitor_supermartingale_validity_and_corruption_escalation() {
        let cfg = VilleWaldConfig::default();
        cfg.validate().expect("default config valid");
        // Exact martingale expectation under p = p0: p0*(1 + lambda*(1 - p0)) + (1 - p0)*(1 - lambda*p0) == 1.
        let hit_factor = cfg.lambda.mul_add(1.0 - cfg.p0, 1.0);
        let clean_factor = cfg.lambda.mul_add(-cfg.p0, 1.0);
        let expected_factor = (1.0 - cfg.p0).mul_add(clean_factor, cfg.p0 * hit_factor);
        assert!((expected_factor - 1.0).abs() < 1e-15);

        let mut monitor = VilleWaldScrubMonitor::new(cfg).expect("monitor");
        let clean = monitor.observe_counts(1000, 0);
        assert!(!clean.null_rejected);
        assert!(
            clean.log_e_value < 0.0,
            "clean batch must drift downward without clamping"
        );
        assert_eq!(clean.recommended_interval_divisor, 1);
        assert_eq!(clean.recommended_overhead_bps, 500);

        // Single corrupt block enters warning band (>= sqrt(1000) ~= 31.62) without rejecting H_0.
        let one_hit = monitor.observe_counts(16, 1);
        assert!(!one_hit.null_rejected);
        assert!(one_hit.e_value >= cfg.threshold().sqrt());
        assert_eq!(one_hit.recommended_interval_divisor, 2);
        assert_eq!(one_hit.recommended_overhead_bps, 750);

        // Second corrupt block pushes E_t >= 1000, rejecting H_0 and escalating cadence/overhead.
        let two_hits = monitor.observe_counts(16, 1);
        assert!(two_hits.null_rejected);
        assert!(two_hits.e_value >= cfg.threshold());
        assert_eq!(two_hits.recommended_interval_divisor, 4);
        assert_eq!(two_hits.recommended_overhead_bps, 1000);

        // Invalid parameters are rejected fail-closed.
        assert!(VilleWaldScrubMonitor::new(VilleWaldConfig { p0: 0.0, ..cfg }).is_err());
        assert!(
            VilleWaldScrubMonitor::new(VilleWaldConfig {
                lambda: 1.0 / cfg.p0,
                ..cfg
            })
            .is_err()
        );
        assert!(VilleWaldScrubMonitor::new(VilleWaldConfig { alpha: 1.0, ..cfg }).is_err());
    }
}
