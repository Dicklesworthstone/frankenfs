//! Durable on-image storage for repair symbols.
//!
//! This module provides a deterministic per-group tail layout and read/write
//! helpers for:
//! - [`RepairGroupDescExt`] (stored in dual descriptor slots)
//! - repair symbol blocks ([`RepairBlockHeader`] + payload)
//!
//! Framed-symbol publication rule:
//! 1. Write all symbol blocks for generation `G`.
//! 2. Sync device.
//! 3. Publish descriptor with generation `G` to the inactive descriptor slot.
//! 4. Sync device.
//!
//! Full-block raw symbols instead use generation-bound BLAKE3 integrity tables
//! in the existing descriptor blocks. Both slots are durably marked pending
//! before an in-place refresh, so interrupted refreshes cannot masquerade as
//! committed old parity. Invalid checksum buckets are excluded, never relabeled
//! as an older generation. Regeneration requires independently trusted sources.
//! Framed symbols retain their existing header/generation validation protocol.

mod integrity;

use asupersync::Cx;
use ffs_block::{BlockBuf, BlockDevice};
use ffs_error::{FfsError, Result};
use ffs_types::{BlockNumber, GroupNumber};
use std::cmp::Reverse;

use crate::symbol::{RepairBlockHeader, RepairGroupDescExt};

/// Number of descriptor slots stored per group.
pub const REPAIR_DESC_SLOT_COUNT: u32 = 2;
const REPAIR_DESC_SLOT_COUNT_USIZE: usize = 2;
type SymbolBatch = Vec<(u32, Vec<u8>)>;

/// Durable generation-bound BLAKE3 source-block digest manifest (`bd-jufod`).
///
/// Stored in the per-group `validation_block_count` region immediately
/// preceding `repair_start_block` so ext4 non-metadata source blocks (regular
/// file data, symlink blocks, indirect pointer blocks, and free blocks) carry
/// generation-bound BLAKE3 integrity protection alongside metadata CRC32C.
///
/// Binary layout:
/// - `[0..8]`: `MAGIC` (`b"FFSCDG01"`)
/// - `[8..12]`: `group: u32` (little-endian)
/// - `[12..16]`: `source_block_count: u32` (little-endian)
/// - `[16..24]`: `source_first_block: u64` (little-endian)
/// - `[24..32]`: `repair_generation: u64` (little-endian)
/// - `[32..64]`: `manifest_blake3: [u8; 32]` over
///   `b"ffs-source-digest-manifest-v1" || header[0..32] || digests[0..32*N]`
/// - `[64..64 + 32*N]`: `N = source_block_count` 32-byte BLAKE3 block digests
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceBlockDigestManifest {
    pub group: GroupNumber,
    pub source_first_block: BlockNumber,
    pub source_block_count: u32,
    pub repair_generation: u64,
    pub digests: Vec<[u8; 32]>,
}

impl SourceBlockDigestManifest {
    pub const MAGIC: &'static [u8; 8] = b"FFSCDG01";
    pub const HEADER_SIZE: usize = 64;
    const DOMAIN: &'static [u8] = b"ffs-source-digest-manifest-v1";

    /// Number of validation blocks needed to store `max_source_blocks` digests.
    #[must_use]
    pub fn required_validation_blocks(max_source_blocks: u32, block_size: u32) -> u32 {
        if max_source_blocks == 0 || block_size == 0 {
            return 0;
        }
        let total_bytes = (Self::HEADER_SIZE as u64)
            .saturating_add(u64::from(max_source_blocks).saturating_mul(32));
        let blocks = total_bytes.div_ceil(u64::from(block_size));
        u32::try_from(blocks).unwrap_or(u32::MAX)
    }

    fn compute_mac(header_prefix: &[u8; 32], digest_table: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(Self::DOMAIN);
        hasher.update(header_prefix);
        hasher.update(digest_table);
        *hasher.finalize().as_bytes()
    }
}

/// Deterministic per-group layout for validation/repair metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairGroupLayout {
    /// Block group number.
    pub group: GroupNumber,
    /// Absolute first block of this group.
    pub group_start: BlockNumber,
    /// Total blocks in this group.
    pub blocks_per_group: u32,
    /// Validation digest blocks reserved before repair blocks.
    pub validation_block_count: u32,
    /// Reserved repair symbol blocks.
    pub repair_block_count: u32,
    /// Optional detached storage base block (`validation | repair | desc_a | desc_b`)
    /// when parity/digest blocks live outside `[group_start, group_start + blocks_per_group)`
    /// (for example, allocator-owned btrfs `.frankenfs-repair` `DATA` extents).
    pub validation_start_override: Option<BlockNumber>,
}

impl RepairGroupLayout {
    /// Construct a per-group tail layout.
    ///
    /// Tail reservation order:
    /// `validation blocks | repair blocks | descriptor slot A | descriptor slot B`
    pub fn new(
        group: GroupNumber,
        group_start: BlockNumber,
        blocks_per_group: u32,
        validation_block_count: u32,
        repair_block_count: u32,
    ) -> Result<Self> {
        let layout = Self {
            group,
            group_start,
            blocks_per_group,
            validation_block_count,
            repair_block_count,
            validation_start_override: None,
        };
        layout.validate_self()?;
        Ok(layout)
    }

    /// Construct a layout whose validation, repair, and descriptor blocks live in a
    /// detached contiguous region starting at `detached_validation_start`, disjoint
    /// from the source window `[group_start, group_start + blocks_per_group)`.
    pub fn with_detached_storage(
        group: GroupNumber,
        group_start: BlockNumber,
        blocks_per_group: u32,
        validation_block_count: u32,
        repair_block_count: u32,
        detached_validation_start: BlockNumber,
    ) -> Result<Self> {
        let layout = Self {
            group,
            group_start,
            blocks_per_group,
            validation_block_count,
            repair_block_count,
            validation_start_override: Some(detached_validation_start),
        };
        layout.validate_self()?;
        Ok(layout)
    }

    /// Validate internal arithmetic and disjointness invariants of `self`.
    pub fn validate_self(self) -> Result<()> {
        if self.blocks_per_group == 0 {
            return Err(FfsError::InvalidGeometry(
                "blocks_per_group must be > 0".to_owned(),
            ));
        }
        if self.repair_block_count == 0 {
            return Err(FfsError::InvalidGeometry(
                "repair_block_count must be > 0".to_owned(),
            ));
        }
        let group_end = self
            .group_start
            .0
            .checked_add(u64::from(self.blocks_per_group))
            .ok_or_else(|| {
                FfsError::InvalidGeometry(format!(
                    "group range overflows u64: group_start={} blocks_per_group={}",
                    self.group_start.0, self.blocks_per_group
                ))
            })?;

        let reserved = u64::from(self.validation_block_count)
            + u64::from(self.repair_block_count)
            + u64::from(REPAIR_DESC_SLOT_COUNT);
        if let Some(det_start) = self.validation_start_override {
            let det_end = det_start.0.checked_add(reserved).ok_or_else(|| {
                FfsError::InvalidGeometry(format!(
                    "detached repair storage overflows u64: start={} reserved={reserved}",
                    det_start.0
                ))
            })?;
            if self.group_start.0 < det_end && det_start.0 < group_end {
                return Err(FfsError::InvalidGeometry(format!(
                    "detached repair storage [{}, {det_end}) overlaps source group [{}, {group_end})",
                    det_start.0, self.group_start.0
                )));
            }
        } else if reserved > u64::from(self.blocks_per_group) {
            return Err(FfsError::InvalidGeometry(format!(
                "repair tail does not fit group: reserved={reserved} blocks_per_group={}",
                self.blocks_per_group
            )));
        }
        Ok(())
    }

    #[must_use]
    pub fn group_end_exclusive(self) -> u64 {
        self.group_start
            .0
            .saturating_add(u64::from(self.blocks_per_group))
    }

    /// Exclusive end block of the source data region for this group.
    #[must_use]
    pub fn source_end_exclusive(self) -> u64 {
        if self.validation_start_override.is_some() {
            self.group_end_exclusive()
        } else {
            self.validation_start_block().0
        }
    }

    /// Inclusive-start / exclusive-end bounds of the storage region holding
    /// validation, repair, and descriptor blocks.
    #[must_use]
    pub fn storage_bounds(self) -> (u64, u64) {
        self.validation_start_override.map_or_else(
            || (self.group_start.0, self.group_end_exclusive()),
            |det_start| {
                let end = det_start
                    .0
                    .saturating_add(u64::from(self.validation_block_count))
                    .saturating_add(u64::from(self.repair_block_count))
                    .saturating_add(u64::from(REPAIR_DESC_SLOT_COUNT));
                (det_start.0, end)
            },
        )
    }

    #[must_use]
    pub fn repair_start_block(self) -> BlockNumber {
        self.validation_start_override.map_or_else(
            || {
                let end = self.group_end_exclusive();
                BlockNumber(
                    end.saturating_sub(u64::from(REPAIR_DESC_SLOT_COUNT))
                        .saturating_sub(u64::from(self.repair_block_count)),
                )
            },
            |det_start| {
                BlockNumber(
                    det_start
                        .0
                        .saturating_add(u64::from(self.validation_block_count)),
                )
            },
        )
    }

    #[must_use]
    pub fn validation_start_block(self) -> BlockNumber {
        self.validation_start_override.unwrap_or_else(|| {
            BlockNumber(
                self.repair_start_block()
                    .0
                    .saturating_sub(u64::from(self.validation_block_count)),
            )
        })
    }

    #[must_use]
    pub fn descriptor_blocks(self) -> [BlockNumber; REPAIR_DESC_SLOT_COUNT_USIZE] {
        let (_, end) = self.storage_bounds();
        [
            BlockNumber(end.saturating_sub(2)),
            BlockNumber(end.saturating_sub(1)),
        ]
    }
}

/// Storage facade for one block group's repair metadata.
pub struct RepairGroupStorage<'a> {
    device: &'a dyn BlockDevice,
    layout: RepairGroupLayout,
}

/// Strict descriptor admission for an externally excluded raw-symbol refresh.
///
/// This reports descriptor integrity, not source freshness or parity health.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRefreshAdmission {
    /// Highest admitted descriptor, or the expected bootstrap when both slots are zero.
    pub descriptor: RepairGroupDescExt,
    /// Both complete descriptor blocks were zero.
    pub pristine: bool,
    /// Checked successor of the highest admitted descriptor generation.
    pub next_generation: u64,
    /// The highest generation has a valid committed integrity manifest.
    pub committed: bool,
}

impl<'a> RepairGroupStorage<'a> {
    #[must_use]
    pub fn new(device: &'a dyn BlockDevice, layout: RepairGroupLayout) -> Self {
        Self { device, layout }
    }

    #[must_use]
    pub fn layout(&self) -> RepairGroupLayout {
        self.layout
    }

    /// Read the active group descriptor extension.
    ///
    /// Raw parity requires a committed integrity manifest for the newest
    /// generation, without fallback to an older generation on parity damage.
    /// Framed parity chooses the newest generation whose symbol blocks validate.
    /// If no symbol generation exists yet and the newest descriptor has
    /// generation 0, returns that bootstrap descriptor.
    pub fn read_group_desc_ext(&self, cx: &Cx) -> Result<RepairGroupDescExt> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        let candidates = self.read_descriptor_candidates(cx)?;
        if candidates.is_empty() {
            return Err(FfsError::NotFound(format!(
                "repair descriptor missing for group {}",
                self.layout.group.0
            )));
        }

        let newest = &candidates[0].1;
        if integrity::is_raw(self, newest)? {
            self.validate_desc_layout(newest)?;
            if newest.repair_generation == 0 {
                return Ok(newest.clone());
            }
            return integrity::read_generation(self, cx, false).map(|(desc, _)| desc);
        }

        for (_slot, desc) in &candidates {
            match self.read_symbols_for_desc(cx, desc) {
                Ok(_) => return Ok(desc.clone()),
                Err(error @ (FfsError::Cancelled | FfsError::MvccConflict { .. })) => {
                    return Err(error);
                }
                Err(_) => {}
            }
        }

        let (_slot, newest) = &candidates[0];
        self.validate_desc_layout(newest)?;
        if newest.repair_generation == 0 {
            return Ok(newest.clone());
        }

        Err(FfsError::RepairFailed(format!(
            "no fully-valid repair generation for group {}",
            self.layout.group.0
        )))
    }

    /// Write a descriptor extension to the inactive descriptor slot.
    ///
    /// The caller controls generation monotonicity. This helper enforces that
    /// generations never regress relative to the newest readable descriptor.
    pub fn write_group_desc_ext(&self, cx: &Cx, new_ext: &RepairGroupDescExt) -> Result<()> {
        self.validate_desc_layout(new_ext)?;

        let candidates = self.read_descriptor_candidates(cx)?;
        let target_slot = if let Some((active_slot, active_desc)) = candidates.first() {
            if new_ext.repair_generation < active_desc.repair_generation {
                return Err(FfsError::RepairFailed(format!(
                    "descriptor generation regression for group {}: new={} active={}",
                    self.layout.group.0, new_ext.repair_generation, active_desc.repair_generation
                )));
            }
            1usize.saturating_sub(*active_slot)
        } else {
            0
        };

        let block_size = self.block_size_usize()?;
        if block_size < RepairGroupDescExt::SIZE {
            return Err(FfsError::RepairFailed(format!(
                "block size too small for RepairGroupDescExt: block_size={} required={}",
                block_size,
                RepairGroupDescExt::SIZE
            )));
        }

        let mut block = vec![0_u8; block_size];
        block[..RepairGroupDescExt::SIZE].copy_from_slice(&new_ext.to_bytes());
        if candidates
            .iter()
            .any(|(_, desc)| desc.to_bytes() == new_ext.to_bytes())
        {
            integrity::preserve_manifest(self, cx, new_ext, &mut block)?;
        }
        self.device
            .write_block(cx, self.descriptor_block(target_slot)?, &block)
    }

    /// Read repair symbols for the active generation.
    ///
    /// Raw parity excludes invalid checksum buckets while preserving physical
    /// slot ESIs. A pending/unsealed newest generation fails closed. Framed
    /// parity retains its header-validated older-generation fallback.
    pub fn read_repair_symbols(&self, cx: &Cx) -> Result<SymbolBatch> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        let candidates = self.read_descriptor_candidates(cx)?;
        if candidates.is_empty() {
            return Err(FfsError::NotFound(format!(
                "repair descriptor missing for group {}",
                self.layout.group.0
            )));
        }

        let newest = &candidates[0].1;
        if integrity::is_raw(self, newest)? {
            self.validate_desc_layout(newest)?;
            if newest.repair_generation == 0 {
                return Ok(Vec::new());
            }
            return integrity::read_generation(self, cx, false).map(|(_, symbols)| symbols);
        }

        for (_slot, desc) in &candidates {
            match self.read_symbols_for_desc(cx, desc) {
                Ok(symbols) => return Ok(symbols),
                Err(error @ (FfsError::Cancelled | FfsError::MvccConflict { .. })) => {
                    return Err(error);
                }
                Err(_) => {}
            }
        }

        let (_slot, newest) = &candidates[0];
        self.validate_desc_layout(newest)?;
        if newest.repair_generation == 0 {
            return Ok(Vec::new());
        }

        Err(FfsError::RepairFailed(format!(
            "no fully-valid repair symbols for group {}",
            self.layout.group.0
        )))
    }

    /// Read the descriptor high-water mark for explicit regeneration.
    ///
    /// Unlike `read_group_desc_ext`, this does not authorize recovery. It can
    /// return an interrupted/pending generation; regenerate from independently
    /// trusted source data using a strictly higher generation, never reset to 0.
    pub fn read_refresh_descriptor(&self, cx: &Cx) -> Result<RepairGroupDescExt> {
        integrity::refresh_descriptor(self, cx)
    }

    /// Admit both complete raw descriptor slots without modifying storage.
    ///
    /// Every nonzero slot, including older generations, must be a canonical
    /// bootstrap, pending record, or committed manifest matching the expected
    /// full-block source geometry. Unknown or torn records are refused. This
    /// stricter lane leaves the existing tolerant recovery readers unchanged.
    /// The caller must exclude writers and separately validate source freshness.
    pub fn preflight_raw_refresh(
        &self,
        cx: &Cx,
        expected_bootstrap: &RepairGroupDescExt,
    ) -> Result<RawRefreshAdmission> {
        integrity::preflight_refresh(self, cx, expected_bootstrap)
    }

    /// Publish raw symbols directly into two wholly zero descriptor slots.
    ///
    /// The caller supplies a positive generation, retaining any higher durable
    /// ownership high-water mark outside these slots. No generation-zero record
    /// is written: both pending fences precede parity and committed publication.
    /// Nonzero slots, invalid geometry or symbols, and generation zero are
    /// refused before writes. The caller must exclude concurrent writers.
    pub fn initialize_raw_repair_symbols(
        &self,
        cx: &Cx,
        expected_bootstrap: &RepairGroupDescExt,
        symbols: &[(u32, Vec<u8>)],
        generation: u64,
    ) -> Result<()> {
        integrity::initialize(self, cx, expected_bootstrap, symbols, generation)
    }

    /// Read one committed raw generation together with its verified symbols.
    ///
    /// Media-unreadable parity may be omitted only on an explicitly degraded
    /// read. Checksummed buckets containing missing or damaged bytes are omitted
    /// in their entirety. Permissions, cancellation and descriptor I/O fail.
    pub fn read_verified_raw_generation(
        &self,
        cx: &Cx,
        tolerate_media_errors: bool,
    ) -> Result<(RepairGroupDescExt, SymbolBatch)> {
        integrity::read_generation(self, cx, tolerate_media_errors)
    }

    /// Read the sealed raw repair descriptor without reading parity buckets.
    pub fn read_verified_raw_descriptor(&self, cx: &Cx) -> Result<RepairGroupDescExt> {
        integrity::read_descriptor(self, cx)
    }

    /// Read and cryptographically BLAKE3-verify only the parity buckets that
    /// cover `needed_slots` (0-based offsets into the repair region), skipping
    /// buckets for untouched stripes while preserving full manifest/descriptor
    /// generation fencing.
    pub fn read_verified_raw_generation_for_slots(
        &self,
        cx: &Cx,
        tolerate_media_errors: bool,
        needed_slots: &std::collections::BTreeSet<u32>,
    ) -> Result<(RepairGroupDescExt, SymbolBatch)> {
        integrity::read_generation_for_slots(self, cx, tolerate_media_errors, needed_slots)
    }

    /// Revalidate raw-generation authority after decoding and before writeback.
    /// This is not exclusion against concurrent source or repair writers.
    pub fn ensure_verified_raw_generation(
        &self,
        cx: &Cx,
        expected: &RepairGroupDescExt,
    ) -> Result<()> {
        integrity::ensure_generation(self, cx, expected)
    }

    /// Durably publish repair symbols for `generation`.
    ///
    /// Raw parity first syncs a pending fence in both descriptor slots, writes
    /// and syncs parity, verifies readback against supplied bytes, then publishes
    /// and syncs both integrity manifests. A failed refresh stays unavailable
    /// until explicit regeneration. No additional image blocks are consumed.
    ///
    /// Framed-symbol sequence:
    /// 1. Write all symbol blocks with header generation = `generation`.
    /// 2. `sync()`
    /// 3. Write descriptor extension with `repair_generation = generation` to
    ///    inactive slot.
    /// 4. `sync()`
    pub fn write_repair_symbols(
        &self,
        cx: &Cx,
        symbols: &[(u32, Vec<u8>)],
        generation: u64,
    ) -> Result<()> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        let candidates = self.read_descriptor_candidates(cx)?;
        if let Some((_, newest)) = candidates.first()
            && integrity::is_raw(self, newest)?
        {
            return integrity::publish(self, cx, symbols, generation);
        }
        let current = self.read_group_desc_ext(cx)?;
        if generation <= current.repair_generation {
            return Err(FfsError::RepairFailed(format!(
                "generation must increase for group {}: new={} current={}",
                self.layout.group.0, generation, current.repair_generation
            )));
        }

        let mut next = current;
        next.repair_generation = generation;
        next.checksum = 0;

        self.write_symbols_for_desc(cx, &next, symbols)?;
        self.device.sync(cx)?;
        self.write_group_desc_ext(cx, &next)?;
        self.device.sync(cx)?;
        Ok(())
    }

    /// Revalidate captured source digests and persist their generation-bound
    /// [`SourceBlockDigestManifest`] (`FFSCDG01`) in the validation region.
    ///
    /// `source_digests` must come from the same source buffers used to encode the
    /// repair symbols. A changed, unreadable, or incomplete source block aborts
    /// before any manifest writes. Sources are checked even when no validation
    /// blocks are reserved; only manifest persistence is omitted in that case.
    /// Call before `write_repair_symbols(..., repair_generation)` so its sync
    /// seals both parity and digests. This check does not exclude concurrent
    /// writers; callers must retain their device's publication synchronization.
    ///
    /// Empty digests or a zero generation are a no-op.
    pub fn write_source_digests(
        &self,
        cx: &Cx,
        source_first_block: BlockNumber,
        source_digests: &[[u8; 32]],
        repair_generation: u64,
    ) -> Result<()> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        if source_digests.is_empty() || repair_generation == 0 {
            return Ok(());
        }
        let source_block_count = u32::try_from(source_digests.len())
            .map_err(|_| FfsError::RepairFailed("source digest count exceeds u32".to_owned()))?;
        let block_size_u32 = self.device.block_size();
        let block_size = self.block_size_usize()?;
        let needed_blocks = SourceBlockDigestManifest::required_validation_blocks(
            source_block_count,
            block_size_u32,
        );
        if self.layout.validation_block_count != 0
            && (needed_blocks == 0 || needed_blocks > self.layout.validation_block_count)
        {
            return Err(FfsError::RepairFailed(format!(
                "validation block region too small for group {}: needed={} reserved={}",
                self.layout.group.0, needed_blocks, self.layout.validation_block_count
            )));
        }
        let source_end = source_first_block
            .0
            .checked_add(u64::from(source_block_count))
            .ok_or_else(|| FfsError::RepairFailed("source digest range overflow".to_owned()))?;
        if source_first_block.0 < self.layout.group_start.0
            || source_end > self.layout.source_end_exclusive()
        {
            return Err(FfsError::RepairFailed(format!(
                "source digest range [{}, {}) outside group {} data region [{}, {})",
                source_first_block.0,
                source_end,
                self.layout.group.0,
                self.layout.group_start.0,
                self.layout.source_end_exclusive()
            )));
        }

        let source_blocks: Vec<BlockNumber> = (0..source_block_count)
            .map(|i| BlockNumber(source_first_block.0 + u64::from(i)))
            .collect();
        let reads = Self::read_blocks_parallel(self.device, cx, &source_blocks);
        for ((block, read), expected) in source_blocks.iter().zip(reads).zip(source_digests) {
            cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
            let buf = read?;
            if buf.len() != block_size || blake3::hash(buf.as_slice()).as_bytes() != expected {
                return Err(FfsError::Corruption {
                    block: block.0,
                    detail: "source changed during repair refresh".to_owned(),
                });
            }
        }
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        if self.layout.validation_block_count == 0 {
            return Ok(());
        }
        let digest_table: Vec<u8> = source_digests.iter().flatten().copied().collect();

        let mut header_prefix = [0_u8; 32];
        header_prefix[0..8].copy_from_slice(SourceBlockDigestManifest::MAGIC);
        header_prefix[8..12].copy_from_slice(&self.layout.group.0.to_le_bytes());
        header_prefix[12..16].copy_from_slice(&source_block_count.to_le_bytes());
        header_prefix[16..24].copy_from_slice(&source_first_block.0.to_le_bytes());
        header_prefix[24..32].copy_from_slice(&repair_generation.to_le_bytes());
        let mac = SourceBlockDigestManifest::compute_mac(&header_prefix, &digest_table);

        let val_blocks_usize =
            usize::try_from(self.layout.validation_block_count).map_err(|_| {
                FfsError::RepairFailed("validation_block_count exceeds usize".to_owned())
            })?;
        let total_capacity = val_blocks_usize.checked_mul(block_size).ok_or_else(|| {
            FfsError::RepairFailed("validation byte capacity overflow".to_owned())
        })?;
        let mut raw = vec![0_u8; total_capacity];
        raw[0..32].copy_from_slice(&header_prefix);
        raw[32..64].copy_from_slice(&mac);
        raw[64..64 + digest_table.len()].copy_from_slice(&digest_table);

        let val_start = self.layout.validation_start_block().0;
        for idx in 0..val_blocks_usize {
            cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
            let start = idx * block_size;
            let end = start + block_size;
            self.device
                .write_block(cx, BlockNumber(val_start + idx as u64), &raw[start..end])?;
        }
        Ok(())
    }

    /// Read the verified [`SourceBlockDigestManifest`] matching `expected_generation`.
    ///
    /// Returns `Ok(None)` when no validation blocks are reserved, the region is
    /// unpopulated, the stored generation differs from `expected_generation`, or
    /// the manifest MAC itself is unreadable/corrupt (allowing metadata-CRC scrub
    /// and RaptorQ recovery to proceed rather than aborting validator construction).
    /// Cancellation and snapshot conflicts propagate: an incomplete view must
    /// not silently discard otherwise authoritative source-block checksums.
    pub fn read_source_digests_for_generation(
        &self,
        cx: &Cx,
        expected_source_first: BlockNumber,
        expected_source_count: u32,
        expected_generation: u64,
    ) -> Result<Option<Vec<[u8; 32]>>> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        if self.layout.validation_block_count == 0
            || expected_source_count == 0
            || expected_generation == 0
        {
            return Ok(None);
        }
        let needed_blocks = SourceBlockDigestManifest::required_validation_blocks(
            expected_source_count,
            self.device.block_size(),
        );
        if needed_blocks == 0 || needed_blocks > self.layout.validation_block_count {
            return Ok(None);
        }
        let block_size = self.block_size_usize()?;
        let val_start = self.layout.validation_start_block();
        let first_buf = match self.device.read_block(cx, val_start) {
            Ok(buf) => buf,
            Err(error @ (FfsError::Cancelled | FfsError::MvccConflict { .. })) => {
                return Err(error);
            }
            Err(_) => return Ok(None),
        };
        let first_slice = first_buf.as_slice();
        if first_slice.len() < SourceBlockDigestManifest::HEADER_SIZE
            || &first_slice[0..8] != SourceBlockDigestManifest::MAGIC
        {
            return Ok(None);
        }
        let group = u32::from_le_bytes([
            first_slice[8],
            first_slice[9],
            first_slice[10],
            first_slice[11],
        ]);
        let count = u32::from_le_bytes([
            first_slice[12],
            first_slice[13],
            first_slice[14],
            first_slice[15],
        ]);
        let first_block = u64::from_le_bytes(
            first_slice[16..24]
                .try_into()
                .expect("8-byte slice for source_first_block"),
        );
        let generation = u64::from_le_bytes(
            first_slice[24..32]
                .try_into()
                .expect("8-byte slice for repair_generation"),
        );
        if group != self.layout.group.0
            || count != expected_source_count
            || first_block != expected_source_first.0
            || generation != expected_generation
        {
            return Ok(None);
        }
        let Ok(needed_usize) = usize::try_from(needed_blocks) else {
            return Ok(None);
        };
        let Ok(count_usize) = usize::try_from(expected_source_count) else {
            return Ok(None);
        };
        let total_needed_bytes =
            SourceBlockDigestManifest::HEADER_SIZE.saturating_add(count_usize.saturating_mul(32));
        let Some(buf_cap) = needed_usize.checked_mul(block_size) else {
            return Ok(None);
        };
        if total_needed_bytes > buf_cap {
            return Ok(None);
        }
        let mut raw = Vec::with_capacity(buf_cap);
        raw.extend_from_slice(first_slice);
        if needed_usize > 1 {
            let rest_blocks: Vec<BlockNumber> = (1..needed_usize)
                .map(|idx| BlockNumber(val_start.0 + idx as u64))
                .collect();
            let reads = Self::read_blocks_parallel(self.device, cx, &rest_blocks);
            Self::check_read_interruptions(&reads)?;
            for read in reads {
                match read {
                    Ok(buf) => raw.extend_from_slice(buf.as_slice()),
                    Err(error @ (FfsError::Cancelled | FfsError::MvccConflict { .. })) => {
                        return Err(error);
                    }
                    Err(_) => return Ok(None),
                }
            }
        }
        if raw.len() < total_needed_bytes {
            return Ok(None);
        }
        let header_prefix: [u8; 32] = raw[0..32].try_into().expect("32-byte header prefix");
        let stored_mac: [u8; 32] = raw[32..64].try_into().expect("32-byte manifest mac");
        let digest_table = &raw[64..total_needed_bytes];
        if SourceBlockDigestManifest::compute_mac(&header_prefix, digest_table) != stored_mac {
            return Ok(None);
        }
        let (chunks, _) = digest_table.as_chunks::<32>();
        Ok(Some(chunks.to_vec()))
    }

    fn read_descriptor_candidates(&self, cx: &Cx) -> Result<Vec<(usize, RepairGroupDescExt)>> {
        let mut candidates = Vec::new();
        for slot in 0..REPAIR_DESC_SLOT_COUNT_USIZE {
            let block = self.descriptor_block(slot)?;
            let bytes = self.device.read_block(cx, block)?;
            let parse_region = bytes
                .as_slice()
                .get(..RepairGroupDescExt::SIZE)
                .ok_or_else(|| {
                    FfsError::RepairFailed(format!(
                        "descriptor block {} is too small for RepairGroupDescExt",
                        block.0
                    ))
                })?;
            if let Ok(desc) = RepairGroupDescExt::parse(parse_region) {
                candidates.push((slot, desc));
            }
        }
        candidates.sort_by_key(|(_slot, desc)| Reverse(desc.repair_generation));
        Ok(candidates)
    }

    /// The repair-symbol block numbers for `desc`, in ascending order.
    fn repair_block_numbers(desc: &RepairGroupDescExt) -> Vec<BlockNumber> {
        (0..desc.repair_block_count)
            .map(|i| BlockNumber(desc.repair_start_block.0 + u64::from(i)))
            .collect()
    }

    /// Read `blocks` across the rayon pool, returning per-block read results in
    /// the same order. The reads are independent; a blocking read parks its
    /// worker so the access latencies overlap up to pool size. Callers parse
    /// the results serially in order to preserve error/ordering semantics.
    fn read_blocks_parallel(
        device: &dyn BlockDevice,
        cx: &Cx,
        blocks: &[BlockNumber],
    ) -> Vec<Result<BlockBuf>> {
        use rayon::prelude::{IntoParallelRefIterator, ParallelIterator};
        blocks
            .par_iter()
            .map(|&block| device.read_block(cx, block))
            .collect()
    }

    /// An interruption anywhere in an already-read batch invalidates the view.
    /// Check it before format/media errors can select an older generation or
    /// discard an optional manifest without ever examining a later result.
    fn check_read_interruptions(reads: &[Result<BlockBuf>]) -> Result<()> {
        for read in reads {
            match read {
                Err(FfsError::Cancelled) => return Err(FfsError::Cancelled),
                Err(FfsError::MvccConflict { tx, block }) => {
                    return Err(FfsError::MvccConflict {
                        tx: *tx,
                        block: *block,
                    });
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn read_symbols_for_desc(&self, cx: &Cx, desc: &RepairGroupDescExt) -> Result<SymbolBatch> {
        self.validate_desc_layout(desc)?;
        let block_size = self.block_size_usize()?;
        let symbol_size = usize::from(desc.symbol_size);
        if symbol_size == 0 {
            return Err(FfsError::RepairFailed(format!(
                "symbol_size is zero for group {}",
                self.layout.group.0
            )));
        }
        if Self::raw_symbol_mode(block_size, symbol_size) {
            let (current, symbols) = integrity::read_generation(self, cx, false)?;
            if current.to_bytes() != desc.to_bytes() {
                return Err(FfsError::RepairFailed(
                    "repair generation changed during symbol loading".to_owned(),
                ));
            }
            return Ok(symbols);
        }
        if block_size <= RepairBlockHeader::SIZE {
            return Err(FfsError::RepairFailed(format!(
                "block size too small for RepairBlockHeader payload: block_size={} header={}",
                block_size,
                RepairBlockHeader::SIZE
            )));
        }
        let payload_capacity = block_size - RepairBlockHeader::SIZE;

        // The per-block reads are independent; only the parse below threads
        // `next_expected_esi` and the empty-tail check. Read every repair block
        // across the rayon pool (a blocking read parks its worker, so the access
        // latencies overlap up to pool size), then parse serially in block
        // order. Interruptions invalidate the entire view before an earlier
        // format/media failure can trigger older-generation fallback. Other
        // errors retain their block ordering (I/O-overlap, bd-g5v1s family).
        let blocks = Self::repair_block_numbers(desc);
        let reads = Self::read_blocks_parallel(self.device, cx, &blocks);
        Self::check_read_interruptions(&reads)?;

        let mut out = Vec::new();
        let mut next_expected_esi = Some(u32::from(desc.source_block_count));
        let mut empty_tail_started = false;
        for (read, &block_num) in reads.into_iter().zip(blocks.iter()) {
            let block = read?;
            let (mut block_symbols, next_esi) = self.read_symbol_block(
                block.as_slice(),
                block_num,
                desc,
                payload_capacity,
                symbol_size,
                next_expected_esi,
            )?;
            if block_symbols.is_empty() {
                empty_tail_started = true;
            } else if empty_tail_started {
                return Err(FfsError::RepairFailed(format!(
                    "non-empty repair symbols after empty tail at block {}",
                    block_num.0
                )));
            }
            out.append(&mut block_symbols);
            next_expected_esi = next_esi;
        }

        Ok(out)
    }

    fn read_symbol_block(
        &self,
        bytes: &[u8],
        block_num: BlockNumber,
        desc: &RepairGroupDescExt,
        payload_capacity: usize,
        symbol_size: usize,
        next_expected_esi: Option<u32>,
    ) -> Result<(SymbolBatch, Option<u32>)> {
        let header = RepairBlockHeader::parse(bytes).map_err(|err| {
            FfsError::RepairFailed(format!(
                "group {} generation {} block {} header parse failed: {err}",
                self.layout.group.0, desc.repair_generation, block_num.0
            ))
        })?;

        if header.block_group != self.layout.group {
            return Err(FfsError::RepairFailed(format!(
                "group mismatch at block {}: header_group={} expected_group={}",
                block_num.0, header.block_group.0, self.layout.group.0
            )));
        }
        if header.repair_generation != desc.repair_generation {
            return Err(FfsError::RepairFailed(format!(
                "generation mismatch at block {}: header={} expected={}",
                block_num.0, header.repair_generation, desc.repair_generation
            )));
        }
        if header.symbol_size != desc.symbol_size {
            return Err(FfsError::RepairFailed(format!(
                "symbol_size mismatch at block {}: header={} expected={}",
                block_num.0, header.symbol_size, desc.symbol_size
            )));
        }

        let payload_size = header.payload_size();
        if payload_size > payload_capacity {
            return Err(FfsError::RepairFailed(format!(
                "payload overflow at block {}: payload_size={} capacity={}",
                block_num.0, payload_size, payload_capacity
            )));
        }

        if let Some(expected) = next_expected_esi
            && header.first_esi != expected
        {
            return Err(FfsError::RepairFailed(format!(
                "non-contiguous ESI at block {}: first_esi={} expected={}",
                block_num.0, header.first_esi, expected
            )));
        }

        let mut out = Vec::with_capacity(usize::from(header.symbol_count));
        for i in 0..usize::from(header.symbol_count) {
            let start = RepairBlockHeader::SIZE + i * symbol_size;
            let end = start + symbol_size;
            let symbol = bytes.get(start..end).ok_or_else(|| {
                FfsError::RepairFailed(format!(
                    "symbol slice out of bounds at block {}: start={} end={} len={}",
                    block_num.0,
                    start,
                    end,
                    bytes.len()
                ))
            })?;
            let esi = header
                .first_esi
                .checked_add(u32::try_from(i).map_err(|_| {
                    FfsError::RepairFailed(format!(
                        "ESI index does not fit u32 at block {}",
                        block_num.0
                    ))
                })?)
                .ok_or_else(|| {
                    FfsError::RepairFailed(format!("ESI overflow at block {}", block_num.0))
                })?;
            out.push((esi, symbol.to_vec()));
        }

        let next_esi = Some(
            header
                .first_esi
                .checked_add(u32::from(header.symbol_count))
                .ok_or_else(|| {
                    FfsError::RepairFailed(format!("ESI range overflow at block {}", block_num.0))
                })?,
        );
        Ok((out, next_esi))
    }

    fn write_symbols_for_desc(
        &self,
        cx: &Cx,
        desc: &RepairGroupDescExt,
        symbols: &[(u32, Vec<u8>)],
    ) -> Result<()> {
        self.validate_desc_layout(desc)?;
        let block_size = self.block_size_usize()?;
        if block_size <= RepairBlockHeader::SIZE {
            return Err(FfsError::RepairFailed(format!(
                "block size too small for RepairBlockHeader payload: block_size={} header={}",
                block_size,
                RepairBlockHeader::SIZE
            )));
        }

        let symbol_size = usize::from(desc.symbol_size);
        if symbol_size == 0 {
            return Err(FfsError::RepairFailed(format!(
                "symbol_size is zero for group {}",
                self.layout.group.0
            )));
        }
        if Self::raw_symbol_mode(block_size, symbol_size) {
            return self.write_raw_symbols(cx, desc, symbols, block_size, symbol_size);
        }

        let payload_capacity = block_size - RepairBlockHeader::SIZE;
        let symbols_per_block = payload_capacity / symbol_size;
        if symbols_per_block == 0 {
            return Err(FfsError::RepairFailed(format!(
                "symbol_size {symbol_size} exceeds per-block payload capacity {payload_capacity}"
            )));
        }

        let max_symbols = symbols_per_block
            .checked_mul(usize::try_from(desc.repair_block_count).map_err(|_| {
                FfsError::RepairFailed(format!(
                    "repair_block_count {} does not fit usize",
                    desc.repair_block_count
                ))
            })?)
            .ok_or_else(|| FfsError::RepairFailed("max symbol count overflow".to_owned()))?;
        if symbols.len() > max_symbols {
            return Err(FfsError::RepairFailed(format!(
                "too many symbols for reserved region: symbols={} capacity={}",
                symbols.len(),
                max_symbols
            )));
        }

        Self::validate_symbol_input(desc, symbols, symbol_size)?;

        let mut cursor = 0usize;
        let mut next_esi = match symbols.first() {
            Some((esi, _)) => *esi,
            None => u32::from(desc.source_block_count),
        };
        for block_index in 0..desc.repair_block_count {
            let remaining = symbols.len().saturating_sub(cursor);
            let count = remaining.min(symbols_per_block);
            let first_esi = if count > 0 {
                symbols[cursor].0
            } else {
                next_esi
            };
            let block_num = BlockNumber(desc.repair_start_block.0 + u64::from(block_index));
            self.write_symbol_block(
                cx,
                block_num,
                desc,
                first_esi,
                &symbols[cursor..cursor + count],
            )?;

            cursor += count;
            if count > 0 {
                next_esi = symbols[cursor - 1].0.checked_add(1).ok_or_else(|| {
                    FfsError::RepairFailed(format!("ESI overflow after block {}", block_num.0))
                })?;
            }
        }

        Ok(())
    }

    fn write_raw_symbols(
        &self,
        cx: &Cx,
        desc: &RepairGroupDescExt,
        symbols: &[(u32, Vec<u8>)],
        block_size: usize,
        symbol_size: usize,
    ) -> Result<()> {
        Self::validate_symbol_input(desc, symbols, symbol_size)?;
        if symbol_size > block_size {
            return Err(FfsError::RepairFailed(format!(
                "raw symbol_size {symbol_size} exceeds block_size {block_size}"
            )));
        }
        if symbols.len()
            > usize::try_from(desc.repair_block_count).map_err(|_| {
                FfsError::RepairFailed("repair_block_count does not fit usize".to_owned())
            })?
        {
            return Err(FfsError::RepairFailed(format!(
                "too many raw symbols for reserved region: symbols={} capacity={}",
                symbols.len(),
                desc.repair_block_count
            )));
        }
        for block_index in 0..desc.repair_block_count {
            let mut block = vec![0_u8; block_size];
            let idx = usize::try_from(block_index).map_err(|_| {
                FfsError::RepairFailed(format!("block index {block_index} does not fit usize"))
            })?;
            if idx < symbols.len() {
                block[..symbol_size].copy_from_slice(&symbols[idx].1);
            }

            let block_num = BlockNumber(desc.repair_start_block.0 + u64::from(block_index));
            self.device.write_block(cx, block_num, &block)?;
        }

        Ok(())
    }

    fn validate_symbol_input(
        desc: &RepairGroupDescExt,
        symbols: &[(u32, Vec<u8>)],
        symbol_size: usize,
    ) -> Result<()> {
        let expected_first_esi = u32::from(desc.source_block_count);
        if let Some((first_esi, _)) = symbols.first()
            && *first_esi != expected_first_esi
        {
            return Err(FfsError::RepairFailed(format!(
                "repair symbol stream must start at ESI {expected_first_esi} (got {first_esi})"
            )));
        }

        for (idx, (esi, data)) in symbols.iter().enumerate() {
            if data.len() != symbol_size {
                return Err(FfsError::RepairFailed(format!(
                    "symbol size mismatch at index {} (esi={}): got={} expected={}",
                    idx,
                    esi,
                    data.len(),
                    symbol_size
                )));
            }
            if idx > 0 {
                let expected = symbols[idx - 1].0.checked_add(1).ok_or_else(|| {
                    FfsError::RepairFailed("ESI overflow while validating input".to_owned())
                })?;
                if *esi != expected {
                    return Err(FfsError::RepairFailed(format!(
                        "non-contiguous ESI input at index {idx}: got={esi} expected={expected}"
                    )));
                }
            }
        }
        Ok(())
    }

    fn write_symbol_block(
        &self,
        cx: &Cx,
        block_num: BlockNumber,
        desc: &RepairGroupDescExt,
        first_esi: u32,
        chunk: &[(u32, Vec<u8>)],
    ) -> Result<()> {
        let block_size = self.block_size_usize()?;
        let symbol_size = usize::from(desc.symbol_size);
        let symbol_count = u16::try_from(chunk.len()).map_err(|_| {
            FfsError::RepairFailed(format!(
                "symbol_count {} exceeds u16 at block {}",
                chunk.len(),
                block_num.0
            ))
        })?;
        let header = RepairBlockHeader {
            first_esi,
            symbol_count,
            symbol_size: desc.symbol_size,
            block_group: self.layout.group,
            repair_generation: desc.repair_generation,
            checksum: 0,
        };

        let mut block = vec![0_u8; block_size];
        block[..RepairBlockHeader::SIZE].copy_from_slice(&header.to_bytes());
        for (local_idx, (_esi, data)) in chunk.iter().enumerate() {
            let payload_start = RepairBlockHeader::SIZE + local_idx * symbol_size;
            let payload_end = payload_start + symbol_size;
            block[payload_start..payload_end].copy_from_slice(data);
        }
        self.device.write_block(cx, block_num, &block)
    }

    fn block_size_usize(&self) -> Result<usize> {
        usize::try_from(self.device.block_size())
            .map_err(|_| FfsError::RepairFailed("device block_size does not fit usize".to_owned()))
    }

    fn descriptor_block(&self, slot: usize) -> Result<BlockNumber> {
        if slot >= REPAIR_DESC_SLOT_COUNT_USIZE {
            return Err(FfsError::RepairFailed(format!(
                "descriptor slot {slot} out of range [0, {REPAIR_DESC_SLOT_COUNT_USIZE})"
            )));
        }
        let blocks = self.layout.descriptor_blocks();
        if blocks[0] == blocks[1] {
            return Err(FfsError::RepairFailed(format!(
                "descriptor slots alias for group {} at block {}",
                self.layout.group.0, blocks[0].0
            )));
        }
        let (storage_start, storage_end) = if self.layout.validation_start_override.is_some() {
            let group_start = self.layout.group_start.0;
            let group_end = self.layout.group_end_exclusive();
            let (det_start, det_end) = self.layout.storage_bounds();
            if group_start < det_end && det_start < group_end {
                return Err(FfsError::RepairFailed(format!(
                    "detached repair storage [{det_start}, {det_end}) overlaps group {} range [{group_start}, {group_end})",
                    self.layout.group.0
                )));
            }
            (det_start, det_end)
        } else {
            (self.layout.group_start.0, self.layout.group_end_exclusive())
        };
        for block in blocks {
            if block.0 < storage_start || block.0 >= storage_end {
                return Err(FfsError::RepairFailed(format!(
                    "descriptor block {} outside group {} range [{}, {})",
                    block.0, self.layout.group.0, storage_start, storage_end
                )));
            }
        }
        Ok(blocks[slot])
    }

    fn validate_desc_layout(&self, desc: &RepairGroupDescExt) -> Result<()> {
        let expected_start = self.layout.repair_start_block();
        if desc.repair_start_block != expected_start {
            return Err(FfsError::RepairFailed(format!(
                "repair_start_block mismatch for group {}: desc={} expected={}",
                self.layout.group.0, desc.repair_start_block.0, expected_start.0
            )));
        }
        if desc.repair_block_count != self.layout.repair_block_count {
            return Err(FfsError::RepairFailed(format!(
                "repair_block_count mismatch for group {}: desc={} expected={}",
                self.layout.group.0, desc.repair_block_count, self.layout.repair_block_count
            )));
        }
        if desc.symbol_size == 0 {
            return Err(FfsError::RepairFailed(format!(
                "descriptor symbol_size is zero for group {}",
                self.layout.group.0
            )));
        }
        Ok(())
    }

    #[must_use]
    fn raw_symbol_mode(block_size: usize, symbol_size: usize) -> bool {
        symbol_size > block_size.saturating_sub(RepairBlockHeader::SIZE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ffs_block::BlockBuf;
    use parking_lot::Mutex;
    use proptest::prelude::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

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
            if block.0 >= self.block_count {
                return Err(FfsError::Format(format!(
                    "read out of range: block={} block_count={}",
                    block.0, self.block_count
                )));
            }
            let bytes = self
                .blocks
                .lock()
                .get(&block.0)
                .cloned()
                .unwrap_or_else(|| vec![0_u8; self.block_size as usize]);
            Ok(BlockBuf::new(bytes))
        }

        fn write_block(&self, _cx: &Cx, block: BlockNumber, data: &[u8]) -> Result<()> {
            if block.0 >= self.block_count {
                return Err(FfsError::Format(format!(
                    "write out of range: block={} block_count={}",
                    block.0, self.block_count
                )));
            }
            if data.len() != self.block_size as usize {
                return Err(FfsError::Format(format!(
                    "write size mismatch: got={} expected={}",
                    data.len(),
                    self.block_size
                )));
            }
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

    fn make_desc(
        layout: RepairGroupLayout,
        generation: u64,
        symbol_size: u16,
    ) -> RepairGroupDescExt {
        RepairGroupDescExt {
            transfer_length: u64::from(symbol_size) * 8,
            symbol_size,
            source_block_count: 8,
            sub_blocks: 1,
            symbol_alignment: 4,
            repair_start_block: layout.repair_start_block(),
            repair_block_count: layout.repair_block_count,
            repair_generation: generation,
            checksum: 0,
        }
    }

    fn make_symbols(first_esi: u32, count: usize, symbol_size: usize) -> Vec<(u32, Vec<u8>)> {
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let esi = first_esi + u32::try_from(i).expect("i fits u32");
            let mut payload = vec![0_u8; symbol_size];
            for (j, byte) in payload.iter_mut().enumerate() {
                *byte = u8::try_from((esi as usize + j * 17 + 11) % 251)
                    .expect("value is always < 251");
            }
            out.push((esi, payload));
        }
        out
    }

    #[test]
    fn layout_places_regions_at_group_tail() {
        let layout =
            RepairGroupLayout::new(GroupNumber(2), BlockNumber(64), 32, 2, 5).expect("layout");
        assert_eq!(layout.validation_start_block(), BlockNumber(87));
        assert_eq!(layout.repair_start_block(), BlockNumber(89));
        assert_eq!(
            layout.descriptor_blocks(),
            [BlockNumber(94), BlockNumber(95)]
        );
    }

    #[derive(Clone, Copy)]
    enum ReadFault {
        Io,
        Cancelled,
        Snapshot,
    }

    struct FaultDevice<'a> {
        inner: &'a MemBlockDevice,
        block: BlockNumber,
        fault: ReadFault,
        fail_once: bool,
        preceding_media: Option<BlockNumber>,
        fault_reads: AtomicUsize,
        reads: Mutex<Vec<BlockNumber>>,
    }

    impl BlockDevice for FaultDevice<'_> {
        fn read_block(&self, cx: &Cx, block: BlockNumber) -> Result<BlockBuf> {
            self.reads.lock().push(block);
            if block == self.block
                && (self.fault_reads.fetch_add(1, Ordering::Relaxed) == 0 || !self.fail_once)
            {
                return Err(match self.fault {
                    ReadFault::Io => std::io::Error::other("manifest media failure").into(),
                    ReadFault::Cancelled => FfsError::Cancelled,
                    ReadFault::Snapshot => FfsError::MvccConflict {
                        tx: 73,
                        block: block.0,
                    },
                });
            }
            if Some(block) == self.preceding_media {
                return Err(std::io::Error::other("preceding media failure").into());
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

    #[test]
    fn source_digest_manifest_interruptions_propagate_in_header_and_continuation() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 128);
        let layout =
            RepairGroupLayout::new(GroupNumber(0), BlockNumber(0), 32, 3, 4).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);
        let digests: Vec<[u8; 32]> = (0_u8..16)
            .map(|index| {
                let source = [index; 256];
                device
                    .write_block(&cx, BlockNumber(u64::from(index)), &source)
                    .expect("source");
                *blake3::hash(&source).as_bytes()
            })
            .collect();
        storage
            .write_source_digests(&cx, BlockNumber(0), &digests, 7)
            .expect("three-block digest manifest");
        assert_eq!(
            storage
                .read_source_digests_for_generation(&cx, BlockNumber(0), 16, 7)
                .expect("verified manifest"),
            Some(digests)
        );
        let original = device.blocks.lock().clone();
        let header = layout.validation_start_block();
        for (block, preceding_media) in [
            (header, None),
            (BlockNumber(header.0 + 1), None),
            (BlockNumber(header.0 + 2), Some(BlockNumber(header.0 + 1))),
        ] {
            for fault in [ReadFault::Io, ReadFault::Cancelled, ReadFault::Snapshot] {
                let interrupted = FaultDevice {
                    inner: &device,
                    block,
                    fault,
                    fail_once: false,
                    preceding_media,
                    fault_reads: AtomicUsize::new(0),
                    reads: Mutex::new(Vec::new()),
                };
                let result = RepairGroupStorage::new(&interrupted, layout)
                    .read_source_digests_for_generation(&cx, BlockNumber(0), 16, 7);
                match fault {
                    ReadFault::Io => {
                        assert!(result.expect("media failure remains optional").is_none());
                    }
                    ReadFault::Cancelled => assert!(matches!(result, Err(FfsError::Cancelled))),
                    ReadFault::Snapshot => assert!(matches!(
                        result,
                        Err(FfsError::MvccConflict { tx: 73, block: failed }) if failed == block.0
                    )),
                }
                assert_eq!(
                    interrupted.reads.lock().len(),
                    if block == header { 1 } else { 3 }
                );
                assert_eq!(interrupted.fault_reads.load(Ordering::Relaxed), 1);
                assert_eq!(*device.blocks.lock(), original);
            }
        }
    }

    #[test]
    fn storage_round_trip_symbols_and_generation_commit() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 128);
        let layout =
            RepairGroupLayout::new(GroupNumber(0), BlockNumber(0), 32, 0, 4).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);

        let bootstrap = make_desc(layout, 0, 32);
        storage
            .write_group_desc_ext(&cx, &bootstrap)
            .expect("write bootstrap descriptor");

        let symbols = make_symbols(
            u32::from(bootstrap.source_block_count),
            10,
            usize::from(bootstrap.symbol_size),
        );
        storage
            .write_repair_symbols(&cx, &symbols, 1)
            .expect("write repair symbols");

        let active_desc = storage.read_group_desc_ext(&cx).expect("active desc");
        assert_eq!(
            active_desc.repair_generation, 1,
            "group={} expected generation=1 got={}",
            layout.group.0, active_desc.repair_generation
        );

        let round_trip = storage.read_repair_symbols(&cx).expect("read symbols");
        assert_eq!(
            round_trip, symbols,
            "group={} generation={} repair_start={}",
            layout.group.0, active_desc.repair_generation, active_desc.repair_start_block.0
        );
    }

    #[test]
    fn storage_prefers_latest_fully_valid_generation() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 128);
        let layout =
            RepairGroupLayout::new(GroupNumber(1), BlockNumber(32), 32, 0, 3).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);

        let bootstrap = make_desc(layout, 0, 32);
        storage
            .write_group_desc_ext(&cx, &bootstrap)
            .expect("write bootstrap descriptor");

        let symbols_g1 = make_symbols(
            u32::from(bootstrap.source_block_count),
            6,
            usize::from(bootstrap.symbol_size),
        );
        storage
            .write_repair_symbols(&cx, &symbols_g1, 1)
            .expect("publish generation 1");

        let mut desc_g2 = storage.read_group_desc_ext(&cx).expect("read generation 1");
        desc_g2.repair_generation = 2;
        // Publish a higher-generation descriptor without committing generation-2
        // symbol blocks. Reader should keep generation 1 as latest fully-valid.
        storage
            .write_group_desc_ext(&cx, &desc_g2)
            .expect("publish descriptor-only generation 2 update");

        let active = storage
            .read_group_desc_ext(&cx)
            .expect("fallback descriptor");
        assert_eq!(
            active.repair_generation, 1,
            "group={} expected fallback to generation 1 after descriptor-only generation 2 publish",
            layout.group.0
        );
        let read_back = storage.read_repair_symbols(&cx).expect("fallback symbols");
        assert_eq!(
            read_back, symbols_g1,
            "group={} expected symbol payload from generation 1",
            layout.group.0
        );
    }

    #[test]
    fn storage_framed_generation_fallback_never_discards_read_interruptions() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 128);
        let layout =
            RepairGroupLayout::new(GroupNumber(1), BlockNumber(32), 32, 0, 3).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);
        let bootstrap = make_desc(layout, 0, 32);
        storage
            .write_group_desc_ext(&cx, &bootstrap)
            .expect("bootstrap");
        let symbols = make_symbols(8, 6, 32);
        storage
            .write_repair_symbols(&cx, &symbols, 1)
            .expect("generation 1");
        let mut newer = storage
            .read_group_desc_ext(&cx)
            .expect("generation 1 descriptor");
        newer.repair_generation = 2;
        storage
            .write_group_desc_ext(&cx, &newer)
            .expect("descriptor-only generation 2");
        let original = device.blocks.lock().clone();

        for offset in [0, 1] {
            let block = BlockNumber(layout.repair_start_block().0 + offset);
            for fault in [ReadFault::Io, ReadFault::Cancelled, ReadFault::Snapshot] {
                for descriptor_only in [false, true] {
                    let interrupted = FaultDevice {
                        inner: &device,
                        block,
                        fault,
                        fail_once: true,
                        preceding_media: None,
                        fault_reads: AtomicUsize::new(0),
                        reads: Mutex::new(Vec::new()),
                    };
                    let view = RepairGroupStorage::new(&interrupted, layout);
                    let result = if descriptor_only {
                        view.read_group_desc_ext(&cx)
                            .map(|desc| desc.repair_generation)
                    } else {
                        view.read_repair_symbols(&cx).map(|actual| {
                            assert_eq!(actual, symbols);
                            1
                        })
                    };
                    match fault {
                        ReadFault::Io => {
                            assert_eq!(result.expect("genuine failure can fall back"), 1);
                            assert_eq!(interrupted.fault_reads.load(Ordering::Relaxed), 2);
                        }
                        ReadFault::Cancelled => {
                            assert!(matches!(result, Err(FfsError::Cancelled)));
                            assert_eq!(interrupted.fault_reads.load(Ordering::Relaxed), 1);
                        }
                        ReadFault::Snapshot => {
                            assert!(matches!(
                                result,
                                Err(FfsError::MvccConflict { tx: 73, block: failed }) if failed == block.0
                            ));
                            assert_eq!(interrupted.fault_reads.load(Ordering::Relaxed), 1);
                        }
                    }
                    // A fault in a later parallel read must propagate even
                    // when the first block already mismatches generation 2.
                    // No second attempt may silently switch snapshot/generation.
                    assert_eq!(*device.blocks.lock(), original);
                }
            }
        }
    }

    #[test]
    fn storage_rejects_incomplete_generation_without_fallback() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 64);
        let layout =
            RepairGroupLayout::new(GroupNumber(3), BlockNumber(0), 16, 0, 2).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);

        let bootstrap = make_desc(layout, 0, 32);
        storage
            .write_group_desc_ext(&cx, &bootstrap)
            .expect("write bootstrap descriptor");

        let mut desc_g1 = bootstrap;
        desc_g1.repair_generation = 1;
        let symbols_g1 = make_symbols(
            u32::from(desc_g1.source_block_count),
            4,
            usize::from(desc_g1.symbol_size),
        );
        storage
            .write_symbols_for_desc(&cx, &desc_g1, &symbols_g1)
            .expect("write generation 1 symbol blocks");

        let torn_block = BlockNumber(desc_g1.repair_start_block.0 + 1);
        device
            .write_block(&cx, torn_block, &vec![0_u8; device.block_size() as usize])
            .expect("simulate torn write");
        storage
            .write_group_desc_ext(&cx, &desc_g1)
            .expect("publish torn generation 1 descriptor");

        let err = storage
            .read_repair_symbols(&cx)
            .expect_err("incomplete generation must fail");
        assert!(
            matches!(err, FfsError::RepairFailed(_)),
            "group={} generation={} torn_block={} expected RepairFailed, got {err:?}",
            layout.group.0,
            desc_g1.repair_generation,
            torn_block.0
        );
    }

    #[test]
    fn storage_rejects_corrupted_symbol_header_metadata() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 64);
        let layout =
            RepairGroupLayout::new(GroupNumber(4), BlockNumber(0), 16, 0, 2).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);

        let bootstrap = make_desc(layout, 0, 32);
        storage
            .write_group_desc_ext(&cx, &bootstrap)
            .expect("write bootstrap descriptor");

        let mut desc_g1 = bootstrap;
        desc_g1.repair_generation = 1;
        let symbols_g1 = make_symbols(
            u32::from(desc_g1.source_block_count),
            4,
            usize::from(desc_g1.symbol_size),
        );
        storage
            .write_symbols_for_desc(&cx, &desc_g1, &symbols_g1)
            .expect("write generation 1 symbol blocks");
        storage
            .write_group_desc_ext(&cx, &desc_g1)
            .expect("publish generation 1 descriptor");

        // Corrupt symbol header metadata (magic/checksum bytes) on the first
        // repair symbol block and verify we fail loudly.
        let corrupt_block = desc_g1.repair_start_block;
        let mut raw = device
            .read_block(&cx, corrupt_block)
            .expect("read symbol block")
            .as_slice()
            .to_vec();
        raw[0] ^= 0xFF;
        raw[24] ^= 0x01;
        device
            .write_block(&cx, corrupt_block, &raw)
            .expect("write corrupted symbol header");

        let err = storage
            .read_repair_symbols(&cx)
            .expect_err("corrupted symbol metadata must fail");
        let message = match err {
            FfsError::RepairFailed(message) => message,
            other => format!("expected RepairFailed, got {other:?}"),
        };
        assert!(
            message.contains("header parse failed")
                || message.contains("no fully-valid repair symbols"),
            "expected symbol-header validation failure, got: {message}"
        );
    }

    #[test]
    fn storage_rejects_non_empty_symbol_block_after_empty_tail() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(128, 64);
        let layout =
            RepairGroupLayout::new(GroupNumber(5), BlockNumber(0), 16, 0, 4).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);

        let bootstrap = make_desc(layout, 0, 32);
        storage
            .write_group_desc_ext(&cx, &bootstrap)
            .expect("write bootstrap descriptor");

        let symbols_g1 = make_symbols(
            u32::from(bootstrap.source_block_count),
            5,
            usize::from(bootstrap.symbol_size),
        );
        storage
            .write_repair_symbols(&cx, &symbols_g1, 1)
            .expect("write generation 1 symbol blocks");

        let active = storage
            .read_group_desc_ext(&cx)
            .expect("read active descriptor");
        let mut raw = device
            .read_block(&cx, active.repair_start_block)
            .expect("read first symbol block")
            .as_slice()
            .to_vec();
        let bogus_empty_prefix = RepairBlockHeader {
            first_esi: symbols_g1[3].0,
            symbol_count: 0,
            symbol_size: active.symbol_size,
            block_group: layout.group,
            repair_generation: active.repair_generation,
            checksum: 0,
        };
        raw[..RepairBlockHeader::SIZE].copy_from_slice(&bogus_empty_prefix.to_bytes());
        device
            .write_block(&cx, active.repair_start_block, &raw)
            .expect("write corrupted empty-prefix symbol block");

        let err = storage
            .read_repair_symbols(&cx)
            .expect_err("empty prefix before later symbols must fail");
        let message = match err {
            FfsError::RepairFailed(message) => message,
            other => format!("expected RepairFailed, got {other:?}"),
        };
        assert!(
            message.contains("empty tail") || message.contains("fully-valid"),
            "expected empty-tail validation failure, got: {message}"
        );
    }

    #[test]
    fn layout_rejects_zero_blocks_per_group() {
        let err = RepairGroupLayout::new(GroupNumber(0), BlockNumber(0), 0, 0, 1)
            .expect_err("zero blocks_per_group");
        assert!(matches!(err, FfsError::InvalidGeometry(_)));
    }

    #[test]
    fn layout_rejects_zero_repair_block_count() {
        let err = RepairGroupLayout::new(GroupNumber(0), BlockNumber(0), 32, 0, 0)
            .expect_err("zero repair_block_count");
        assert!(matches!(err, FfsError::InvalidGeometry(_)));
    }

    #[test]
    fn layout_rejects_reserved_exceeding_group_size() {
        // validation(2) + repair(8) + desc(2) = 12 > blocks_per_group(10)
        let err = RepairGroupLayout::new(GroupNumber(0), BlockNumber(0), 10, 2, 8)
            .expect_err("reserved exceeds group");
        assert!(matches!(err, FfsError::InvalidGeometry(_)));
    }

    #[test]
    fn layout_rejects_group_end_overflow() {
        let err = RepairGroupLayout::new(GroupNumber(0), BlockNumber(u64::MAX - 1), 4, 0, 1)
            .expect_err("group end overflow");
        assert!(matches!(err, FfsError::InvalidGeometry(_)));
    }

    #[test]
    fn layout_public_field_end_saturates_instead_of_wrapping() {
        let layout = RepairGroupLayout {
            group: GroupNumber(0),
            group_start: BlockNumber(u64::MAX - 1),
            blocks_per_group: 4,
            validation_block_count: 0,
            repair_block_count: 1,
            validation_start_override: None,
        };

        assert_eq!(layout.group_end_exclusive(), u64::MAX);
        assert_eq!(
            layout.descriptor_blocks(),
            [BlockNumber(u64::MAX - 2), BlockNumber(u64::MAX - 1)]
        );
    }

    #[test]
    fn layout_public_field_tail_accessors_saturate_instead_of_underflowing() {
        let layout = RepairGroupLayout {
            group: GroupNumber(0),
            group_start: BlockNumber(0),
            blocks_per_group: 1,
            validation_block_count: 4,
            repair_block_count: 4,
            validation_start_override: None,
        };

        assert_eq!(layout.group_end_exclusive(), 1);
        assert_eq!(layout.repair_start_block(), BlockNumber(0));
        assert_eq!(layout.validation_start_block(), BlockNumber(0));
        assert_eq!(layout.descriptor_blocks(), [BlockNumber(0), BlockNumber(0)]);
    }

    #[test]
    fn storage_rejects_public_layout_with_aliasing_descriptor_slots() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 8);
        let layout = RepairGroupLayout {
            group: GroupNumber(7),
            group_start: BlockNumber(0),
            blocks_per_group: 1,
            validation_block_count: 4,
            repair_block_count: 4,
            validation_start_override: None,
        };
        let storage = RepairGroupStorage::new(&device, layout);
        let desc = make_desc(layout, 0, 32);

        let err = storage
            .write_group_desc_ext(&cx, &desc)
            .expect_err("aliased descriptor slots must fail before descriptor I/O");
        let message = match err {
            FfsError::RepairFailed(message) => message,
            other => format!("expected RepairFailed, got {other:?}"),
        };
        assert!(
            message.contains("descriptor slots alias"),
            "unexpected descriptor-slot error: {message}"
        );
    }

    #[test]
    fn storage_rejects_public_layout_with_out_of_group_descriptor_slots() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, u64::MAX);
        let layout = RepairGroupLayout {
            group: GroupNumber(8),
            group_start: BlockNumber(u64::MAX - 1),
            blocks_per_group: 4,
            validation_block_count: 0,
            repair_block_count: 1,
            validation_start_override: None,
        };
        assert_eq!(
            layout.descriptor_blocks(),
            [BlockNumber(u64::MAX - 2), BlockNumber(u64::MAX - 1)]
        );
        let storage = RepairGroupStorage::new(&device, layout);
        let desc = make_desc(layout, 0, 32);

        let err = storage
            .write_group_desc_ext(&cx, &desc)
            .expect_err("out-of-group descriptor slots must fail before descriptor I/O");
        let message = match err {
            FfsError::RepairFailed(message) => message,
            other => format!("expected RepairFailed, got {other:?}"),
        };
        assert!(
            message.contains("outside group"),
            "unexpected descriptor-slot error: {message}"
        );
    }

    #[test]
    fn storage_rejects_generation_regression() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 128);
        let layout =
            RepairGroupLayout::new(GroupNumber(0), BlockNumber(0), 32, 0, 4).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);

        let desc_g5 = make_desc(layout, 5, 32);
        storage
            .write_group_desc_ext(&cx, &desc_g5)
            .expect("write generation 5");

        let desc_g3 = make_desc(layout, 3, 32);
        let err = storage
            .write_group_desc_ext(&cx, &desc_g3)
            .expect_err("regression must fail");
        assert!(matches!(err, FfsError::RepairFailed(_)));
    }

    #[test]
    fn storage_read_with_no_descriptors_returns_not_found() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 64);
        let layout =
            RepairGroupLayout::new(GroupNumber(0), BlockNumber(0), 16, 0, 2).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);

        let err = storage
            .read_group_desc_ext(&cx)
            .expect_err("no descriptors");
        assert!(matches!(err, FfsError::NotFound(_)));
    }

    #[test]
    fn storage_read_symbols_with_no_descriptors_returns_not_found() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 64);
        let layout =
            RepairGroupLayout::new(GroupNumber(0), BlockNumber(0), 16, 0, 2).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);

        let err = storage
            .read_repair_symbols(&cx)
            .expect_err("no descriptors");
        assert!(matches!(err, FfsError::NotFound(_)));
    }

    #[test]
    fn storage_bootstrap_generation_zero_returns_empty_symbols() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 128);
        let layout =
            RepairGroupLayout::new(GroupNumber(0), BlockNumber(0), 32, 0, 4).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);

        let bootstrap = make_desc(layout, 0, 32);
        storage
            .write_group_desc_ext(&cx, &bootstrap)
            .expect("write bootstrap");

        let symbols = storage.read_repair_symbols(&cx).expect("bootstrap symbols");
        assert!(
            symbols.is_empty(),
            "generation-0 bootstrap should return empty symbols"
        );
    }

    #[test]
    fn storage_write_repair_symbols_rejects_stale_generation() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 128);
        let layout =
            RepairGroupLayout::new(GroupNumber(0), BlockNumber(0), 32, 0, 4).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);

        let bootstrap = make_desc(layout, 0, 32);
        storage
            .write_group_desc_ext(&cx, &bootstrap)
            .expect("write bootstrap");

        let symbols = make_symbols(u32::from(bootstrap.source_block_count), 4, 32);
        storage
            .write_repair_symbols(&cx, &symbols, 1)
            .expect("gen 1");

        // Attempting to write generation 1 again (not strictly greater) must fail.
        let err = storage
            .write_repair_symbols(&cx, &symbols, 1)
            .expect_err("stale generation");
        assert!(matches!(err, FfsError::RepairFailed(_)));
    }

    #[test]
    fn storage_multi_generation_upgrade() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 128);
        let layout =
            RepairGroupLayout::new(GroupNumber(0), BlockNumber(0), 32, 0, 4).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);

        let bootstrap = make_desc(layout, 0, 32);
        storage
            .write_group_desc_ext(&cx, &bootstrap)
            .expect("write bootstrap");

        let symbols_g1 = make_symbols(u32::from(bootstrap.source_block_count), 6, 32);
        storage
            .write_repair_symbols(&cx, &symbols_g1, 1)
            .expect("gen 1");

        let symbols_g2 = make_symbols(u32::from(bootstrap.source_block_count), 8, 32);
        storage
            .write_repair_symbols(&cx, &symbols_g2, 2)
            .expect("gen 2");

        let active = storage.read_group_desc_ext(&cx).expect("active");
        assert_eq!(active.repair_generation, 2);

        let read_back = storage.read_repair_symbols(&cx).expect("symbols");
        assert_eq!(read_back, symbols_g2, "should read generation 2 symbols");
    }

    #[test]
    fn storage_rejects_mismatched_symbol_sizes_in_input() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 128);
        let layout =
            RepairGroupLayout::new(GroupNumber(0), BlockNumber(0), 32, 0, 4).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);

        let bootstrap = make_desc(layout, 0, 32);
        storage
            .write_group_desc_ext(&cx, &bootstrap)
            .expect("write bootstrap");

        // Symbols with wrong sizes (desc says 32-byte symbols).
        let first_repair_esi = u32::from(bootstrap.source_block_count);
        let bad_symbols = vec![
            (first_repair_esi, vec![0xAA; 32]),
            (first_repair_esi + 1, vec![0xBB; 16]), // wrong size
        ];
        let err = storage
            .write_repair_symbols(&cx, &bad_symbols, 1)
            .expect_err("mismatched symbol size");
        assert!(matches!(err, FfsError::RepairFailed(_)));
    }

    #[test]
    fn storage_rejects_source_range_repair_esi() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 128);
        let layout =
            RepairGroupLayout::new(GroupNumber(0), BlockNumber(0), 32, 0, 4).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);

        let bootstrap = make_desc(layout, 0, 32);
        storage
            .write_group_desc_ext(&cx, &bootstrap)
            .expect("write bootstrap");

        let bad_first_esi = u32::from(bootstrap.source_block_count) - 1;
        let bad_symbols = make_symbols(bad_first_esi, 2, usize::from(bootstrap.symbol_size));
        let err = storage
            .write_repair_symbols(&cx, &bad_symbols, 1)
            .expect_err("source-range repair ESI must be rejected");
        let message = match err {
            FfsError::RepairFailed(message) => message,
            other => format!("expected RepairFailed, got {other:?}"),
        };
        assert!(
            message.contains("repair symbol stream must start at ESI"),
            "expected first repair ESI validation failure, got: {message}"
        );
    }

    #[test]
    fn storage_rejects_source_range_first_esi_on_read() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 128);
        let layout =
            RepairGroupLayout::new(GroupNumber(0), BlockNumber(0), 32, 0, 4).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);

        let bootstrap = make_desc(layout, 0, 32);
        storage
            .write_group_desc_ext(&cx, &bootstrap)
            .expect("write bootstrap");

        let symbols = make_symbols(
            u32::from(bootstrap.source_block_count),
            4,
            usize::from(bootstrap.symbol_size),
        );
        storage
            .write_repair_symbols(&cx, &symbols, 1)
            .expect("write generation 1 symbol blocks");

        let active = storage.read_group_desc_ext(&cx).expect("active desc");
        let first_symbol_block = active.repair_start_block;
        let mut raw = device
            .read_block(&cx, first_symbol_block)
            .expect("read first symbol block")
            .as_slice()
            .to_vec();
        let mut header =
            RepairBlockHeader::parse(&raw[..RepairBlockHeader::SIZE]).expect("valid symbol header");
        header.first_esi = u32::from(active.source_block_count) - 1;
        raw[..RepairBlockHeader::SIZE].copy_from_slice(&header.to_bytes());
        device
            .write_block(&cx, first_symbol_block, &raw)
            .expect("write corrupted first ESI");

        let err = storage
            .read_repair_symbols(&cx)
            .expect_err("source-range first ESI must be rejected on read");
        let message = match err {
            FfsError::RepairFailed(message) => message,
            other => format!("expected RepairFailed, got {other:?}"),
        };
        assert!(
            message.contains("non-contiguous ESI")
                || message.contains("no fully-valid repair symbols"),
            "expected first ESI read validation failure, got: {message}"
        );
    }

    #[test]
    fn storage_rejects_non_contiguous_esi_input() {
        let cx = Cx::for_testing();
        let device = MemBlockDevice::new(256, 128);
        let layout =
            RepairGroupLayout::new(GroupNumber(0), BlockNumber(0), 32, 0, 4).expect("layout");
        let storage = RepairGroupStorage::new(&device, layout);

        let bootstrap = make_desc(layout, 0, 32);
        storage
            .write_group_desc_ext(&cx, &bootstrap)
            .expect("write bootstrap");

        // Gap in ESI sequence: K, K+2 (skipping K+1).
        let first_repair_esi = u32::from(bootstrap.source_block_count);
        let gap_symbols = vec![
            (first_repair_esi, vec![0xAA; 32]),
            (first_repair_esi + 2, vec![0xBB; 32]),
        ];
        let err = storage
            .write_repair_symbols(&cx, &gap_symbols, 1)
            .expect_err("non-contiguous ESI");
        assert!(matches!(err, FfsError::RepairFailed(_)));
    }

    #[test]
    fn layout_descriptor_blocks_at_group_boundary() {
        // Minimal group: repair(1) + desc(2) = 3 blocks.
        let layout =
            RepairGroupLayout::new(GroupNumber(0), BlockNumber(100), 3, 0, 1).expect("layout");
        assert_eq!(layout.repair_start_block(), BlockNumber(100));
        assert_eq!(
            layout.descriptor_blocks(),
            [BlockNumber(101), BlockNumber(102)]
        );
        assert_eq!(layout.group_end_exclusive(), 103);
    }

    #[test]
    fn detached_storage_layout_rejects_overlap_and_roundtrips_raw_symbols() {
        let cx = Cx::for_testing();
        // Overlap between source [16, 48) and detached [40, 48) must fail closed.
        assert!(
            RepairGroupLayout::with_detached_storage(
                GroupNumber(0),
                BlockNumber(16),
                32,
                2,
                4,
                BlockNumber(40),
            )
            .is_err()
        );

        // Detached storage before source [32, 64) at [4, 12) AND after source at [80, 88).
        for det_start in [BlockNumber(4), BlockNumber(80)] {
            let layout = RepairGroupLayout::with_detached_storage(
                GroupNumber(2),
                BlockNumber(32),
                32,
                2,
                4,
                det_start,
            )
            .expect("disjoint detached storage layout");
            assert_eq!(layout.source_end_exclusive(), 64);
            assert_eq!(layout.validation_start_block(), det_start);
            assert_eq!(layout.repair_start_block(), BlockNumber(det_start.0 + 2));
            assert_eq!(
                layout.descriptor_blocks(),
                [BlockNumber(det_start.0 + 6), BlockNumber(det_start.0 + 7)]
            );

            let device = MemBlockDevice::new(256, 128);
            let storage = RepairGroupStorage::new(&device, layout);
            let bootstrap = RepairGroupDescExt {
                transfer_length: 32 * 256,
                symbol_size: 256,
                source_block_count: 32,
                sub_blocks: 1,
                symbol_alignment: 4,
                repair_start_block: layout.repair_start_block(),
                repair_block_count: layout.repair_block_count,
                repair_generation: 0,
                checksum: 0,
            };
            let symbols = vec![
                (32, vec![0xAA; 256]),
                (33, vec![0xBB; 256]),
                (34, vec![0xCC; 256]),
                (35, vec![0xDD; 256]),
            ];
            storage
                .initialize_raw_repair_symbols(&cx, &bootstrap, &symbols, 3)
                .expect("initialize detached raw symbols");
            let (desc, readback) = storage
                .read_verified_raw_generation(&cx, false)
                .expect("read verified detached raw symbols");
            assert_eq!(desc.repair_generation, 3);
            assert_eq!(readback, symbols);
        }
    }

    proptest! {
        #[test]
        fn proptest_layout_tail_regions_translate_with_group_start(
            group in 0_u32..1024,
            group_start in 0_u64..1_000_000,
            shift in 0_u64..1_000_000,
            validation_blocks in 0_u32..512,
            repair_blocks in 1_u32..512,
            slack_blocks in 0_u32..512,
        ) {
            let blocks_per_group = validation_blocks
                .saturating_add(repair_blocks)
                .saturating_add(REPAIR_DESC_SLOT_COUNT)
                .saturating_add(slack_blocks);
            let shifted_group_start = group_start + shift;

            let layout = RepairGroupLayout::new(
                GroupNumber(group),
                BlockNumber(group_start),
                blocks_per_group,
                validation_blocks,
                repair_blocks,
            )
            .expect("generated layout should fit");
            let shifted = RepairGroupLayout::new(
                GroupNumber(group),
                BlockNumber(shifted_group_start),
                blocks_per_group,
                validation_blocks,
                repair_blocks,
            )
            .expect("shifted layout should fit");

            let descriptors = layout.descriptor_blocks();
            prop_assert!(layout.validation_start_block().0 <= layout.repair_start_block().0);
            prop_assert_eq!(
                layout.repair_start_block().0 + u64::from(repair_blocks),
                descriptors[0].0
            );
            prop_assert_eq!(descriptors[0].0 + 1, descriptors[1].0);
            prop_assert_eq!(descriptors[1].0 + 1, layout.group_end_exclusive());

            let shifted_descriptors = shifted.descriptor_blocks();
            prop_assert_eq!(
                shifted.validation_start_block().0,
                layout.validation_start_block().0 + shift
            );
            prop_assert_eq!(
                shifted.repair_start_block().0,
                layout.repair_start_block().0 + shift
            );
            prop_assert_eq!(shifted_descriptors[0].0, descriptors[0].0 + shift);
            prop_assert_eq!(shifted_descriptors[1].0, descriptors[1].0 + shift);
            prop_assert_eq!(shifted.group_end_exclusive(), layout.group_end_exclusive() + shift);
        }
    }
}
