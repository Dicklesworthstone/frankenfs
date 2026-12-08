//! Logged hole punching, preallocation, zero ranges, and logical range shifts.
//! Preallocation retains existing physical extents and initializes only new storage.
//! LZNT1 streams retire whole compression units and COW at most two edge units.

use super::{
    EditableDataStream, EditableStreamStorage, FILE_ATTR_COMPRESSED, FILE_ATTR_ENCRYPTED,
    FILE_ATTR_REPARSE_POINT, FILE_ATTR_SPARSE_FILE, MAX_FILE_EDIT_BYTES, MIN_USER_MFT_SLOT,
    NtfsTransactionEngine, NtfsTxOutcome, PreparedTxPlan, TxWorkspace, checkpoint, compression,
    corrupt, normalize_ntfs_runs, read_editable_stream_prefix, splice_vcn_interval,
    stage_runs_writes, stream_data_change_reason, unsupported, validate_ntfs_stream_name_utf16,
};
use asupersync::Cx;
use ffs_error::{FfsError, Result};
use ffs_ondisk::ntfs::usn::{
    USN_REASON_BASIC_INFO_CHANGE, USN_REASON_CLOSE, USN_REASON_DATA_EXTEND,
    USN_REASON_DATA_OVERWRITE, USN_REASON_NAMED_DATA_EXTEND, USN_REASON_NAMED_DATA_OVERWRITE,
};
use ffs_ondisk::ntfs::{NtfsReference, NtfsRun};
use std::ops::Range;

fn invalid_range(errno: i32, detail: &'static str) -> FfsError {
    FfsError::RequestRejected {
        errno,
        detail: detail.into(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AllocationOperation {
    Reserve,
    Zero,
}

impl AllocationOperation {
    const fn name(self) -> &'static str {
        match self {
            Self::Reserve => "allocate_range_at",
            Self::Zero => "zero_range_at",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RangeShift {
    Insert,
    Collapse,
}

impl RangeShift {
    const fn name(self) -> &'static str {
        match self {
            Self::Insert => "insert_range_at",
            Self::Collapse => "collapse_range_at",
        }
    }
}

impl NtfsTransactionEngine {
    /// Insert a cluster-aligned sparse interval, shifting existing DATA upward.
    ///
    /// The insertion point must precede EOF. Existing physical clusters,
    /// including reservations beyond EOF, retain their identity. Only resident
    /// promotion needs payload writes; the inserted hole consumes no clusters.
    /// EOF, ValidDataLength, mapping pairs, hard-link indexes and the native USN
    /// journal are published together. Named streams use exact UTF-16 identity.
    /// Native LZNT1 streams require alignment to whole compression units.
    pub fn insert_range_at(
        &mut self,
        cx: &Cx,
        target: NtfsReference,
        stream_utf16: &[u16],
        offset: u64,
        length: u64,
        now_ticks: u64,
    ) -> NtfsTxOutcome<()> {
        self.shift_range_at(
            cx,
            target,
            stream_utf16,
            offset,
            length,
            now_ticks,
            RangeShift::Insert,
        )
    }

    /// Remove a cluster-aligned DATA interval and shift its suffix downward.
    ///
    /// The removed interval must end before EOF. Retained physical data is not
    /// rewritten; removed clusters are reclaimed by the same logged native
    /// transaction that changes mappings, length, indexes and the USN journal.
    /// Uninitialized tails remain hidden after their ValidDataLength is shifted.
    /// Native LZNT1 streams require alignment to whole compression units.
    pub fn collapse_range_at(
        &mut self,
        cx: &Cx,
        target: NtfsReference,
        stream_utf16: &[u16],
        offset: u64,
        length: u64,
        now_ticks: u64,
    ) -> NtfsTxOutcome<()> {
        self.shift_range_at(
            cx,
            target,
            stream_utf16,
            offset,
            length,
            now_ticks,
            RangeShift::Collapse,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn shift_range_at(
        &mut self,
        cx: &Cx,
        target: NtfsReference,
        stream_utf16: &[u16],
        offset: u64,
        length: u64,
        now_ticks: u64,
        operation: RangeShift,
    ) -> NtfsTxOutcome<()> {
        let plan = (|| {
            checkpoint(cx)?;
            self.require_clean_writer()?;
            validate_ntfs_stream_name_utf16(stream_utf16)?;
            let end = offset
                .checked_add(length)
                .filter(|&end| i64::try_from(end).is_ok())
                .ok_or_else(|| {
                    invalid_range(libc::EFBIG, "NTFS range shift exceeds the signed limit")
                })?;
            let cb = u64::from(self.geometry.cluster_bytes());
            if length == 0 || !offset.is_multiple_of(cb) || !length.is_multiple_of(cb) {
                return Err(invalid_range(
                    libc::EINVAL,
                    "NTFS range shifts require nonempty cluster-aligned ranges",
                ));
            }
            let mut digest = blake3::Hasher::new();
            digest.update(b"ntfs.");
            digest.update(operation.name().as_bytes());
            digest.update(&target.record.to_le_bytes());
            digest.update(&target.sequence.to_le_bytes());
            digest.update(&(stream_utf16.len() as u64).to_le_bytes());
            for unit in stream_utf16 {
                digest.update(&unit.to_le_bytes());
            }
            digest.update(&offset.to_le_bytes());
            digest.update(&length.to_le_bytes());
            digest.update(&now_ticks.to_le_bytes());
            let mut ws = TxWorkspace::load(self, cx)?;
            let catalog = ws.load_catalog(self, cx, target)?.clone();
            if catalog.is_directory {
                return Err(FfsError::IsDirectory);
            }
            if target.record < MIN_USER_MFT_SLOT {
                return Err(FfsError::PermissionDenied);
            }
            self.admit_named_stream_mutation(&catalog, stream_utf16)?;
            if stream_utf16.is_empty()
                && (catalog.reparse_point.is_some()
                    || catalog.std_flags() & (FILE_ATTR_ENCRYPTED | FILE_ATTR_REPARSE_POINT) != 0)
            {
                return Err(unsupported(
                    "NTFS range shifts require unencrypted, non-provider DATA",
                ));
            }
            let stream_index = catalog
                .data_streams
                .iter()
                .position(|stream| stream.name == stream_utf16)
                .ok_or_else(|| FfsError::NotFound("NTFS exact DATA stream not found".into()))?;
            let stream = &catalog.data_streams[stream_index];
            if matches!(
                stream.storage,
                EditableStreamStorage::NonResident {
                    compressed: true,
                    ..
                }
            ) {
                // A shift never decodes the retained payload. Admit the complete
                // mapping (including continuation extents) before changing VCNs.
                let volume = self.volume_view(cx)?;
                let record = volume.record(cx, target.record, Some(target.sequence))?;
                let _ = volume.data_stream(cx, &record, stream_utf16)?;
                let unit_bytes = compression::UNIT_CLUSTERS * cb;
                if !offset.is_multiple_of(unit_bytes) || !length.is_multiple_of(unit_bytes) {
                    return Err(invalid_range(
                        libc::EINVAL,
                        "NTFS LZNT1 range shifts require whole compression units",
                    ));
                }
            } else if stream_utf16.is_empty() && catalog.std_flags() & FILE_ATTR_COMPRESSED != 0 {
                return Err(unsupported(
                    "NTFS range shift requires a native LZNT1 mapping on a compressed file",
                ));
            }
            let old_size = stream.logical_size();
            if offset >= old_size || operation == RangeShift::Collapse && end >= old_size {
                return Err(invalid_range(
                    libc::EINVAL,
                    "NTFS insertion point or collapsed range must precede EOF",
                ));
            }
            let new_size = match operation {
                RangeShift::Insert => old_size.checked_add(length),
                RangeShift::Collapse => old_size.checked_sub(length),
            }
            .filter(|&size| i64::try_from(size).is_ok())
            .ok_or_else(|| {
                invalid_range(libc::EFBIG, "NTFS shifted EOF exceeds the signed limit")
            })?;
            let promoted;
            let source = match &stream.storage {
                EditableStreamStorage::Resident(_) if operation == RangeShift::Insert => {
                    promoted = reserve_allocated_range(
                        self,
                        cx,
                        &mut ws,
                        stream,
                        &(0..old_size),
                        old_size,
                    )?
                    .ok_or_else(|| corrupt(0, "NTFS resident promotion produced no mapping"))?;
                    &promoted
                }
                storage => storage,
            };
            let storage = match source {
                EditableStreamStorage::Resident(bytes) => {
                    let mut bytes = bytes.clone();
                    drop(bytes.drain(offset as usize..end as usize));
                    EditableStreamStorage::Resident(bytes)
                }
                EditableStreamStorage::NonResident {
                    runs,
                    sparse,
                    compressed,
                    encrypted,
                    compression_unit,
                    initialized_bytes,
                    ..
                } => {
                    if *encrypted
                        || !*compressed
                            && *compression_unit != 0
                            && !(*sparse && *compression_unit == 4)
                    {
                        return Err(unsupported(
                            "NTFS range shift requires an ordinary DATA mapping",
                        ));
                    }
                    let (shifted, retired) =
                        shift_run_mapping(cx, runs, offset / cb, length / cb, operation)?;
                    if shifted.last().is_some_and(|run| {
                        run.vcn
                            .checked_add(run.clusters)
                            .is_none_or(|end| end > i64::MAX as u64 / cb)
                    }) {
                        return Err(invalid_range(
                            libc::EFBIG,
                            "NTFS shifted allocation exceeds the signed limit",
                        ));
                    }
                    ws.free_clusters_deferred(&retired);
                    let initialized =
                        match operation {
                            RangeShift::Insert if *initialized_bytes >= offset => {
                                initialized_bytes.checked_add(length)
                            }
                            RangeShift::Insert => Some(*initialized_bytes),
                            RangeShift::Collapse => Some(initialized_bytes.saturating_sub(
                                length.min(initialized_bytes.saturating_sub(offset)),
                            )),
                        }
                        .filter(|&initialized| initialized <= new_size)
                        .ok_or_else(|| corrupt(0, "NTFS shifted ValidDataLength exceeds EOF"))?;
                    EditableStreamStorage::NonResident {
                        runs: shifted,
                        sparse: *sparse || (!*compressed && operation == RangeShift::Insert),
                        compressed: *compressed,
                        encrypted: false,
                        compression_unit: *compression_unit,
                        data_bytes: new_size,
                        initialized_bytes: initialized,
                    }
                }
            };
            let sparse = matches!(
                &storage,
                EditableStreamStorage::NonResident { sparse: true, .. }
            );
            let mut reason =
                stream_data_change_reason(!stream_utf16.is_empty(), old_size, new_size, true);
            let snapshot = {
                let catalog = ws.catalog_mut(self, cx, target)?;
                catalog.data_streams[stream_index].storage = storage;
                if stream_utf16.is_empty()
                    && sparse
                    && catalog.std_flags() & FILE_ATTR_SPARSE_FILE == 0
                {
                    catalog.set_std_flags(catalog.std_flags() | FILE_ATTR_SPARSE_FILE);
                    reason |= USN_REASON_BASIC_INFO_CHANGE;
                }
                catalog.set_std_times(None, Some(now_ticks), Some(now_ticks), None);
                catalog.clone()
            };
            ws.push_usn_event_for_catalog(&snapshot, reason, now_ticks);
            ws.sync_target_into_parent_dirs(self, cx, target)?;
            ws.finalize(
                self,
                cx,
                operation.name(),
                *digest.finalize().as_bytes(),
                (),
            )
        })();
        self.execute_range_plan(cx, plan)
    }

    /// Allocate native storage for a byte range without changing existing data.
    ///
    /// Only sparse holes and an unallocated tail acquire new zeroed clusters;
    /// existing physical extents and ValidDataLength are retained. `keep_size`
    /// reserves space past EOF without extending the logical stream. Otherwise
    /// EOF grows to the range end. An already allocated, unchanged range is a
    /// no-op, including on a full volume. The payload staging budget applies to
    /// new physical storage, not to the length of an already allocated range.
    ///
    /// Publication uses the native WAL and updates link indexes and the active
    /// change journal atomically. Compressed, encrypted, and provider-backed
    /// streams require separate allocation semantics and remain unsupported.
    /// Subsequent copy-on-write mutations still need their transaction workspace.
    #[allow(clippy::too_many_arguments)]
    pub fn allocate_range_at(
        &mut self,
        cx: &Cx,
        target: NtfsReference,
        stream_utf16: &[u16],
        offset: u64,
        length: u64,
        keep_size: bool,
        now_ticks: u64,
    ) -> NtfsTxOutcome<()> {
        self.edit_allocated_range(
            cx,
            target,
            stream_utf16,
            offset,
            length,
            keep_size,
            now_ticks,
            AllocationOperation::Reserve,
        )
    }

    /// Zero and allocate a range of an ordinary resident or nonresident DATA stream.
    ///
    /// Existing bytes outside the range survive, including both partial boundary
    /// clusters. Sparse holes inside the range acquire initialized physical
    /// storage. `keep_size` retains EOF while still allocating the requested tail;
    /// otherwise EOF grows to the range end. Nonresident ValidDataLength is
    /// preserved, so untouched allocation beyond it cannot become visible.
    ///
    /// Payloads are copied to new clusters and flushed before native WAL commit.
    /// The existing edit budget bounds new payload storage, not the stream's
    /// total logical size. Compressed, encrypted and provider-backed unnamed
    /// streams require their own allocation semantics and remain unsupported.
    #[allow(clippy::too_many_arguments)]
    pub fn zero_range_at(
        &mut self,
        cx: &Cx,
        target: NtfsReference,
        stream_utf16: &[u16],
        offset: u64,
        length: u64,
        keep_size: bool,
        now_ticks: u64,
    ) -> NtfsTxOutcome<()> {
        self.edit_allocated_range(
            cx,
            target,
            stream_utf16,
            offset,
            length,
            keep_size,
            now_ticks,
            AllocationOperation::Zero,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn edit_allocated_range(
        &mut self,
        cx: &Cx,
        target: NtfsReference,
        stream_utf16: &[u16],
        offset: u64,
        length: u64,
        keep_size: bool,
        now_ticks: u64,
        operation: AllocationOperation,
    ) -> NtfsTxOutcome<()> {
        let plan = (|| {
            checkpoint(cx)?;
            self.require_clean_writer()?;
            validate_ntfs_stream_name_utf16(stream_utf16)?;
            if length == 0 {
                return Err(invalid_range(
                    libc::EINVAL,
                    "NTFS allocation-range length is zero",
                ));
            }
            let end = offset
                .checked_add(length)
                .filter(|&end| i64::try_from(end).is_ok())
                .ok_or_else(|| {
                    invalid_range(
                        libc::EFBIG,
                        "NTFS allocation range exceeds the signed native limit",
                    )
                })?;
            let mut digest = blake3::Hasher::new();
            digest.update(b"ntfs.");
            digest.update(operation.name().as_bytes());
            digest.update(b":");
            digest.update(&target.record.to_le_bytes());
            digest.update(&target.sequence.to_le_bytes());
            digest.update(&(stream_utf16.len() as u64).to_le_bytes());
            for unit in stream_utf16 {
                digest.update(&unit.to_le_bytes());
            }
            digest.update(&offset.to_le_bytes());
            digest.update(&length.to_le_bytes());
            digest.update(&[u8::from(keep_size)]);
            digest.update(&now_ticks.to_le_bytes());
            self.plan_allocated_range(
                cx,
                target,
                stream_utf16,
                offset..end,
                keep_size,
                now_ticks,
                *digest.finalize().as_bytes(),
                operation,
            )
        })();
        self.execute_range_plan(cx, plan)
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_allocated_range(
        &self,
        cx: &Cx,
        target: NtfsReference,
        stream_utf16: &[u16],
        range: Range<u64>,
        keep_size: bool,
        now_ticks: u64,
        digest: [u8; 32],
        operation: AllocationOperation,
    ) -> Result<PreparedTxPlan<()>> {
        let mut ws = TxWorkspace::load(self, cx)?;
        let catalog = ws.load_catalog(self, cx, target)?.clone();
        if catalog.is_directory {
            return Err(FfsError::IsDirectory);
        }
        if target.record < MIN_USER_MFT_SLOT {
            return Err(FfsError::PermissionDenied);
        }
        self.admit_named_stream_mutation(&catalog, stream_utf16)?;
        if stream_utf16.is_empty()
            && (catalog.reparse_point.is_some()
                || catalog.std_flags()
                    & (FILE_ATTR_COMPRESSED | FILE_ATTR_ENCRYPTED | FILE_ATTR_REPARSE_POINT)
                    != 0)
        {
            return Err(unsupported(
                "NTFS range allocation requires uncompressed, unencrypted, non-provider DATA",
            ));
        }
        let stream_index = catalog
            .data_streams
            .iter()
            .position(|stream| stream.name == stream_utf16)
            .ok_or_else(|| FfsError::NotFound("NTFS exact DATA stream not found".into()))?;
        let stream = &catalog.data_streams[stream_index];
        let old_size = stream.logical_size();
        let new_size = if keep_size {
            old_size
        } else {
            old_size.max(range.end)
        };
        let cb = u64::from(self.geometry.cluster_bytes());
        if new_size.max(range.end).div_ceil(cb) > i64::MAX as u64 / cb {
            return Err(invalid_range(
                libc::EFBIG,
                "NTFS rounded allocation exceeds the signed native limit",
            ));
        }
        let storage = match &stream.storage {
            EditableStreamStorage::Resident(bytes)
                if new_size <= super::MAX_RESIDENT_DATA_PAYLOAD as u64
                    && (!keep_size || range.end <= old_size) =>
            {
                if operation == AllocationOperation::Reserve && new_size == old_size {
                    None
                } else {
                    let mut bytes = bytes.clone();
                    bytes.resize(new_size as usize, 0);
                    if operation == AllocationOperation::Zero {
                        bytes[range.start as usize..range.end as usize].fill(0);
                    }
                    Some(EditableStreamStorage::Resident(bytes))
                }
            }
            _ if operation == AllocationOperation::Reserve => {
                reserve_allocated_range(self, cx, &mut ws, stream, &range, new_size)?
            }
            _ => Some(zero_allocated_range(
                self, cx, &mut ws, stream, &range, new_size,
            )?),
        };
        let Some(storage) = storage else {
            return Ok(PreparedTxPlan {
                operation: operation.name(),
                operation_digest: digest,
                result_value: (),
                pre_payload_writes: Vec::new(),
                mft_zero_writes: Vec::new(),
                open_attr_registrations: Vec::new(),
                mutation_specs: Vec::new(),
                target_writes: Vec::new(),
            });
        };
        let mut reason = if operation == AllocationOperation::Reserve {
            USN_REASON_BASIC_INFO_CHANGE
        } else if stream_utf16.is_empty() {
            USN_REASON_DATA_OVERWRITE
        } else {
            USN_REASON_NAMED_DATA_OVERWRITE
        } | USN_REASON_CLOSE;
        if new_size > old_size {
            reason |= if stream_utf16.is_empty() {
                USN_REASON_DATA_EXTEND
            } else {
                USN_REASON_NAMED_DATA_EXTEND
            };
        }
        let snapshot = {
            let catalog = ws.catalog_mut(self, cx, target)?;
            catalog.data_streams[stream_index].storage = storage;
            catalog.set_std_times(None, Some(now_ticks), Some(now_ticks), None);
            catalog.clone()
        };
        ws.push_usn_event_for_catalog(&snapshot, reason, now_ticks);
        ws.sync_target_into_parent_dirs(self, cx, target)?;
        ws.finalize(self, cx, operation.name(), digest, ())
    }

    /// Zero a byte range and reclaim fully covered clusters without changing EOF.
    ///
    /// Empty `stream_utf16` selects unnamed DATA; a named stream uses its exact
    /// native UTF-16 identity. Resident values remain resident. Nonresident DATA
    /// becomes sparse when allocation is removed, while at most two initialized
    /// boundary clusters are copied before the native WAL publishes the result.
    /// LZNT1 streams retain compression: whole units become sparse, and at most
    /// two boundary units are decoded and recompressed with bounded buffers.
    /// `ValidDataLength`, unrelated streams and metadata remain intact. Zero length
    /// is EINVAL; ranges outside the signed native byte domain are EFBIG.
    pub fn punch_hole_at(
        &mut self,
        cx: &Cx,
        target: NtfsReference,
        stream_utf16: &[u16],
        offset: u64,
        length: u64,
        now_ticks: u64,
    ) -> NtfsTxOutcome<()> {
        let plan = (|| {
            checkpoint(cx)?;
            self.require_clean_writer()?;
            validate_ntfs_stream_name_utf16(stream_utf16)?;
            if length == 0 {
                return Err(invalid_range(
                    libc::EINVAL,
                    "NTFS hole-punch length is zero",
                ));
            }
            let end = offset
                .checked_add(length)
                .filter(|&end| i64::try_from(end).is_ok())
                .ok_or_else(|| {
                    invalid_range(
                        libc::EFBIG,
                        "NTFS hole-punch range exceeds the signed native limit",
                    )
                })?;
            let mut digest = blake3::Hasher::new();
            digest.update(b"ntfs.punch_hole_at:");
            digest.update(&target.record.to_le_bytes());
            digest.update(&target.sequence.to_le_bytes());
            digest.update(&(stream_utf16.len() as u64).to_le_bytes());
            for unit in stream_utf16 {
                digest.update(&unit.to_le_bytes());
            }
            digest.update(&offset.to_le_bytes());
            digest.update(&length.to_le_bytes());
            digest.update(&now_ticks.to_le_bytes());
            self.plan_punch_hole(
                cx,
                target,
                stream_utf16,
                offset..end,
                now_ticks,
                *digest.finalize().as_bytes(),
            )
        })();
        self.execute_range_plan(cx, plan)
    }

    fn execute_range_plan(
        &mut self,
        cx: &Cx,
        plan: Result<PreparedTxPlan<()>>,
    ) -> NtfsTxOutcome<()> {
        match plan {
            Ok(plan)
                if plan.pre_payload_writes.is_empty()
                    && plan.mft_zero_writes.is_empty()
                    && plan.open_attr_registrations.is_empty()
                    && plan.mutation_specs.is_empty()
                    && plan.target_writes.is_empty() =>
            {
                // The planner has checked the target sequence, complete
                // stream and transform/provider semantics. An admitted no-op
                // changes nothing, including $LogFile. Preserve the
                // current clean authority without initializing a journal or
                // issuing a barrier for an empty transaction.
                if let Err(error) = checkpoint(cx).and_then(|()| self.require_clean_writer()) {
                    return NtfsTxOutcome::NotCommitted(error);
                }
                let current_lsn = self
                    .ring
                    .as_ref()
                    .map_or(1, |ring| ring.current_lsn().max(1));
                let checkpoint_lsn = self
                    .ring
                    .as_ref()
                    .map(ffs_ondisk::ntfs::logfile_writer::NtfsLogRingWriter::client_restart_lsn);
                let token = self.make_token(0, current_lsn, checkpoint_lsn, plan.operation_digest);
                NtfsTxOutcome::Committed { value: (), token }
            }
            Ok(plan) => self.execute_logged_tx(cx, plan),
            Err(error) => NtfsTxOutcome::NotCommitted(error),
        }
    }

    fn plan_punch_hole(
        &self,
        cx: &Cx,
        target: NtfsReference,
        stream_utf16: &[u16],
        mut range: Range<u64>,
        now_ticks: u64,
        digest: [u8; 32],
    ) -> Result<PreparedTxPlan<()>> {
        let mut ws = TxWorkspace::load(self, cx)?;
        let catalog = ws.load_catalog(self, cx, target)?.clone();
        if catalog.is_directory {
            return Err(FfsError::IsDirectory);
        }
        if target.record < MIN_USER_MFT_SLOT {
            return Err(FfsError::PermissionDenied);
        }
        self.admit_named_stream_mutation(&catalog, stream_utf16)?;
        // A provider's unnamed DATA may only be a placeholder, and an EFS
        // file can carry encryption authority outside its DATA header. Do not
        // acknowledge raw edits as logical hole punching in either case.
        if stream_utf16.is_empty() {
            if catalog.std_flags() & FILE_ATTR_ENCRYPTED != 0 {
                return Err(unsupported("cannot punch hole in an encrypted NTFS file"));
            }
            if catalog.reparse_point.is_some() || catalog.std_flags() & FILE_ATTR_REPARSE_POINT != 0
            {
                return Err(unsupported("cannot punch hole in an NTFS reparse point"));
            }
        }
        let stream_index = catalog
            .data_streams
            .iter()
            .position(|stream| stream.name == stream_utf16)
            .ok_or_else(|| FfsError::NotFound("NTFS exact DATA stream not found".into()))?;
        let stream = &catalog.data_streams[stream_index];
        if let EditableStreamStorage::NonResident {
            compressed,
            encrypted,
            compression_unit,
            sparse,
            ..
        } = &stream.storage
        {
            if *encrypted {
                return Err(unsupported(
                    "punch_hole is not supported on encrypted NTFS streams",
                ));
            }
            if *compressed {
                compression::check_lznt1_geometry(&self.geometry)?;
                if *compression_unit != compression::COMPRESSION_UNIT_SHIFT {
                    return Err(unsupported(
                        "unsupported NTFS LZNT1 compression-unit encoding",
                    ));
                }
                // Full-unit removal and ranges past EOF need no payload decode,
                // so admit the complete compressed mapping before either fast
                // path can bypass the ordinary reader's extent/unit checks.
                let volume = self.volume_view(cx)?;
                let record = volume.record(cx, target.record, Some(target.sequence))?;
                let _ = volume.data_stream(cx, &record, stream_utf16)?;
            } else if *compression_unit != 0 && !(*sparse && *compression_unit == 4) {
                return Err(unsupported(
                    "unsupported NTFS sparse compression-unit encoding",
                ));
            }
        }
        range.end = range.end.min(stream.logical_size());
        if range.start >= range.end {
            // Still resolve the sequence and stream before acknowledging a
            // range past EOF. No catalog repack or allocation is needed.
            return Ok(PreparedTxPlan {
                operation: "punch_hole_at",
                operation_digest: digest,
                result_value: (),
                pre_payload_writes: Vec::new(),
                mft_zero_writes: Vec::new(),
                open_attr_registrations: Vec::new(),
                mutation_specs: Vec::new(),
                target_writes: Vec::new(),
            });
        }
        let storage = match &stream.storage {
            EditableStreamStorage::Resident(bytes) => {
                let mut bytes = bytes.clone();
                bytes[range.start as usize..range.end as usize].fill(0);
                EditableStreamStorage::Resident(bytes)
            }
            EditableStreamStorage::NonResident { .. } => {
                punch_nonresident(self, cx, &mut ws, stream, &range)?
            }
        };
        let sparse = matches!(
            &storage,
            EditableStreamStorage::NonResident { sparse: true, .. }
        );
        let mut reason = if stream_utf16.is_empty() {
            USN_REASON_DATA_OVERWRITE
        } else {
            USN_REASON_NAMED_DATA_OVERWRITE
        } | USN_REASON_CLOSE;
        let usn_snapshot = {
            let catalog = ws.catalog_mut(self, cx, target)?;
            catalog.data_streams[stream_index].storage = storage;
            // Native FILE flags describe unnamed DATA, not independent ADS flags.
            // Preserve an existing sparse bit even if a resident value was edited.
            if stream_utf16.is_empty() && sparse {
                if catalog.std_flags() & FILE_ATTR_SPARSE_FILE == 0 {
                    reason |= USN_REASON_BASIC_INFO_CHANGE;
                }
                catalog.set_std_flags(catalog.std_flags() | FILE_ATTR_SPARSE_FILE);
            }
            catalog.set_std_times(None, Some(now_ticks), Some(now_ticks), None);
            catalog.clone()
        };
        // Finalization publishes the data change, journal record, and target
        // STANDARD_INFORMATION.usn in the same logged native transaction.
        ws.push_usn_event_for_catalog(&usn_snapshot, reason, now_ticks);
        ws.sync_target_into_parent_dirs(self, cx, target)?;
        ws.finalize(self, cx, "punch_hole_at", digest, ())
    }
}

/// Split at logical boundaries and retain every surviving physical cluster.
/// Work and memory scale with the runlist, including for terabyte-sized holes.
fn shift_run_mapping(
    cx: &Cx,
    runs: &[NtfsRun],
    start: u64,
    count: u64,
    operation: RangeShift,
) -> Result<super::SplicedRunPlan> {
    let cut_end = if operation == RangeShift::Collapse {
        start
            .checked_add(count)
            .ok_or_else(|| invalid_range(libc::EFBIG, "NTFS range shift overflow"))?
    } else {
        start
    };
    let mut prefix = Vec::new();
    let mut suffix = Vec::new();
    let mut retired = Vec::new();
    let mut expected_vcn = 0;
    for run in runs {
        checkpoint(cx)?;
        if run.vcn != expected_vcn || run.clusters == 0 {
            return Err(corrupt(
                0,
                "NTFS range shift requires a contiguous VCN mapping",
            ));
        }
        let end = run
            .vcn
            .checked_add(run.clusters)
            .ok_or_else(|| corrupt(0, "NTFS DATA run overflows its VCN domain"))?;
        // A shifted run's start can fit even when its end does not. Validate
        // the complete coverage before normalization adds adjacent run lengths.
        if operation == RangeShift::Insert && end.checked_add(count).is_none() {
            return Err(invalid_range(
                libc::EFBIG,
                "NTFS shifted VCN coverage overflows",
            ));
        }
        expected_vcn = end;
        if run.vcn < start {
            prefix.push(NtfsRun {
                vcn: run.vcn,
                clusters: end.min(start) - run.vcn,
                lcn: run.lcn,
            });
        }
        let removed_start = run.vcn.max(start);
        let removed_end = end.min(cut_end);
        if removed_start < removed_end
            && let Some(lcn) = run.lcn
        {
            retired.push((lcn + removed_start - run.vcn, removed_end - removed_start));
        }
        if end > cut_end {
            let tail = run.vcn.max(cut_end);
            let shifted = match operation {
                RangeShift::Insert => tail.checked_add(count),
                RangeShift::Collapse => tail.checked_sub(count),
            }
            .ok_or_else(|| invalid_range(libc::EFBIG, "NTFS shifted VCN overflows"))?;
            suffix.push(NtfsRun {
                vcn: shifted,
                clusters: end - tail,
                lcn: run.lcn.map(|lcn| lcn + tail - run.vcn),
            });
        }
    }
    if cut_end > expected_vcn || start >= expected_vcn {
        return Err(corrupt(0, "NTFS shift range exceeds its DATA mapping"));
    }
    if operation == RangeShift::Insert {
        prefix.push(NtfsRun {
            vcn: start,
            clusters: count,
            lcn: None,
        });
    }
    prefix.extend(suffix);
    Ok((normalize_ntfs_runs(prefix), retired))
}

/// Materialize only missing VCN intervals. Retaining allocated extents avoids
/// reads or COW allocation for live bytes, including on an otherwise full volume.
#[allow(clippy::too_many_lines)]
fn reserve_allocated_range(
    engine: &NtfsTransactionEngine,
    cx: &Cx,
    ws: &mut TxWorkspace,
    stream: &EditableDataStream,
    range: &Range<u64>,
    new_size: u64,
) -> Result<Option<EditableStreamStorage>> {
    let cb = u64::from(engine.geometry.cluster_bytes());
    let (old_runs, sparse, compression_unit, initialized, resident) = match &stream.storage {
        EditableStreamStorage::Resident(bytes) => {
            (&[][..], false, 0, bytes.len() as u64, Some(bytes))
        }
        EditableStreamStorage::NonResident {
            runs,
            sparse,
            compressed,
            encrypted,
            compression_unit,
            initialized_bytes,
            ..
        } => {
            if *compressed || *encrypted {
                return Err(unsupported(
                    "NTFS preallocation requires an uncompressed and unencrypted DATA stream",
                ));
            }
            if *compression_unit != 0 && !(*sparse && *compression_unit == 4) {
                return Err(unsupported(
                    "unsupported NTFS sparse compression-unit encoding",
                ));
            }
            (
                runs.as_slice(),
                *sparse,
                *compression_unit,
                *initialized_bytes,
                None,
            )
        }
    };
    let old_coverage = old_runs.last().map_or(0, |run| run.vcn + run.clusters);
    if old_coverage > i64::MAX as u64 / cb {
        return Err(invalid_range(
            libc::EFBIG,
            "NTFS DATA allocation exceeds the signed limit",
        ));
    }
    let first = range.start / cb;
    let start = if sparse {
        first
    } else {
        first.min(old_coverage)
    };
    let end = range.end.div_ceil(cb).max(if resident.is_some() {
        new_size.div_ceil(cb)
    } else {
        0
    });
    let mut missing = Vec::new();
    for run in old_runs {
        checkpoint(cx)?;
        if run.lcn.is_none() {
            if !sparse {
                return Err(corrupt(0, "plain NTFS DATA contains a sparse run"));
            }
            let hole_start = start.max(run.vcn);
            let hole_end = end.min(run.vcn + run.clusters);
            if hole_start < hole_end {
                missing.push(hole_start..hole_end);
            }
        }
    }
    if end > old_coverage.max(start) {
        missing.push(old_coverage.max(start)..end);
    }
    let new_clusters = missing
        .iter()
        .try_fold(0_u64, |total, span| {
            total.checked_add(span.end - span.start)
        })
        .and_then(|clusters| {
            clusters
                .checked_mul(cb)
                .filter(|&bytes| bytes <= MAX_FILE_EDIT_BYTES + 2 * cb)
                .map(|_| clusters)
        })
        .ok_or_else(|| {
            invalid_range(
                libc::EFBIG,
                "NTFS preallocation exceeds the payload staging budget",
            )
        })?;
    if new_clusters == 0 && new_size == stream.logical_size() {
        return Ok(None);
    }
    let mut runs = old_runs.to_vec();
    for span in missing {
        checkpoint(cx)?;
        let clusters = span.end - span.start;
        let allocated = ws.alloc_clusters(clusters, 1)?;
        let mut bytes = vec![0_u8; (clusters * cb) as usize];
        if let Some(resident) = resident {
            // Resident promotion always starts at VCN zero and preserves the
            // whole value, even when the requested interval lies beyond EOF.
            bytes[..resident.len()].copy_from_slice(resident);
        }
        let mut stage_runs = Vec::with_capacity(allocated.len());
        let mut vcn = 0;
        for &(lcn, count) in &allocated {
            stage_runs.push(NtfsRun {
                vcn,
                clusters: count,
                lcn: Some(lcn),
            });
            vcn += count;
        }
        stage_runs_writes(
            &engine.geometry,
            &stage_runs,
            &bytes,
            &mut ws.pre_payload_writes,
        )?;
        let (next, retired) = splice_vcn_interval(&runs, span.start, span.end, &allocated, sparse)?;
        if !retired.is_empty() {
            return Err(corrupt(
                0,
                "NTFS preallocation would replace live allocation",
            ));
        }
        runs = next;
    }
    Ok(Some(EditableStreamStorage::NonResident {
        runs,
        sparse,
        compressed: false,
        encrypted: false,
        compression_unit,
        data_bytes: new_size,
        initialized_bytes: initialized,
    }))
}

/// A committed ValidDataLength hides the entire uninitialized suffix. Reuse
/// already allocated clusters only within that suffix, so prepublication data
/// writes cannot change acknowledged bytes. The ordinary WAL later publishes
/// EOF/ValidDataLength; a failed write or barrier leaves the suffix invisible.
pub(super) fn stage_preallocated_write(
    engine: &NtfsTransactionEngine,
    cx: &Cx,
    ws: &mut TxWorkspace,
    stream: &EditableDataStream,
    offset: u64,
    data: &[u8],
) -> Result<Option<EditableStreamStorage>> {
    let EditableStreamStorage::NonResident {
        runs,
        sparse,
        compressed: false,
        encrypted: false,
        compression_unit,
        data_bytes,
        initialized_bytes,
    } = &stream.storage
    else {
        return Ok(None);
    };
    let end = offset
        .checked_add(data.len() as u64)
        .ok_or_else(|| invalid_range(libc::EFBIG, "NTFS write exceeds the native byte domain"))?;
    if data.is_empty() || offset < *initialized_bytes {
        return Ok(None);
    }
    let cb = u64::from(engine.geometry.cluster_bytes());
    if end > runs.last().map_or(0, |run| run.vcn + run.clusters) * cb
        || runs.iter().any(|run| {
            run.lcn.is_none() && run.vcn * cb < end && (run.vcn + run.clusters) * cb > offset
        })
    {
        return Ok(None);
    }
    stage_uninitialized_bytes(
        engine,
        cx,
        ws,
        stream,
        end,
        MAX_FILE_EDIT_BYTES,
        Some((offset, data)),
    )?;
    Ok(Some(EditableStreamStorage::NonResident {
        runs: runs.clone(),
        sparse: *sparse,
        compressed: false,
        encrypted: false,
        compression_unit: *compression_unit,
        data_bytes: (*data_bytes).max(end),
        initialized_bytes: end,
    }))
}

/// Preserve mapped reservations across sparse gaps while advancing VDL. Holes
/// already read as zero; only physical bytes hidden by the old VDL need writes.
pub(super) fn stage_uninitialized_gap(
    engine: &NtfsTransactionEngine,
    cx: &Cx,
    ws: &mut TxWorkspace,
    stream: &EditableDataStream,
    end: u64,
    budget: u64,
) -> Result<()> {
    stage_uninitialized_bytes(engine, cx, ws, stream, end, budget, None)
}

fn stage_uninitialized_bytes(
    engine: &NtfsTransactionEngine,
    cx: &Cx,
    ws: &mut TxWorkspace,
    stream: &EditableDataStream,
    end: u64,
    budget: u64,
    payload: Option<(u64, &[u8])>,
) -> Result<()> {
    let EditableStreamStorage::NonResident {
        runs,
        initialized_bytes,
        ..
    } = &stream.storage
    else {
        return Err(corrupt(
            0,
            "NTFS hidden-data initialization requires nonresident DATA",
        ));
    };
    if end <= *initialized_bytes {
        return Ok(());
    }
    let cb = u64::from(engine.geometry.cluster_bytes());
    let mut total = 0_u64;
    for run in runs.iter().filter(|run| run.lcn.is_some()) {
        checkpoint(cx)?;
        let start = (*initialized_bytes).max(run.vcn * cb);
        let limit = end.min((run.vcn + run.clusters) * cb);
        total = total
            .checked_add(limit.saturating_sub(start))
            .filter(|&bytes| bytes <= budget)
            .ok_or_else(|| {
                invalid_range(
                    libc::EFBIG,
                    "NTFS hidden-data initialization exceeds the payload staging budget",
                )
            })?;
    }
    for run in runs.iter().filter(|run| run.lcn.is_some()) {
        checkpoint(cx)?;
        let start = (*initialized_bytes).max(run.vcn * cb);
        let limit = end.min((run.vcn + run.clusters) * cb);
        if start >= limit {
            continue;
        }
        let mut bytes = vec![0; (limit - start) as usize];
        if let Some((offset, data)) = payload {
            let copy_start = offset.max(start);
            let copy_end = (offset + data.len() as u64).min(limit);
            if copy_start < copy_end {
                bytes[(copy_start - start) as usize..(copy_end - start) as usize].copy_from_slice(
                    &data[(copy_start - offset) as usize..(copy_end - offset) as usize],
                );
            }
        }
        let (phys_offset, _, _) = super::super::map_logical_offset(&engine.geometry, runs, start)?;
        ws.pre_payload_writes
            .push(super::DirPrePayloadWrite { phys_offset, bytes });
    }
    Ok(())
}

/// Allocate only the modified VCN interval. Whole overwritten clusters require
/// no source reads; only their live boundary bytes survive the zero operation.
fn zero_allocated_range(
    engine: &NtfsTransactionEngine,
    cx: &Cx,
    ws: &mut TxWorkspace,
    stream: &EditableDataStream,
    range: &Range<u64>,
    new_size: u64,
) -> Result<EditableStreamStorage> {
    let cb = u64::from(engine.geometry.cluster_bytes());
    let (old_runs, sparse, compression_unit, initialized, resident) = match &stream.storage {
        EditableStreamStorage::Resident(bytes) => (&[][..], false, 0, bytes.len() as u64, true),
        EditableStreamStorage::NonResident {
            runs,
            sparse,
            compressed,
            encrypted,
            compression_unit,
            initialized_bytes,
            ..
        } => {
            if *compressed || *encrypted {
                return Err(unsupported(
                    "NTFS zero range requires an uncompressed and unencrypted DATA stream",
                ));
            }
            if *compression_unit != 0 && !(*sparse && *compression_unit == 4) {
                return Err(unsupported(
                    "unsupported NTFS sparse compression-unit encoding",
                ));
            }
            (
                runs.as_slice(),
                *sparse,
                *compression_unit,
                *initialized_bytes,
                false,
            )
        }
    };
    let old_coverage = old_runs.last().map_or(0, |run| run.vcn + run.clusters);
    if old_coverage > i64::MAX as u64 / cb {
        return Err(invalid_range(
            libc::EFBIG,
            "NTFS DATA allocation exceeds the signed limit",
        ));
    }
    let first = range.start / cb;
    // A plain stream cannot leave a sparse gap between its previous allocation
    // and a distant zero range. Resident promotion also retains the whole value.
    let start = if sparse {
        first
    } else {
        first.min(old_coverage)
    };
    let end = range
        .end
        .div_ceil(cb)
        .max(if resident { new_size.div_ceil(cb) } else { 0 });
    let bytes_len = (end - start)
        .checked_mul(cb)
        .filter(|&bytes| bytes <= MAX_FILE_EDIT_BYTES + 2 * cb)
        .and_then(|bytes| usize::try_from(bytes).ok())
        .ok_or_else(|| {
            invalid_range(
                libc::EFBIG,
                "NTFS zero range exceeds the payload staging budget",
            )
        })?;
    let mut bytes = vec![0_u8; bytes_len];
    let byte_start = start * cb;
    if resident {
        let EditableStreamStorage::Resident(old) = &stream.storage else {
            unreachable!("resident promotion selected for a nonresident stream");
        };
        bytes[..old.len()].copy_from_slice(old);
        bytes[range.start as usize..range.end as usize].fill(0);
    } else {
        if !range.start.is_multiple_of(cb) && first * cb < initialized {
            let prefix = read_editable_stream_prefix(engine, cx, stream, first * cb, cb as usize)?;
            let keep = (range.start % cb) as usize;
            let at = (first * cb - byte_start) as usize;
            bytes[at..at + keep].copy_from_slice(&prefix[..keep]);
        }
        if !range.end.is_multiple_of(cb) && range.end < initialized {
            let last = range.end / cb;
            let suffix = read_editable_stream_prefix(engine, cx, stream, last * cb, cb as usize)?;
            let from = (range.end % cb) as usize;
            let at = (last * cb - byte_start) as usize;
            bytes[at + from..at + cb as usize].copy_from_slice(&suffix[from..]);
        }
    }
    checkpoint(cx)?;
    let spans = ws.alloc_clusters(end - start, 1)?;
    let mut stage_runs = Vec::with_capacity(spans.len());
    let mut vcn = 0;
    for &(lcn, clusters) in &spans {
        stage_runs.push(NtfsRun {
            vcn,
            clusters,
            lcn: Some(lcn),
        });
        vcn += clusters;
    }
    stage_runs_writes(
        &engine.geometry,
        &stage_runs,
        &bytes,
        &mut ws.pre_payload_writes,
    )?;
    let (runs, retired) = splice_vcn_interval(old_runs, start, end, &spans, sparse)?;
    ws.free_clusters_deferred(&retired);
    Ok(EditableStreamStorage::NonResident {
        runs,
        sparse,
        compressed: false,
        encrypted: false,
        compression_unit,
        data_bytes: new_size,
        initialized_bytes: initialized,
    })
}

fn punch_nonresident(
    engine: &NtfsTransactionEngine,
    cx: &Cx,
    ws: &mut TxWorkspace,
    stream: &EditableDataStream,
    range: &Range<u64>,
) -> Result<EditableStreamStorage> {
    let EditableStreamStorage::NonResident {
        runs,
        sparse,
        compressed,
        compression_unit,
        data_bytes,
        initialized_bytes,
        ..
    } = &stream.storage
    else {
        return Err(corrupt(0, "hole-punch source is not nonresident"));
    };
    let cb = u64::from(engine.geometry.cluster_bytes());
    if *data_bytes > i64::MAX as u64
        || runs
            .last()
            .is_some_and(|run| run.vcn + run.clusters > i64::MAX as u64 / cb)
    {
        return Err(invalid_range(
            libc::EFBIG,
            "NTFS DATA exceeds the signed native limit",
        ));
    }
    if *compressed {
        return punch_compressed(engine, cx, ws, stream, range);
    }
    let mut working = runs.clone();
    let full_start = range.start.div_ceil(cb);
    let full_end = range.end / cb;
    if full_start < full_end {
        let (next, retired) = splice_vcn_interval(&working, full_start, full_end, &[], true)?;
        working = next;
        ws.free_clusters_deferred(&retired);
    }
    let first = range.start / cb;
    let last = (range.end - 1) / cb;
    clear_boundary_cluster(engine, cx, ws, stream, &mut working, range, first)?;
    if last != first {
        clear_boundary_cluster(engine, cx, ws, stream, &mut working, range, last)?;
    }
    let sparse = *sparse || working.iter().any(|run| run.lcn.is_none());
    Ok(EditableStreamStorage::NonResident {
        runs: working,
        sparse,
        compressed: false,
        encrypted: false,
        compression_unit: *compression_unit,
        data_bytes: *data_bytes,
        initialized_bytes: *initialized_bytes,
    })
}

fn punch_compressed(
    engine: &NtfsTransactionEngine,
    cx: &Cx,
    ws: &mut TxWorkspace,
    stream: &EditableDataStream,
    range: &Range<u64>,
) -> Result<EditableStreamStorage> {
    let EditableStreamStorage::NonResident {
        runs,
        sparse,
        compression_unit,
        data_bytes,
        initialized_bytes,
        ..
    } = &stream.storage
    else {
        return Err(corrupt(
            0,
            "compressed hole-punch source is not nonresident",
        ));
    };
    let unit_bytes = compression::UNIT_CLUSTERS * u64::from(engine.geometry.cluster_bytes());
    let mut working = runs.clone();
    let full_start = range.start.div_ceil(unit_bytes);
    let full_end = range.end / unit_bytes;
    if full_start < full_end {
        // Work is proportional to the runlist, never to the logical range: a
        // multi-terabyte sparse interval needs just one replacement run. A
        // compressed prefix and its sparse padding must always retire together.
        let replacement = vec![NtfsRun {
            vcn: full_start * compression::UNIT_CLUSTERS,
            clusters: (full_end - full_start) * compression::UNIT_CLUSTERS,
            lcn: None,
        }];
        let (next, retired) =
            compression::splice_compressed_units(&working, full_start, full_end, replacement);
        working = next;
        ws.free_clusters_deferred(&retired);
    }
    let first = range.start / unit_bytes;
    let last = (range.end - 1) / unit_bytes;
    clear_boundary_compression_unit(engine, cx, ws, stream, &mut working, range, first)?;
    if last != first {
        clear_boundary_compression_unit(engine, cx, ws, stream, &mut working, range, last)?;
    }
    Ok(EditableStreamStorage::NonResident {
        runs: working,
        // Sparse compression padding is not the independent SPARSE attribute.
        // Preserve the native stream flags instead of changing file policy.
        sparse: *sparse,
        compressed: true,
        encrypted: false,
        compression_unit: *compression_unit,
        data_bytes: *data_bytes,
        initialized_bytes: *initialized_bytes,
    })
}

fn clear_boundary_compression_unit(
    engine: &NtfsTransactionEngine,
    cx: &Cx,
    ws: &mut TxWorkspace,
    stream: &EditableDataStream,
    working: &mut Vec<NtfsRun>,
    range: &Range<u64>,
    unit: u64,
) -> Result<()> {
    let EditableStreamStorage::NonResident {
        runs,
        initialized_bytes,
        ..
    } = &stream.storage
    else {
        return Err(corrupt(
            0,
            "compressed hole-punch boundary is not nonresident",
        ));
    };
    let unit_bytes = compression::UNIT_CLUSTERS * u64::from(engine.geometry.cluster_bytes());
    let start = unit * unit_bytes;
    let end = start + unit_bytes;
    if start >= *initialized_bytes || (range.start <= start && range.end >= end) {
        return Ok(());
    }
    // Always decode from the original mapping. Earlier planned COW payloads
    // are not written yet, and the two boundary units never overlap.
    let mut bytes =
        compression::read_compressed_unit_plaintext(engine, cx, runs, *initialized_bytes, unit)?;
    let from = (range.start.max(start) - start) as usize;
    let to = (range.end.min(end) - start) as usize;
    if bytes[from..to].iter().all(|&byte| byte == 0) {
        return Ok(());
    }
    bytes[from..to].fill(0);
    let mut pre = Vec::new();
    let replacement = compression::encode_compressed_unit_cow(
        &engine.geometry,
        unit,
        &bytes,
        &mut pre,
        |count| ws.alloc_clusters(count, 1),
    )?;
    ws.pre_payload_writes.extend(pre);
    let (next, retired) =
        compression::splice_compressed_units(working, unit, unit + 1, replacement);
    *working = next;
    ws.free_clusters_deferred(&retired);
    Ok(())
}

fn clear_boundary_cluster(
    engine: &NtfsTransactionEngine,
    cx: &Cx,
    ws: &mut TxWorkspace,
    stream: &EditableDataStream,
    working: &mut Vec<NtfsRun>,
    range: &Range<u64>,
    vcn: u64,
) -> Result<()> {
    let EditableStreamStorage::NonResident {
        initialized_bytes, ..
    } = &stream.storage
    else {
        return Err(corrupt(0, "hole-punch boundary is not nonresident"));
    };
    let cb = u64::from(engine.geometry.cluster_bytes());
    let start = vcn * cb;
    let end = start + cb;
    if start >= *initialized_bytes || (range.start <= start && range.end >= end) {
        return Ok(());
    }
    let run = working
        .iter()
        .find(|run| run.vcn <= vcn && vcn - run.vcn < run.clusters)
        .ok_or_else(|| corrupt(start, "missing NTFS hole-punch boundary mapping"))?;
    if run.lcn.is_none() {
        return Ok(());
    }
    let mut bytes = read_editable_stream_prefix(engine, cx, stream, start, cb as usize)?;
    let from = (range.start.max(start) - start) as usize;
    let to = (range.end.min(end) - start) as usize;
    if bytes[from..to].iter().all(|&byte| byte == 0) {
        return Ok(());
    }
    bytes[from..to].fill(0);
    let spans = ws.alloc_clusters(1, 1)?;
    let staged = [NtfsRun {
        vcn: 0,
        clusters: 1,
        lcn: Some(spans[0].0),
    }];
    stage_runs_writes(
        &engine.geometry,
        &staged,
        &bytes,
        &mut ws.pre_payload_writes,
    )?;
    let (next, retired) = splice_vcn_interval(working, vcn, vcn + 1, &spans, true)?;
    *working = next;
    ws.free_clusters_deferred(&retired);
    Ok(())
}

#[cfg(test)]
mod range_shift_tests {
    use super::{Cx, NtfsRun, RangeShift, normalize_ntfs_runs, shift_run_mapping};

    fn run(vcn: u64, clusters: u64, lcn: Option<u64>) -> NtfsRun {
        NtfsRun { vcn, clusters, lcn }
    }

    fn expanded_mapping(runs: &[NtfsRun]) -> Vec<Option<u64>> {
        let mut slots = Vec::new();
        for run in runs {
            assert_eq!(run.vcn, slots.len() as u64);
            assert_ne!(run.clusters, 0);
            slots.extend((0..run.clusters).map(|offset| run.lcn.map(|lcn| lcn + offset)));
        }
        slots
    }

    #[test]
    fn range_shift_mapping_rejects_inserted_coverage_overflow_before_normalization() {
        let cx = Cx::for_testing();
        for runs in [
            vec![run(0, u64::MAX, None)],
            vec![run(0, u64::MAX - 1, None), run(u64::MAX - 1, 1, None)],
            vec![run(0, 1, Some(100)), run(1, u64::MAX - 1, None)],
        ] {
            let error = shift_run_mapping(&cx, &runs, 0, 1, RangeShift::Insert).unwrap_err();
            assert_eq!(error.to_errno(), libc::EFBIG);
        }
        // The exact representable boundary remains valid without allocating
        // memory proportional to a sparse hole's logical size.
        let (mapped, retired) =
            shift_run_mapping(&cx, &[run(0, u64::MAX - 1, None)], 0, 1, RangeShift::Insert)
                .unwrap();
        assert_eq!(mapped, vec![run(0, u64::MAX, None)]);
        assert_eq!(retired, Vec::<(u64, u64)>::new());
    }

    #[test]
    fn range_shift_mapping_rejects_invalid_coverage_and_ranges() {
        let cx = Cx::for_testing();
        for (runs, start, count, operation) in [
            (vec![], 0, 1, RangeShift::Insert),
            (vec![], 0, 1, RangeShift::Collapse),
            (vec![run(0, 0, None)], 0, 1, RangeShift::Insert),
            (vec![run(1, 2, None)], 0, 1, RangeShift::Insert),
            (
                vec![run(0, 1, Some(100)), run(2, 2, None)],
                0,
                1,
                RangeShift::Collapse,
            ),
            (
                vec![run(0, 3, Some(100)), run(2, 1, None)],
                0,
                1,
                RangeShift::Collapse,
            ),
            (vec![run(0, 3, None)], 3, 1, RangeShift::Insert),
            (vec![run(0, 3, None)], 2, 2, RangeShift::Collapse),
            (vec![run(0, 1, None)], u64::MAX, 2, RangeShift::Collapse),
            (
                vec![run(0, u64::MAX, None), run(u64::MAX, 1, None)],
                0,
                1,
                RangeShift::Collapse,
            ),
        ] {
            assert!(
                shift_run_mapping(&cx, &runs, start, count, operation).is_err(),
                "invalid mapping/range: {runs:?}, start={start}, count={count}"
            );
        }
    }

    #[test]
    fn range_shift_mapping_matches_expanded_slots_and_conserves_physical_clusters() {
        let cx = Cx::for_testing();
        // Every hole pattern in eight clusters, with contiguous and fragmented
        // physical allocations, in both split and normalized representations.
        for holes in 0_u16..256 {
            let slots: Vec<_> = (0_u64..8)
                .map(|slot| (holes & (1 << slot) == 0).then_some(100 + slot + (slot / 3) * 7))
                .collect();
            let split: Vec<_> = slots
                .iter()
                .enumerate()
                .map(|(slot, &lcn)| run(slot as u64, 1, lcn))
                .collect();
            for runs in [split.clone(), normalize_ntfs_runs(split)] {
                assert_eq!(expanded_mapping(&runs), slots);
                for start in 0..slots.len() {
                    for operation in [RangeShift::Insert, RangeShift::Collapse] {
                        let max_count = if operation == RangeShift::Insert {
                            slots.len()
                        } else {
                            slots.len() - start
                        };
                        for count in 1..=max_count {
                            let (mapped, retired) = shift_run_mapping(
                                &cx,
                                &runs,
                                start as u64,
                                count as u64,
                                operation,
                            )
                            .unwrap();
                            // The oracle edits individual logical slots rather
                            // than splitting or merging any runlist.
                            let mut expected = slots.clone();
                            let removed: Vec<u64> = match operation {
                                RangeShift::Insert => {
                                    expected.splice(start..start, std::iter::repeat_n(None, count));
                                    Vec::new()
                                }
                                RangeShift::Collapse => {
                                    expected.drain(start..start + count).flatten().collect()
                                }
                            };
                            assert_eq!(expanded_mapping(&mapped), expected);
                            let retired_slots: Vec<_> = retired
                                .iter()
                                .flat_map(|&(lcn, clusters)| lcn..lcn + clusters)
                                .collect();
                            assert_eq!(retired_slots, removed);
                            let mut before: Vec<_> = slots.iter().flatten().copied().collect();
                            let mut after: Vec<_> = expected
                                .iter()
                                .flatten()
                                .copied()
                                .chain(retired_slots)
                                .collect();
                            before.sort_unstable();
                            after.sort_unstable();
                            assert_eq!(before, after);
                        }
                    }
                }
            }
        }
    }
}
