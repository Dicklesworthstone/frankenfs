//! Native NTFS 3.1 transactional operations (`create_file`, `mkdir`, `write_file_data`,
//! `rename_entry`, `unlink_file`, `grow_mft`) with strict WAL barrier ordering,
//! `$Bitmap` & `$MFT::$BITMAP` reservation, `$MFTMirr` sync, and `NtfsTxOutcome`
//! classification (`Committed`, `NotCommitted`, `Uncertain`).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use asupersync::Cx;
use ffs_error::{FfsError, Result};
use ffs_ondisk::ntfs::index::NtfsFileName;
use ffs_ondisk::ntfs::logfile_writer::{
    LFS_RECORD_CLIENT, NtfsClientUpdateSpec, NtfsLogRingWriter, encode_client_update_payload,
    encode_open_attribute_entry, next_usa_token,
};
use ffs_ondisk::ntfs::recovery::{
    FileEdit, FileEditResult, FileOperation, RecoveryPass, apply_file_edit,
    deallocate_file_record_slot, initialize_file_record_slot,
};
use ffs_ondisk::ntfs::reparse::NtfsReparsePoint;
use ffs_ondisk::ntfs::{
    DATA, EA, EA_INFORMATION, NtfsFileRecord, NtfsLogOp, NtfsNonResident, NtfsReference, NtfsRun,
    NtfsValue, decode_mapping_pairs, encode_mapping_pairs, restore_record,
};

use super::dir_index::{
    DirPrePayloadWrite, I30_NAME, build_empty_small_index_root, directory_has_external_indx,
    encode_nonresident_attribute, encode_resident_attribute, find_attr_offset_in_restored,
    split_parent_and_leaf, utf8_component_to_utf16,
};
use super::{
    NtfsPersistenceStage, NtfsTransactionEngine, NtfsTxOutcome, OpenAttrRuntime, SECTOR_BYTES,
    checkpoint, corrupt, extract_plain_nonresident_runs, extract_plain_nonresident_stream,
    extract_resident_attr, map_logical_offset, map_ring_err, parse_err, read_mapped_runs,
    read_mft_record_raw_via_runs, read_mft_record_via_runs, stage_log_page, unsupported,
    write_mapped_runs,
};

const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_SECURITY_DESCRIPTOR: u32 = 0x50;
const ATTR_INDEX_ALLOCATION: u32 = 0xA0;
const ATTR_BITMAP: u32 = 0xB0;

pub const DEFAULT_NTFS_FILETIME: u64 = 133_500_000_000_000_000; // 2024-01-19 UTC in 100ns intervals
pub(super) const FILE_ATTR_DIRECTORY: u32 = 0x1000_0000; // DUP_FILE_NAME_INDEX_PRESENT
pub(super) const FILE_ATTR_ARCHIVE: u32 = 0x0000_0020;
pub(super) const MAX_RESIDENT_DATA_PAYLOAD: usize = 512;

#[derive(Debug)]
struct StagedNameDirectory {
    raw: Vec<u8>,
    indx: Vec<(u64, Vec<u8>)>,
}

#[derive(Debug)]
struct ReplacementLink {
    record_no: u32,
    record: NtfsFileRecord,
    raw: Vec<u8>,
    name: NtfsFileName,
    runs_to_free: Vec<NtfsRun>,
}

#[derive(Debug)]
pub(super) enum TargetWriteKind {
    MftRecord {
        runs: Vec<NtfsRun>,
        record_no: u32,
        raw_protected: Vec<u8>,
    },
    IndxBlock {
        runs: Vec<NtfsRun>,
        byte_offset: u64,
        raw_protected: Vec<u8>,
    },
    BitmapStream {
        runs: Vec<NtfsRun>,
        byte_offset: u64,
        bytes: Vec<u8>,
    },
}

#[derive(Debug)]
pub(super) struct PreparedTxPlan<T> {
    pub(super) operation: &'static str,
    pub(super) operation_digest: [u8; 32],
    pub(super) result_value: T,
    pub(super) pre_payload_writes: Vec<DirPrePayloadWrite>,
    pub(super) mft_zero_writes: Vec<DirPrePayloadWrite>,
    pub(super) open_attr_registrations: Vec<(u32, OpenAttrRuntime, NtfsClientUpdateSpec)>,
    pub(super) mutation_specs: Vec<NtfsClientUpdateSpec>,
    pub(super) target_writes: Vec<TargetWriteKind>,
}

#[derive(Clone, Copy)]
pub(super) enum FileDataEdit<'a> {
    Write { offset: u64, data: &'a [u8] },
    Truncate { size: u64 },
}

impl FileDataEdit<'_> {
    fn operation(self, named: bool) -> &'static str {
        match (self, named) {
            (Self::Write { .. }, false) => "write_file_range",
            (Self::Write { .. }, true) => "write_stream_range",
            (Self::Truncate { .. }, false) => "truncate_file",
            (Self::Truncate { .. }, true) => "truncate_stream",
        }
    }

    fn digest(self, path: &str, reference: NtfsReference, stream: &[u16]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ntfs.stream_data_edit:");
        hasher.update(self.operation(!stream.is_empty()).as_bytes());
        hasher.update(&reference.record.to_le_bytes());
        hasher.update(&reference.sequence.to_le_bytes());
        match self {
            Self::Write { offset, data } => {
                hasher.update(&offset.to_le_bytes());
                hasher.update(&(data.len() as u64).to_le_bytes());
                hasher.update(blake3::hash(data).as_bytes());
            }
            Self::Truncate { size } => {
                hasher.update(&size.to_le_bytes());
            }
        }
        hasher.update(&(path.len() as u64).to_le_bytes());
        hasher.update(path.as_bytes());
        hasher.update(&(stream.len() as u64).to_le_bytes());
        for unit in stream {
            hasher.update(&unit.to_le_bytes());
        }
        *hasher.finalize().as_bytes()
    }
}

#[derive(Debug, Clone)]
pub(super) enum InheritedSecurity {
    SharedId(u32),
    Descriptor(Vec<u8>),
}

fn minimal_self_relative_sd() -> Vec<u8> {
    // Valid 52-byte self-relative SECURITY_DESCRIPTOR:
    // Header (20B): revision=1, sbz1=0, control=0x8004 (SE_SELF_RELATIVE | SE_DACL_PRESENT),
    // owner=20, group=32, sacl=0, dacl=44.
    // Owner SID S-1-5-18 (12B): [1, 1, 0,0,0,0,0,5, 18,0,0,0]
    // Group SID S-1-5-18 (12B): [1, 1, 0,0,0,0,0,5, 18,0,0,0]
    // DACL (8B): revision=2, sbz1=0, acl_size=8, ace_count=0, sbz2=0.
    let mut sd = vec![0_u8; 52];
    sd[0] = 1;
    sd[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    sd[4..8].copy_from_slice(&20_u32.to_le_bytes());
    sd[8..12].copy_from_slice(&32_u32.to_le_bytes());
    sd[16..20].copy_from_slice(&44_u32.to_le_bytes());
    let sid_local_system = [1_u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    sd[20..32].copy_from_slice(&sid_local_system);
    sd[32..44].copy_from_slice(&sid_local_system);
    sd[44] = 2;
    sd[46..48].copy_from_slice(&8_u16.to_le_bytes());
    sd
}

pub(super) fn extract_parent_security(parent_rec: &NtfsFileRecord) -> InheritedSecurity {
    if let Ok(std_info) = extract_resident_attr(parent_rec, ATTR_STANDARD_INFORMATION, &[])
        && std_info.len() == 72
    {
        let sec_id = u32::from_le_bytes([std_info[52], std_info[53], std_info[54], std_info[55]]);
        if sec_id != 0 {
            return InheritedSecurity::SharedId(sec_id);
        }
    }
    if let Ok(sd) = extract_resident_attr(parent_rec, ATTR_SECURITY_DESCRIPTOR, &[])
        && (20..=65_536).contains(&sd.len())
    {
        return InheritedSecurity::Descriptor(sd);
    }
    InheritedSecurity::Descriptor(minimal_self_relative_sd())
}

pub(super) fn encode_standard_information(is_dir: bool, security: &InheritedSecurity) -> Vec<u8> {
    let flags: u32 = if is_dir { 0 } else { FILE_ATTR_ARCHIVE };
    match security {
        InheritedSecurity::SharedId(sec_id) => {
            let mut buf = vec![0_u8; 72];
            for off in [0_usize, 8, 16, 24] {
                buf[off..off + 8].copy_from_slice(&DEFAULT_NTFS_FILETIME.to_le_bytes());
            }
            buf[32..36].copy_from_slice(&flags.to_le_bytes());
            buf[52..56].copy_from_slice(&sec_id.to_le_bytes());
            buf
        }
        InheritedSecurity::Descriptor(_) => {
            let mut buf = vec![0_u8; 48];
            for off in [0_usize, 8, 16, 24] {
                buf[off..off + 8].copy_from_slice(&DEFAULT_NTFS_FILETIME.to_le_bytes());
            }
            buf[32..36].copy_from_slice(&flags.to_le_bytes());
            buf
        }
    }
}

fn stamp_protected_lsn(raw: &[u8], signature: [u8; 4], lsn: u64) -> Result<Vec<u8>> {
    let mut restored = restore_record(raw, &signature).map_err(|err| parse_err(&err))?;
    let usa = usize::from(u16::from_le_bytes([restored[4], restored[5]]));
    let old_tok = u16::from_le_bytes([raw[usa], raw[usa + 1]]);
    restored[8..16].copy_from_slice(&lsn.to_le_bytes());
    protect_indx_block_or_file(restored, next_usa_token(old_tok))
}

fn protect_indx_block_or_file(mut restored: Vec<u8>, usa_token: u16) -> Result<Vec<u8>> {
    let usa = usize::from(u16::from_le_bytes([restored[4], restored[5]]));
    let count = usize::from(u16::from_le_bytes([restored[6], restored[7]]));
    if count != restored.len() / SECTOR_BYTES + 1 || usa + count * 2 > 510 {
        return Err(corrupt(0, "invalid multi-sector USA bounds"));
    }
    restored[usa..usa + 2].copy_from_slice(&usa_token.to_le_bytes());
    for sector in 1..count {
        let end = sector * SECTOR_BYTES;
        let saved = [restored[end - 2], restored[end - 1]];
        restored[usa + sector * 2..usa + sector * 2 + 2].copy_from_slice(&saved);
        restored[end - 2..end].copy_from_slice(&usa_token.to_le_bytes());
    }
    Ok(restored)
}

fn build_restored_file_template(
    record_bytes: u32,
    record_no: u32,
    sequence: u16,
    is_dir: bool,
    sorted_attrs: &[(u32, Vec<u8>)],
    next_attr_id: u16,
) -> Result<Vec<u8>> {
    let len = record_bytes as usize;
    let usa_offset: u16 = 48;
    let usa_count = u16::try_from(len / SECTOR_BYTES + 1).map_err(|_| corrupt(0, "usa_count"))?;
    let first_attr = (usize::from(usa_offset) + usize::from(usa_count) * 2 + 7) & !7;
    let attrs_bytes: usize = sorted_attrs.iter().map(|(_, b)| b.len()).sum();
    let used = first_attr + attrs_bytes + 8;
    if used > len {
        return Err(FfsError::NoSpace);
    }
    let mut buf = vec![0_u8; len];
    buf[0..4].copy_from_slice(b"FILE");
    buf[4..6].copy_from_slice(&usa_offset.to_le_bytes());
    buf[6..8].copy_from_slice(&usa_count.to_le_bytes());
    buf[16..18].copy_from_slice(&sequence.to_le_bytes());
    buf[18..20].copy_from_slice(&1_u16.to_le_bytes()); // hard_links = 1
    buf[20..22].copy_from_slice(&(first_attr as u16).to_le_bytes());
    let flags: u16 = if is_dir { 0x0003 } else { 0x0001 };
    buf[22..24].copy_from_slice(&flags.to_le_bytes());
    buf[24..28].copy_from_slice(&(used as u32).to_le_bytes());
    buf[28..32].copy_from_slice(&record_bytes.to_le_bytes());
    buf[40..42].copy_from_slice(&next_attr_id.to_le_bytes());
    buf[44..48].copy_from_slice(&record_no.to_le_bytes());
    let mut pos = first_attr;
    for (_, attr_raw) in sorted_attrs {
        buf[pos..pos + attr_raw.len()].copy_from_slice(attr_raw);
        pos += attr_raw.len();
    }
    buf[pos..pos + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    Ok(buf)
}

pub(super) fn find_contiguous_zero_bits(
    bitmap: &[u8],
    limit_bits: u64,
    count: u64,
    min_start: u64,
) -> Option<u64> {
    if count == 0 {
        return Some(min_start);
    }
    let max_bit = limit_bits.min((bitmap.len() as u64) * 8);
    let mut run_start = min_start;
    let mut run_len = 0_u64;
    for bit_idx in min_start..max_bit {
        let is_set = (bitmap[(bit_idx / 8) as usize] & (1_u8 << (bit_idx % 8))) != 0;
        if is_set {
            run_start = bit_idx + 1;
            run_len = 0;
        } else {
            run_len += 1;
            if run_len == count {
                return Some(run_start);
            }
        }
    }
    None
}

pub(super) fn set_or_clear_bits(bitmap: &mut [u8], start: u64, count: u64, set: bool) {
    for b in start..start + count {
        let idx = (b / 8) as usize;
        let mask = 1_u8 << (b % 8);
        if set {
            bitmap[idx] |= mask;
        } else {
            bitmap[idx] &= !mask;
        }
    }
}

/// Prefer the earliest contiguous allocation, otherwise use the largest free
/// runs to minimize mapping pairs. One cancellable scan retains at most
/// `max_runs` candidates and never reuses an allocated COW source cluster.
fn find_free_data_runs(
    cx: &Cx,
    bitmap: &[u8],
    volume_clusters: u64,
    clusters: u64,
    max_runs: usize,
) -> Result<Vec<NtfsRun>> {
    checkpoint(cx)?;
    if clusters == 0 {
        return Ok(Vec::new());
    }
    if max_runs == 0 {
        return Err(unsupported("DATA allocation has no mapping-pair capacity"));
    }

    let limit = volume_clusters.min((bitmap.len() as u64).saturating_mul(8));
    // The heap root is the shortest retained run; equal lengths discard the
    // latest physical run first. Its size depends on FILE capacity, not on
    // volume size or the number of holes encountered during the scan.
    let mut candidates: BinaryHeap<(Reverse<u64>, u64)> = BinaryHeap::new();
    let mut retain_run = |start: u64, length: u64| {
        let candidate = (Reverse(length), start);
        if candidates.len() < max_runs {
            candidates.push(candidate);
        } else if let Some(mut worst) = candidates.peek_mut()
            && candidate < *worst
        {
            *worst = candidate;
        }
    };
    let mut free_clusters = 0_u64;
    let mut run_start = 1;
    let mut run_length = 0;
    for cluster in 1..limit {
        if cluster.is_multiple_of(4096) {
            checkpoint(cx)?;
        }
        if bitmap[(cluster / 8) as usize] & (1 << (cluster % 8)) != 0 {
            if run_length != 0 {
                retain_run(run_start, run_length);
                run_length = 0;
            }
            continue;
        }
        if run_length == 0 {
            run_start = cluster;
        }
        run_length += 1;
        free_clusters += 1;
        if run_length == clusters {
            return Ok(vec![NtfsRun {
                vcn: 0,
                clusters,
                lcn: Some(run_start),
            }]);
        }
    }
    if run_length != 0 {
        retain_run(run_start, run_length);
    }
    if free_clusters < clusters {
        return Err(FfsError::NoSpace);
    }

    // Ascending heap keys put the largest extents first. Take only as many
    // runs as needed before sorting physically, so early tiny holes cannot
    // consume the mapping budget when larger later holes suffice.
    let mut runs = Vec::new();
    let mut remaining = clusters;
    for (Reverse(length), start) in candidates.into_sorted_vec() {
        let allocated = length.min(remaining);
        runs.push(NtfsRun {
            vcn: 0,
            clusters: allocated,
            lcn: Some(start),
        });
        remaining -= allocated;
        if remaining == 0 {
            break;
        }
    }
    if remaining != 0 {
        return Err(unsupported(
            "fragmented DATA mapping requires an attribute-list extension",
        ));
    }
    runs.sort_unstable_by_key(|run| run.lcn);
    let mut vcn = 0;
    for run in &mut runs {
        run.vcn = vcn;
        vcn += run.clusters;
    }
    Ok(runs)
}

impl NtfsTransactionEngine {
    fn reserve_data_payload(
        &self,
        cx: &Cx,
        bitmap: &mut [u8],
        payload: &[u8],
        pre_payload_writes: &mut Vec<DirPrePayloadWrite>,
    ) -> Result<Vec<NtfsRun>> {
        let cluster_bytes = u64::from(self.geometry.cluster_bytes());
        let clusters = (payload.len() as u64).div_ceil(cluster_bytes);
        // Each non-sparse mapping pair needs at least a header, length and LCN
        // delta. The complete encoded attribute must still fit its FILE record;
        // this upper bound prevents building an unbounded run/log plan first.
        let max_runs = self.geometry.record_bytes() as usize / 3;
        let runs = find_free_data_runs(
            cx,
            bitmap,
            self.geometry.cluster_count(),
            clusters,
            max_runs,
        )?;
        for run in &runs {
            checkpoint(cx)?;
            let lcn = run
                .lcn
                .ok_or_else(|| corrupt(0, "sparse DATA reservation"))?;
            let allocated_bytes =
                usize::try_from(run.clusters * cluster_bytes).map_err(|_| FfsError::NoSpace)?;
            let payload_start =
                usize::try_from(run.vcn * cluster_bytes).map_err(|_| FfsError::NoSpace)?;
            let copied = allocated_bytes.min(payload.len() - payload_start);
            let mut initialized = vec![0; allocated_bytes];
            initialized[..copied].copy_from_slice(&payload[payload_start..payload_start + copied]);
            pre_payload_writes.push(DirPrePayloadWrite {
                phys_offset: self
                    .geometry
                    .cluster_offset(lcn)
                    .map_err(|err| parse_err(&err))?,
                bytes: initialized,
            });
            set_or_clear_bits(bitmap, lcn, run.clusters, true);
        }
        Ok(runs)
    }

    pub(super) fn map_mft_record_transfer(
        &self,
        mft_runs: &[NtfsRun],
        record_no: u32,
    ) -> Result<(u64, u16, Vec<u64>)> {
        let rec_bytes = u64::from(self.geometry.record_bytes());
        let cluster_bytes = u64::from(self.geometry.cluster_bytes());
        let logical = u64::from(record_no) * rec_bytes;
        let target_vcn = logical / cluster_bytes;
        let within = (logical % cluster_bytes) as usize;
        let cbo = u16::try_from(within / SECTOR_BYTES).map_err(|_| corrupt(0, "cbo"))?;
        let n_clusters = (within as u64 + rec_bytes).div_ceil(cluster_bytes);
        let mut lcns = Vec::with_capacity(n_clusters as usize);
        for i in 0..n_clusters {
            let (_, _, lcn) =
                map_logical_offset(&self.geometry, mft_runs, (target_vcn + i) * cluster_bytes)?;
            lcns.push(lcn);
        }
        Ok((target_vcn, cbo, lcns))
    }

    #[allow(clippy::unused_self)]
    pub(super) fn plan_open_attr(
        &self,
        staged_open: &mut BTreeMap<u32, OpenAttrRuntime>,
        new_registrations: &mut Vec<(u32, OpenAttrRuntime, NtfsClientUpdateSpec)>,
        reference: NtfsReference,
        kind: u32,
        name: &[u16],
        index_bytes: u32,
    ) -> Result<u16> {
        let ref_raw = reference.encode().map_err(|err| parse_err(&err))?;
        for (&slot, info) in staged_open.iter() {
            if info.reference_raw == ref_raw
                && info.kind == kind
                && info.name.as_slice() == name
                && info.index_bytes == index_bytes
            {
                return u16::try_from(slot).map_err(|_| corrupt(0, "slot u16"));
            }
        }
        let mut k = 0_u32;
        let slot = loop {
            let candidate = 24 + k * 40;
            if candidate > u32::from(u16::MAX) {
                return Err(FfsError::NoSpace);
            }
            if !staged_open.contains_key(&candidate) {
                break candidate;
            }
            k += 1;
        };
        let slot_u16 = u16::try_from(slot).map_err(|_| corrupt(0, "slot u16"))?;
        let entry_bytes = encode_open_attribute_entry(kind, index_bytes, ref_raw, 0);
        let mut name_le = Vec::with_capacity(name.len() * 2);
        for &u in name {
            name_le.extend_from_slice(&u.to_le_bytes());
        }
        let runtime = OpenAttrRuntime {
            reference_raw: ref_raw,
            kind,
            name: name.to_vec(),
            index_bytes,
            opened_lsn: 0,
        };
        let spec = NtfsClientUpdateSpec {
            redo_op: NtfsLogOp::OpenNonresidentAttribute,
            undo_op: NtfsLogOp::Noop,
            target_attribute: slot_u16,
            record_offset: 0,
            attribute_offset: 0,
            cluster_block_offset: 0,
            target_vcn: 0,
            target_lcns: Vec::new(),
            redo_data: entry_bytes.to_vec(),
            undo_data: name_le,
        };
        staged_open.insert(slot, runtime.clone());
        new_registrations.push((slot, runtime, spec));
        Ok(slot_u16)
    }

    pub(super) fn build_bitmap_range_specs(
        &self,
        bitmap_attr_slot: u16,
        bitmap_runs: &[NtfsRun],
        start_bit: u64,
        bit_count: u64,
        set_bits: bool,
    ) -> Result<Vec<NtfsClientUpdateSpec>> {
        let cluster_bytes = u64::from(self.geometry.cluster_bytes());
        let bits_per_cluster = cluster_bytes * 8;
        let mut specs = Vec::new();
        let mut cur = start_bit;
        let end = start_bit + bit_count;
        while cur < end {
            let vcn = cur / bits_per_cluster;
            let bit_in_cluster = cur % bits_per_cluster;
            let chunk = (end - cur).min(bits_per_cluster - bit_in_cluster);
            let (_, _, bm_lcn) =
                map_logical_offset(&self.geometry, bitmap_runs, vcn * cluster_bytes)?;
            let mut payload = Vec::with_capacity(8);
            payload.extend_from_slice(&(bit_in_cluster as u32).to_le_bytes());
            payload.extend_from_slice(&(chunk as u32).to_le_bytes());
            let (redo_op, undo_op) = if set_bits {
                (
                    NtfsLogOp::SetBitsInNonresidentBitMap,
                    NtfsLogOp::ClearBitsInNonresidentBitMap,
                )
            } else {
                (
                    NtfsLogOp::ClearBitsInNonresidentBitMap,
                    NtfsLogOp::SetBitsInNonresidentBitMap,
                )
            };
            specs.push(NtfsClientUpdateSpec {
                redo_op,
                undo_op,
                target_attribute: bitmap_attr_slot,
                record_offset: 0,
                attribute_offset: 0,
                cluster_block_offset: 0,
                target_vcn: vcn,
                target_lcns: vec![bm_lcn],
                redo_data: payload.clone(),
                undo_data: payload,
            });
            cur += chunk;
        }
        Ok(specs)
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn execute_logged_tx<T>(
        &mut self,
        cx: &Cx,
        plan: PreparedTxPlan<T>,
    ) -> NtfsTxOutcome<T> {
        if let Err(err) = checkpoint(cx) {
            return NtfsTxOutcome::NotCommitted(err);
        }
        if let Err(err) = self.require_clean_writer() {
            return NtfsTxOutcome::NotCommitted(err);
        }
        // The native writer owns every barrier, including initialization of an
        // erased journal. Direct editor callers need the same protection hold
        // as mounted mutations, and an outer caller may retain its own hold.
        let device = std::sync::Arc::clone(&self.device);
        let mut protection = match ffs_block::DurabilityCommitDeferral::enter(cx, device.as_ref()) {
            Ok(protection) => protection,
            Err(error) => return NtfsTxOutcome::NotCommitted(error),
        };
        if let Err(err) = self.ensure_ring_initialized(cx, plan.operation) {
            return NtfsTxOutcome::NotCommitted(err);
        }

        // Encode all client payloads up front and verify $LogFile ring space BEFORE any disk write!
        let mut pre_commit_payloads =
            Vec::with_capacity(plan.open_attr_registrations.len() + plan.mutation_specs.len());
        for (_, _, spec) in &plan.open_attr_registrations {
            match encode_client_update_payload(spec) {
                Ok(b) => pre_commit_payloads.push((b, false)),
                Err(e) => return NtfsTxOutcome::NotCommitted(parse_err(&e)),
            }
        }
        for spec in &plan.mutation_specs {
            match encode_client_update_payload(spec) {
                Ok(b) => pre_commit_payloads.push((b, true)),
                Err(e) => return NtfsTxOutcome::NotCommitted(parse_err(&e)),
            }
        }
        let commit_payload = match encode_client_update_payload(&NtfsClientUpdateSpec {
            redo_op: NtfsLogOp::CommitTransaction,
            undo_op: NtfsLogOp::Noop,
            target_attribute: 0,
            record_offset: 0,
            attribute_offset: 0,
            cluster_block_offset: 0,
            target_vcn: 0,
            target_lcns: Vec::new(),
            redo_data: Vec::new(),
            undo_data: Vec::new(),
        }) {
            Ok(b) => b,
            Err(e) => return NtfsTxOutcome::NotCommitted(parse_err(&e)),
        };
        let forget_payload = match encode_client_update_payload(&NtfsClientUpdateSpec {
            redo_op: NtfsLogOp::ForgetTransaction,
            undo_op: NtfsLogOp::Noop,
            target_attribute: 0,
            record_offset: 0,
            attribute_offset: 0,
            cluster_block_offset: 0,
            target_vcn: 0,
            target_lcns: Vec::new(),
            redo_data: Vec::new(),
            undo_data: Vec::new(),
        }) {
            Ok(b) => b,
            Err(e) => return NtfsTxOutcome::NotCommitted(parse_err(&e)),
        };

        // Reserve space for pre-commit records + Commit + Forget + Checkpoint slack (4 extra records).
        let mut sizes_for_check: Vec<usize> =
            pre_commit_payloads.iter().map(|(b, _)| b.len()).collect();
        sizes_for_check.push(commit_payload.len());
        sizes_for_check.push(forget_payload.len());
        sizes_for_check.extend_from_slice(&[512, 512, 128]);
        if let Some(ring) = self.ring.as_ref()
            && let Err(e) = ring.check_space_for_payloads(&sizes_for_check)
        {
            return NtfsTxOutcome::NotCommitted(map_ring_err(&e));
        }

        let tx_id = self.allocate_tx_id();

        // Stage 1: Flush payload data clusters BEFORE publishing mappings/sizes!
        if !plan.pre_payload_writes.is_empty() {
            for pw in &plan.pre_payload_writes {
                if let Err(err) = self.write_volume(
                    cx,
                    plan.operation,
                    NtfsPersistenceStage::PayloadDataWrite,
                    tx_id,
                    0,
                    pw.phys_offset,
                    &pw.bytes,
                ) {
                    return NtfsTxOutcome::NotCommitted(err);
                }
            }
            if let Err(err) = self.barrier(
                cx,
                plan.operation,
                NtfsPersistenceStage::PayloadBarrier,
                tx_id,
                0,
            ) {
                return NtfsTxOutcome::NotCommitted(err);
            }
        }

        // Stage 2: Flush zeroed MFT slots BEFORE advancing $MFT initialized_bytes!
        if !plan.mft_zero_writes.is_empty() {
            for zw in &plan.mft_zero_writes {
                if let Err(err) = self.write_volume(
                    cx,
                    plan.operation,
                    NtfsPersistenceStage::MftSlotZeroWrite,
                    tx_id,
                    0,
                    zw.phys_offset,
                    &zw.bytes,
                ) {
                    return NtfsTxOutcome::NotCommitted(err);
                }
            }
            if let Err(err) = self.barrier(
                cx,
                plan.operation,
                NtfsPersistenceStage::MftSlotZeroBarrier,
                tx_id,
                0,
            ) {
                return NtfsTxOutcome::NotCommitted(err);
            }
        }

        // Clone ring + open_attrs so pre-commit failures leave in-memory engine state untouched!
        let Some(mut working_ring) = self.ring.clone() else {
            return NtfsTxOutcome::NotCommitted(corrupt(0, "missing initialized ring"));
        };
        let mut working_open = self.open_attrs.clone();

        // Stage 3: Mark both $LogFile RSTR slots dirty + barrier BEFORE appending client records
        // so both RSTR copies agree (`first == second`, `clean = false`) across tail discovery!
        let dirty_rstr_a = match working_ring.build_next_rstr_page(false) {
            Ok(p) => p,
            Err(e) => return NtfsTxOutcome::NotCommitted(parse_err(&e)),
        };
        let dirty_rstr_b = match working_ring.build_next_rstr_page(false) {
            Ok(p) => p,
            Err(e) => return NtfsTxOutcome::NotCommitted(parse_err(&e)),
        };
        self.recovery_required = true;
        for dirty_rstr in [&dirty_rstr_a, &dirty_rstr_b] {
            if let Err(err) = self.write_logfile_page(
                cx,
                plan.operation,
                NtfsPersistenceStage::DirtyRestartWrite,
                tx_id,
                working_ring.current_lsn(),
                dirty_rstr.page_vbo,
                &dirty_rstr.bytes,
            ) {
                self.ring = None;
                return NtfsTxOutcome::NotCommitted(err);
            }
        }
        if let Err(err) = self.barrier(
            cx,
            plan.operation,
            NtfsPersistenceStage::DirtyRestartBarrier,
            tx_id,
            working_ring.current_lsn(),
        ) {
            // Dirty RSTR may be on disk without any new client records; invalidate ring cache
            // so a future open recovers cleanly, while this tx is strictly NotCommitted!
            self.ring = None;
            return NtfsTxOutcome::NotCommitted(err);
        }

        // Stage 4a: Append and write pre-commit LFS records (Active transaction window).
        let mut prev_lsn = 0_u64;
        let mut undo_next_lsn = 0_u64;
        let mut pre_pages = Vec::new();
        let mut open_reg_iter = plan.open_attr_registrations.iter();
        for (payload, undoable) in &pre_commit_payloads {
            let rec = match working_ring.append_raw_record(
                LFS_RECORD_CLIENT,
                tx_id,
                prev_lsn,
                undo_next_lsn,
                payload,
            ) {
                Ok(r) => r,
                Err(e) => {
                    self.ring = None;
                    return NtfsTxOutcome::NotCommitted(map_ring_err(&e));
                }
            };
            prev_lsn = rec.lsn;
            if *undoable {
                undo_next_lsn = rec.lsn;
            } else if let Some((slot, runtime, _)) = open_reg_iter.next() {
                let mut rt = runtime.clone();
                rt.opened_lsn = rec.lsn;
                working_open.insert(*slot, rt);
            }
            stage_log_page(&mut pre_pages, rec);
        }
        if let Err(err) = self.write_ordered_log_pages(
            cx,
            plan.operation,
            NtfsPersistenceStage::LogRecordWrite,
            NtfsPersistenceStage::LogPrefixBarrier,
            tx_id,
            &pre_pages,
        ) {
            self.ring = None;
            return NtfsTxOutcome::NotCommitted(err);
        }

        // Stage 4b: COMMIT POINT — append CommitTransaction (0x1A) + ForgetTransaction (0x1B)
        // and flush LogCommitBarrier! Once this write starts, any failure is Uncertain!
        let commit_rec = match working_ring.append_raw_record(
            LFS_RECORD_CLIENT,
            tx_id,
            prev_lsn,
            undo_next_lsn,
            &commit_payload,
        ) {
            Ok(r) => r,
            Err(e) => {
                self.ring = None;
                return NtfsTxOutcome::NotCommitted(map_ring_err(&e));
            }
        };
        let commit_lsn = commit_rec.lsn;
        let mut commit_pages = Vec::new();
        stage_log_page(&mut commit_pages, commit_rec);

        let forget_rec = match working_ring.append_raw_record(
            LFS_RECORD_CLIENT,
            tx_id,
            commit_lsn,
            0,
            &forget_payload,
        ) {
            Ok(r) => r,
            Err(e) => {
                self.ring = None;
                return NtfsTxOutcome::NotCommitted(map_ring_err(&e));
            }
        };
        stage_log_page(&mut commit_pages, forget_rec);

        // A commit image on the same page includes the complete active prefix.
        // If it starts a different page, make that predecessor durable first;
        // failure here is still strictly before any CommitTransaction write.
        if let Some(last_pre) = pre_pages.last()
            && last_pre.page_vbo != commit_pages[0].page_vbo
            && let Err(err) = self.barrier(
                cx,
                plan.operation,
                NtfsPersistenceStage::LogPrefixBarrier,
                tx_id,
                last_pre.lsn,
            )
        {
            self.ring = None;
            return NtfsTxOutcome::NotCommitted(err);
        }

        let commit_result = (|| -> Result<()> {
            self.write_ordered_log_pages(
                cx,
                plan.operation,
                NtfsPersistenceStage::LogRecordWrite,
                NtfsPersistenceStage::LogCommitBarrier,
                tx_id,
                &commit_pages[..1],
            )?;
            self.barrier(
                cx,
                plan.operation,
                NtfsPersistenceStage::LogCommitBarrier,
                tx_id,
                commit_lsn,
            )?;
            // Commit and Forget can straddle a page boundary. The first sync
            // already commits the transaction, so finish the remaining log
            // publication under the same cancellation mask as target writes.
            if commit_pages.len() > 1 {
                cx.masked(|| -> Result<()> {
                    self.write_ordered_log_pages(
                        cx,
                        plan.operation,
                        NtfsPersistenceStage::LogRecordWrite,
                        NtfsPersistenceStage::LogCommitBarrier,
                        tx_id,
                        &commit_pages[1..],
                    )?;
                    self.barrier(
                        cx,
                        plan.operation,
                        NtfsPersistenceStage::LogCommitBarrier,
                        tx_id,
                        commit_lsn,
                    )
                })?;
            }
            Ok(())
        })();
        if let Err(err) = commit_result {
            self.ring = None;
            return NtfsTxOutcome::Uncertain {
                reason: err,
                transaction_id: tx_id,
                commit_lsn,
            };
        }

        // Stage 5: Write target metadata (stamping FILE/INDX pages with commit_lsn and syncing $MFTMirr)!
        // The log commit is durable. Finish its bounded metadata publication
        // under the caller's capabilities even if cancellation arrives now;
        // real I/O and validation failures still produce an uncertain outcome.
        let post_commit_step = cx.masked(|| -> Result<u64> {
            let mft0_for_mirr = self.read_mft_record_zero(cx)?;
            let mft0_runs_init =
                extract_plain_nonresident_runs(&self.geometry, &mft0_for_mirr, DATA, &[])?;
            let mirr_rec =
                read_mft_record_via_runs(&self.device, cx, &self.geometry, &mft0_runs_init, 1)?;
            let (mirr_runs, mirr_size, _) =
                extract_plain_nonresident_stream(&self.geometry, &mirr_rec, DATA, &[])?;
            let rec_bytes = u64::from(self.geometry.record_bytes());
            let mirr_count = mirr_size / rec_bytes;

            for tw in &plan.target_writes {
                match tw {
                    TargetWriteKind::MftRecord {
                        runs,
                        record_no,
                        raw_protected,
                    } => {
                        let stamped = stamp_protected_lsn(raw_protected, *b"FILE", commit_lsn)?;
                        let logical = u64::from(*record_no) * rec_bytes;
                        self.write_mapped_target(
                            cx,
                            plan.operation,
                            tx_id,
                            commit_lsn,
                            runs,
                            logical,
                            &stamped,
                        )?;
                        if u64::from(*record_no) < mirr_count {
                            self.write_mapped_target(
                                cx,
                                plan.operation,
                                tx_id,
                                commit_lsn,
                                &mirr_runs,
                                logical,
                                &stamped,
                            )?;
                        }
                    }
                    TargetWriteKind::IndxBlock {
                        runs,
                        byte_offset,
                        raw_protected,
                    } => {
                        let stamped = stamp_protected_lsn(raw_protected, *b"INDX", commit_lsn)?;
                        self.write_mapped_target(
                            cx,
                            plan.operation,
                            tx_id,
                            commit_lsn,
                            runs,
                            *byte_offset,
                            &stamped,
                        )?;
                    }
                    TargetWriteKind::BitmapStream {
                        runs,
                        byte_offset,
                        bytes,
                    } => {
                        self.write_mapped_target(
                            cx,
                            plan.operation,
                            tx_id,
                            commit_lsn,
                            runs,
                            *byte_offset,
                            bytes,
                        )?;
                    }
                }
            }
            self.barrier(
                cx,
                plan.operation,
                NtfsPersistenceStage::TargetMetadataBarrier,
                tx_id,
                commit_lsn,
            )?;

            self.open_attrs = working_open;
            self.ring = Some(working_ring);
            let ckpt_lsn = self.publish_clean_checkpoint_and_rstr(cx, plan.operation, tx_id)?;
            self.record_event_checked(
                plan.operation,
                NtfsPersistenceStage::AckPublished,
                tx_id,
                commit_lsn,
                0,
                0,
            )?;
            Ok(ckpt_lsn)
        });

        match post_commit_step {
            Ok(ckpt_lsn) => {
                protection.complete();
                self.recovery_required = false;
                let token =
                    self.make_token(tx_id, commit_lsn, Some(ckpt_lsn), plan.operation_digest);
                NtfsTxOutcome::Committed {
                    value: plan.result_value,
                    token,
                }
            }
            Err(err) => {
                self.ring = None;
                NtfsTxOutcome::Uncertain {
                    reason: err,
                    transaction_id: tx_id,
                    commit_lsn,
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_mapped_target(
        &mut self,
        cx: &Cx,
        operation: &str,
        tx_id: u32,
        lsn: u64,
        runs: &[NtfsRun],
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let mut done = 0_usize;
        while done < data.len() {
            let (phys, avail, _) = map_logical_offset(&self.geometry, runs, offset + done as u64)?;
            let chunk = (data.len() - done).min(avail as usize);
            self.write_volume(
                cx,
                operation,
                NtfsPersistenceStage::TargetMetadataWrite,
                tx_id,
                lsn,
                phys,
                &data[done..done + chunk],
            )?;
            done += chunk;
        }
        let _ = write_mapped_runs;
        Ok(())
    }

    /// Create a regular file inside `parent_path` with initial resident or cluster-backed `DATA`.
    pub fn create_file(
        &mut self,
        cx: &Cx,
        parent_path: &str,
        name: &str,
        initial_data: &[u8],
    ) -> NtfsTxOutcome<NtfsReference> {
        let name = match utf8_component_to_utf16(name) {
            Ok(name) => name,
            Err(error) => return NtfsTxOutcome::NotCommitted(error),
        };
        let parent = match self.resolve_path_reference(cx, parent_path) {
            Ok(parent) => parent,
            Err(error) => return NtfsTxOutcome::NotCommitted(error),
        };
        self.create_file_at(cx, parent, &name, initial_data)
    }

    pub(super) fn create_file_ordinary(
        &mut self,
        cx: &Cx,
        parent_path: &str,
        name: &str,
        initial_data: &[u8],
    ) -> NtfsTxOutcome<NtfsReference> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ntfs.create_file:");
        hasher.update(parent_path.as_bytes());
        hasher.update(b"/");
        hasher.update(name.as_bytes());
        hasher.update(&(initial_data.len() as u64).to_le_bytes());
        hasher.update(blake3::hash(initial_data).as_bytes());
        let digest = *hasher.finalize().as_bytes();

        match self.plan_create_node(
            cx,
            "create_file",
            digest,
            parent_path,
            name,
            Some(initial_data),
        ) {
            Ok(plan) => self.execute_logged_tx(cx, plan),
            Err(err) => NtfsTxOutcome::NotCommitted(err),
        }
    }

    /// Create an empty directory with `$I30` `INDEX_ROOT` inside `parent_path`.
    pub fn mkdir(
        &mut self,
        cx: &Cx,
        parent_path: &str,
        name: &str,
    ) -> NtfsTxOutcome<NtfsReference> {
        let name = match utf8_component_to_utf16(name) {
            Ok(name) => name,
            Err(error) => return NtfsTxOutcome::NotCommitted(error),
        };
        let parent = match self.resolve_path_reference(cx, parent_path) {
            Ok(parent) => parent,
            Err(error) => return NtfsTxOutcome::NotCommitted(error),
        };
        self.mkdir_at(cx, parent, &name)
    }

    pub(super) fn mkdir_ordinary(
        &mut self,
        cx: &Cx,
        parent_path: &str,
        name: &str,
    ) -> NtfsTxOutcome<NtfsReference> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ntfs.mkdir:");
        hasher.update(parent_path.as_bytes());
        hasher.update(b"/");
        hasher.update(name.as_bytes());
        let digest = *hasher.finalize().as_bytes();

        match self.plan_create_node(cx, "mkdir", digest, parent_path, name, None) {
            Ok(plan) => self.execute_logged_tx(cx, plan),
            Err(err) => NtfsTxOutcome::NotCommitted(err),
        }
    }

    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn plan_create_node(
        &mut self,
        cx: &Cx,
        operation: &'static str,
        operation_digest: [u8; 32],
        parent_path: &str,
        name: &str,
        file_payload: Option<&[u8]>,
    ) -> Result<PreparedTxPlan<NtfsReference>> {
        checkpoint(cx)?;
        let leaf_utf16 = utf8_component_to_utf16(name)?;

        // Check MFT slot availability first; if all initialized/logical slots >= 24 are full,
        // grow $MFT cleanly before planning the child creation!
        {
            let mft0 = self.read_mft_record_zero(cx)?;
            let (_, mft_size, _) =
                extract_plain_nonresident_stream(&self.geometry, &mft0, DATA, &[])?;
            let logical_records = mft_size / u64::from(self.geometry.record_bytes());
            let mft_bm = self.read_mft_bitmap_bytes(cx, &mft0, logical_records)?;
            if find_contiguous_zero_bits(&mft_bm, logical_records, 1, 24).is_none() {
                let (_, _tok) = self.grow_mft(cx, 16).into_result()?;
            }
        }

        let mft0_raw = read_mft_record_raw_via_runs(
            &self.device,
            cx,
            &self.geometry,
            &[NtfsRun {
                vcn: 0,
                clusters: u64::from(self.geometry.record_bytes())
                    .div_ceil(u64::from(self.geometry.cluster_bytes())),
                lcn: Some(self.geometry.mft_cluster()),
            }],
            0,
        )?;
        let mft0 = NtfsFileRecord::parse(&mft0_raw).map_err(|err| parse_err(&err))?;
        let (mft_runs, mft_data_bytes, mft_init_bytes) =
            extract_plain_nonresident_stream(&self.geometry, &mft0, DATA, &[])?;
        let rec_bytes = u64::from(self.geometry.record_bytes());
        let logical_records = mft_data_bytes / rec_bytes;
        let init_records = mft_init_bytes / rec_bytes;

        let (parent_no, parent_rec) = self.resolve_path_raw(cx, &mft_runs, parent_path)?;
        if !parent_rec.is_directory() {
            return Err(FfsError::NotDirectory);
        }
        let parent_raw =
            read_mft_record_raw_via_runs(&self.device, cx, &self.geometry, &mft_runs, parent_no)?;
        let parent_ref = NtfsReference {
            record: u64::from(parent_no),
            sequence: parent_rec.sequence,
        };

        let mut mft_bm_bytes = self.read_mft_bitmap_bytes(cx, &mft0, logical_records)?;
        let new_slot_u64 = find_contiguous_zero_bits(&mft_bm_bytes, logical_records, 1, 24)
            .ok_or(FfsError::NoSpace)?;
        let new_slot = u32::try_from(new_slot_u64).map_err(|_| corrupt(0, "MFT slot overflow"))?;

        // Load volume $Bitmap (record 6) for cluster reservations.
        let bm_rec = read_mft_record_via_runs(&self.device, cx, &self.geometry, &mft_runs, 6)?;
        let (bm_runs, bm_size, _) =
            extract_plain_nonresident_stream(&self.geometry, &bm_rec, DATA, &[])?;
        let mut vol_bm = read_mapped_runs(
            &self.device,
            cx,
            &self.geometry,
            &bm_runs,
            0,
            bm_size as usize,
        )?;
        let vol_clusters = self.geometry.cluster_count();

        let mut staged_open = self.open_attrs.clone();
        let mut open_regs = Vec::new();
        let mft_attr_slot = self.plan_open_attr(
            &mut staged_open,
            &mut open_regs,
            NtfsReference {
                record: 0,
                sequence: mft0.sequence,
            },
            DATA,
            &[],
            0,
        )?;
        let bm_attr_slot = self.plan_open_attr(
            &mut staged_open,
            &mut open_regs,
            NtfsReference {
                record: 6,
                sequence: bm_rec.sequence,
            },
            DATA,
            &[],
            0,
        )?;

        let mut pre_payload_writes = Vec::new();
        let mut mutation_specs = Vec::new();
        let mut allocated_data_runs = Vec::new();
        let cluster_bytes = u64::from(self.geometry.cluster_bytes());

        let is_dir = file_payload.is_none();
        let security = extract_parent_security(&parent_rec);
        let std_info = encode_standard_information(is_dir, &security);

        let (alloc_size_for_fn, data_size_for_fn) = if let Some(payload) = file_payload {
            if payload.len() <= MAX_RESIDENT_DATA_PAYLOAD {
                let aligned = ((payload.len() + 7) & !7) as u64;
                (aligned, payload.len() as u64)
            } else {
                let n_clusters = (payload.len() as u64).div_ceil(cluster_bytes);
                allocated_data_runs =
                    self.reserve_data_payload(cx, &mut vol_bm, payload, &mut pre_payload_writes)?;
                let alloc_b = n_clusters * cluster_bytes;
                (alloc_b, payload.len() as u64)
            }
        } else {
            (0_u64, 0_u64)
        };

        // Determine sequence number for new_slot.
        let mut mft_zero_writes = Vec::new();
        let mut cur_mft0_raw = mft0_raw;
        let mut mft0_modified = if new_slot_u64 >= init_records {
            let new_init_records = (new_slot_u64 + 1).min(logical_records);
            for slot_to_zero in init_records..new_init_records {
                let (phys, avail, _) =
                    map_logical_offset(&self.geometry, &mft_runs, slot_to_zero * rec_bytes)?;
                if avail < rec_bytes {
                    return Err(unsupported("sub-record fragmented MFT cluster"));
                }
                mft_zero_writes.push(DirPrePayloadWrite {
                    phys_offset: phys,
                    bytes: vec![0_u8; rec_bytes as usize],
                });
            }
            let new_init_bytes = new_init_records * rec_bytes;
            let rest0 = restore_record(&cur_mft0_raw, b"FILE").map_err(|err| parse_err(&err))?;
            let (d_at, _) = find_attr_offset_in_restored(&rest0, DATA, &[])?
                .ok_or_else(|| corrupt(0, "$MFT missing DATA"))?;
            let alloc0 = u64::from_le_bytes(
                rest0[d_at + 40..d_at + 48]
                    .try_into()
                    .map_err(|_| corrupt(0, "alloc0"))?,
            );
            let mut redo_sz = Vec::with_capacity(24);
            redo_sz.extend_from_slice(&alloc0.to_le_bytes());
            redo_sz.extend_from_slice(&new_init_bytes.to_le_bytes());
            redo_sz.extend_from_slice(&mft_data_bytes.to_le_bytes());
            let mut undo_sz = Vec::with_capacity(24);
            undo_sz.extend_from_slice(&alloc0.to_le_bytes());
            undo_sz.extend_from_slice(&mft_init_bytes.to_le_bytes());
            undo_sz.extend_from_slice(&mft_data_bytes.to_le_bytes());

            let (m0_vcn, m0_cbo, m0_lcns) = self.map_mft_record_transfer(&mft_runs, 0)?;
            let FileEditResult::Applied(upd0) = apply_file_edit(
                &cur_mft0_raw,
                0,
                RecoveryPass::Undo,
                &FileEdit {
                    operation: FileOperation::SetSizes,
                    record_offset: u16::try_from(d_at).map_err(|_| corrupt(0, "d_at"))?,
                    attribute_offset: 0,
                    data: &redo_sz,
                },
            )
            .map_err(|err| parse_err(&err))?
            else {
                return Err(corrupt(0, "AlreadyApplied"));
            };
            mutation_specs.push(NtfsClientUpdateSpec {
                redo_op: NtfsLogOp::SetNewAttributeSizes,
                undo_op: NtfsLogOp::SetNewAttributeSizes,
                target_attribute: mft_attr_slot,
                record_offset: u16::try_from(d_at).map_err(|_| corrupt(0, "d_at"))?,
                attribute_offset: 0,
                cluster_block_offset: m0_cbo,
                target_vcn: m0_vcn,
                target_lcns: m0_lcns,
                redo_data: redo_sz,
                undo_data: undo_sz,
            });
            cur_mft0_raw = upd0;
            true
        } else {
            false
        };

        let existing_slot_raw = if new_slot_u64 < init_records {
            read_mft_record_raw_via_runs(&self.device, cx, &self.geometry, &mft_runs, new_slot)?
        } else {
            vec![0_u8; rec_bytes as usize]
        };
        // DeallocateFileRecordSegment already increments `sequence` when clearing `in_use`,
        // so an inactive initialized FILE slot already carries its next valid sequence number.
        let next_seq = if let Ok(prev_rec) = NtfsFileRecord::parse(&existing_slot_raw) {
            if prev_rec.in_use() {
                prev_rec.sequence.wrapping_add(1).max(1)
            } else {
                prev_rec.sequence.max(1)
            }
        } else {
            1_u16
        };
        let child_ref = NtfsReference {
            record: u64::from(new_slot),
            sequence: next_seq,
        };

        let fn_attr_flags = if is_dir {
            FILE_ATTR_DIRECTORY
        } else {
            FILE_ATTR_ARCHIVE
        };
        let fn_struct = NtfsFileName {
            parent: parent_ref,
            namespace: 1, // FILE_NAME_WIN32_AND_DOS (POSIX/Win32 single-entry compatible)
            name: leaf_utf16,
        };
        let fn_value = fn_struct
            .encode(
                DEFAULT_NTFS_FILETIME,
                DEFAULT_NTFS_FILETIME,
                DEFAULT_NTFS_FILETIME,
                DEFAULT_NTFS_FILETIME,
                alloc_size_for_fn,
                data_size_for_fn,
                fn_attr_flags,
                0,
            )
            .map_err(|err| parse_err(&err))?;

        // Build child attributes in ascending kind order.
        let mut child_attrs: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut attr_id = 0_u16;
        child_attrs.push((
            ATTR_STANDARD_INFORMATION,
            encode_resident_attribute(ATTR_STANDARD_INFORMATION, attr_id, &[], false, &std_info)?,
        ));
        attr_id += 1;
        child_attrs.push((
            ATTR_FILE_NAME,
            encode_resident_attribute(ATTR_FILE_NAME, attr_id, &[], true, &fn_value)?,
        ));
        attr_id += 1;
        if let InheritedSecurity::Descriptor(ref sd_bytes) = security {
            child_attrs.push((
                ATTR_SECURITY_DESCRIPTOR,
                encode_resident_attribute(ATTR_SECURITY_DESCRIPTOR, attr_id, &[], false, sd_bytes)?,
            ));
            attr_id += 1;
        }
        if let Some(payload) = file_payload {
            if allocated_data_runs.is_empty() {
                child_attrs.push((
                    DATA,
                    encode_resident_attribute(DATA, attr_id, &[], false, payload)?,
                ));
            } else {
                child_attrs.push((
                    DATA,
                    encode_nonresident_attribute(
                        DATA,
                        attr_id,
                        &[],
                        &allocated_data_runs,
                        alloc_size_for_fn,
                        payload.len() as u64,
                        payload.len() as u64,
                    )?,
                ));
            }
            attr_id += 1;
        } else {
            let empty_root = build_empty_small_index_root(
                self.geometry.index_bytes(),
                self.geometry.cluster_bytes(),
            )?;
            child_attrs.push((
                0x90,
                encode_resident_attribute(0x90, attr_id, &I30_NAME, false, &empty_root)?,
            ));
            attr_id += 1;
        }

        let restored_child = build_restored_file_template(
            self.geometry.record_bytes(),
            new_slot,
            next_seq,
            is_dir,
            &child_attrs,
            attr_id,
        )?;
        let FileEditResult::Applied(protected_child) = initialize_file_record_slot(
            &existing_slot_raw,
            new_slot,
            RecoveryPass::Undo,
            &restored_child,
        )
        .map_err(|err| parse_err(&err))?
        else {
            return Err(corrupt(0, "AlreadyApplied on InitializeFileRecordSegment"));
        };

        let (child_vcn, child_cbo, child_lcns) =
            self.map_mft_record_transfer(&mft_runs, new_slot)?;
        mutation_specs.push(NtfsClientUpdateSpec {
            redo_op: NtfsLogOp::InitializeFileRecordSegment,
            undo_op: NtfsLogOp::DeallocateFileRecordSegment,
            target_attribute: mft_attr_slot,
            record_offset: 0,
            attribute_offset: 0,
            cluster_block_offset: child_cbo,
            target_vcn: child_vcn,
            target_lcns: child_lcns,
            redo_data: restored_child,
            undo_data: Vec::new(),
        });

        // Mark new_slot allocated in $MFT::$BITMAP!
        set_or_clear_bits(&mut mft_bm_bytes, new_slot_u64, 1, true);
        let mut target_writes = Vec::new();
        self.append_mft_bitmap_mutation(
            &mut staged_open,
            &mut open_regs,
            &mut mutation_specs,
            &mut target_writes,
            &mut cur_mft0_raw,
            &mut mft0_modified,
            mft_attr_slot,
            &mft_runs,
            new_slot_u64,
            true,
            &mft_bm_bytes,
        )?;

        // Plan parent directory $I30 insertion!
        let indx_slot_opt = if let Some(block_bytes) = directory_has_external_indx(&parent_rec)? {
            Some(self.plan_open_attr(
                &mut staged_open,
                &mut open_regs,
                parent_ref,
                ATTR_INDEX_ALLOCATION,
                &I30_NAME,
                block_bytes,
            )?)
        } else {
            None
        };
        let (p_vcn, p_cbo, p_lcns) = self.map_mft_record_transfer(&mft_runs, parent_no)?;
        let mut dir_alloc_run: Option<(u64, u64)> = None;
        let dir_plan = self.plan_directory_insert(
            cx,
            parent_no,
            &parent_raw,
            &parent_rec,
            mft_attr_slot,
            p_vcn,
            p_cbo,
            &p_lcns,
            indx_slot_opt,
            child_ref,
            &fn_value,
            &mut |need_clusters| {
                let lcn = find_contiguous_zero_bits(&vol_bm, vol_clusters, need_clusters, 1)
                    .ok_or(FfsError::NoSpace)?;
                set_or_clear_bits(&mut vol_bm, lcn, need_clusters, true);
                dir_alloc_run = Some((lcn, need_clusters));
                Ok(lcn)
            },
        )?;
        pre_payload_writes.extend(dir_plan.pre_payload_writes);
        mutation_specs.extend(dir_plan.log_specs);

        // Emit $Bitmap log specs + TargetWriteKind::BitmapStream for any allocated clusters!
        for run in &allocated_data_runs {
            mutation_specs.extend(
                self.build_bitmap_range_specs(
                    bm_attr_slot,
                    &bm_runs,
                    run.lcn
                        .ok_or_else(|| corrupt(0, "sparse DATA reservation"))?,
                    run.clusters,
                    true,
                )?,
            );
        }
        if let Some((lcn, count)) = dir_plan.allocated_clusters.or(dir_alloc_run) {
            mutation_specs.extend(self.build_bitmap_range_specs(
                bm_attr_slot,
                &bm_runs,
                lcn,
                count,
                true,
            )?);
        }
        if !allocated_data_runs.is_empty() || dir_plan.allocated_clusters.is_some() {
            target_writes.push(TargetWriteKind::BitmapStream {
                runs: bm_runs,
                byte_offset: 0,
                bytes: vol_bm,
            });
        }

        if mft0_modified {
            target_writes.push(TargetWriteKind::MftRecord {
                runs: mft_runs.clone(),
                record_no: 0,
                raw_protected: cur_mft0_raw,
            });
        }
        target_writes.push(TargetWriteKind::MftRecord {
            runs: mft_runs.clone(),
            record_no: new_slot,
            raw_protected: protected_child,
        });
        if !dir_plan.updated_indx_blocks.is_empty() {
            let upd_parent =
                NtfsFileRecord::parse(&dir_plan.updated_dir_raw).map_err(|err| parse_err(&err))?;
            let (a0_runs, _, _) = extract_plain_nonresident_stream(
                &self.geometry,
                &upd_parent,
                ATTR_INDEX_ALLOCATION,
                &I30_NAME,
            )?;
            for (boff, raw_blk) in dir_plan.updated_indx_blocks {
                target_writes.push(TargetWriteKind::IndxBlock {
                    runs: a0_runs.clone(),
                    byte_offset: boff,
                    raw_protected: raw_blk,
                });
            }
        }
        if dir_plan.updated_dir_raw != parent_raw {
            target_writes.push(TargetWriteKind::MftRecord {
                runs: mft_runs,
                record_no: parent_no,
                raw_protected: dir_plan.updated_dir_raw,
            });
        }

        Ok(PreparedTxPlan {
            operation,
            operation_digest,
            result_value: child_ref,
            pre_payload_writes,
            mft_zero_writes,
            open_attr_registrations: open_regs,
            mutation_specs,
            target_writes,
        })
    }

    /// Add a native hard link without copying the file's DATA.
    ///
    /// Both the indexed FILE_NAME and destination $I30 entry share one logged
    /// transaction. Compressed, sparse and extended catalogs use the same
    /// complete-catalog writer as reference-addressed links. Plain base-record
    /// files retain their bounded fast path and malformed-catalog refusals.
    pub fn link_file(
        &mut self,
        cx: &Cx,
        source_path: &str,
        parent_path: &str,
        name: &str,
    ) -> NtfsTxOutcome<NtfsReference> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ntfs.link_file:");
        for component in [source_path, parent_path, name] {
            hasher.update(&(component.len() as u64).to_le_bytes());
            hasher.update(component.as_bytes());
        }
        let digest = *hasher.finalize().as_bytes();
        match self.plan_link_file(cx, digest, source_path, parent_path, name) {
            Ok(plan) => self.execute_logged_tx(cx, plan),
            Err(error @ FfsError::UnsupportedFeature(_)) => {
                // The plain planner must not admit transformed DATA merely
                // because a link leaves its bytes unchanged. The catalog
                // writer already validates and preserves those streams and
                // their extension records; use it only for a recognized
                // extended shape, retaining plain malformed/capacity refusals.
                let endpoints: Result<_> = (|| {
                    checkpoint(cx)?;
                    self.require_clean_writer()?;
                    let source = self.resolve_path_reference(cx, source_path)?;
                    if source.record < 24 {
                        return Err(FfsError::PermissionDenied);
                    }
                    let parent = self.resolve_path_reference(cx, parent_path)?;
                    if !self.record_uses_extended_catalog_or_sparse(cx, source)?
                        && !self.record_uses_extended_catalog_or_sparse(cx, parent)?
                    {
                        return Ok(None);
                    }
                    let leaf = utf8_component_to_utf16(name)?;
                    super::validate_ntfs_component_utf16(&leaf)?;
                    Ok(Some((source, parent, leaf)))
                })();
                let (source, parent, leaf) = match endpoints {
                    Ok(Some(endpoints)) => endpoints,
                    Ok(None) => return NtfsTxOutcome::NotCommitted(error),
                    Err(error) => return NtfsTxOutcome::NotCommitted(error),
                };
                match self.link_entry_at(cx, source, parent, &leaf, DEFAULT_NTFS_FILETIME) {
                    NtfsTxOutcome::Committed { token, .. } => NtfsTxOutcome::Committed {
                        value: source,
                        token,
                    },
                    NtfsTxOutcome::NotCommitted(error) => NtfsTxOutcome::NotCommitted(error),
                    NtfsTxOutcome::Uncertain {
                        reason,
                        transaction_id,
                        commit_lsn,
                    } => NtfsTxOutcome::Uncertain {
                        reason,
                        transaction_id,
                        commit_lsn,
                    },
                }
            }
            Err(error) => NtfsTxOutcome::NotCommitted(error),
        }
    }

    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn plan_link_file(
        &self,
        cx: &Cx,
        operation_digest: [u8; 32],
        source_path: &str,
        parent_path: &str,
        name: &str,
    ) -> Result<PreparedTxPlan<NtfsReference>> {
        checkpoint(cx)?;
        let leaf = utf8_component_to_utf16(name)?;
        super::validate_ntfs_component_utf16(&leaf)?;
        let mft0 = self.read_mft_record_zero(cx)?;
        let mft_runs = extract_plain_nonresident_runs(&self.geometry, &mft0, DATA, &[])?;
        let (source_no, source) = self.resolve_path_raw(cx, &mft_runs, source_path)?;
        if source_no < 24 || source.is_directory() {
            return Err(FfsError::PermissionDenied);
        }
        let source_names = self.admit_plain_data_write(&source)?;
        let source_ref = NtfsReference {
            record: u64::from(source_no),
            sequence: source.sequence,
        };
        self.validate_file_name_indexes(cx, &mft_runs, source_ref, &source_names)?;
        let (source_parent_path, source_leaf) = split_parent_and_leaf(source_path)?;
        let (source_parent_no, source_parent) =
            self.resolve_path_raw(cx, &mft_runs, &source_parent_path)?;
        let source_name = self.select_native_name(
            &source_names,
            NtfsReference {
                record: u64::from(source_parent_no),
                sequence: source_parent.sequence,
            },
            &source_leaf,
        )?;

        let (parent_no, parent) = self.resolve_path_raw(cx, &mft_runs, parent_path)?;
        if !parent.is_directory() {
            return Err(FfsError::NotDirectory);
        }
        if self
            .lookup_in_directory_raw(cx, &mft_runs, &parent, &self.fold_upcase(&leaf))?
            .is_some()
        {
            return Err(FfsError::Exists);
        }
        let parent_ref = NtfsReference {
            record: u64::from(parent_no),
            sequence: parent.sequence,
        };
        let source_raw =
            read_mft_record_raw_via_runs(&self.device, cx, &self.geometry, &mft_runs, source_no)?;
        let restored = source.used_bytes();
        let (source_name_at, _) = Self::native_name_span(&source, &source_name)?;
        let value_at = usize::from(u16::from_le_bytes([
            restored[source_name_at + 20],
            restored[source_name_at + 21],
        ]));
        let new_name = NtfsFileName {
            parent: parent_ref,
            namespace: 1,
            name: leaf,
        };
        let mut name_value = new_name
            .encode(0, 0, 0, 0, 0, 0, 0, 0)
            .map_err(|err| parse_err(&err))?;
        let duplicated_at = source_name_at + value_at + 8;
        name_value[8..64].copy_from_slice(&restored[duplicated_at..duplicated_at + 56]);
        let attributes = source.attributes().map_err(|err| parse_err(&err))?;
        let next_id = u16::from_le_bytes([restored[40], restored[41]]);
        let id = attributes
            .iter()
            .map(|attribute| attribute.id)
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(FfsError::NoSpace)?
            .max(next_id);
        if id == u16::MAX || source.hard_links == u16::MAX {
            return Err(FfsError::NoSpace);
        }
        let name_attribute = encode_resident_attribute(ATTR_FILE_NAME, id, &[], true, &name_value)?;
        if restored
            .len()
            .checked_add(name_attribute.len())
            .is_none_or(|used| used > source_raw.len())
        {
            return Err(FfsError::NoSpace);
        }
        let mut insert_at = 0;
        for existing in &source_names {
            let (offset, size) = Self::native_name_span(&source, existing)?;
            insert_at = insert_at.max(offset + size);
        }
        let FileEditResult::Applied(updated_source) = apply_file_edit(
            &source_raw,
            source_no,
            RecoveryPass::Undo,
            &FileEdit {
                operation: FileOperation::CreateAttribute,
                record_offset: u16::try_from(insert_at)
                    .map_err(|_| corrupt(0, "FILE_NAME insertion offset"))?,
                attribute_offset: 0,
                data: &name_attribute,
            },
        )
        .map_err(|err| parse_err(&err))?
        else {
            return Err(corrupt(0, "AlreadyApplied"));
        };

        let mut staged_open = self.open_attrs.clone();
        let mut open_regs = Vec::new();
        let mft_slot = self.plan_open_attr(
            &mut staged_open,
            &mut open_regs,
            NtfsReference {
                record: 0,
                sequence: mft0.sequence,
            },
            DATA,
            &[],
            0,
        )?;
        let (vcn, cbo, lcns) = self.map_mft_record_transfer(&mft_runs, source_no)?;
        let mut mutation_specs = vec![NtfsClientUpdateSpec {
            redo_op: NtfsLogOp::CreateAttribute,
            undo_op: NtfsLogOp::DeleteAttribute,
            target_attribute: mft_slot,
            record_offset: u16::try_from(insert_at)
                .map_err(|_| corrupt(0, "FILE_NAME insertion offset"))?,
            attribute_offset: 0,
            cluster_block_offset: cbo,
            target_vcn: vcn,
            target_lcns: lcns,
            redo_data: name_attribute,
            undo_data: Vec::new(),
        }];
        let mut target_writes = vec![TargetWriteKind::MftRecord {
            runs: mft_runs.clone(),
            record_no: source_no,
            raw_protected: updated_source,
        }];

        let bitmap_record =
            read_mft_record_via_runs(&self.device, cx, &self.geometry, &mft_runs, 6)?;
        let (bitmap_runs, bitmap_size, _) =
            extract_plain_nonresident_stream(&self.geometry, &bitmap_record, DATA, &[])?;
        let mut bitmap = read_mapped_runs(
            &self.device,
            cx,
            &self.geometry,
            &bitmap_runs,
            0,
            usize::try_from(bitmap_size).map_err(|_| FfsError::NoSpace)?,
        )?;
        let mut allocated = Vec::new();
        let index_slot = if let Some(bytes) = directory_has_external_indx(&parent)? {
            Some(self.plan_open_attr(
                &mut staged_open,
                &mut open_regs,
                parent_ref,
                ATTR_INDEX_ALLOCATION,
                &I30_NAME,
                bytes,
            )?)
        } else {
            None
        };
        let parent_raw =
            read_mft_record_raw_via_runs(&self.device, cx, &self.geometry, &mft_runs, parent_no)?;
        let (p_vcn, p_cbo, p_lcns) = self.map_mft_record_transfer(&mft_runs, parent_no)?;
        let directory = self.plan_directory_insert(
            cx,
            parent_no,
            &parent_raw,
            &parent,
            mft_slot,
            p_vcn,
            p_cbo,
            &p_lcns,
            index_slot,
            source_ref,
            &name_value,
            &mut |count| {
                let lcn =
                    find_contiguous_zero_bits(&bitmap, self.geometry.cluster_count(), count, 1)
                        .ok_or(FfsError::NoSpace)?;
                set_or_clear_bits(&mut bitmap, lcn, count, true);
                allocated.push((lcn, count));
                Ok(lcn)
            },
        )?;
        mutation_specs.extend(directory.log_specs);
        if !allocated.is_empty() {
            let bitmap_slot = self.plan_open_attr(
                &mut staged_open,
                &mut open_regs,
                NtfsReference {
                    record: 6,
                    sequence: bitmap_record.sequence,
                },
                DATA,
                &[],
                0,
            )?;
            for (lcn, count) in allocated {
                mutation_specs.extend(self.build_bitmap_range_specs(
                    bitmap_slot,
                    &bitmap_runs,
                    lcn,
                    count,
                    true,
                )?);
            }
            target_writes.push(TargetWriteKind::BitmapStream {
                runs: bitmap_runs,
                byte_offset: 0,
                bytes: bitmap,
            });
        }
        if !directory.updated_indx_blocks.is_empty() {
            let updated_parent =
                NtfsFileRecord::parse(&directory.updated_dir_raw).map_err(|err| parse_err(&err))?;
            let (runs, _, _) = extract_plain_nonresident_stream(
                &self.geometry,
                &updated_parent,
                ATTR_INDEX_ALLOCATION,
                &I30_NAME,
            )?;
            for (offset, bytes) in directory.updated_indx_blocks {
                target_writes.push(TargetWriteKind::IndxBlock {
                    runs: runs.clone(),
                    byte_offset: offset,
                    raw_protected: bytes,
                });
            }
        }
        if directory.updated_dir_raw != parent_raw {
            target_writes.push(TargetWriteKind::MftRecord {
                runs: mft_runs,
                record_no: parent_no,
                raw_protected: directory.updated_dir_raw,
            });
        }
        Ok(PreparedTxPlan {
            operation: "link_file",
            operation_digest,
            result_value: source_ref,
            pre_payload_writes: directory.pre_payload_writes,
            mft_zero_writes: Vec::new(),
            open_attr_registrations: open_regs,
            mutation_specs,
            target_writes,
        })
    }

    /// Write at a byte offset without truncating the existing suffix. Gaps beyond
    /// EOF are initialized to zero before the new stream becomes reachable.
    ///
    /// [`super::MAX_FILE_EDIT_BYTES`] bounds the payload and newly initialized
    /// span, not the logical file size. Large streams use cluster-range COW,
    /// preserving untouched allocations and the native WAL publication boundary.
    /// An empty write validates the native target and commits without staging
    /// data, preserving even a larger stream at any offset.
    pub fn write_file_range(
        &mut self,
        cx: &Cx,
        path: &str,
        offset: u64,
        data: &[u8],
    ) -> NtfsTxOutcome<NtfsReference> {
        self.write_file_stream_range(cx, path, &[], offset, data)
    }

    fn resolve_stream_path_reference(&self, cx: &Cx, path: &str) -> Result<NtfsReference> {
        let error = match self.resolve_path_reference(cx, path) {
            // FILE 5 is the volume root. File-oriented path operations report
            // its directory type before the reserved-record mutation guard.
            Ok(reference) if reference.record == 5 => return Err(FfsError::IsDirectory),
            Err(error @ FfsError::Corruption { .. }) => error,
            result => return result,
        };
        // A reader may reject provider metadata while enumerating the parent.
        // Refine that refusal through complete mutation-catalog admission, but
        // never turn a failed strict lookup into permission to mutate a target.
        let mft = self.read_mft_record_zero(cx)?;
        let mft_runs = extract_plain_nonresident_runs(&self.geometry, &mft, DATA, &[])?;
        let (number, record) = match self.resolve_path_raw(cx, &mft_runs, path) {
            Ok(target) => target,
            Err(
                FfsError::Corruption { .. }
                | FfsError::NotFound(_)
                | FfsError::UnsupportedFeature(_),
            ) => return Err(error),
            Err(error) => return Err(error),
        };
        let reference = NtfsReference {
            record: u64::from(number),
            sequence: record.sequence,
        };
        let catalog = self.load_editable_catalog(cx, &mft_runs, reference)?;
        if let Some(bytes) = &catalog.reparse_point {
            NtfsReparsePoint::parse(bytes).map_err(|error| parse_err(&error))?;
        }
        Err(error)
    }

    /// Write an existing DATA stream selected by path and exact UTF-16 name.
    /// Empty selects unnamed DATA. Sparse mappings and extension records use
    /// the same catalog-aware engine as reference-addressed writes; other
    /// streams are preserved and new stream creation is not implied.
    ///
    /// The staging, initialization and native WAL guarantees of
    /// [`Self::write_file_range`] apply equally to named streams.
    pub fn write_file_stream_range(
        &mut self,
        cx: &Cx,
        path: &str,
        stream: &[u16],
        offset: u64,
        data: &[u8],
    ) -> NtfsTxOutcome<NtfsReference> {
        if let Err(error) = checkpoint(cx) {
            return NtfsTxOutcome::NotCommitted(error);
        }
        if let Err(error) = super::validate_ntfs_stream_name_utf16(stream) {
            return NtfsTxOutcome::NotCommitted(error);
        }
        match self.resolve_stream_path_reference(cx, path) {
            Ok(reference) => self.write_stream_range(cx, reference, stream, offset, data),
            Err(error) => NtfsTxOutcome::NotCommitted(error),
        }
    }

    /// Set a regular file's unnamed stream length through a native logged
    /// transaction. Growth initializes every newly exposed byte to zero; shrink
    /// retires old allocation only with the recoverable metadata transaction.
    ///
    /// [`super::MAX_FILE_EDIT_BYTES`] bounds newly initialized bytes during
    /// growth, not the requested length. Larger streams can be shrunk or
    /// incrementally extended without copying their untouched prefix.
    pub fn truncate_file(
        &mut self,
        cx: &Cx,
        path: &str,
        size: u64,
    ) -> NtfsTxOutcome<NtfsReference> {
        self.truncate_file_stream(cx, path, &[], size)
    }

    /// Truncate an existing DATA stream by path and exact UTF-16 name, including
    /// sparse streams and attributes stored in extension records. Named streams
    /// retain their identity through zero-length truncation and do not change
    /// the unnamed sizes in FILE_NAME or $I30.
    /// The same bounded staging and recovery contract as [`Self::truncate_file`]
    /// applies; missing streams fail before any backing write.
    pub fn truncate_file_stream(
        &mut self,
        cx: &Cx,
        path: &str,
        stream: &[u16],
        size: u64,
    ) -> NtfsTxOutcome<NtfsReference> {
        if let Err(error) = checkpoint(cx) {
            return NtfsTxOutcome::NotCommitted(error);
        }
        if let Err(error) = super::validate_ntfs_stream_name_utf16(stream) {
            return NtfsTxOutcome::NotCommitted(error);
        }
        match self.resolve_stream_path_reference(cx, path) {
            Ok(reference) => self.truncate_stream(cx, reference, stream, size),
            Err(error) => NtfsTxOutcome::NotCommitted(error),
        }
    }

    /// Create one named DATA stream, spilling into extension records when
    /// needed and preserving existing sparse streams. Its complete initial
    /// payload is initialized before native WAL publication; the unnamed DATA
    /// stream and every FILE_NAME/$I30 size remain unchanged.
    pub fn create_file_stream(
        &mut self,
        cx: &Cx,
        path: &str,
        stream: &[u16],
        data: &[u8],
    ) -> NtfsTxOutcome<NtfsReference> {
        if let Err(error) = checkpoint(cx) {
            return NtfsTxOutcome::NotCommitted(error);
        }
        if let Err(error) = super::validate_ntfs_stream_name_utf16(stream) {
            return NtfsTxOutcome::NotCommitted(error);
        }
        if stream.is_empty() {
            return NtfsTxOutcome::NotCommitted(FfsError::RequestRejected {
                errno: libc::EINVAL,
                detail: "creating DATA requires a nonempty stream name".into(),
            });
        }
        match self.resolve_stream_path_reference(cx, path) {
            Ok(reference) => self.create_stream(cx, reference, stream, data),
            Err(error) => NtfsTxOutcome::NotCommitted(error),
        }
    }

    /// Remove exactly the named DATA attribute and reclaim its admitted native
    /// allocation in the same recoverable transaction. Empty names never remove
    /// the unnamed stream. Mounted callers must first exclude open ADS handles.
    pub fn remove_file_stream(
        &mut self,
        cx: &Cx,
        path: &str,
        stream: &[u16],
    ) -> NtfsTxOutcome<NtfsReference> {
        if let Err(error) = checkpoint(cx) {
            return NtfsTxOutcome::NotCommitted(error);
        }
        if let Err(error) = super::validate_ntfs_stream_name_utf16(stream) {
            return NtfsTxOutcome::NotCommitted(error);
        }
        if stream.is_empty() {
            return NtfsTxOutcome::NotCommitted(FfsError::RequestRejected {
                errno: libc::EINVAL,
                detail: "removing DATA requires a nonempty stream name".into(),
            });
        }
        match self.resolve_stream_path_reference(cx, path) {
            Ok(reference) => self.remove_stream(cx, reference, stream),
            Err(error) => NtfsTxOutcome::NotCommitted(error),
        }
    }

    pub(super) fn edit_named_stream(
        &mut self,
        cx: &Cx,
        path: &str,
        stream: &[u16],
        create_data: Option<&[u8]>,
    ) -> NtfsTxOutcome<NtfsReference> {
        match self.plan_named_stream_edit(cx, path, stream, create_data) {
            Ok(plan) => self.execute_logged_tx(cx, plan),
            Err(error) => NtfsTxOutcome::NotCommitted(error),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn plan_named_stream_edit(
        &self,
        cx: &Cx,
        path: &str,
        stream: &[u16],
        create_data: Option<&[u8]>,
    ) -> Result<PreparedTxPlan<NtfsReference>> {
        checkpoint(cx)?;
        super::validate_ntfs_stream_name_utf16(stream)?;
        if stream.is_empty() {
            return Err(FfsError::RequestRejected {
                errno: libc::EINVAL,
                detail: "creating or removing DATA requires a nonempty stream name".into(),
            });
        }
        if create_data.is_some_and(|data| data.len() as u64 > super::MAX_FILE_EDIT_BYTES) {
            return Err(FfsError::RequestRejected {
                errno: libc::EFBIG,
                detail: "NTFS stream creation exceeds the 16 MiB staging limit".into(),
            });
        }
        let mft0 = self.read_mft_record_zero(cx)?;
        let mft_runs = extract_plain_nonresident_runs(&self.geometry, &mft0, DATA, &[])?;
        let (file_no, record) = self.resolve_path_raw(cx, &mft_runs, path)?;
        if record.is_directory() {
            return Err(FfsError::IsDirectory);
        }
        if file_no < 24 {
            return Err(FfsError::PermissionDenied);
        }
        let native_names = self.admit_plain_data_write(&record)?;
        // Validate complete physical ownership before a stream's allocation can
        // be retired, including overlap with another stream in the same FILE.
        self.unlink_owned_runs(&record)?;
        let reference = NtfsReference {
            record: u64::from(file_no),
            sequence: record.sequence,
        };
        self.validate_file_name_indexes(cx, &mft_runs, reference, &native_names)?;
        let attributes = record.attributes().map_err(|err| parse_err(&err))?;
        let existing = attributes
            .iter()
            .find(|attribute| attribute.kind == DATA && attribute.name == stream);
        let folded = self.fold_upcase(stream);
        if create_data.is_some()
            && attributes.iter().any(|attribute| {
                attribute.kind == DATA && self.fold_upcase(&attribute.name) == folded
            })
        {
            return Err(FfsError::Exists);
        }
        if create_data.is_none() && existing.is_none() {
            return Err(FfsError::NotFound("NTFS DATA stream".into()));
        }
        let raw =
            read_mft_record_raw_via_runs(&self.device, cx, &self.geometry, &mft_runs, file_no)?;
        let restored = record.used_bytes();
        let mut staged_open = self.open_attrs.clone();
        let mut open_regs = Vec::new();
        let mft_slot = self.plan_open_attr(
            &mut staged_open,
            &mut open_regs,
            NtfsReference {
                record: 0,
                sequence: mft0.sequence,
            },
            DATA,
            &[],
            0,
        )?;
        let mut pre_payload_writes = Vec::new();
        let mut mutation_specs = Vec::new();
        let mut target_writes = Vec::new();

        let (offset, payload, create) = if let Some(data) = create_data {
            let id = attributes
                .iter()
                .map(|attribute| attribute.id)
                .max()
                .unwrap_or(0)
                .checked_add(1)
                .ok_or(FfsError::NoSpace)?
                .max(u16::from_le_bytes([restored[40], restored[41]]));
            if id == u16::MAX {
                return Err(FfsError::NoSpace);
            }
            // Native attributes collate by kind, then $UpCase name and exact
            // code units. Retain every unrelated attribute byte-for-byte.
            let mut offset = usize::from(u16::from_le_bytes([restored[20], restored[21]]));
            for attribute in &attributes {
                if attribute.kind > DATA
                    || (attribute.kind == DATA
                        && self.fold_upcase(&attribute.name).as_slice() > folded.as_slice())
                {
                    break;
                }
                offset += u32::from_le_bytes(
                    restored[offset + 4..offset + 8]
                        .try_into()
                        .map_err(|_| corrupt(0, "NTFS attribute length"))?,
                ) as usize;
            }
            let resident = (data.len() <= MAX_RESIDENT_DATA_PAYLOAD)
                .then(|| encode_resident_attribute(DATA, id, stream, false, data))
                .transpose()?
                .filter(|attribute| {
                    restored
                        .len()
                        .checked_add(attribute.len())
                        .is_some_and(|used| used <= raw.len())
                });
            let attribute = if let Some(resident) = resident {
                resident
            } else if data.is_empty() {
                return Err(FfsError::NoSpace);
            } else {
                let bitmap =
                    read_mft_record_via_runs(&self.device, cx, &self.geometry, &mft_runs, 6)?;
                let (runs, bytes, _) =
                    extract_plain_nonresident_stream(&self.geometry, &bitmap, DATA, &[])?;
                let mut contents =
                    read_mapped_runs(&self.device, cx, &self.geometry, &runs, 0, bytes as usize)?;
                let slot = self.plan_open_attr(
                    &mut staged_open,
                    &mut open_regs,
                    NtfsReference {
                        record: 6,
                        sequence: bitmap.sequence,
                    },
                    DATA,
                    &[],
                    0,
                )?;
                let allocated =
                    self.reserve_data_payload(cx, &mut contents, data, &mut pre_payload_writes)?;
                for run in &allocated {
                    mutation_specs.extend(
                        self.build_bitmap_range_specs(
                            slot,
                            &runs,
                            run.lcn
                                .ok_or_else(|| corrupt(0, "sparse DATA reservation"))?,
                            run.clusters,
                            true,
                        )?,
                    );
                }
                let allocation = (data.len() as u64)
                    .div_ceil(u64::from(self.geometry.cluster_bytes()))
                    * u64::from(self.geometry.cluster_bytes());
                target_writes.push(TargetWriteKind::BitmapStream {
                    runs,
                    byte_offset: 0,
                    bytes: contents,
                });
                encode_nonresident_attribute(
                    DATA,
                    id,
                    stream,
                    &allocated,
                    allocation,
                    data.len() as u64,
                    data.len() as u64,
                )?
            };
            if restored
                .len()
                .checked_add(attribute.len())
                .is_none_or(|used| used > raw.len())
            {
                return Err(FfsError::NoSpace);
            }
            (offset, attribute, true)
        } else {
            let attribute =
                existing.ok_or_else(|| FfsError::NotFound("NTFS DATA stream".into()))?;
            if let NtfsValue::NonResident(extent) = &attribute.value {
                let allocated = decode_mapping_pairs(
                    extent.mapping_pairs,
                    extent.first_vcn,
                    extent.last_vcn,
                    self.geometry.cluster_count(),
                )
                .map_err(|err| parse_err(&err))?;
                let bitmap =
                    read_mft_record_via_runs(&self.device, cx, &self.geometry, &mft_runs, 6)?;
                let (runs, bytes, _) =
                    extract_plain_nonresident_stream(&self.geometry, &bitmap, DATA, &[])?;
                let mut contents =
                    read_mapped_runs(&self.device, cx, &self.geometry, &runs, 0, bytes as usize)?;
                let slot = self.plan_open_attr(
                    &mut staged_open,
                    &mut open_regs,
                    NtfsReference {
                        record: 6,
                        sequence: bitmap.sequence,
                    },
                    DATA,
                    &[],
                    0,
                )?;
                for run in allocated {
                    let lcn = run
                        .lcn
                        .ok_or_else(|| corrupt(0, "sparse DATA retirement"))?;
                    set_or_clear_bits(&mut contents, lcn, run.clusters, false);
                    mutation_specs.extend(self.build_bitmap_range_specs(
                        slot,
                        &runs,
                        lcn,
                        run.clusters,
                        false,
                    )?);
                }
                target_writes.push(TargetWriteKind::BitmapStream {
                    runs,
                    byte_offset: 0,
                    bytes: contents,
                });
            }
            let (offset, length) = find_attr_offset_in_restored(restored, DATA, stream)?
                .ok_or_else(|| corrupt(0, "named DATA disappeared during planning"))?;
            (offset, restored[offset..offset + length].to_vec(), false)
        };
        let record_offset =
            u16::try_from(offset).map_err(|_| corrupt(0, "DATA attribute offset"))?;
        let FileEditResult::Applied(updated) = apply_file_edit(
            &raw,
            file_no,
            RecoveryPass::Undo,
            &FileEdit {
                operation: if create {
                    FileOperation::CreateAttribute
                } else {
                    FileOperation::DeleteAttribute
                },
                record_offset,
                attribute_offset: 0,
                data: if create { &payload } else { &[] },
            },
        )
        .map_err(|err| parse_err(&err))?
        else {
            return Err(corrupt(0, "AlreadyApplied on named DATA catalog edit"));
        };
        let (vcn, cbo, lcns) = self.map_mft_record_transfer(&mft_runs, file_no)?;
        let (redo_op, undo_op, redo_data, undo_data) = if create {
            (
                NtfsLogOp::CreateAttribute,
                NtfsLogOp::DeleteAttribute,
                payload,
                Vec::new(),
            )
        } else {
            (
                NtfsLogOp::DeleteAttribute,
                NtfsLogOp::CreateAttribute,
                Vec::new(),
                payload,
            )
        };
        mutation_specs.push(NtfsClientUpdateSpec {
            redo_op,
            undo_op,
            target_attribute: mft_slot,
            record_offset,
            attribute_offset: 0,
            cluster_block_offset: cbo,
            target_vcn: vcn,
            target_lcns: lcns,
            redo_data,
            undo_data,
        });
        target_writes.push(TargetWriteKind::MftRecord {
            runs: mft_runs,
            record_no: file_no,
            raw_protected: updated,
        });
        let operation = if create {
            "create_stream"
        } else {
            "remove_stream"
        };
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ntfs.named_stream:");
        hasher.update(operation.as_bytes());
        hasher.update(&reference.record.to_le_bytes());
        hasher.update(&reference.sequence.to_le_bytes());
        hasher.update(&(stream.len() as u64).to_le_bytes());
        for unit in stream {
            hasher.update(&unit.to_le_bytes());
        }
        if let Some(data) = create_data {
            hasher.update(&(data.len() as u64).to_le_bytes());
            hasher.update(blake3::hash(data).as_bytes());
        }
        Ok(PreparedTxPlan {
            operation,
            operation_digest: *hasher.finalize().as_bytes(),
            result_value: reference,
            pre_payload_writes,
            mft_zero_writes: Vec::new(),
            open_attr_registrations: open_regs,
            mutation_specs,
            target_writes,
        })
    }

    pub(super) fn edit_stream_data(
        &mut self,
        cx: &Cx,
        path: &str,
        stream_name: &[u16],
        edit: FileDataEdit<'_>,
    ) -> NtfsTxOutcome<NtfsReference> {
        match self.plan_stream_data_edit(cx, path, stream_name, edit) {
            Ok(plan) => self.execute_logged_tx(cx, plan),
            Err(error) => NtfsTxOutcome::NotCommitted(error),
        }
    }

    fn plan_stream_data_edit(
        &self,
        cx: &Cx,
        path: &str,
        stream_name: &[u16],
        edit: FileDataEdit<'_>,
    ) -> Result<PreparedTxPlan<NtfsReference>> {
        checkpoint(cx)?;
        let too_large = || FfsError::RequestRejected {
            errno: libc::EFBIG,
            detail: "NTFS positioned write/truncate exceeds the 16 MiB staging limit".into(),
        };
        let requested_end = match edit {
            FileDataEdit::Write { offset, data } if !data.is_empty() => offset
                .checked_add(u64::try_from(data.len()).map_err(|_| too_large())?)
                .ok_or_else(too_large)?,
            FileDataEdit::Write { .. } => 0,
            FileDataEdit::Truncate { size } => size,
        };
        let exceeds_edit_budget = match edit {
            FileDataEdit::Write { data, .. } => data.len() as u64 > super::MAX_FILE_EDIT_BYTES,
            FileDataEdit::Truncate { .. } => false,
        };
        if exceeds_edit_budget || requested_end > i64::MAX as u64 {
            return Err(too_large());
        }

        let mft0 = self.read_mft_record_zero(cx)?;
        let mft_runs = extract_plain_nonresident_runs(&self.geometry, &mft0, DATA, &[])?;
        let (file_no, file_rec) = self.resolve_path_raw(cx, &mft_runs, path)?;
        if file_rec.is_directory() {
            return Err(FfsError::IsDirectory);
        }
        if file_no < 24 {
            return Err(FfsError::PermissionDenied);
        }
        let (parent_path, leaf_utf16) = split_parent_and_leaf(path)?;
        let (parent_no, parent_rec) = self.resolve_path_raw(cx, &mft_runs, &parent_path)?;
        self.admit_plain_data_target(
            &file_rec,
            NtfsReference {
                record: u64::from(parent_no),
                sequence: parent_rec.sequence,
            },
            &leaf_utf16,
            stream_name,
        )?;
        let reference = NtfsReference {
            record: u64::from(file_no),
            sequence: file_rec.sequence,
        };
        self.validate_file_name_indexes(
            cx,
            &mft_runs,
            reference,
            &self.native_file_names(&file_rec)?,
        )?;
        let volume = self.volume_view(cx)?;
        let stream = volume.data_stream(cx, &file_rec, stream_name)?;

        let operation = edit.operation(!stream_name.is_empty());
        let digest = edit.digest(path, reference, stream_name);
        let unchanged = match edit {
            FileDataEdit::Write { data, .. } => data.is_empty(),
            FileDataEdit::Truncate { size } => size == stream.size,
        };
        if unchanged {
            // Commit the ordinary WAL barrier/token transaction without reading
            // or relocating an unchanged stream, even when no free clusters remain.
            return Ok(PreparedTxPlan {
                operation,
                operation_digest: digest,
                result_value: reference,
                pre_payload_writes: Vec::new(),
                mft_zero_writes: Vec::new(),
                open_attr_registrations: Vec::new(),
                mutation_specs: Vec::new(),
                target_writes: Vec::new(),
            });
        }
        let new_size = match edit {
            FileDataEdit::Write { .. } => stream.size.max(requested_end),
            FileDataEdit::Truncate { size } => size,
        };
        if let FileDataEdit::Truncate { size } = edit
            && new_size > super::MAX_FILE_EDIT_BYTES
        {
            // Keep the path, exact stream, and parent-index preflight above.
            // The catalog planner trims mappings or initializes only the new
            // tail, retaining the existing logged publication and reclamation.
            let plan = self.plan_stream_truncate(
                cx,
                reference,
                stream_name,
                size,
                DEFAULT_NTFS_FILETIME,
                digest,
            )?;
            return Ok(PreparedTxPlan {
                operation,
                operation_digest: plan.operation_digest,
                result_value: reference,
                pre_payload_writes: plan.pre_payload_writes,
                mft_zero_writes: plan.mft_zero_writes,
                open_attr_registrations: plan.open_attr_registrations,
                mutation_specs: plan.mutation_specs,
                target_writes: plan.target_writes,
            });
        }
        if new_size > super::MAX_FILE_EDIT_BYTES {
            let FileDataEdit::Write { offset, data } = edit else {
                return Err(too_large());
            };
            // Preserve the path/name/ownership preflight above. Only the data
            // planner changes: it stages the touched clusters and any bytes
            // newly exposed by advancing ValidDataLength, never the entire file.
            let plan = self.plan_stream_write(
                cx,
                reference,
                stream_name,
                offset,
                data,
                false,
                DEFAULT_NTFS_FILETIME,
                digest,
            )?;
            return Ok(PreparedTxPlan {
                operation,
                operation_digest: plan.operation_digest,
                result_value: reference,
                pre_payload_writes: plan.pre_payload_writes,
                mft_zero_writes: plan.mft_zero_writes,
                open_attr_registrations: plan.open_attr_registrations,
                mutation_specs: plan.mutation_specs,
                target_writes: plan.target_writes,
            });
        }
        let new_len = usize::try_from(new_size).map_err(|_| too_large())?;
        let retained = usize::try_from(stream.size.min(new_size)).map_err(|_| too_large())?;
        // The reader also enforces initialized length: old allocation beyond
        // ValidDataLength must remain zeros in the replacement, never stale data.
        let mut replacement = volume.read(cx, &stream, 0, retained)?;
        if replacement.len() != retained {
            return Err(corrupt(0, "short NTFS stream read while staging an edit"));
        }
        replacement
            .try_reserve_exact(new_len - replacement.len())
            .map_err(|error| FfsError::Io(std::io::Error::other(error)))?;
        replacement.resize(new_len, 0);

        if let FileDataEdit::Write { offset, data } = edit {
            let start = usize::try_from(offset).map_err(|_| too_large())?;
            replacement[start..start + data.len()].copy_from_slice(data);
        }
        checkpoint(cx)?;
        let mut plan = self.plan_write_stream_data(cx, digest, path, stream_name, &replacement)?;
        plan.operation = operation;
        Ok(plan)
    }

    /// Overwrite a regular file's unnamed `DATA` stream (resident, resident->nonresident,
    /// or nonresident copy-on-write cluster replacement with pre-commit payload flush).
    pub fn write_file_data(
        &mut self,
        cx: &Cx,
        path: &str,
        new_data: &[u8],
    ) -> NtfsTxOutcome<NtfsReference> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ntfs.write_file_data:");
        hasher.update(path.as_bytes());
        hasher.update(&(new_data.len() as u64).to_le_bytes());
        hasher.update(blake3::hash(new_data).as_bytes());
        let digest = *hasher.finalize().as_bytes();

        match self.plan_write_stream_data(cx, digest, path, &[], new_data) {
            Ok(plan) => self.execute_logged_tx(cx, plan),
            Err(err) => NtfsTxOutcome::NotCommitted(err),
        }
    }

    /// Validate the complete base-record name catalog before selecting a link.
    /// DOS aliases and extension catalogs remain indivisible unsupported units.
    fn native_file_names(&self, record: &NtfsFileRecord) -> Result<Vec<NtfsFileName>> {
        if record.base.record != 0 || record.base.sequence != 0 || !record.in_use() {
            return Err(unsupported(
                "NTFS mutation requires an in-use base FILE record",
            ));
        }
        let attributes = record.attributes().map_err(|err| parse_err(&err))?;
        if attributes.iter().any(|attr| attr.kind == 0x20) {
            return Err(unsupported(
                "NTFS mutation requires complete base-record name ownership",
            ));
        }
        let mut names = Vec::new();
        let mut identities = BTreeSet::new();
        let restored = record.used_bytes();
        let mut at = usize::from(u16::from_le_bytes([restored[20], restored[21]]));
        for attribute in attributes {
            let size = u32::from_le_bytes(
                restored[at + 4..at + 8]
                    .try_into()
                    .map_err(|_| corrupt(0, "FILE attribute size"))?,
            ) as usize;
            if attribute.kind == ATTR_FILE_NAME {
                if attribute.flags != 0
                    || !attribute.name.is_empty()
                    || restored[at + 8] != 0
                    || restored[at + 22..at + 24] != [1, 0]
                {
                    return Err(unsupported(
                        "NTFS FILE_NAME mutation requires an ordinary indexed resident attribute",
                    ));
                }
                let NtfsValue::Resident(value) = attribute.value else {
                    return Err(corrupt(0, "nonresident NTFS FILE_NAME"));
                };
                let name = NtfsFileName::parse(value).map_err(|err| parse_err(&err))?;
                if name.namespace == 2 {
                    return Err(unsupported(
                        "NTFS DOS aliases require coupled long-name maintenance",
                    ));
                }
                if !identities.insert((
                    name.parent.record,
                    name.parent.sequence,
                    self.fold_upcase(&name.name),
                )) {
                    return Err(unsupported(
                        "NTFS mutation requires unambiguous native link identities",
                    ));
                }
                names.push(name);
            }
            at += size;
        }
        if names.is_empty()
            || names.len() != usize::from(record.hard_links)
            || (record.is_directory() && names.len() != 1)
        {
            return Err(unsupported(
                "NTFS FILE_NAME catalog does not match the supported native link count",
            ));
        }
        Ok(names)
    }

    fn select_native_name(
        &self,
        names: &[NtfsFileName],
        parent: NtfsReference,
        leaf: &[u16],
    ) -> Result<NtfsFileName> {
        names
            .iter()
            .find(|name| {
                name.parent == parent
                    && (name.name == leaf
                        || (name.namespace != 0
                            && self.fold_upcase(&name.name) == self.fold_upcase(leaf)))
            })
            .cloned()
            .ok_or_else(|| corrupt(0, "NTFS FILE_NAME disagrees with its parent index"))
    }

    /// Locate an exact native link, never the first unnamed FILE_NAME attribute.
    fn native_name_span(record: &NtfsFileRecord, name: &NtfsFileName) -> Result<(usize, usize)> {
        let restored = record.used_bytes();
        let mut at = usize::from(u16::from_le_bytes([restored[20], restored[21]]));
        for attribute in record.attributes().map_err(|err| parse_err(&err))? {
            let size = u32::from_le_bytes(
                restored[at + 4..at + 8]
                    .try_into()
                    .map_err(|_| corrupt(0, "FILE attribute size"))?,
            ) as usize;
            if attribute.kind == ATTR_FILE_NAME
                && let NtfsValue::Resident(value) = attribute.value
                && NtfsFileName::parse(value).map_err(|err| parse_err(&err))? == *name
            {
                return Ok((at, size));
            }
            at += size;
        }
        Err(corrupt(0, "selected NTFS FILE_NAME is absent"))
    }

    fn validate_file_name_indexes(
        &self,
        cx: &Cx,
        mft_runs: &[NtfsRun],
        reference: NtfsReference,
        names: &[NtfsFileName],
    ) -> Result<()> {
        for name in names {
            checkpoint(cx)?;
            let parent_no =
                u32::try_from(name.parent.record).map_err(|_| corrupt(0, "parent MFT overflow"))?;
            let parent_raw = read_mft_record_raw_via_runs(
                &self.device,
                cx,
                &self.geometry,
                mft_runs,
                parent_no,
            )?;
            let parent = NtfsFileRecord::parse(&parent_raw).map_err(|err| parse_err(&err))?;
            if !parent.in_use()
                || !parent.is_directory()
                || parent.number != parent_no
                || parent.sequence != name.parent.sequence
            {
                return Err(corrupt(
                    0,
                    "NTFS link parent is not a live matching directory",
                ));
            }
            let located = self.locate_directory_entry(cx, &parent_raw, &parent, &name.name)?;
            if !located
                .span
                .key
                .as_ref()
                .is_some_and(|(target, indexed, _)| *target == reference && indexed == name)
            {
                return Err(corrupt(
                    0,
                    "NTFS FILE_NAME and parent index identities disagree",
                ));
            }
        }
        Ok(())
    }

    /// Own the complete plain base-record DATA and FILE_NAME catalogs. Unnamed
    /// DATA edits maintain every native parent index; named streams retain all
    /// duplicated unnamed sizes. Providers and extension records remain refused.
    fn admit_plain_data_write(&self, record: &NtfsFileRecord) -> Result<Vec<NtfsFileName>> {
        if record.base.record != 0 || record.base.sequence != 0 || record.flags != 1 {
            return Err(unsupported(
                "NTFS data writes require an ordinary in-use base FILE record",
            ));
        }
        let file_names = self.native_file_names(record)?;
        let mut standard_information = false;
        let mut stream_names = BTreeSet::new();
        for attribute in record.attributes().map_err(|err| parse_err(&err))? {
            if attribute.flags != 0 {
                return Err(unsupported(
                    "NTFS data writes do not yet maintain transformed attributes",
                ));
            }
            match attribute.kind {
                ATTR_STANDARD_INFORMATION => {
                    let NtfsValue::Resident(value) = attribute.value else {
                        return Err(corrupt(0, "nonresident NTFS STANDARD_INFORMATION"));
                    };
                    if standard_information
                        || !attribute.name.is_empty()
                        || !matches!(value.len(), 48 | 72)
                    {
                        return Err(corrupt(0, "ambiguous NTFS STANDARD_INFORMATION"));
                    }
                    let flags = u32::from_le_bytes(
                        value[32..36]
                            .try_into()
                            .map_err(|_| corrupt(0, "file flags"))?,
                    );
                    // Native sparse/compressed/reparse/encrypted FILE attributes
                    // carry obligations even if a DATA header omits its flag.
                    if flags & 0x4E00 != 0 {
                        return Err(unsupported(
                            "NTFS data writes require a plain file without native transforms or reparse semantics",
                        ));
                    }
                    standard_information = true;
                }
                DATA => {
                    if matches!(&attribute.value, NtfsValue::Resident(_)) {
                        let restored = record.used_bytes();
                        let (at, _) =
                            find_attr_offset_in_restored(restored, DATA, &attribute.name)?
                                .ok_or_else(|| corrupt(0, "resident DATA attribute is absent"))?;
                        // Only FILE_NAME attributes own native link counts.
                        if restored[at + 22..at + 24] != [0, 0] {
                            return Err(corrupt(0, "NTFS resident DATA has nonzero indexed flags"));
                        }
                    }
                    if !stream_names.insert(attribute.name) {
                        return Err(unsupported(
                            "NTFS data writes require a complete unambiguous stream extent catalog",
                        ));
                    }
                    if let NtfsValue::NonResident(extent) = attribute.value {
                        self.admit_plain_data_extent(&extent)?;
                    }
                }
                ATTR_FILE_NAME | ATTR_SECURITY_DESCRIPTOR | EA_INFORMATION | EA => {}
                kind => {
                    return Err(unsupported(format!(
                        "NTFS data writes cannot yet maintain native attribute {kind:#x}"
                    )));
                }
            }
        }
        if !standard_information || !stream_names.contains(&Vec::<u16>::new()) {
            return Err(corrupt(
                0,
                "NTFS file lacks standard information or unnamed DATA",
            ));
        }
        Ok(file_names)
    }

    fn admit_plain_data_extent(&self, extent: &NtfsNonResident<'_>) -> Result<()> {
        if extent.first_vcn != 0 || extent.compression_unit != 0 {
            return Err(unsupported(
                "NTFS data writes require an untransformed complete base-record extent",
            ));
        }
        let runs = decode_mapping_pairs(
            extent.mapping_pairs,
            extent.first_vcn,
            extent.last_vcn,
            self.geometry.cluster_count(),
        )
        .map_err(|err| parse_err(&err))?;
        let coverage = runs
            .last()
            .map_or(0, |run| run.vcn + run.clusters)
            .checked_mul(u64::from(self.geometry.cluster_bytes()))
            .ok_or_else(|| corrupt(0, "NTFS data mapping size overflow"))?;
        if runs.iter().any(|run| run.lcn.is_none()) {
            return Err(unsupported(
                "NTFS data writes do not yet maintain sparse extents",
            ));
        }
        if extent.allocated_bytes != coverage
            || extent.data_bytes > coverage
            || extent.data_bytes > i64::MAX as u64
            || extent.initialized_bytes > extent.data_bytes
        {
            return Err(corrupt(
                0,
                "NTFS data mapping does not cover its declared allocation",
            ));
        }
        let mut physical: Vec<_> = runs
            .iter()
            .filter_map(|run| run.lcn.map(|lcn| (lcn, lcn + run.clusters)))
            .collect();
        physical.sort_unstable();
        if physical.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err(corrupt(
                0,
                "NTFS data stream aliases its own physical clusters",
            ));
        }
        Ok(())
    }

    fn admit_plain_data_target(
        &self,
        record: &NtfsFileRecord,
        parent: NtfsReference,
        leaf: &[u16],
        stream_name: &[u16],
    ) -> Result<Vec<u16>> {
        // Reject an unsupported name catalog before looking for a particular
        // DATA stream, including no-op edits and requests for a missing ADS.
        let native_names = self.admit_plain_data_write(record)?;
        let native_name = self.select_native_name(&native_names, parent, leaf)?;
        find_attr_offset_in_restored(record.used_bytes(), DATA, stream_name)?
            .ok_or_else(|| FfsError::NotFound("NTFS DATA stream".into()))?;
        Ok(native_name.name)
    }

    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn plan_write_stream_data(
        &self,
        cx: &Cx,
        operation_digest: [u8; 32],
        path: &str,
        stream_name: &[u16],
        new_data: &[u8],
    ) -> Result<PreparedTxPlan<NtfsReference>> {
        checkpoint(cx)?;
        let (parent_path, leaf_utf16) = split_parent_and_leaf(path)?;
        let mft0 = self.read_mft_record_zero(cx)?;
        let mft_runs = extract_plain_nonresident_runs(&self.geometry, &mft0, DATA, &[])?;

        let (parent_no, parent_rec) = self.resolve_path_raw(cx, &mft_runs, &parent_path)?;
        let (file_no, file_rec) = self.resolve_path_raw(cx, &mft_runs, path)?;
        if file_rec.is_directory() {
            return Err(FfsError::IsDirectory);
        }
        if file_no < 24 {
            return Err(FfsError::PermissionDenied);
        }
        self.admit_plain_data_target(
            &file_rec,
            NtfsReference {
                record: u64::from(parent_no),
                sequence: parent_rec.sequence,
            },
            &leaf_utf16,
            stream_name,
        )?;
        let file_ref = NtfsReference {
            record: u64::from(file_no),
            sequence: file_rec.sequence,
        };

        let native_names = self.native_file_names(&file_rec)?;
        self.validate_file_name_indexes(cx, &mft_runs, file_ref, &native_names)?;
        let file_raw =
            read_mft_record_raw_via_runs(&self.device, cx, &self.geometry, &mft_runs, file_no)?;
        let file_rest = restore_record(&file_raw, b"FILE").map_err(|err| parse_err(&err))?;

        let (data_at, data_sz) = find_attr_offset_in_restored(&file_rest, DATA, stream_name)?
            .ok_or_else(|| FfsError::NotFound("NTFS DATA stream".into()))?;
        let was_nonresident = file_rest[data_at + 8] == 1;
        let resident_fits = if was_nonresident {
            false
        } else {
            let value_offset = usize::from(u16::from_le_bytes([
                file_rest[data_at + 20],
                file_rest[data_at + 21],
            ]));
            let used = u32::from_le_bytes(
                file_rest[24..28]
                    .try_into()
                    .map_err(|_| corrupt(0, "FILE used bytes"))?,
            ) as usize;
            let new_attribute_bytes = value_offset
                .checked_add(new_data.len())
                .and_then(|length| length.checked_add(7))
                .map(|length| length & !7)
                .ok_or(FfsError::NoSpace)?;
            used.checked_sub(data_sz)
                .and_then(|other| other.checked_add(new_attribute_bytes))
                .is_some_and(|total| total <= file_rest.len())
        };

        let mut staged_open = self.open_attrs.clone();
        let mut open_regs = Vec::new();
        let mft_attr_slot = self.plan_open_attr(
            &mut staged_open,
            &mut open_regs,
            NtfsReference {
                record: 0,
                sequence: mft0.sequence,
            },
            DATA,
            &[],
            0,
        )?;
        let (f_vcn, f_cbo, f_lcns) = self.map_mft_record_transfer(&mft_runs, file_no)?;

        let mut pre_payload_writes = Vec::new();
        let mut mutation_specs = Vec::new();
        let mut target_writes = Vec::new();
        let mut cur_file_raw = file_raw;
        let cluster_bytes = u64::from(self.geometry.cluster_bytes());

        let new_alloc_for_fn: u64;
        if resident_fits && new_data.len() <= MAX_RESIDENT_DATA_PAYLOAD {
            // Fast allocation-preserving resident DATA update (also compatible with NtfsVolume --recover-logfile)!
            let val_off = usize::from(u16::from_le_bytes([
                file_rest[data_at + 20],
                file_rest[data_at + 21],
            ]));
            let val_len = u32::from_le_bytes([
                file_rest[data_at + 16],
                file_rest[data_at + 17],
                file_rest[data_at + 18],
                file_rest[data_at + 19],
            ]) as usize;
            let old_val = file_rest[data_at + val_off..data_at + val_off + val_len].to_vec();
            let resize = old_val.len() != new_data.len();
            let FileEditResult::Applied(upd) = apply_file_edit(
                &cur_file_raw,
                file_no,
                RecoveryPass::Undo,
                &FileEdit {
                    operation: FileOperation::UpdateResident { resize },
                    record_offset: u16::try_from(data_at).map_err(|_| corrupt(0, "data_at"))?,
                    attribute_offset: u16::try_from(val_off).map_err(|_| corrupt(0, "val_off"))?,
                    data: new_data,
                },
            )
            .map_err(|err| parse_err(&err))?
            else {
                return Err(corrupt(0, "AlreadyApplied"));
            };
            mutation_specs.push(NtfsClientUpdateSpec {
                redo_op: NtfsLogOp::UpdateResidentValue,
                undo_op: NtfsLogOp::UpdateResidentValue,
                target_attribute: mft_attr_slot,
                record_offset: u16::try_from(data_at).map_err(|_| corrupt(0, "data_at"))?,
                attribute_offset: u16::try_from(val_off).map_err(|_| corrupt(0, "val_off"))?,
                cluster_block_offset: f_cbo,
                target_vcn: f_vcn,
                target_lcns: f_lcns.clone(),
                redo_data: new_data.to_vec(),
                undo_data: old_val,
            });
            cur_file_raw = upd;
            new_alloc_for_fn = ((new_data.len() + 7) & !7) as u64;
        } else {
            // Nonresident COW cluster replacement (or resident -> nonresident promotion):
            // NEVER overwrite old clusters in-place before commit so Loser Undo keeps old data intact!
            let bm_rec = read_mft_record_via_runs(&self.device, cx, &self.geometry, &mft_runs, 6)?;
            let (bm_runs, bm_size, _) =
                extract_plain_nonresident_stream(&self.geometry, &bm_rec, DATA, &[])?;
            let mut vol_bm = read_mapped_runs(
                &self.device,
                cx,
                &self.geometry,
                &bm_runs,
                0,
                bm_size as usize,
            )?;
            let bm_attr_slot = self.plan_open_attr(
                &mut staged_open,
                &mut open_regs,
                NtfsReference {
                    record: 6,
                    sequence: bm_rec.sequence,
                },
                DATA,
                &[],
                0,
            )?;

            let old_runs_to_free = if was_nonresident {
                let map_off = usize::from(u16::from_le_bytes([
                    file_rest[data_at + 32],
                    file_rest[data_at + 33],
                ]));
                let first_vcn = u64::from_le_bytes(
                    file_rest[data_at + 16..data_at + 24]
                        .try_into()
                        .map_err(|_| corrupt(0, "fvcn"))?,
                );
                let last_vcn = u64::from_le_bytes(
                    file_rest[data_at + 24..data_at + 32]
                        .try_into()
                        .map_err(|_| corrupt(0, "lvcn"))?,
                );
                decode_mapping_pairs(
                    &file_rest[data_at + map_off..data_at + data_sz],
                    first_vcn,
                    last_vcn,
                    self.geometry.cluster_count(),
                )
                .map_err(|err| parse_err(&err))?
            } else {
                Vec::new()
            };

            let new_clusters = (new_data.len() as u64).div_ceil(cluster_bytes);
            // Reserve currently-free runs before freeing the old mapping so
            // COW payload writes remain strictly disjoint from the old file.
            let new_runs =
                self.reserve_data_payload(cx, &mut vol_bm, new_data, &mut pre_payload_writes)?;
            for run in &new_runs {
                mutation_specs.extend(
                    self.build_bitmap_range_specs(
                        bm_attr_slot,
                        &bm_runs,
                        run.lcn
                            .ok_or_else(|| corrupt(0, "sparse DATA reservation"))?,
                        run.clusters,
                        true,
                    )?,
                );
            }

            for old_r in &old_runs_to_free {
                if let Some(old_lcn) = old_r.lcn
                    && old_r.clusters > 0
                {
                    set_or_clear_bits(&mut vol_bm, old_lcn, old_r.clusters, false);
                    mutation_specs.extend(self.build_bitmap_range_specs(
                        bm_attr_slot,
                        &bm_runs,
                        old_lcn,
                        old_r.clusters,
                        false,
                    )?);
                }
            }

            new_alloc_for_fn = new_clusters * cluster_bytes;
            let data_id = u16::from_le_bytes([file_rest[data_at + 14], file_rest[data_at + 15]]);
            let old_attr_bytes = file_rest[data_at..data_at + data_sz].to_vec();
            let new_attr_bytes = if new_clusters == 0 {
                encode_resident_attribute(DATA, data_id, stream_name, false, &[])?
            } else {
                encode_nonresident_attribute(
                    DATA,
                    data_id,
                    stream_name,
                    &new_runs,
                    new_alloc_for_fn,
                    new_data.len() as u64,
                    new_data.len() as u64,
                )?
            };

            let FileEditResult::Applied(del_f) = apply_file_edit(
                &cur_file_raw,
                file_no,
                RecoveryPass::Undo,
                &FileEdit {
                    operation: FileOperation::DeleteAttribute,
                    record_offset: u16::try_from(data_at).map_err(|_| corrupt(0, "at"))?,
                    attribute_offset: 0,
                    data: &[],
                },
            )
            .map_err(|err| parse_err(&err))?
            else {
                return Err(corrupt(0, "AlreadyApplied"));
            };
            mutation_specs.push(NtfsClientUpdateSpec {
                redo_op: NtfsLogOp::DeleteAttribute,
                undo_op: NtfsLogOp::CreateAttribute,
                target_attribute: mft_attr_slot,
                record_offset: u16::try_from(data_at).map_err(|_| corrupt(0, "at"))?,
                attribute_offset: 0,
                cluster_block_offset: f_cbo,
                target_vcn: f_vcn,
                target_lcns: f_lcns.clone(),
                redo_data: Vec::new(),
                undo_data: old_attr_bytes,
            });
            let FileEditResult::Applied(ins_f) = apply_file_edit(
                &del_f,
                file_no,
                RecoveryPass::Undo,
                &FileEdit {
                    operation: FileOperation::CreateAttribute,
                    record_offset: u16::try_from(data_at).map_err(|_| corrupt(0, "at"))?,
                    attribute_offset: 0,
                    data: &new_attr_bytes,
                },
            )
            .map_err(|err| parse_err(&err))?
            else {
                return Err(corrupt(0, "AlreadyApplied"));
            };
            mutation_specs.push(NtfsClientUpdateSpec {
                redo_op: NtfsLogOp::CreateAttribute,
                undo_op: NtfsLogOp::DeleteAttribute,
                target_attribute: mft_attr_slot,
                record_offset: u16::try_from(data_at).map_err(|_| corrupt(0, "at"))?,
                attribute_offset: 0,
                cluster_block_offset: f_cbo,
                target_vcn: f_vcn,
                target_lcns: f_lcns.clone(),
                redo_data: new_attr_bytes,
                undo_data: Vec::new(),
            });
            cur_file_raw = ins_f;
            target_writes.push(TargetWriteKind::BitmapStream {
                runs: bm_runs,
                byte_offset: 0,
                bytes: vol_bm,
            });
        }

        // FILE_NAME and $I30 duplicate unnamed DATA sizes, not an ADS's sizes.
        // Retain one staged image per parent and INDX block so two links in the
        // same directory cannot overwrite each other's duplicate-info changes.
        let mut directories: BTreeMap<u32, StagedNameDirectory> = BTreeMap::new();
        if stream_name.is_empty() {
            for native_name in &native_names {
                checkpoint(cx)?;
                let current =
                    NtfsFileRecord::parse(&cur_file_raw).map_err(|err| parse_err(&err))?;
                let (fn_at, _) = Self::native_name_span(&current, native_name)?;
                let cur_rest = current.used_bytes();
                let fn_voff = usize::from(u16::from_le_bytes([
                    cur_rest[fn_at + 20],
                    cur_rest[fn_at + 21],
                ]));
                let old_dup = cur_rest[fn_at + fn_voff + 8..fn_at + fn_voff + 64].to_vec();
                let mut new_dup = old_dup.clone();
                new_dup[32..40].copy_from_slice(&new_alloc_for_fn.to_le_bytes());
                new_dup[40..48].copy_from_slice(&(new_data.len() as u64).to_le_bytes());

                let FileEditResult::Applied(updated) = apply_file_edit(
                    &cur_file_raw,
                    file_no,
                    RecoveryPass::Undo,
                    &FileEdit {
                        operation: FileOperation::UpdateResident { resize: false },
                        record_offset: u16::try_from(fn_at).map_err(|_| corrupt(0, "fn_at"))?,
                        attribute_offset: u16::try_from(fn_voff + 8)
                            .map_err(|_| corrupt(0, "fn_off"))?,
                        data: &new_dup,
                    },
                )
                .map_err(|err| parse_err(&err))?
                else {
                    return Err(corrupt(0, "AlreadyApplied"));
                };
                mutation_specs.push(NtfsClientUpdateSpec {
                    redo_op: NtfsLogOp::UpdateResidentValue,
                    undo_op: NtfsLogOp::UpdateResidentValue,
                    target_attribute: mft_attr_slot,
                    record_offset: u16::try_from(fn_at).map_err(|_| corrupt(0, "fn_at"))?,
                    attribute_offset: u16::try_from(fn_voff + 8)
                        .map_err(|_| corrupt(0, "fn_off"))?,
                    cluster_block_offset: f_cbo,
                    target_vcn: f_vcn,
                    target_lcns: f_lcns.clone(),
                    redo_data: new_dup.clone(),
                    undo_data: old_dup,
                });
                cur_file_raw = updated;

                let directory_no = u32::try_from(native_name.parent.record)
                    .map_err(|_| corrupt(0, "parent MFT overflow"))?;
                let staged = if let Some(staged) = directories.remove(&directory_no) {
                    staged
                } else {
                    StagedNameDirectory {
                        raw: read_mft_record_raw_via_runs(
                            &self.device,
                            cx,
                            &self.geometry,
                            &mft_runs,
                            directory_no,
                        )?,
                        indx: Vec::new(),
                    }
                };
                let directory =
                    NtfsFileRecord::parse(&staged.raw).map_err(|err| parse_err(&err))?;
                let indx_slot = if let Some(bytes) = directory_has_external_indx(&directory)? {
                    Some(self.plan_open_attr(
                        &mut staged_open,
                        &mut open_regs,
                        native_name.parent,
                        ATTR_INDEX_ALLOCATION,
                        &I30_NAME,
                        bytes,
                    )?)
                } else {
                    None
                };
                let (p_vcn, p_cbo, p_lcns) =
                    self.map_mft_record_transfer(&mft_runs, directory_no)?;
                let dir_upd = self.plan_directory_update_dup(
                    cx,
                    directory_no,
                    &staged.raw,
                    &directory,
                    mft_attr_slot,
                    p_vcn,
                    p_cbo,
                    &p_lcns,
                    indx_slot,
                    file_ref,
                    native_name,
                    &new_dup,
                    &staged.indx,
                )?;
                mutation_specs.extend(dir_upd.log_specs);
                let mut indx = staged.indx;
                for (offset, bytes) in dir_upd.updated_indx_blocks {
                    if let Some((_, previous)) = indx.iter_mut().find(|(old, _)| *old == offset) {
                        *previous = bytes;
                    } else {
                        indx.push((offset, bytes));
                    }
                }
                directories.insert(
                    directory_no,
                    StagedNameDirectory {
                        raw: dir_upd.updated_dir_raw,
                        indx,
                    },
                );
            }
        }
        for (directory_no, staged) in directories {
            if !staged.indx.is_empty() {
                let directory =
                    NtfsFileRecord::parse(&staged.raw).map_err(|err| parse_err(&err))?;
                let (runs, _, _) = extract_plain_nonresident_stream(
                    &self.geometry,
                    &directory,
                    ATTR_INDEX_ALLOCATION,
                    &I30_NAME,
                )?;
                for (offset, bytes) in staged.indx {
                    target_writes.push(TargetWriteKind::IndxBlock {
                        runs: runs.clone(),
                        byte_offset: offset,
                        raw_protected: bytes,
                    });
                }
            }
            target_writes.push(TargetWriteKind::MftRecord {
                runs: mft_runs.clone(),
                record_no: directory_no,
                raw_protected: staged.raw,
            });
        }

        target_writes.push(TargetWriteKind::MftRecord {
            runs: mft_runs,
            record_no: file_no,
            raw_protected: cur_file_raw,
        });

        Ok(PreparedTxPlan {
            operation: "write_file_data",
            operation_digest,
            result_value: file_ref,
            pre_payload_writes,
            mft_zero_writes: Vec::new(),
            open_attr_registrations: open_regs,
            mutation_specs,
            target_writes,
        })
    }

    /// Atomically rename a file or directory across same or different directories,
    /// supporting post-commit pre-reply retry idempotency via `expected_source_ref`.
    /// An ordinary file can replace another ordinary file; destination aliases
    /// retain their FILE and streams until the final link is removed.
    pub fn rename_entry(
        &mut self,
        cx: &Cx,
        src_path: &str,
        dst_path: &str,
        expected_source_ref: Option<NtfsReference>,
    ) -> NtfsTxOutcome<NtfsReference> {
        self.rename_entry_with_mode(cx, src_path, dst_path, expected_source_ref, false)
    }

    /// Rename only when the destination does not already exist. An existing
    /// same-FILE link or case-only spelling change also returns `Exists`.
    pub fn rename_entry_no_replace(
        &mut self,
        cx: &Cx,
        src_path: &str,
        dst_path: &str,
        expected_source_ref: Option<NtfsReference>,
    ) -> NtfsTxOutcome<NtfsReference> {
        self.rename_entry_with_mode(cx, src_path, dst_path, expected_source_ref, true)
    }

    fn rename_entry_with_mode(
        &mut self,
        cx: &Cx,
        src_path: &str,
        dst_path: &str,
        expected_source_ref: Option<NtfsReference>,
        no_replace: bool,
    ) -> NtfsTxOutcome<NtfsReference> {
        if let Err(error) = self.require_clean_writer() {
            return NtfsTxOutcome::NotCommitted(error);
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(if no_replace {
            b"ntfs.rename_entry_no_replace:"
        } else {
            b"ntfs.rename_entry:"
        });
        hasher.update(src_path.as_bytes());
        hasher.update(b"->");
        hasher.update(dst_path.as_bytes());
        let digest = *hasher.finalize().as_bytes();

        // Check post-commit pre-reply idempotent retry BEFORE mutating!
        if !no_replace
            && let Some(expected_ref) = expected_source_ref
            && let Ok(mft0) = self.read_mft_record_zero(cx)
            && let Ok(mft_runs) = extract_plain_nonresident_runs(&self.geometry, &mft0, DATA, &[])
            && matches!(
                self.resolve_path_raw(cx, &mft_runs, src_path),
                Err(FfsError::NotFound(_))
            )
            && let Ok((dst_no, dst_rec)) = self.resolve_path_raw(cx, &mft_runs, dst_path)
            && u64::from(dst_no) == expected_ref.record
            && dst_rec.sequence == expected_ref.sequence
        {
            if let Err(err) = self.check_clean_consistency(cx) {
                return NtfsTxOutcome::NotCommitted(err);
            }
            let cur_lsn = self.ring.as_ref().map_or(1, |r| r.current_lsn().max(1));
            let ckpt_lsn = self
                .ring
                .as_ref()
                .map(NtfsLogRingWriter::client_restart_lsn);
            let token = self.make_token(0, cur_lsn, ckpt_lsn, digest);
            return NtfsTxOutcome::Committed {
                value: expected_ref,
                token,
            };
        }

        match self.plan_rename_entry(
            cx,
            digest,
            src_path,
            dst_path,
            expected_source_ref,
            no_replace,
        ) {
            Ok(plan) => {
                let target_ref = plan.result_value;
                let out = self.execute_logged_tx(cx, plan);
                if out.is_committed() {
                    self.committed_renames
                        .insert((src_path.to_owned(), dst_path.to_owned()), target_ref);
                }
                out
            }
            Err(err) => NtfsTxOutcome::NotCommitted(err),
        }
    }

    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn plan_rename_entry(
        &self,
        cx: &Cx,
        operation_digest: [u8; 32],
        src_path: &str,
        dst_path: &str,
        expected_source_ref: Option<NtfsReference>,
        no_replace: bool,
    ) -> Result<PreparedTxPlan<NtfsReference>> {
        checkpoint(cx)?;
        let (src_parent_path, src_leaf) = split_parent_and_leaf(src_path)?;
        let (dst_parent_path, dst_leaf) = split_parent_and_leaf(dst_path)?;

        let mft0 = self.read_mft_record_zero(cx)?;
        let mft_runs = extract_plain_nonresident_runs(&self.geometry, &mft0, DATA, &[])?;

        let (src_no, src_rec) = self.resolve_path_raw(cx, &mft_runs, src_path)?;
        if src_no < 24 {
            return Err(FfsError::PermissionDenied);
        }
        let src_ref = NtfsReference {
            record: u64::from(src_no),
            sequence: src_rec.sequence,
        };
        if let Some(exp) = expected_source_ref
            && exp != src_ref
        {
            return Err(corrupt(0, "rename_entry expected_source_ref mismatch"));
        }

        let (src_dir_no, src_dir_rec) = self.resolve_path_raw(cx, &mft_runs, &src_parent_path)?;
        let (dst_dir_no, dst_dir_rec) = self.resolve_path_raw_avoiding(
            cx,
            &mft_runs,
            &dst_parent_path,
            src_rec.is_directory().then_some(src_ref),
        )?;
        if !src_dir_rec.is_directory() || !dst_dir_rec.is_directory() {
            return Err(FfsError::NotDirectory);
        }

        let source_names = self.native_file_names(&src_rec)?;
        let source_parent_ref = NtfsReference {
            record: u64::from(src_dir_no),
            sequence: src_dir_rec.sequence,
        };
        let source_name = self.select_native_name(&source_names, source_parent_ref, &src_leaf)?;
        self.validate_file_name_indexes(cx, &mft_runs, src_ref, &source_names)?;

        let mut replacement = None;
        if let Some(destination_ref) =
            self.lookup_in_directory_raw(cx, &mft_runs, &dst_dir_rec, &self.fold_upcase(&dst_leaf))?
        {
            if no_replace {
                return Err(FfsError::Exists);
            }
            if destination_ref == src_ref {
                let destination_name = if src_dir_no == dst_dir_no
                    && self.fold_upcase(&source_name.name) == self.fold_upcase(&dst_leaf)
                {
                    // The folded lookup finds the source itself when only its
                    // spelling changes, including a case-sensitive POSIX name.
                    source_name.clone()
                } else {
                    self.select_native_name(
                        &source_names,
                        NtfsReference {
                            record: u64::from(dst_dir_no),
                            sequence: dst_dir_rec.sequence,
                        },
                        &dst_leaf,
                    )?
                };
                // Two distinct links to one FILE are already the same object:
                // POSIX rename preserves both. A case-only spelling change
                // selects the same native link and still performs the rename.
                if destination_name != source_name {
                    return Ok(PreparedTxPlan {
                        operation: "rename_entry",
                        operation_digest,
                        result_value: src_ref,
                        pre_payload_writes: Vec::new(),
                        mft_zero_writes: Vec::new(),
                        open_attr_registrations: Vec::new(),
                        mutation_specs: Vec::new(),
                        target_writes: Vec::new(),
                    });
                }
            } else {
                let destination_no = u32::try_from(destination_ref.record)
                    .map_err(|_| unsupported("NTFS rename destination exceeds MFT record range"))?;
                if destination_no < 24 {
                    return Err(FfsError::PermissionDenied);
                }
                let destination_raw = read_mft_record_raw_via_runs(
                    &self.device,
                    cx,
                    &self.geometry,
                    &mft_runs,
                    destination_no,
                )?;
                let destination =
                    NtfsFileRecord::parse(&destination_raw).map_err(|err| parse_err(&err))?;
                if !destination.in_use()
                    || destination.number != destination_no
                    || destination.sequence != destination_ref.sequence
                {
                    return Err(corrupt(
                        0,
                        "NTFS rename destination has a stale FILE reference",
                    ));
                }
                if src_rec.is_directory() {
                    return Err(if destination.is_directory() {
                        unsupported(
                            "NTFS directory replacement requires complete directory retirement",
                        )
                    } else {
                        FfsError::NotDirectory
                    });
                }
                if destination.is_directory() {
                    return Err(FfsError::IsDirectory);
                }
                let _source_catalog = self.admit_plain_data_write(&src_rec)?;
                let destination_names = self.admit_plain_data_write(&destination)?;
                let destination_name = self.select_native_name(
                    &destination_names,
                    NtfsReference {
                        record: u64::from(dst_dir_no),
                        sequence: dst_dir_rec.sequence,
                    },
                    &dst_leaf,
                )?;
                self.validate_file_name_indexes(
                    cx,
                    &mft_runs,
                    destination_ref,
                    &destination_names,
                )?;
                let source_runs = self.unlink_owned_runs(&src_rec)?;
                let mut destination_runs = self.unlink_owned_runs(&destination)?;
                for source_run in &source_runs {
                    for destination_run in &destination_runs {
                        if let (Some(source_lcn), Some(destination_lcn)) =
                            (source_run.lcn, destination_run.lcn)
                            && source_lcn < destination_lcn + destination_run.clusters
                            && destination_lcn < source_lcn + source_run.clusters
                        {
                            return Err(corrupt(
                                0,
                                "NTFS rename source and destination share clusters",
                            ));
                        }
                    }
                }
                if destination.hard_links > 1 {
                    destination_runs.clear();
                }
                replacement = Some(ReplacementLink {
                    record_no: destination_no,
                    record: destination,
                    raw: destination_raw,
                    name: destination_name,
                    runs_to_free: destination_runs,
                });
            }
        }

        let mut staged_open = self.open_attrs.clone();
        let mut open_regs = Vec::new();
        let mft_attr_slot = self.plan_open_attr(
            &mut staged_open,
            &mut open_regs,
            NtfsReference {
                record: 0,
                sequence: mft0.sequence,
            },
            DATA,
            &[],
            0,
        )?;

        // 1. Update 0x30 FILE_NAME on src_no (DeleteAttribute + CreateAttribute)!
        let src_raw =
            read_mft_record_raw_via_runs(&self.device, cx, &self.geometry, &mft_runs, src_no)?;
        let src_rest = restore_record(&src_raw, b"FILE").map_err(|err| parse_err(&err))?;
        let (fn_at, fn_sz) = Self::native_name_span(&src_rec, &source_name)?;
        let fn_id = u16::from_le_bytes([src_rest[fn_at + 14], src_rest[fn_at + 15]]);
        let fn_voff = usize::from(u16::from_le_bytes([
            src_rest[fn_at + 20],
            src_rest[fn_at + 21],
        ]));
        let fn_vlen = u32::from_le_bytes([
            src_rest[fn_at + 16],
            src_rest[fn_at + 17],
            src_rest[fn_at + 18],
            src_rest[fn_at + 19],
        ]) as usize;
        let old_fn_val = &src_rest[fn_at + fn_voff..fn_at + fn_voff + fn_vlen];
        let old_fn_parsed = NtfsFileName::parse(old_fn_val).map_err(|err| parse_err(&err))?;
        let dst_parent_ref = NtfsReference {
            record: u64::from(dst_dir_no),
            sequence: dst_dir_rec.sequence,
        };
        let new_fn_struct = NtfsFileName {
            parent: dst_parent_ref,
            namespace: old_fn_parsed.namespace,
            name: dst_leaf,
        };
        let mut new_fn_val = new_fn_struct
            .encode(0, 0, 0, 0, 0, 0, 0, 0)
            .map_err(|err| parse_err(&err))?;
        // Preserve exact 56-byte duplicated timestamps/sizes/flags from old_fn_val[8..64]!
        new_fn_val[8..64].copy_from_slice(&old_fn_val[8..64]);
        let old_fn_attr = src_rest[fn_at..fn_at + fn_sz].to_vec();
        let new_fn_attr = encode_resident_attribute(ATTR_FILE_NAME, fn_id, &[], true, &new_fn_val)?;

        let (s_vcn, s_cbo, s_lcns) = self.map_mft_record_transfer(&mft_runs, src_no)?;
        let FileEditResult::Applied(s_del) = apply_file_edit(
            &src_raw,
            src_no,
            RecoveryPass::Undo,
            &FileEdit {
                operation: FileOperation::DeleteAttribute,
                record_offset: u16::try_from(fn_at).map_err(|_| corrupt(0, "fn_at"))?,
                attribute_offset: 0,
                data: &[],
            },
        )
        .map_err(|err| parse_err(&err))?
        else {
            return Err(corrupt(0, "AlreadyApplied"));
        };
        let FileEditResult::Applied(s_ins) = apply_file_edit(
            &s_del,
            src_no,
            RecoveryPass::Undo,
            &FileEdit {
                operation: FileOperation::CreateAttribute,
                record_offset: u16::try_from(fn_at).map_err(|_| corrupt(0, "fn_at"))?,
                attribute_offset: 0,
                data: &new_fn_attr,
            },
        )
        .map_err(|err| parse_err(&err))?
        else {
            return Err(corrupt(0, "AlreadyApplied"));
        };

        let mut mutation_specs = vec![
            NtfsClientUpdateSpec {
                redo_op: NtfsLogOp::DeleteAttribute,
                undo_op: NtfsLogOp::CreateAttribute,
                target_attribute: mft_attr_slot,
                record_offset: u16::try_from(fn_at).map_err(|_| corrupt(0, "fn_at"))?,
                attribute_offset: 0,
                cluster_block_offset: s_cbo,
                target_vcn: s_vcn,
                target_lcns: s_lcns.clone(),
                redo_data: Vec::new(),
                undo_data: old_fn_attr,
            },
            NtfsClientUpdateSpec {
                redo_op: NtfsLogOp::CreateAttribute,
                undo_op: NtfsLogOp::DeleteAttribute,
                target_attribute: mft_attr_slot,
                record_offset: u16::try_from(fn_at).map_err(|_| corrupt(0, "fn_at"))?,
                attribute_offset: 0,
                cluster_block_offset: s_cbo,
                target_vcn: s_vcn,
                target_lcns: s_lcns,
                redo_data: new_fn_attr,
                undo_data: Vec::new(),
            },
        ];

        // 2. Delete from src_dir $I30, then insert into dst_dir $I30!
        let src_dir_raw =
            read_mft_record_raw_via_runs(&self.device, cx, &self.geometry, &mft_runs, src_dir_no)?;
        let src_indx_slot = if let Some(bb) = directory_has_external_indx(&src_dir_rec)? {
            Some(self.plan_open_attr(
                &mut staged_open,
                &mut open_regs,
                NtfsReference {
                    record: u64::from(src_dir_no),
                    sequence: src_dir_rec.sequence,
                },
                ATTR_INDEX_ALLOCATION,
                &I30_NAME,
                bb,
            )?)
        } else {
            None
        };
        let (sd_vcn, sd_cbo, sd_lcns) = self.map_mft_record_transfer(&mft_runs, src_dir_no)?;
        let del_plan = self.plan_directory_delete(
            cx,
            src_dir_no,
            &src_dir_raw,
            &src_dir_rec,
            mft_attr_slot,
            sd_vcn,
            sd_cbo,
            &sd_lcns,
            src_indx_slot,
            &source_name.name,
        )?;
        mutation_specs.extend(del_plan.log_specs);

        let mut pre_payload_writes = del_plan.pre_payload_writes;
        let mut target_writes = vec![TargetWriteKind::MftRecord {
            runs: mft_runs.clone(),
            record_no: src_no,
            raw_protected: s_ins,
        }];

        if let Some(destination) = replacement {
            // Replacing an existing equal-collation key needs no index space.
            // Never make a retired destination cluster available to a
            // precommit payload write in this transaction.
            if !pre_payload_writes.is_empty() || del_plan.allocated_clusters.is_some() {
                return Err(unsupported(
                    "NTFS rename replacement requires allocation-free source deletion",
                ));
            }
            let mut directories = BTreeMap::new();
            directories.insert(
                src_dir_no,
                (
                    src_dir_raw,
                    StagedNameDirectory {
                        raw: del_plan.updated_dir_raw,
                        indx: del_plan.updated_indx_blocks,
                    },
                ),
            );
            if src_dir_no != dst_dir_no {
                let raw = read_mft_record_raw_via_runs(
                    &self.device,
                    cx,
                    &self.geometry,
                    &mft_runs,
                    dst_dir_no,
                )?;
                directories.insert(
                    dst_dir_no,
                    (
                        raw.clone(),
                        StagedNameDirectory {
                            raw,
                            indx: Vec::new(),
                        },
                    ),
                );
            }
            let (_, staged_destination) = directories
                .get_mut(&dst_dir_no)
                .ok_or_else(|| corrupt(0, "missing staged rename destination directory"))?;
            let staged_destination_rec =
                NtfsFileRecord::parse(&staged_destination.raw).map_err(|err| parse_err(&err))?;
            let destination_indx_slot =
                if let Some(block_bytes) = directory_has_external_indx(&staged_destination_rec)? {
                    Some(self.plan_open_attr(
                        &mut staged_open,
                        &mut open_regs,
                        dst_parent_ref,
                        ATTR_INDEX_ALLOCATION,
                        &I30_NAME,
                        block_bytes,
                    )?)
                } else {
                    None
                };
            let (vcn, cbo, lcns) = self.map_mft_record_transfer(&mft_runs, dst_dir_no)?;
            let replace_plan = self.plan_directory_replace(
                cx,
                dst_dir_no,
                &staged_destination.raw,
                &staged_destination_rec,
                mft_attr_slot,
                vcn,
                cbo,
                &lcns,
                destination_indx_slot,
                NtfsReference {
                    record: u64::from(destination.record_no),
                    sequence: destination.record.sequence,
                },
                &destination.name,
                src_ref,
                &new_fn_val,
                &staged_destination.indx,
            )?;
            if !replace_plan.pre_payload_writes.is_empty()
                || replace_plan.allocated_clusters.is_some()
            {
                return Err(unsupported(
                    "NTFS rename replacement requires allocation-free index editing",
                ));
            }
            mutation_specs.extend(replace_plan.log_specs);
            staged_destination.raw = replace_plan.updated_dir_raw;
            for (offset, raw) in replace_plan.updated_indx_blocks {
                if let Some((_, previous)) = staged_destination
                    .indx
                    .iter_mut()
                    .find(|(existing, _)| *existing == offset)
                {
                    *previous = raw;
                } else {
                    staged_destination.indx.push((offset, raw));
                }
            }
            for (directory_no, (original_raw, staged)) in directories {
                if !staged.indx.is_empty() {
                    let record =
                        NtfsFileRecord::parse(&staged.raw).map_err(|err| parse_err(&err))?;
                    let (runs, _, _) = extract_plain_nonresident_stream(
                        &self.geometry,
                        &record,
                        ATTR_INDEX_ALLOCATION,
                        &I30_NAME,
                    )?;
                    for (byte_offset, raw_protected) in staged.indx {
                        target_writes.push(TargetWriteKind::IndxBlock {
                            runs: runs.clone(),
                            byte_offset,
                            raw_protected,
                        });
                    }
                }
                if staged.raw != original_raw {
                    target_writes.push(TargetWriteKind::MftRecord {
                        runs: mft_runs.clone(),
                        record_no: directory_no,
                        raw_protected: staged.raw,
                    });
                }
            }
            let mft0_raw =
                read_mft_record_raw_via_runs(&self.device, cx, &self.geometry, &mft_runs, 0)?;
            self.append_unlinked_file_retirement(
                cx,
                &mft0_raw,
                &mft0,
                &mft_runs,
                destination.record_no,
                &destination.record,
                &destination.raw,
                &destination.name,
                &destination.runs_to_free,
                mft_attr_slot,
                &mut staged_open,
                &mut open_regs,
                &mut mutation_specs,
                &mut target_writes,
            )?;
            return Ok(PreparedTxPlan {
                operation: "rename_entry",
                operation_digest,
                result_value: src_ref,
                pre_payload_writes,
                mft_zero_writes: Vec::new(),
                open_attr_registrations: open_regs,
                mutation_specs,
                target_writes,
            });
        }

        let bm_rec = read_mft_record_via_runs(&self.device, cx, &self.geometry, &mft_runs, 6)?;
        let (bm_runs, bm_size, _) =
            extract_plain_nonresident_stream(&self.geometry, &bm_rec, DATA, &[])?;
        let mut vol_bm = read_mapped_runs(
            &self.device,
            cx,
            &self.geometry,
            &bm_runs,
            0,
            bm_size as usize,
        )?;
        let mut bm_dirty = false;

        if src_dir_no == dst_dir_no {
            // Same-directory rename! If external INDX was modified by del_plan, we must apply
            // insert against a temporary PreviewDevice or resident-updated record!
            if del_plan.updated_indx_blocks.is_empty() {
                let upd_dir_rec = NtfsFileRecord::parse(&del_plan.updated_dir_raw)
                    .map_err(|err| parse_err(&err))?;
                let ins_plan = self.plan_directory_insert(
                    cx,
                    src_dir_no,
                    &del_plan.updated_dir_raw,
                    &upd_dir_rec,
                    mft_attr_slot,
                    sd_vcn,
                    sd_cbo,
                    &sd_lcns,
                    src_indx_slot,
                    src_ref,
                    &new_fn_val,
                    &mut |need| {
                        let lcn = find_contiguous_zero_bits(
                            &vol_bm,
                            self.geometry.cluster_count(),
                            need,
                            1,
                        )
                        .ok_or(FfsError::NoSpace)?;
                        set_or_clear_bits(&mut vol_bm, lcn, need, true);
                        bm_dirty = true;
                        Ok(lcn)
                    },
                )?;
                pre_payload_writes.extend(ins_plan.pre_payload_writes);
                mutation_specs.extend(ins_plan.log_specs);
                if let Some((lcn, cnt)) = ins_plan.allocated_clusters {
                    let bm_slot = self.plan_open_attr(
                        &mut staged_open,
                        &mut open_regs,
                        NtfsReference {
                            record: 6,
                            sequence: bm_rec.sequence,
                        },
                        DATA,
                        &[],
                        0,
                    )?;
                    mutation_specs
                        .extend(self.build_bitmap_range_specs(bm_slot, &bm_runs, lcn, cnt, true)?);
                }
                target_writes.push(TargetWriteKind::MftRecord {
                    runs: mft_runs,
                    record_no: src_dir_no,
                    raw_protected: ins_plan.updated_dir_raw,
                });
            } else {
                // External INDX same-dir rename: delete + insert on external INDX with
                // del_plan's updated INDX blocks overlaid so same-leaf renames compose cleanly!
                let upd_dir_rec = NtfsFileRecord::parse(&del_plan.updated_dir_raw)
                    .map_err(|err| parse_err(&err))?;
                let ins_plan = self.plan_directory_insert_with_overrides(
                    cx,
                    dst_dir_no,
                    &del_plan.updated_dir_raw,
                    &upd_dir_rec,
                    mft_attr_slot,
                    sd_vcn,
                    sd_cbo,
                    &sd_lcns,
                    src_indx_slot,
                    src_ref,
                    &new_fn_val,
                    &del_plan.updated_indx_blocks,
                    &mut |need| {
                        let lcn = find_contiguous_zero_bits(
                            &vol_bm,
                            self.geometry.cluster_count(),
                            need,
                            1,
                        )
                        .ok_or(FfsError::NoSpace)?;
                        set_or_clear_bits(&mut vol_bm, lcn, need, true);
                        bm_dirty = true;
                        Ok(lcn)
                    },
                )?;
                pre_payload_writes.extend(ins_plan.pre_payload_writes);
                mutation_specs.extend(ins_plan.log_specs);
                if let Some((lcn, cnt)) = ins_plan.allocated_clusters {
                    let bm_slot = self.plan_open_attr(
                        &mut staged_open,
                        &mut open_regs,
                        NtfsReference {
                            record: 6,
                            sequence: bm_rec.sequence,
                        },
                        DATA,
                        &[],
                        0,
                    )?;
                    mutation_specs
                        .extend(self.build_bitmap_range_specs(bm_slot, &bm_runs, lcn, cnt, true)?);
                }
                let final_dir_rec = NtfsFileRecord::parse(&ins_plan.updated_dir_raw)
                    .map_err(|err| parse_err(&err))?;
                let (a0_runs, _, _) = extract_plain_nonresident_stream(
                    &self.geometry,
                    &final_dir_rec,
                    ATTR_INDEX_ALLOCATION,
                    &I30_NAME,
                )?;
                let mut merged_indx: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
                for (boff, raw_blk) in del_plan.updated_indx_blocks {
                    merged_indx.insert(boff, raw_blk);
                }
                for (boff, raw_blk) in ins_plan.updated_indx_blocks {
                    merged_indx.insert(boff, raw_blk);
                }
                for (boff, raw_blk) in merged_indx {
                    target_writes.push(TargetWriteKind::IndxBlock {
                        runs: a0_runs.clone(),
                        byte_offset: boff,
                        raw_protected: raw_blk,
                    });
                }
                if ins_plan.updated_dir_raw != src_dir_raw {
                    target_writes.push(TargetWriteKind::MftRecord {
                        runs: mft_runs,
                        record_no: src_dir_no,
                        raw_protected: ins_plan.updated_dir_raw,
                    });
                }
            }
        } else {
            // Cross-directory rename!
            if !del_plan.updated_indx_blocks.is_empty() {
                let upd_src_dir = NtfsFileRecord::parse(&del_plan.updated_dir_raw)
                    .map_err(|err| parse_err(&err))?;
                let (s_a0, _, _) = extract_plain_nonresident_stream(
                    &self.geometry,
                    &upd_src_dir,
                    ATTR_INDEX_ALLOCATION,
                    &I30_NAME,
                )?;
                for (boff, raw_blk) in del_plan.updated_indx_blocks {
                    target_writes.push(TargetWriteKind::IndxBlock {
                        runs: s_a0.clone(),
                        byte_offset: boff,
                        raw_protected: raw_blk,
                    });
                }
            }
            if del_plan.updated_dir_raw != src_dir_raw {
                target_writes.push(TargetWriteKind::MftRecord {
                    runs: mft_runs.clone(),
                    record_no: src_dir_no,
                    raw_protected: del_plan.updated_dir_raw,
                });
            }

            let dst_dir_raw = read_mft_record_raw_via_runs(
                &self.device,
                cx,
                &self.geometry,
                &mft_runs,
                dst_dir_no,
            )?;
            let dst_indx_slot = if let Some(bb) = directory_has_external_indx(&dst_dir_rec)? {
                Some(self.plan_open_attr(
                    &mut staged_open,
                    &mut open_regs,
                    dst_parent_ref,
                    ATTR_INDEX_ALLOCATION,
                    &I30_NAME,
                    bb,
                )?)
            } else {
                None
            };
            let (dd_vcn, dd_cbo, dd_lcns) = self.map_mft_record_transfer(&mft_runs, dst_dir_no)?;
            let ins_plan = self.plan_directory_insert(
                cx,
                dst_dir_no,
                &dst_dir_raw,
                &dst_dir_rec,
                mft_attr_slot,
                dd_vcn,
                dd_cbo,
                &dd_lcns,
                dst_indx_slot,
                src_ref,
                &new_fn_val,
                &mut |need| {
                    let lcn =
                        find_contiguous_zero_bits(&vol_bm, self.geometry.cluster_count(), need, 1)
                            .ok_or(FfsError::NoSpace)?;
                    set_or_clear_bits(&mut vol_bm, lcn, need, true);
                    bm_dirty = true;
                    Ok(lcn)
                },
            )?;
            pre_payload_writes.extend(ins_plan.pre_payload_writes);
            mutation_specs.extend(ins_plan.log_specs);
            if let Some((lcn, cnt)) = ins_plan.allocated_clusters {
                let bm_slot = self.plan_open_attr(
                    &mut staged_open,
                    &mut open_regs,
                    NtfsReference {
                        record: 6,
                        sequence: bm_rec.sequence,
                    },
                    DATA,
                    &[],
                    0,
                )?;
                mutation_specs
                    .extend(self.build_bitmap_range_specs(bm_slot, &bm_runs, lcn, cnt, true)?);
            }
            if !ins_plan.updated_indx_blocks.is_empty() {
                let upd_dst_dir = NtfsFileRecord::parse(&ins_plan.updated_dir_raw)
                    .map_err(|err| parse_err(&err))?;
                let (d_a0, _, _) = extract_plain_nonresident_stream(
                    &self.geometry,
                    &upd_dst_dir,
                    ATTR_INDEX_ALLOCATION,
                    &I30_NAME,
                )?;
                for (boff, raw_blk) in ins_plan.updated_indx_blocks {
                    target_writes.push(TargetWriteKind::IndxBlock {
                        runs: d_a0.clone(),
                        byte_offset: boff,
                        raw_protected: raw_blk,
                    });
                }
            }
            if ins_plan.updated_dir_raw != dst_dir_raw {
                target_writes.push(TargetWriteKind::MftRecord {
                    runs: mft_runs,
                    record_no: dst_dir_no,
                    raw_protected: ins_plan.updated_dir_raw,
                });
            }
        }

        if bm_dirty {
            target_writes.push(TargetWriteKind::BitmapStream {
                runs: bm_runs,
                byte_offset: 0,
                bytes: vol_bm,
            });
        }

        Ok(PreparedTxPlan {
            operation: "rename_entry",
            operation_digest,
            result_value: src_ref,
            pre_payload_writes,
            mft_zero_writes: Vec::new(),
            open_attr_registrations: open_regs,
            mutation_specs,
            target_writes,
        })
    }

    /// Unlink a regular file or an empty directory, removing its `$I30` entry,
    /// deallocating its MFT slot (incrementing sequence number), and releasing
    /// `$MFT::$BITMAP` and `$Bitmap` clusters.
    ///
    /// Reclamation covers complete ordinary base-record streams, including
    /// named DATA and directory index allocation. Extension records, aliases,
    /// transformed streams and provider-maintained metadata are refused before
    /// any persistent mutation because their complete teardown is not supported.
    pub fn unlink_file(&mut self, cx: &Cx, path: &str) -> NtfsTxOutcome<NtfsReference> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ntfs.unlink_file:");
        hasher.update(path.as_bytes());
        let digest = *hasher.finalize().as_bytes();

        match self.plan_unlink_file(cx, digest, path) {
            Ok(plan) => self.execute_logged_tx(cx, plan),
            Err(err) => NtfsTxOutcome::NotCommitted(err),
        }
    }

    /// Directory unlink owns the complete ordinary $I30 catalog in this record.
    /// Every other native index or extension catalog requires its own teardown.
    fn admit_directory_unlink(record: &NtfsFileRecord) -> Result<NtfsFileName> {
        if record.base.record != 0
            || record.base.sequence != 0
            || record.flags != 3
            || record.hard_links != 1
        {
            return Err(unsupported(
                "NTFS directory removal requires one ordinary base-record link",
            ));
        }
        let mut identities = BTreeSet::new();
        let mut standard_information = false;
        let mut index_root = false;
        let mut file_name = None;
        for attribute in record.attributes().map_err(|err| parse_err(&err))? {
            if attribute.flags != 0 || !identities.insert((attribute.kind, attribute.name.clone()))
            {
                return Err(unsupported(
                    "NTFS directory removal requires complete untransformed attribute catalogs",
                ));
            }
            match attribute.kind {
                ATTR_STANDARD_INFORMATION => {
                    let NtfsValue::Resident(value) = attribute.value else {
                        return Err(corrupt(0, "nonresident NTFS STANDARD_INFORMATION"));
                    };
                    if !attribute.name.is_empty() || !matches!(value.len(), 48 | 72) {
                        return Err(corrupt(0, "invalid NTFS STANDARD_INFORMATION"));
                    }
                    let flags = u32::from_le_bytes(
                        value[32..36]
                            .try_into()
                            .map_err(|_| corrupt(0, "short NTFS STANDARD_INFORMATION flags"))?,
                    );
                    if flags & 0x4E00 != 0 {
                        return Err(unsupported(
                            "NTFS directory removal cannot maintain transformed or reparse metadata",
                        ));
                    }
                    standard_information = true;
                }
                ATTR_FILE_NAME => {
                    if file_name.is_some() || !attribute.name.is_empty() {
                        return Err(unsupported(
                            "NTFS directory removal requires a single native name",
                        ));
                    }
                    let NtfsValue::Resident(value) = attribute.value else {
                        return Err(corrupt(0, "nonresident NTFS FILE_NAME"));
                    };
                    file_name = Some(NtfsFileName::parse(value).map_err(|err| parse_err(&err))?);
                }
                0x90 if attribute.name == I30_NAME => {
                    if !matches!(attribute.value, NtfsValue::Resident(_)) {
                        return Err(corrupt(0, "nonresident NTFS INDEX_ROOT"));
                    }
                    index_root = true;
                }
                ATTR_INDEX_ALLOCATION if attribute.name == I30_NAME => {
                    if !matches!(attribute.value, NtfsValue::NonResident(_)) {
                        return Err(corrupt(0, "resident NTFS INDEX_ALLOCATION"));
                    }
                }
                ATTR_BITMAP if attribute.name == I30_NAME => {}
                DATA if !attribute.name.is_empty() => {}
                ATTR_SECURITY_DESCRIPTOR | EA_INFORMATION | EA if attribute.name.is_empty() => {}
                kind => {
                    return Err(unsupported(format!(
                        "NTFS directory removal cannot yet maintain native attribute {kind:#x}"
                    )));
                }
            }
        }
        if !standard_information || !index_root {
            return Err(corrupt(
                0,
                "NTFS directory lacks standard information or $I30",
            ));
        }
        file_name.ok_or_else(|| corrupt(0, "NTFS directory lacks its native FILE_NAME"))
    }

    fn unlink_owned_runs(&self, record: &NtfsFileRecord) -> Result<Vec<NtfsRun>> {
        let mut runs = Vec::new();
        for attribute in record.attributes().map_err(|err| parse_err(&err))? {
            if let NtfsValue::NonResident(extent) = attribute.value {
                self.admit_plain_data_extent(&extent)?;
                runs.extend(
                    decode_mapping_pairs(
                        extent.mapping_pairs,
                        extent.first_vcn,
                        extent.last_vcn,
                        self.geometry.cluster_count(),
                    )
                    .map_err(|err| parse_err(&err))?,
                );
            }
        }
        let mut physical: Vec<_> = runs
            .iter()
            .filter_map(|run| run.lcn.map(|lcn| (lcn, lcn + run.clusters)))
            .collect();
        physical.sort_unstable();
        if physical.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Err(corrupt(0, "NTFS unlink streams share physical clusters"));
        }
        Ok(runs)
    }

    /// Append removal of one already-admitted native link after its directory
    /// entry has been removed or replaced in this transaction. Ordinary
    /// nonfinal links retain the complete FILE and stream allocation.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn append_unlinked_file_retirement(
        &self,
        cx: &Cx,
        mft0_raw: &[u8],
        mft0: &NtfsFileRecord,
        mft_runs: &[NtfsRun],
        target_no: u32,
        target_rec: &NtfsFileRecord,
        target_raw: &[u8],
        native_name: &NtfsFileName,
        runs_to_free: &[NtfsRun],
        mft_attr_slot: u16,
        staged_open: &mut BTreeMap<u32, OpenAttrRuntime>,
        open_regs: &mut Vec<(u32, OpenAttrRuntime, NtfsClientUpdateSpec)>,
        mutation_specs: &mut Vec<NtfsClientUpdateSpec>,
        target_writes: &mut Vec<TargetWriteKind>,
    ) -> Result<()> {
        let target_rest = restore_record(target_raw, b"FILE").map_err(|err| parse_err(&err))?;
        if target_rec.hard_links > 1 {
            let (name_at, name_bytes) = Self::native_name_span(target_rec, native_name)?;
            let FileEditResult::Applied(updated) = apply_file_edit(
                target_raw,
                target_no,
                RecoveryPass::Undo,
                &FileEdit {
                    operation: FileOperation::DeleteAttribute,
                    record_offset: u16::try_from(name_at)
                        .map_err(|_| corrupt(0, "FILE_NAME offset"))?,
                    attribute_offset: 0,
                    data: &[],
                },
            )
            .map_err(|err| parse_err(&err))?
            else {
                return Err(corrupt(0, "AlreadyApplied"));
            };
            let (vcn, cbo, lcns) = self.map_mft_record_transfer(mft_runs, target_no)?;
            mutation_specs.push(NtfsClientUpdateSpec {
                redo_op: NtfsLogOp::DeleteAttribute,
                undo_op: NtfsLogOp::CreateAttribute,
                target_attribute: mft_attr_slot,
                record_offset: u16::try_from(name_at)
                    .map_err(|_| corrupt(0, "FILE_NAME offset"))?,
                attribute_offset: 0,
                cluster_block_offset: cbo,
                target_vcn: vcn,
                target_lcns: lcns,
                redo_data: Vec::new(),
                undo_data: target_rest[name_at..name_at + name_bytes].to_vec(),
            });
            target_writes.push(TargetWriteKind::MftRecord {
                runs: mft_runs.to_vec(),
                record_no: target_no,
                raw_protected: updated,
            });
            return Ok(());
        }

        // Reclaim only the complete stream catalog validated by the caller.
        if !runs_to_free.is_empty() {
            let bm_rec = read_mft_record_via_runs(&self.device, cx, &self.geometry, mft_runs, 6)?;
            let (bm_runs, bm_size, _) =
                extract_plain_nonresident_stream(&self.geometry, &bm_rec, DATA, &[])?;
            let mut vol_bm = read_mapped_runs(
                &self.device,
                cx,
                &self.geometry,
                &bm_runs,
                0,
                bm_size as usize,
            )?;
            let bm_attr_slot = self.plan_open_attr(
                staged_open,
                open_regs,
                NtfsReference {
                    record: 6,
                    sequence: bm_rec.sequence,
                },
                DATA,
                &[],
                0,
            )?;
            for run in runs_to_free {
                if let Some(lcn) = run.lcn
                    && run.clusters > 0
                {
                    set_or_clear_bits(&mut vol_bm, lcn, run.clusters, false);
                    mutation_specs.extend(self.build_bitmap_range_specs(
                        bm_attr_slot,
                        &bm_runs,
                        lcn,
                        run.clusters,
                        false,
                    )?);
                }
            }
            target_writes.push(TargetWriteKind::BitmapStream {
                runs: bm_runs,
                byte_offset: 0,
                bytes: vol_bm,
            });
        }

        let (_, mft_size, _) = extract_plain_nonresident_stream(&self.geometry, mft0, DATA, &[])?;
        let logical_records = mft_size / u64::from(self.geometry.record_bytes());
        let mut mft_bm = self.read_mft_bitmap_bytes(cx, mft0, logical_records)?;
        set_or_clear_bits(&mut mft_bm, u64::from(target_no), 1, false);
        let mut cur_mft0_raw = mft0_raw.to_vec();
        let mut mft0_modified = false;
        self.append_mft_bitmap_mutation(
            staged_open,
            open_regs,
            mutation_specs,
            target_writes,
            &mut cur_mft0_raw,
            &mut mft0_modified,
            mft_attr_slot,
            mft_runs,
            u64::from(target_no),
            false,
            &mft_bm,
        )?;
        if mft0_modified {
            target_writes.push(TargetWriteKind::MftRecord {
                runs: mft_runs.to_vec(),
                record_no: 0,
                raw_protected: cur_mft0_raw,
            });
        }

        // Native deallocation increments the sequence; the complete beforeimage
        // restores the old reference and every stream during loser undo.
        let FileEditResult::Applied(dealloc_raw) =
            deallocate_file_record_slot(target_raw, target_no, RecoveryPass::Undo)
                .map_err(|err| parse_err(&err))?
        else {
            return Err(corrupt(0, "AlreadyApplied on DeallocateFileRecordSegment"));
        };
        let (vcn, cbo, lcns) = self.map_mft_record_transfer(mft_runs, target_no)?;
        mutation_specs.push(NtfsClientUpdateSpec {
            redo_op: NtfsLogOp::DeallocateFileRecordSegment,
            undo_op: NtfsLogOp::InitializeFileRecordSegment,
            target_attribute: mft_attr_slot,
            record_offset: 0,
            attribute_offset: 0,
            cluster_block_offset: cbo,
            target_vcn: vcn,
            target_lcns: lcns,
            redo_data: Vec::new(),
            undo_data: target_rest,
        });
        target_writes.push(TargetWriteKind::MftRecord {
            runs: mft_runs.to_vec(),
            record_no: target_no,
            raw_protected: dealloc_raw,
        });
        Ok(())
    }

    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn plan_unlink_file(
        &self,
        cx: &Cx,
        operation_digest: [u8; 32],
        path: &str,
    ) -> Result<PreparedTxPlan<NtfsReference>> {
        checkpoint(cx)?;
        let (parent_path, leaf_utf16) = split_parent_and_leaf(path)?;
        let mft0_raw = read_mft_record_raw_via_runs(
            &self.device,
            cx,
            &self.geometry,
            &[NtfsRun {
                vcn: 0,
                clusters: u64::from(self.geometry.record_bytes())
                    .div_ceil(u64::from(self.geometry.cluster_bytes())),
                lcn: Some(self.geometry.mft_cluster()),
            }],
            0,
        )?;
        let mft0 = NtfsFileRecord::parse(&mft0_raw).map_err(|err| parse_err(&err))?;
        let mft_runs = extract_plain_nonresident_runs(&self.geometry, &mft0, DATA, &[])?;

        let (parent_no, parent_rec) = self.resolve_path_raw(cx, &mft_runs, &parent_path)?;
        let (target_no, target_rec) = self.resolve_path_raw(cx, &mft_runs, path)?;
        if target_no < 24 {
            return Err(FfsError::PermissionDenied);
        }
        if !parent_rec.is_directory() {
            return Err(FfsError::NotDirectory);
        }
        let native_names = if target_rec.is_directory() {
            vec![Self::admit_directory_unlink(&target_rec)?]
        } else {
            self.admit_plain_data_write(&target_rec)?
        };
        let native_name = self.select_native_name(
            &native_names,
            NtfsReference {
                record: u64::from(parent_no),
                sequence: parent_rec.sequence,
            },
            &leaf_utf16,
        )?;
        if native_name.namespace == 2 {
            return Err(unsupported(
                "NTFS DOS alias unlink requires coupled long-name maintenance",
            ));
        }
        let target_ref = NtfsReference {
            record: u64::from(target_no),
            sequence: target_rec.sequence,
        };
        self.validate_file_name_indexes(cx, &mft_runs, target_ref, &native_names)?;
        let runs_to_free = if target_rec.hard_links == 1 {
            self.unlink_owned_runs(&target_rec)?
        } else {
            Vec::new()
        };
        if target_rec.is_directory() && !self.directory_is_empty(cx, &target_rec)? {
            return Err(FfsError::NotEmpty);
        }
        let parent_raw =
            read_mft_record_raw_via_runs(&self.device, cx, &self.geometry, &mft_runs, parent_no)?;
        let target_raw =
            read_mft_record_raw_via_runs(&self.device, cx, &self.geometry, &mft_runs, target_no)?;

        let mut staged_open = self.open_attrs.clone();
        let mut open_regs = Vec::new();
        let mft_attr_slot = self.plan_open_attr(
            &mut staged_open,
            &mut open_regs,
            NtfsReference {
                record: 0,
                sequence: mft0.sequence,
            },
            DATA,
            &[],
            0,
        )?;

        let mut mutation_specs = Vec::new();
        let mut target_writes = Vec::new();

        // 1. Delete from parent directory $I30!
        let p_indx_slot = if let Some(bb) = directory_has_external_indx(&parent_rec)? {
            Some(self.plan_open_attr(
                &mut staged_open,
                &mut open_regs,
                NtfsReference {
                    record: u64::from(parent_no),
                    sequence: parent_rec.sequence,
                },
                ATTR_INDEX_ALLOCATION,
                &I30_NAME,
                bb,
            )?)
        } else {
            None
        };
        let (p_vcn, p_cbo, p_lcns) = self.map_mft_record_transfer(&mft_runs, parent_no)?;
        let del_plan = self.plan_directory_delete(
            cx,
            parent_no,
            &parent_raw,
            &parent_rec,
            mft_attr_slot,
            p_vcn,
            p_cbo,
            &p_lcns,
            p_indx_slot,
            &native_name.name,
        )?;
        mutation_specs.extend(del_plan.log_specs);
        if del_plan.updated_dir_raw != parent_raw {
            target_writes.push(TargetWriteKind::MftRecord {
                runs: mft_runs.clone(),
                record_no: parent_no,
                raw_protected: del_plan.updated_dir_raw,
            });
        }
        if !del_plan.updated_indx_blocks.is_empty() {
            let (a0_runs, _, _) = extract_plain_nonresident_stream(
                &self.geometry,
                &parent_rec,
                ATTR_INDEX_ALLOCATION,
                &I30_NAME,
            )?;
            for (boff, raw_blk) in del_plan.updated_indx_blocks {
                target_writes.push(TargetWriteKind::IndxBlock {
                    runs: a0_runs.clone(),
                    byte_offset: boff,
                    raw_protected: raw_blk,
                });
            }
        }

        self.append_unlinked_file_retirement(
            cx,
            &mft0_raw,
            &mft0,
            &mft_runs,
            target_no,
            &target_rec,
            &target_raw,
            &native_name,
            &runs_to_free,
            mft_attr_slot,
            &mut staged_open,
            &mut open_regs,
            &mut mutation_specs,
            &mut target_writes,
        )?;

        Ok(PreparedTxPlan {
            operation: "unlink_file",
            operation_digest,
            result_value: target_ref,
            pre_payload_writes: del_plan.pre_payload_writes,
            mft_zero_writes: Vec::new(),
            open_attr_registrations: open_regs,
            mutation_specs,
            target_writes,
        })
    }

    /// Grow `$MFT::$DATA` and `$MFT::$BITMAP` by at least `additional_records` slots,
    /// zero-filling + flushing the newly allocated clusters before publishing sizes,
    /// and syncing `$MFTMirr` record 0. Returns the new total logical MFT record count.
    pub fn grow_mft(&mut self, cx: &Cx, additional_records: u32) -> NtfsTxOutcome<u64> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ntfs.grow_mft:");
        hasher.update(&additional_records.to_le_bytes());
        let digest = *hasher.finalize().as_bytes();

        match self.plan_grow_mft(cx, digest, additional_records) {
            Ok(plan) => self.execute_logged_tx(cx, plan),
            Err(err) => NtfsTxOutcome::NotCommitted(err),
        }
    }

    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn plan_grow_mft(
        &self,
        cx: &Cx,
        operation_digest: [u8; 32],
        additional_records: u32,
    ) -> Result<PreparedTxPlan<u64>> {
        checkpoint(cx)?;
        if additional_records == 0 {
            return Err(FfsError::Format(
                "grow_mft requires additional_records >= 1".into(),
            ));
        }
        let mft0_raw = read_mft_record_raw_via_runs(
            &self.device,
            cx,
            &self.geometry,
            &[NtfsRun {
                vcn: 0,
                clusters: u64::from(self.geometry.record_bytes())
                    .div_ceil(u64::from(self.geometry.cluster_bytes())),
                lcn: Some(self.geometry.mft_cluster()),
            }],
            0,
        )?;
        let mft0 = NtfsFileRecord::parse(&mft0_raw).map_err(|err| parse_err(&err))?;
        let (mut mft_runs, old_mft_data, old_mft_init) =
            extract_plain_nonresident_stream(&self.geometry, &mft0, DATA, &[])?;

        let rec_bytes = u64::from(self.geometry.record_bytes());
        let cluster_bytes = u64::from(self.geometry.cluster_bytes());
        let add_bytes =
            (u64::from(additional_records) * rec_bytes).div_ceil(cluster_bytes) * cluster_bytes;
        let add_clusters = add_bytes / cluster_bytes;

        let bm_rec = read_mft_record_via_runs(&self.device, cx, &self.geometry, &mft_runs, 6)?;
        let (bm_runs, bm_size, _) =
            extract_plain_nonresident_stream(&self.geometry, &bm_rec, DATA, &[])?;
        let mut vol_bm = read_mapped_runs(
            &self.device,
            cx,
            &self.geometry,
            &bm_runs,
            0,
            bm_size as usize,
        )?;
        let new_lcn =
            find_contiguous_zero_bits(&vol_bm, self.geometry.cluster_count(), add_clusters, 1)
                .ok_or(FfsError::NoSpace)?;
        set_or_clear_bits(&mut vol_bm, new_lcn, add_clusters, true);

        let zero_phys = self
            .geometry
            .cluster_offset(new_lcn)
            .map_err(|err| parse_err(&err))?;
        let mft_zero_writes = vec![DirPrePayloadWrite {
            phys_offset: zero_phys,
            bytes: vec![0_u8; add_bytes as usize],
        }];

        let old_total_clusters: u64 = mft_runs.iter().map(|r| r.clusters).sum();
        mft_runs.push(NtfsRun {
            vcn: old_total_clusters,
            clusters: add_clusters,
            lcn: Some(new_lcn),
        });
        let new_mft_alloc = (old_total_clusters + add_clusters) * cluster_bytes;
        let new_mft_data = old_mft_data + add_bytes;
        let new_logical_records = new_mft_data / rec_bytes;

        let mut staged_open = self.open_attrs.clone();
        let mut open_regs = Vec::new();
        let mft_attr_slot = self.plan_open_attr(
            &mut staged_open,
            &mut open_regs,
            NtfsReference {
                record: 0,
                sequence: mft0.sequence,
            },
            DATA,
            &[],
            0,
        )?;
        let bm_attr_slot = self.plan_open_attr(
            &mut staged_open,
            &mut open_regs,
            NtfsReference {
                record: 6,
                sequence: bm_rec.sequence,
            },
            DATA,
            &[],
            0,
        )?;

        let mut mutation_specs =
            self.build_bitmap_range_specs(bm_attr_slot, &bm_runs, new_lcn, add_clusters, true)?;
        let (m0_vcn, m0_cbo, m0_lcns) = self.map_mft_record_transfer(&mft_runs, 0)?;

        // Update $MFT::$DATA mapping pairs + sizes!
        let mut cur_mft0_raw = mft0_raw;
        {
            let rest0 = restore_record(&cur_mft0_raw, b"FILE").map_err(|err| parse_err(&err))?;
            let (d_at, d_sz) = find_attr_offset_in_restored(&rest0, DATA, &[])?
                .ok_or_else(|| corrupt(0, "$MFT missing DATA"))?;
            let map_off = usize::from(u16::from_le_bytes([rest0[d_at + 32], rest0[d_at + 33]]));
            let old_pairs = rest0[d_at + map_off..d_at + d_sz].to_vec();
            let (new_pairs, _) = encode_mapping_pairs(&mft_runs, 0, self.geometry.cluster_count())
                .map_err(|err| parse_err(&err))?;
            let FileEditResult::Applied(upd1) = apply_file_edit(
                &cur_mft0_raw,
                0,
                RecoveryPass::Undo,
                &FileEdit {
                    operation: FileOperation::UpdateMappingPairs {
                        volume_clusters: self.geometry.cluster_count(),
                    },
                    record_offset: u16::try_from(d_at).map_err(|_| corrupt(0, "d_at"))?,
                    attribute_offset: u16::try_from(map_off).map_err(|_| corrupt(0, "map"))?,
                    data: &new_pairs,
                },
            )
            .map_err(|err| parse_err(&err))?
            else {
                return Err(corrupt(0, "AlreadyApplied"));
            };
            mutation_specs.push(NtfsClientUpdateSpec {
                redo_op: NtfsLogOp::UpdateMappingPairs,
                undo_op: NtfsLogOp::UpdateMappingPairs,
                target_attribute: mft_attr_slot,
                record_offset: u16::try_from(d_at).map_err(|_| corrupt(0, "d_at"))?,
                attribute_offset: u16::try_from(map_off).map_err(|_| corrupt(0, "map"))?,
                cluster_block_offset: m0_cbo,
                target_vcn: m0_vcn,
                target_lcns: m0_lcns.clone(),
                redo_data: new_pairs,
                undo_data: old_pairs,
            });
            cur_mft0_raw = upd1;
        }
        {
            let rest0 = restore_record(&cur_mft0_raw, b"FILE").map_err(|err| parse_err(&err))?;
            let (d_at, _) = find_attr_offset_in_restored(&rest0, DATA, &[])?
                .ok_or_else(|| corrupt(0, "$MFT missing DATA"))?;
            let old_alloc = u64::from_le_bytes(
                rest0[d_at + 40..d_at + 48]
                    .try_into()
                    .map_err(|_| corrupt(0, "alloc"))?,
            );
            let mut redo_sz = Vec::with_capacity(24);
            redo_sz.extend_from_slice(&new_mft_alloc.to_le_bytes());
            redo_sz.extend_from_slice(&new_mft_data.to_le_bytes());
            redo_sz.extend_from_slice(&new_mft_data.to_le_bytes());
            let mut undo_sz = Vec::with_capacity(24);
            undo_sz.extend_from_slice(&old_alloc.to_le_bytes());
            undo_sz.extend_from_slice(&old_mft_init.to_le_bytes());
            undo_sz.extend_from_slice(&old_mft_data.to_le_bytes());

            let FileEditResult::Applied(upd2) = apply_file_edit(
                &cur_mft0_raw,
                0,
                RecoveryPass::Undo,
                &FileEdit {
                    operation: FileOperation::SetSizes,
                    record_offset: u16::try_from(d_at).map_err(|_| corrupt(0, "d_at"))?,
                    attribute_offset: 0,
                    data: &redo_sz,
                },
            )
            .map_err(|err| parse_err(&err))?
            else {
                return Err(corrupt(0, "AlreadyApplied"));
            };
            mutation_specs.push(NtfsClientUpdateSpec {
                redo_op: NtfsLogOp::SetNewAttributeSizes,
                undo_op: NtfsLogOp::SetNewAttributeSizes,
                target_attribute: mft_attr_slot,
                record_offset: u16::try_from(d_at).map_err(|_| corrupt(0, "d_at"))?,
                attribute_offset: 0,
                cluster_block_offset: m0_cbo,
                target_vcn: m0_vcn,
                target_lcns: m0_lcns.clone(),
                redo_data: redo_sz,
                undo_data: undo_sz,
            });
            cur_mft0_raw = upd2;
        }

        // Grow $MFT::$BITMAP (0xB0) if new_logical_records.div_ceil(8) exceeds current $MFT::$BITMAP size!
        let req_bm_bytes = new_logical_records.div_ceil(8).div_ceil(8) * 8;
        let rest_b = restore_record(&cur_mft0_raw, b"FILE").map_err(|err| parse_err(&err))?;
        let (b0_at, _) = find_attr_offset_in_restored(&rest_b, ATTR_BITMAP, &[])?
            .ok_or_else(|| corrupt(0, "$MFT missing 0xB0 BITMAP"))?;
        if rest_b[b0_at + 8] == 0 {
            let voff = usize::from(u16::from_le_bytes([rest_b[b0_at + 20], rest_b[b0_at + 21]]));
            let vlen = u32::from_le_bytes([
                rest_b[b0_at + 16],
                rest_b[b0_at + 17],
                rest_b[b0_at + 18],
                rest_b[b0_at + 19],
            ]) as usize;
            if (vlen as u64) < req_bm_bytes {
                let old_val = rest_b[b0_at + voff..b0_at + voff + vlen].to_vec();
                let mut new_val = old_val.clone();
                new_val.resize(req_bm_bytes as usize, 0);
                let FileEditResult::Applied(upd3) = apply_file_edit(
                    &cur_mft0_raw,
                    0,
                    RecoveryPass::Undo,
                    &FileEdit {
                        operation: FileOperation::UpdateResident { resize: true },
                        record_offset: u16::try_from(b0_at).map_err(|_| corrupt(0, "b0"))?,
                        attribute_offset: u16::try_from(voff).map_err(|_| corrupt(0, "voff"))?,
                        data: &new_val,
                    },
                )
                .map_err(|err| parse_err(&err))?
                else {
                    return Err(corrupt(0, "AlreadyApplied"));
                };
                mutation_specs.push(NtfsClientUpdateSpec {
                    redo_op: NtfsLogOp::UpdateResidentValue,
                    undo_op: NtfsLogOp::UpdateResidentValue,
                    target_attribute: mft_attr_slot,
                    record_offset: u16::try_from(b0_at).map_err(|_| corrupt(0, "b0"))?,
                    attribute_offset: u16::try_from(voff).map_err(|_| corrupt(0, "voff"))?,
                    cluster_block_offset: m0_cbo,
                    target_vcn: m0_vcn,
                    target_lcns: m0_lcns,
                    redo_data: new_val,
                    undo_data: old_val,
                });
                cur_mft0_raw = upd3;
            }
        } else {
            let (_, bm0_size, bm0_init) =
                extract_plain_nonresident_stream(&self.geometry, &mft0, ATTR_BITMAP, &[])?;
            if bm0_size < req_bm_bytes || bm0_init < req_bm_bytes {
                let bm0_alloc = u64::from_le_bytes(
                    rest_b[b0_at + 40..b0_at + 48]
                        .try_into()
                        .map_err(|_| corrupt(0, "bm0_alloc"))?,
                );
                if req_bm_bytes > bm0_alloc {
                    return Err(unsupported(
                        "nonresident $MFT::$BITMAP cluster reallocation exceeds current capacity",
                    ));
                }
                let mut redo_sz = Vec::with_capacity(24);
                redo_sz.extend_from_slice(&bm0_alloc.to_le_bytes());
                redo_sz.extend_from_slice(&req_bm_bytes.to_le_bytes());
                redo_sz.extend_from_slice(&req_bm_bytes.to_le_bytes());
                let mut undo_sz = Vec::with_capacity(24);
                undo_sz.extend_from_slice(&bm0_alloc.to_le_bytes());
                undo_sz.extend_from_slice(&bm0_init.to_le_bytes());
                undo_sz.extend_from_slice(&bm0_size.to_le_bytes());
                let FileEditResult::Applied(upd3) = apply_file_edit(
                    &cur_mft0_raw,
                    0,
                    RecoveryPass::Undo,
                    &FileEdit {
                        operation: FileOperation::SetSizes,
                        record_offset: u16::try_from(b0_at).map_err(|_| corrupt(0, "b0"))?,
                        attribute_offset: 0,
                        data: &redo_sz,
                    },
                )
                .map_err(|err| parse_err(&err))?
                else {
                    return Err(corrupt(0, "AlreadyApplied"));
                };
                mutation_specs.push(NtfsClientUpdateSpec {
                    redo_op: NtfsLogOp::SetNewAttributeSizes,
                    undo_op: NtfsLogOp::SetNewAttributeSizes,
                    target_attribute: mft_attr_slot,
                    record_offset: u16::try_from(b0_at).map_err(|_| corrupt(0, "b0"))?,
                    attribute_offset: 0,
                    cluster_block_offset: m0_cbo,
                    target_vcn: m0_vcn,
                    target_lcns: m0_lcns,
                    redo_data: redo_sz,
                    undo_data: undo_sz,
                });
                cur_mft0_raw = upd3;
            }
        }

        let target_writes = vec![
            TargetWriteKind::BitmapStream {
                runs: bm_runs,
                byte_offset: 0,
                bytes: vol_bm,
            },
            TargetWriteKind::MftRecord {
                runs: mft_runs,
                record_no: 0,
                raw_protected: cur_mft0_raw,
            },
        ];

        Ok(PreparedTxPlan {
            operation: "grow_mft",
            operation_digest,
            result_value: new_logical_records,
            pre_payload_writes: Vec::new(),
            mft_zero_writes,
            open_attr_registrations: open_regs,
            mutation_specs,
            target_writes,
        })
    }

    pub(super) fn read_mft_bitmap_bytes(
        &self,
        cx: &Cx,
        mft0: &NtfsFileRecord,
        logical_records: u64,
    ) -> Result<Vec<u8>> {
        for attr in mft0.attributes().map_err(|err| parse_err(&err))? {
            if attr.kind == ATTR_BITMAP && attr.name.is_empty() {
                return match attr.value {
                    NtfsValue::Resident(b) => {
                        if (b.len() as u64) * 8 < logical_records {
                            return Err(corrupt(0, "short resident $MFT::$BITMAP"));
                        }
                        Ok(b.to_vec())
                    }
                    NtfsValue::NonResident(_) => {
                        let (runs, sz, _) = extract_plain_nonresident_stream(
                            &self.geometry,
                            mft0,
                            ATTR_BITMAP,
                            &[],
                        )?;
                        read_mapped_runs(&self.device, cx, &self.geometry, &runs, 0, sz as usize)
                    }
                };
            }
        }
        Err(corrupt(0, "$MFT missing 0xB0 BITMAP"))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn append_mft_bitmap_mutation(
        &self,
        staged_open: &mut BTreeMap<u32, OpenAttrRuntime>,
        open_regs: &mut Vec<(u32, OpenAttrRuntime, NtfsClientUpdateSpec)>,
        mutation_specs: &mut Vec<NtfsClientUpdateSpec>,
        target_writes: &mut Vec<TargetWriteKind>,
        cur_mft0_raw: &mut Vec<u8>,
        mft0_modified: &mut bool,
        mft_attr_slot: u16,
        mft_runs: &[NtfsRun],
        bit_index: u64,
        set_bit: bool,
        updated_bm_bytes: &[u8],
    ) -> Result<()> {
        let rest0 = restore_record(cur_mft0_raw, b"FILE").map_err(|err| parse_err(&err))?;
        let (b0_at, _) = find_attr_offset_in_restored(&rest0, ATTR_BITMAP, &[])?
            .ok_or_else(|| corrupt(0, "$MFT missing 0xB0 BITMAP"))?;
        if rest0[b0_at + 8] == 0 {
            let voff = usize::from(u16::from_le_bytes([rest0[b0_at + 20], rest0[b0_at + 21]]));
            let byte_pos = (bit_index / 8) as usize;
            let old_b = rest0[b0_at + voff + byte_pos];
            let new_b = updated_bm_bytes[byte_pos];
            let (m0_vcn, m0_cbo, m0_lcns) = self.map_mft_record_transfer(mft_runs, 0)?;
            let FileEditResult::Applied(upd0) = apply_file_edit(
                cur_mft0_raw,
                0,
                RecoveryPass::Undo,
                &FileEdit {
                    operation: FileOperation::UpdateResident { resize: false },
                    record_offset: u16::try_from(b0_at).map_err(|_| corrupt(0, "b0"))?,
                    attribute_offset: u16::try_from(voff + byte_pos)
                        .map_err(|_| corrupt(0, "off"))?,
                    data: &[new_b],
                },
            )
            .map_err(|err| parse_err(&err))?
            else {
                return Err(corrupt(0, "AlreadyApplied"));
            };
            mutation_specs.push(NtfsClientUpdateSpec {
                redo_op: NtfsLogOp::UpdateResidentValue,
                undo_op: NtfsLogOp::UpdateResidentValue,
                target_attribute: mft_attr_slot,
                record_offset: u16::try_from(b0_at).map_err(|_| corrupt(0, "b0"))?,
                attribute_offset: u16::try_from(voff + byte_pos).map_err(|_| corrupt(0, "off"))?,
                cluster_block_offset: m0_cbo,
                target_vcn: m0_vcn,
                target_lcns: m0_lcns,
                redo_data: vec![new_b],
                undo_data: vec![old_b],
            });
            *cur_mft0_raw = upd0;
            *mft0_modified = true;
            Ok(())
        } else {
            let mft0_parsed = NtfsFileRecord::parse(cur_mft0_raw).map_err(|err| parse_err(&err))?;
            let (bm0_runs, _, _) =
                extract_plain_nonresident_stream(&self.geometry, &mft0_parsed, ATTR_BITMAP, &[])?;
            let bm0_slot = self.plan_open_attr(
                staged_open,
                open_regs,
                NtfsReference {
                    record: 0,
                    sequence: mft0_parsed.sequence,
                },
                ATTR_BITMAP,
                &[],
                0,
            )?;
            mutation_specs
                .extend(self.build_bitmap_range_specs(bm0_slot, &bm0_runs, bit_index, 1, set_bit)?);
            target_writes.push(TargetWriteKind::BitmapStream {
                runs: bm0_runs,
                byte_offset: 0,
                bytes: updated_bm_bytes.to_vec(),
            });
            Ok(())
        }
    }
}

#[cfg(test)]
mod data_run_tests {
    use super::{Cx, FfsError, find_free_data_runs, set_or_clear_bits};

    #[test]
    fn fragmented_data_uses_later_large_holes_within_mapping_budget() {
        let cx = Cx::for_testing();
        let mut bitmap = [u8::MAX; 4];
        for (start, count) in [(1, 1), (3, 1), (5, 1), (8, 3), (16, 4)] {
            set_or_clear_bits(&mut bitmap, start, count, false);
        }
        let runs = find_free_data_runs(&cx, &bitmap, 32, 6, 2).unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(
            (runs[0].vcn, runs[0].clusters, runs[0].lcn),
            (0, 2, Some(8))
        );
        assert_eq!(
            (runs[1].vcn, runs[1].clusters, runs[1].lcn),
            (2, 4, Some(16))
        );
    }

    #[test]
    fn fragmented_data_preserves_earliest_contiguous_allocation() {
        let cx = Cx::for_testing();
        let mut bitmap = [u8::MAX; 4];
        for (start, count) in [(1, 2), (5, 4), (12, 6)] {
            set_or_clear_bits(&mut bitmap, start, count, false);
        }
        let runs = find_free_data_runs(&cx, &bitmap, 32, 4, 1).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(
            (runs[0].vcn, runs[0].clusters, runs[0].lcn),
            (0, 4, Some(5))
        );
    }

    #[test]
    fn fragmented_data_distinguishes_capacity_and_space_exhaustion() {
        let cx = Cx::for_testing();
        let bitmap = [0b0101_0101_u8];
        assert!(matches!(
            find_free_data_runs(&cx, &bitmap, 8, 3, 2),
            Err(FfsError::UnsupportedFeature(_))
        ));
        assert!(matches!(
            find_free_data_runs(&cx, &bitmap, 8, 5, 2),
            Err(FfsError::NoSpace)
        ));
        // Bit zero and bits beyond the declared volume are never usable.
        assert!(matches!(
            find_free_data_runs(&cx, &[0], 4, 4, 4),
            Err(FfsError::NoSpace)
        ));
        assert_eq!(find_free_data_runs(&cx, &[], 0, 0, 0).unwrap().len(), 0);
    }
}
