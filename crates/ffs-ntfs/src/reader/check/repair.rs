//! Optional, strictly explicit-authority bounded NTFS repairs.
//!
//! Never invoked by a read-only `check`. Only unambiguous, provenance-verified actions
//! are ever planned or executed:
//! 1. Restoring a missing/mismatched trailing backup boot sector from a clean
//!    primary VBR (`SyncBackupBootSector`).
//! 2. Synchronizing `$MFTMirr` prefix records `0..4` from a verified clean `$MFT`
//!    (`SyncMftMirrorPrefix`).
//! 3. Running persistent ARIES `$LogFile` recovery via `NtfsTransactionEngine`
//!    (`RecoverCleanableJournal`).
//! 4. Restoring an invalid primary VBR from an explicitly selected backup only
//!    after the complete volume checks clean through a read-only VBR overlay.
//!
//! Cross-links, hibernated volumes, missing/corrupt files, namespace cycles,
//! security descriptor damage, and unsupported volume flags are strictly refused.

use std::fs::{Metadata, OpenOptions};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::sync::Arc;

use asupersync::Cx;
use ffs_block::{ByteDevice, FileByteDevice, VolumeDevice};
use ffs_error::{FfsError, Result};
use ffs_ondisk::ntfs::NtfsGeometry;
use ffs_types::ByteOffset;
use serde::Serialize;

use super::{
    NtfsCheckCategory, NtfsCheckLimits, NtfsCheckReport, NtfsCheckStatus, check_volume_device,
};
use crate::reader::{NtfsVolume, checkpoint};
use crate::transaction::{NtfsTransactionEngine, NtfsWriteOptions};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct BootRepairIdentity {
    device: u64,
    inode: u64,
    length: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl BootRepairIdentity {
    fn of(meta: &Metadata) -> Self {
        Self {
            device: meta.dev(),
            inode: meta.ino(),
            length: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        }
    }

    fn same_target(self, other: Self) -> bool {
        self.device == other.device && self.inode == other.inode && self.length == other.length
    }
}

/// Read-only, identity-bound plan to recover a primary VBR from a selected backup.
///
/// The candidate report describes the volume with the backup overlaid at the
/// primary VBR, not the current damaged image. Applying this plan revalidates
/// that candidate under an exclusive lock. Private fields prevent callers from
/// substituting different geometry, bounds, or checker budgets after planning.
#[derive(Debug, Clone, Serialize)]
pub struct NtfsPrimaryBootRepairPlan {
    offset: u64,
    length: u64,
    backup_boot_offset: u64,
    sector_bytes: u32,
    volume_serial: u64,
    needs_repair: bool,
    primary_boot_blake3: String,
    backup_boot_blake3: String,
    source_identity: BootRepairIdentity,
    candidate_check: NtfsCheckReport,
    #[serde(skip)]
    limits: NtfsCheckLimits,
}

impl NtfsPrimaryBootRepairPlan {
    /// Whether the original primary differs from the verified backup.
    #[must_use]
    pub const fn needs_repair(&self) -> bool {
        self.needs_repair
    }

    /// Complete structural check of the proposed recovered volume, with zero writes.
    #[must_use]
    pub const fn candidate_check(&self) -> &NtfsCheckReport {
        &self.candidate_check
    }
}

fn boot_repair_identity(device: &FileByteDevice, path: &Path) -> Result<BootRepairIdentity> {
    let named = std::fs::symlink_metadata(path)?;
    let opened = device.file().metadata()?;
    let identity = BootRepairIdentity::of(&opened);
    if !named.is_file()
        || named.file_type().is_symlink()
        || !opened.is_file()
        || BootRepairIdentity::of(&named) != identity
        || identity.length != device.len_bytes()
    {
        return Err(FfsError::UnsupportedFeature(
            "NTFS primary boot repair requires the same offline regular image throughout".into(),
        ));
    }
    Ok(identity)
}

fn require_clean_boot_candidate(report: &NtfsCheckReport) -> Result<()> {
    if !report.clean
        || !report.complete
        || report.status != NtfsCheckStatus::Clean
        || report.hibernated
        || report.volume_flags != 0
        || !report.issues.is_empty()
        || report.omitted_issues != 0
    {
        return Err(FfsError::UnsupportedFeature(format!(
            "NTFS primary boot repair requires a complete clean candidate; found {:?}: {:?}",
            report.status, report.issues
        )));
    }
    Ok(())
}

fn inspect_primary_boot_repair(
    cx: &Cx,
    device: &FileByteDevice,
    path: &Path,
    offset: u64,
    length: u64,
    backup_boot_offset: u64,
    limits: NtfsCheckLimits,
) -> Result<(NtfsPrimaryBootRepairPlan, Vec<u8>)> {
    checkpoint(cx)?;
    let source_identity = boot_repair_identity(device, path)?;
    let slice: Arc<dyn ByteDevice> = Arc::new(VolumeDevice::from_range(
        device.clone(),
        offset,
        Some(length),
        true,
    )?);
    let mut header = [0_u8; 512];
    slice.read_exact_at(cx, ByteOffset(backup_boot_offset), &mut header)?;
    let geometry = NtfsGeometry::parse(&header, length).map_err(|error| {
        FfsError::InvalidGeometry(format!("invalid selected backup VBR: {error}"))
    })?;
    let sector = u64::from(geometry.sector_bytes());
    let first = geometry.volume_bytes();
    let cluster = u64::from(geometry.cluster_bytes());
    // Use exactly the checker's native location policy: the declared volume
    // end, or a sector in its final partial cluster after ntfsresize rounding.
    // An arbitrary NTFS-looking sector elsewhere in a container is not authority.
    let valid_location = backup_boot_offset.checked_sub(first).is_some_and(|delta| {
        if first.is_multiple_of(cluster) {
            delta < cluster
        } else {
            delta == 0
        }
    });
    if !valid_location
        || !backup_boot_offset.is_multiple_of(sector)
        || backup_boot_offset
            .checked_add(sector)
            .is_none_or(|end| end > length)
    {
        return Err(FfsError::InvalidGeometry(
            "selected NTFS backup is not at the volume end described by its own geometry".into(),
        ));
    }
    let mut backup = vec![0_u8; geometry.sector_bytes() as usize];
    slice.read_exact_at(cx, ByteOffset(backup_boot_offset), &mut backup)?;
    let mut primary = vec![0_u8; backup.len()];
    slice.read_exact_at(cx, ByteOffset(0), &mut primary)?;
    if primary != backup && NtfsGeometry::parse(&primary, length).is_ok() {
        return Err(FfsError::UnsupportedFeature(
            "primary and selected backup VBR are both valid but disagree; refusing to choose authority"
                .into(),
        ));
    }
    let available = (length - first) / sector;
    let candidates = if first.is_multiple_of(cluster) {
        available.min(cluster / sector)
    } else {
        1
    };
    let mut other = vec![0_u8; backup.len()];
    for index in 0..candidates {
        slice.read_exact_at(cx, ByteOffset(first + index * sector), &mut other)?;
        if other != backup && NtfsGeometry::parse(&other, length).is_ok() {
            return Err(FfsError::UnsupportedFeature(
                "conflicting valid NTFS backup VBRs in the final partial cluster".into(),
            ));
        }
    }
    let overlay = Arc::new(crate::formatter::CandidateBootOverlayDevice::new(
        slice,
        backup.clone(),
    ));
    let candidate_check = check_volume_device(cx, overlay, 0, length, limits)?;
    require_clean_boot_candidate(&candidate_check)?;
    if boot_repair_identity(device, path)? != source_identity {
        return Err(FfsError::UnsupportedFeature(
            "NTFS primary boot repair image changed during candidate inspection".into(),
        ));
    }
    Ok((
        NtfsPrimaryBootRepairPlan {
            offset,
            length,
            backup_boot_offset,
            sector_bytes: geometry.sector_bytes(),
            volume_serial: geometry.serial(),
            needs_repair: primary != backup,
            primary_boot_blake3: blake3::hash(&primary).to_hex().to_string(),
            backup_boot_blake3: blake3::hash(&backup).to_hex().to_string(),
            source_identity,
            candidate_check,
            limits,
        },
        backup,
    ))
}

/// Inspect an explicitly selected backup VBR without changing the offline image.
///
/// `backup_boot_offset` is relative to the selected volume, in bytes. No backup
/// search or automatic authority selection is performed. A valid differing
/// primary, conflicting backups, dirty state, or any incomplete structural check
/// prevents a plan from being issued. Inspection retains a shared file lock;
/// the caller must keep the image offline through application because advisory
/// locks do not stop mounts or uncooperative writers.
///
/// # Errors
/// Returns an error for invalid geometry, ambiguous authority, source drift,
/// incomplete/unclean candidate checks, cancellation, or I/O failure.
pub fn plan_primary_boot_repair(
    cx: &Cx,
    path: &Path,
    offset: u64,
    length: Option<u64>,
    backup_boot_offset: u64,
    limits: NtfsCheckLimits,
) -> Result<NtfsPrimaryBootRepairPlan> {
    checkpoint(cx)?;
    let device = FileByteDevice::open_regular_read_only(path)?;
    device
        .file()
        .try_lock_shared()
        .map_err(|error| FfsError::Io(std::io::Error::other(error)))?;
    let length = length.unwrap_or_else(|| device.len_bytes().saturating_sub(offset));
    let (plan, _) = inspect_primary_boot_repair(
        cx,
        &device,
        path,
        offset,
        length,
        backup_boot_offset,
        limits,
    )?;
    Ok(plan)
}

fn publish_primary_boot<T>(
    cx: &Cx,
    device: &dyn ByteDevice,
    offset: u64,
    backup: &[u8],
    verify: impl FnOnce() -> Result<T>,
) -> Result<T> {
    checkpoint(cx)?;
    // Once the first byte is issued, finish this single-sector publication and
    // verification even if cancellation arrives. Never report a durable repair
    // as cancelled or omit its readback because the caller cancelled after sync.
    cx.masked(|| {
        let mut protection = ffs_block::DurabilityCommitDeferral::enter(cx, device)?;
        device.write_all_at(cx, ByteOffset(offset), backup)?;
        device.sync(cx)?;
        let mut readback = vec![0_u8; backup.len()];
        device.read_exact_at(cx, ByteOffset(offset), &mut readback)?;
        if readback != backup {
            return Err(FfsError::Corruption {
                block: 0,
                detail: "NTFS primary boot repair readback differs from the selected backup".into(),
            });
        }
        let result = verify()?;
        protection.complete();
        Ok(result)
    })
}

/// Restore only the primary boot sector of the exact image admitted by `plan`.
///
/// Reopens with exclusive offline-file admission, rejects stale plans, and runs
/// the complete candidate check again before writing. The selected backup and
/// all other sectors are preserved. Success requires a successful flush, exact
/// primary readback, and a fresh complete clean check of the actual image.
/// An already matching primary is a checked no-op. A write/flush failure can
/// leave the primary incomplete; the selected backup is never overwritten.
///
/// # Errors
/// Fails closed before writes on missing authority, stale identity/content,
/// invalid or ambiguous candidates, incomplete checks, or cancellation. I/O or
/// post-publication verification failures never return a successful report.
pub fn apply_primary_boot_repair(
    cx: &Cx,
    path: &Path,
    plan: &NtfsPrimaryBootRepairPlan,
    offline_image: bool,
    allow_write: bool,
) -> Result<NtfsCheckReport> {
    checkpoint(cx)?;
    if !offline_image || !allow_write {
        return Err(FfsError::UnsupportedFeature(
            "NTFS primary boot repair requires explicit --offline-image and --allow-write authority"
                .into(),
        ));
    }
    let device = FileByteDevice::open_regular_read_write(path)?;
    if boot_repair_identity(&device, path)? != plan.source_identity {
        return Err(FfsError::UnsupportedFeature(
            "NTFS primary boot repair plan is stale; image identity or metadata changed".into(),
        ));
    }
    let (current, backup) = inspect_primary_boot_repair(
        cx,
        &device,
        path,
        plan.offset,
        plan.length,
        plan.backup_boot_offset,
        plan.limits,
    )?;
    if current.source_identity != plan.source_identity
        || current.primary_boot_blake3 != plan.primary_boot_blake3
        || current.backup_boot_blake3 != plan.backup_boot_blake3
    {
        return Err(FfsError::UnsupportedFeature(
            "NTFS primary boot repair plan is stale; boot content changed".into(),
        ));
    }
    if !current.needs_repair {
        return Ok(current.candidate_check);
    }
    publish_primary_boot(cx, &device, plan.offset, &backup, || {
        let repaired_identity = boot_repair_identity(&device, path)?;
        if !repaired_identity.same_target(plan.source_identity) {
            return Err(FfsError::UnsupportedFeature(
                "NTFS primary boot repair target changed during publication".into(),
            ));
        }
        let mut retained_backup = vec![0_u8; backup.len()];
        device.read_exact_at(
            cx,
            ByteOffset(plan.offset + plan.backup_boot_offset),
            &mut retained_backup,
        )?;
        if retained_backup != backup {
            return Err(FfsError::Corruption {
                block: 0,
                detail: "selected NTFS backup changed during primary repair".into(),
            });
        }
        let after = check_volume_device(
            cx,
            Arc::new(device.clone()),
            plan.offset,
            plan.length,
            plan.limits,
        )?;
        require_clean_boot_candidate(&after)?;
        if boot_repair_identity(&device, path)? != repaired_identity {
            return Err(FfsError::UnsupportedFeature(
                "NTFS primary boot repair image changed during post-repair inspection".into(),
            ));
        }
        Ok(after)
    })
}

/// One bounded, unambiguous offline NTFS repair action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum NtfsRepairAction {
    /// Copy the verified primary VBR to the trailing backup boot sector.
    SyncBackupBootSector {
        backup_offset: u64,
        sector_bytes: u32,
    },
    /// Synchronize `$MFTMirr` records `0..4` from the verified primary `$MFT`.
    SyncMftMirrorPrefix { records: u64 },
    /// Replay a dirty `$LogFile` through `NtfsTransactionEngine::recover_and_open`.
    RecoverCleanableJournal {
        current_lsn: u64,
        torn_rstr_slot: Option<usize>,
    },
}

/// Deterministic, reviewable repair plan generated from an [`NtfsCheckReport`].
#[derive(Debug, Clone, Serialize)]
pub struct NtfsRepairPlan {
    pub eligible: bool,
    pub actions: Vec<NtfsRepairAction>,
    pub refusal_reasons: Vec<String>,
}

/// Inspect a completed [`NtfsCheckReport`] and build a bounded repair plan.
///
/// Any ambiguity (cross-links, namespace corruption, ownership defects,
/// hibernated state, unsupported volume flags, or incomplete coverage) causes
/// `eligible = false` with explicit `refusal_reasons`.
#[must_use]
pub fn plan_bounded_repair(report: &NtfsCheckReport) -> NtfsRepairPlan {
    let mut actions = Vec::new();
    let mut refusal_reasons = Vec::new();

    if report.status == NtfsCheckStatus::Clean && report.clean {
        return NtfsRepairPlan {
            eligible: true,
            actions,
            refusal_reasons,
        };
    }

    if !report.complete {
        refusal_reasons.push("check did not complete full volume coverage".into());
    }
    if report.hibernated {
        refusal_reasons.push(
            "hiberfil.sys is present; refusing repair on potentially hibernated volume".into(),
        );
    }
    if report.volume_flags & !0x0001 != 0 {
        refusal_reasons.push(format!(
            "volume flags {:#06x} require full native chkdsk/resize handling beyond bounded repair",
            report.volume_flags
        ));
    }

    let mut needs_backup_boot = false;
    let mut needs_mirror_sync = false;
    let mut needs_journal_recovery = false;

    for issue in &report.issues {
        match (issue.category, issue.code.as_str()) {
            (NtfsCheckCategory::Boot, "backup_boot_mismatch") => {
                needs_backup_boot = true;
            }
            (NtfsCheckCategory::MftMirror, "required_mirror_difference") => {
                needs_mirror_sync = true;
            }
            (
                NtfsCheckCategory::Journal,
                "logfile_dirty" | "logfile_torn_rstr" | "volume_dirty_flag",
            ) => {
                needs_journal_recovery = true;
            }
            _ => {
                refusal_reasons.push(format!(
                    "unrepairable or ambiguous issue [{:?}/{}]: {}",
                    issue.category, issue.code, issue.detail
                ));
            }
        }
    }

    if report.volume_flags & 0x0001 != 0 {
        needs_journal_recovery = true;
    }

    if !refusal_reasons.is_empty() {
        return NtfsRepairPlan {
            eligible: false,
            actions: Vec::new(),
            refusal_reasons,
        };
    }

    if needs_journal_recovery {
        if let Some(j) = &report.journal {
            actions.push(NtfsRepairAction::RecoverCleanableJournal {
                current_lsn: j.current_lsn,
                torn_rstr_slot: j.torn_rstr_slot,
            });
        } else {
            refusal_reasons.push("$LogFile could not be parsed cleanly for replay".into());
            return NtfsRepairPlan {
                eligible: false,
                actions: Vec::new(),
                refusal_reasons,
            };
        }
    }
    if needs_mirror_sync {
        actions.push(NtfsRepairAction::SyncMftMirrorPrefix { records: 4 });
    }
    if needs_backup_boot {
        if let Some(backup_offset) = report.backup_boot_offset {
            actions.push(NtfsRepairAction::SyncBackupBootSector {
                backup_offset,
                sector_bytes: report.sector_bytes,
            });
        } else {
            refusal_reasons.push(
                "container lacks trailing space for a backup boot sector; cannot synthesize in place"
                    .into(),
            );
            return NtfsRepairPlan {
                eligible: false,
                actions: Vec::new(),
                refusal_reasons,
            };
        }
    }

    NtfsRepairPlan {
        eligible: true,
        actions,
        refusal_reasons,
    }
}

struct ReadOnlySliceFile {
    file: std::fs::File,
    len: u64,
}

impl ByteDevice for ReadOnlySliceFile {
    fn len_bytes(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, cx: &Cx, offset: ffs_types::ByteOffset, data: &mut [u8]) -> Result<()> {
        checkpoint(cx)?;
        self.file.read_exact_at(data, offset.0)?;
        checkpoint(cx)
    }

    fn write_all_at(&self, _cx: &Cx, _offset: ffs_types::ByteOffset, _data: &[u8]) -> Result<()> {
        Err(FfsError::ReadOnly)
    }

    fn sync(&self, cx: &Cx) -> Result<()> {
        checkpoint(cx)
    }
}

/// Apply a bounded repair plan to an explicit offline regular image file.
///
/// # Errors
/// Fails closed if `offline_image` or `allow_write` is false, if the target is
/// not an offline regular file, if the check report is ineligible for bounded
/// repair, or if post-repair verification does not produce a clean volume.
pub fn apply_bounded_repair(
    cx: &Cx,
    path: &Path,
    offset: u64,
    length: Option<u64>,
    offline_image: bool,
    allow_write: bool,
    limits: NtfsCheckLimits,
) -> Result<(NtfsRepairPlan, NtfsCheckReport)> {
    checkpoint(cx)?;
    if !offline_image || !allow_write {
        return Err(FfsError::UnsupportedFeature(
            "bounded NTFS repair requires explicit --offline-image and --allow-write authority"
                .into(),
        ));
    }
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(FfsError::UnsupportedFeature(
            "bounded NTFS repair accepts regular offline image files only".into(),
        ));
    }
    let slice_len = length.unwrap_or_else(|| meta.len().saturating_sub(offset));

    // Phase 1: Pure read-only check before opening write handle.
    let ro_file = std::fs::File::open(path)?;
    ro_file
        .try_lock_shared()
        .map_err(|e| FfsError::Io(std::io::Error::other(e)))?;
    let ro_dev: Arc<dyn ByteDevice> = Arc::new(ReadOnlySliceFile {
        file: ro_file,
        len: meta.len(),
    });
    let initial = check_volume_device(cx, ro_dev, offset, slice_len, limits)?;
    let plan = plan_bounded_repair(&initial);
    if !plan.eligible {
        return Err(FfsError::UnsupportedFeature(format!(
            "bounded NTFS repair refused: {}",
            plan.refusal_reasons.join("; ")
        )));
    }
    if plan.actions.is_empty() {
        return Ok((plan, initial));
    }

    // Phase 2: Execute only the planned bounded actions.
    for action in &plan.actions {
        checkpoint(cx)?;
        match action {
            NtfsRepairAction::RecoverCleanableJournal { .. } => {
                let opts = NtfsWriteOptions {
                    offline_image: true,
                    allow_write: true,
                    recover_dirty: true,
                };
                let engine = NtfsTransactionEngine::open(cx, path, offset, length, opts)?;
                drop(engine);
            }
            NtfsRepairAction::SyncMftMirrorPrefix { records } => {
                sync_mft_mirror_prefix(cx, path, offset, slice_len, *records)?;
            }
            NtfsRepairAction::SyncBackupBootSector {
                backup_offset,
                sector_bytes,
            } => {
                sync_backup_boot_sector(cx, path, offset, *backup_offset, *sector_bytes)?;
            }
        }
    }

    // Phase 3: Re-check completely from scratch in pure read-only mode.
    let verify_file = std::fs::File::open(path)?;
    verify_file
        .try_lock_shared()
        .map_err(|e| FfsError::Io(std::io::Error::other(e)))?;
    let verify_dev: Arc<dyn ByteDevice> = Arc::new(ReadOnlySliceFile {
        file: verify_file,
        len: meta.len(),
    });
    let after = check_volume_device(cx, verify_dev, offset, slice_len, limits)?;
    Ok((plan, after))
}

fn sync_backup_boot_sector(
    cx: &Cx,
    path: &Path,
    base: u64,
    backup_rel_offset: u64,
    sector_bytes: u32,
) -> Result<()> {
    checkpoint(cx)?;
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    file.try_lock()
        .map_err(|e| FfsError::Io(std::io::Error::other(e)))?;
    let sec_len = usize::try_from(sector_bytes)
        .map_err(|_| FfsError::Format("sector size overflow".into()))?;
    let mut primary = vec![0_u8; sec_len];
    file.read_exact_at(&mut primary, base)?;
    // Verify primary VBR parses cleanly before copying it.
    let geometry = NtfsGeometry::parse(&primary, backup_rel_offset)
        .map_err(|e| FfsError::Format(e.to_string()))?;
    if geometry.volume_bytes() != backup_rel_offset || geometry.sector_bytes() != sector_bytes {
        return Err(FfsError::InvalidGeometry(
            "NTFS backup boot location changed after repair planning".into(),
        ));
    }
    let dst = base
        .checked_add(backup_rel_offset)
        .ok_or_else(|| FfsError::Format("backup boot offset overflow".into()))?;
    let file_len = file.metadata()?.len();
    if dst
        .checked_add(u64::from(sector_bytes))
        .is_none_or(|end| end > file_len)
    {
        return Err(FfsError::InvalidGeometry(
            "NTFS backup boot sector no longer fits the image".into(),
        ));
    }
    file.write_all_at(&primary, dst)?;
    file.sync_all()?;
    checkpoint(cx)
}

fn sync_mft_mirror_prefix(
    cx: &Cx,
    path: &Path,
    base: u64,
    slice_len: u64,
    records: u64,
) -> Result<()> {
    checkpoint(cx)?;
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    file.try_lock()
        .map_err(|e| FfsError::Io(std::io::Error::other(e)))?;
    let ro_clone = file.try_clone()?;
    let total_len = file.metadata()?.len();
    let ro_dev = Box::new(ReadOnlySliceFile {
        file: ro_clone,
        len: total_len,
    });
    let vol = NtfsVolume::from_device_for_check(cx, ro_dev, base, slice_len)?;
    let rec_bytes = u64::from(vol.geometry.record_bytes());
    let mirror_off = base
        .checked_add(
            vol.geometry
                .cluster_offset(vol.geometry.mirror_cluster())
                .map_err(|e| FfsError::Format(e.to_string()))?,
        )
        .ok_or_else(|| FfsError::Format("mirror offset overflow".into()))?;
    let mft_off = base
        .checked_add(
            vol.geometry
                .cluster_offset(vol.geometry.mft_cluster())
                .map_err(|e| FfsError::Format(e.to_string()))?,
        )
        .ok_or_else(|| FfsError::Format("mft offset overflow".into()))?;
    let byte_len = usize::try_from(records.saturating_mul(rec_bytes))
        .map_err(|_| FfsError::Format("mirror prefix size overflow".into()))?;
    let mut prefix = vec![0_u8; byte_len];
    file.read_exact_at(&mut prefix, mft_off)?;
    file.write_all_at(&prefix, mirror_off)?;
    file.sync_all()?;
    checkpoint(cx)
}

#[cfg(test)]
mod primary_boot_repair_tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use asupersync::types::CancelKind;

    use super::*;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Fault {
        None,
        Admission,
        Write,
        Sync,
        Read,
        Mismatch,
        CancelAfterSync,
    }

    struct PublicationDevice {
        bytes: Mutex<Vec<u8>>,
        fault: Fault,
        writes: AtomicUsize,
        syncs: AtomicUsize,
        completed: AtomicUsize,
        aborted: AtomicUsize,
    }

    impl PublicationDevice {
        fn new(fault: Fault) -> Self {
            Self {
                bytes: Mutex::new(vec![0xBC; 1536]),
                fault,
                writes: AtomicUsize::new(0),
                syncs: AtomicUsize::new(0),
                completed: AtomicUsize::new(0),
                aborted: AtomicUsize::new(0),
            }
        }
    }

    impl ByteDevice for PublicationDevice {
        fn len_bytes(&self) -> u64 {
            1536
        }

        fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, out: &mut [u8]) -> Result<()> {
            checkpoint(cx)?;
            if self.fault == Fault::Read {
                return Err(FfsError::Io(std::io::Error::other("readback I/O failure")));
            }
            let bytes = self.bytes.lock().unwrap();
            out.copy_from_slice(&bytes[offset.0 as usize..offset.0 as usize + out.len()]);
            if self.fault == Fault::Mismatch {
                out[0] ^= 1;
            }
            Ok(())
        }

        fn write_all_at(&self, cx: &Cx, offset: ByteOffset, data: &[u8]) -> Result<()> {
            checkpoint(cx)?;
            self.writes.fetch_add(1, Ordering::SeqCst);
            let mut bytes = self.bytes.lock().unwrap();
            let start = offset.0 as usize;
            if self.fault == Fault::Write {
                bytes[start] = data[0];
                return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                    libc::ENOSPC,
                )));
            }
            bytes[start..start + data.len()].copy_from_slice(data);
            Ok(())
        }

        fn sync(&self, cx: &Cx) -> Result<()> {
            checkpoint(cx)?;
            self.syncs.fetch_add(1, Ordering::SeqCst);
            if self.fault == Fault::Sync {
                return Err(FfsError::Io(std::io::Error::from_raw_os_error(libc::EIO)));
            }
            if self.fault == Fault::CancelAfterSync {
                cx.cancel_with(CancelKind::User, Some("primary sector is durable"));
            }
            Ok(())
        }

        fn begin_durability_commit(&self, cx: &Cx) -> Result<()> {
            checkpoint(cx)?;
            if self.fault == Fault::Admission {
                return Err(FfsError::ReadOnly);
            }
            Ok(())
        }

        fn complete_durability_commit(&self) {
            self.completed.fetch_add(1, Ordering::SeqCst);
        }

        fn abort_durability_commit(&self) {
            self.aborted.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn primary_boot_repair_never_acknowledges_failed_publication_or_verification() {
        for fault in [
            Fault::Admission,
            Fault::Write,
            Fault::Sync,
            Fault::Read,
            Fault::Mismatch,
        ] {
            let cx = Cx::for_testing();
            let device = PublicationDevice::new(fault);
            let result = publish_primary_boot(&cx, &device, 512, &[0xA5; 512], || Ok(()));
            assert!(result.is_err());
            assert_eq!(device.completed.load(Ordering::SeqCst), 0);
            assert_eq!(
                device.aborted.load(Ordering::SeqCst),
                usize::from(fault != Fault::Admission)
            );
            let bytes = device.bytes.lock().unwrap();
            assert_eq!(&bytes[..512], &[0xBC; 512]);
            assert_eq!(
                &bytes[1024..],
                &[0xBC; 512],
                "backup must remain recoverable"
            );
        }
        let cx = Cx::for_testing();
        let device = PublicationDevice::new(Fault::None);
        assert!(
            publish_primary_boot(&cx, &device, 512, &[0xA5; 512], || {
                Err::<(), _>(FfsError::UnsupportedFeature("post-check is unclean".into()))
            })
            .is_err()
        );
        assert_eq!(device.completed.load(Ordering::SeqCst), 0);
        assert_eq!(device.aborted.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn primary_boot_repair_completes_readback_and_postcheck_after_durable_cancellation() {
        let cx = Cx::for_testing();
        let device = PublicationDevice::new(Fault::CancelAfterSync);
        let result = publish_primary_boot(&cx, &device, 512, &[0xA5; 512], || {
            checkpoint(&cx)?;
            Ok("checked")
        })
        .unwrap();
        assert_eq!(result, "checked");
        assert_eq!(device.writes.load(Ordering::SeqCst), 1);
        assert_eq!(device.syncs.load(Ordering::SeqCst), 1);
        assert_eq!(device.completed.load(Ordering::SeqCst), 1);
        assert_eq!(device.aborted.load(Ordering::SeqCst), 0);
        assert!(
            cx.checkpoint().is_err(),
            "cancellation is deferred, not discarded"
        );
    }

    #[test]
    fn primary_boot_repair_cancelled_before_publication_issues_no_io() {
        let cx = Cx::for_testing();
        cx.cancel_with(CancelKind::User, Some("before first repair byte"));
        let device = PublicationDevice::new(Fault::None);
        assert!(matches!(
            publish_primary_boot(&cx, &device, 512, &[0xA5; 512], || Ok(())),
            Err(FfsError::Cancelled)
        ));
        assert_eq!(device.writes.load(Ordering::SeqCst), 0);
        assert_eq!(device.syncs.load(Ordering::SeqCst), 0);
        assert_eq!(device.completed.load(Ordering::SeqCst), 0);
        assert_eq!(device.aborted.load(Ordering::SeqCst), 0);
    }
}
