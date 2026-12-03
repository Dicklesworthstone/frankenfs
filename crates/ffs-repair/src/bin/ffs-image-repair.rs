//! Offline image protection without writing parity into filesystem space.

#[path = "ffs-image-repair/zfs.rs"]
mod zfs;

use clap::{Parser, Subcommand};
use ffs_error::{FfsError, Result};
use ffs_ondisk::fat::{FatGeometry, FatKind};
use ffs_ondisk::ntfs::NtfsGeometry;
use ffs_ondisk::{BtrfsSuperblock, Ext4Superblock};
use ffs_repair::por::PorKey;
use ffs_repair::sidecar::live::{
    StorageSetMemberSpec, StorageSetProtectRequest, StorageSetVerifyReport, protect_storage_set,
    verify_storage_set,
};
use ffs_repair::sidecar::{
    MemberRole, NativeCommitBinding, ProtectedViewIdentity, SidecarOptions, StorageSetTopology,
    TrustPolicy, protect, verify,
};
use ffs_repair::sidecar_restore::restore;
use ffs_types::{
    BTRFS_SUPER_INFO_OFFSET, BTRFS_SUPER_INFO_SIZE, EXT4_SUPERBLOCK_OFFSET, EXT4_SUPERBLOCK_SIZE,
};
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Mutex, OnceLock};

#[derive(Parser)]
#[command(
    name = "ffs-image-repair",
    about = "External RaptorQ protection for offline filesystem images"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Save a protection point in a new sidecar; never modify the image.
    Protect {
        image: PathBuf,
        sidecar: PathBuf,
        /// Confirm that the image is unmounted and has no external writers.
        #[arg(long, required = true)]
        offline: bool,
        #[arg(long, default_value_t = 4096)]
        block_size: u32,
        #[arg(long, default_value_t = 256)]
        group_blocks: u32,
        #[arg(long, default_value_t = 16)]
        repair_symbols: u32,
    },
    /// Compare the current image and parity with a saved protection point.
    Verify { image: PathBuf, sidecar: PathBuf },
    /// Reconstruct the saved generation in a NEW file, preserving the source.
    Restore {
        image: PathBuf,
        sidecar: PathBuf,
        output: PathBuf,
        /// Confirm the source is offline and restoration targets the saved generation.
        #[arg(long, required = true)]
        offline: bool,
    },
    /// Protect a multi-member offline storage set and publish its FFSRQSM3 manifest.
    ProtectSet {
        manifest: PathBuf,
        /// Primary member pair (<IMAGE> <SIDECAR>) plus any additional data members.
        #[arg(long = "member", num_args = 2, value_names = ["IMAGE", "SIDECAR"], required = true)]
        members: Vec<PathBuf>,
        /// Optional external log member pairs (<IMAGE> <SIDECAR>).
        #[arg(long = "log-member", num_args = 2, value_names = ["IMAGE", "SIDECAR"])]
        log_members: Vec<PathBuf>,
        /// Optional special member pairs (<IMAGE> <SIDECAR>).
        #[arg(long = "special-member", num_args = 2, value_names = ["IMAGE", "SIDECAR"])]
        special_members: Vec<PathBuf>,
        #[arg(long, default_value = "raw")]
        filesystem: String,
        /// Bind the mount view to this ZFS dataset path relative to the pool root.
        #[arg(long)]
        zfs_dataset: Option<String>,
        #[arg(long)]
        trust_key_file: Option<PathBuf>,
        /// Confirm that every member image is unmounted and has no external writers.
        #[arg(long, required = true)]
        offline: bool,
        /// Fail closed if the member image(s) cannot yield a native superblock/label binding
        /// matching `--filesystem`.
        #[arg(long)]
        require_native_binding: bool,
        /// Optional partition/slice byte offset for a single-member storage set.
        #[arg(long)]
        offset: Option<u64>,
        /// Optional partition/slice byte length for a single-member storage set.
        #[arg(long)]
        length: Option<u64>,
        #[arg(long, default_value_t = 4096)]
        block_size: u32,
        #[arg(long, default_value_t = 256)]
        group_blocks: u32,
        #[arg(long, default_value_t = 16)]
        repair_symbols: u32,
    },
    /// Verify a multi-member storage-set manifest (FFSRQSM3) and all bound sidecars.
    VerifySet {
        manifest: PathBuf,
        #[arg(long = "member", num_args = 2, value_names = ["IMAGE", "SIDECAR"], required = true)]
        members: Vec<PathBuf>,
        #[arg(long = "log-member", num_args = 2, value_names = ["IMAGE", "SIDECAR"])]
        log_members: Vec<PathBuf>,
        #[arg(long = "special-member", num_args = 2, value_names = ["IMAGE", "SIDECAR"])]
        special_members: Vec<PathBuf>,
        #[arg(long)]
        trust_key_file: Option<PathBuf>,
        #[arg(long)]
        require_trusted_root: bool,
    },
}

fn load_por_key(path: &Path) -> Result<PorKey> {
    let raw = std::fs::read(path)?;
    if raw.len() == 32 {
        let mut key = [0_u8; 32];
        key.copy_from_slice(&raw);
        return Ok(key);
    }
    let trimmed = std::str::from_utf8(&raw)
        .map_err(|_| FfsError::Corruption {
            block: 0,
            detail: "trust key file must be 32 raw bytes or 64 hex characters".into(),
        })?
        .trim();
    if trimmed.len() != 64 {
        return Err(FfsError::Corruption {
            block: 0,
            detail: "trust key file must be 32 raw bytes or 64 hex characters".into(),
        });
    }
    let mut key = [0_u8; 32];
    for (idx, slot) in key.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[idx * 2..idx * 2 + 2], 16).map_err(|_| {
            FfsError::Corruption {
                block: 0,
                detail: "invalid hex digit in trust key file".into(),
            }
        })?;
    }
    Ok(key)
}

static ACTIVE_CANCEL_CX: Mutex<Option<asupersync::Cx>> = Mutex::new(None);
static CTRLC_INSTALLED: OnceLock<()> = OnceLock::new();

struct ActiveCancelGuard;

impl ActiveCancelGuard {
    fn install(cx: &asupersync::Cx) -> Result<Self> {
        if let Ok(mut slot) = ACTIVE_CANCEL_CX.lock() {
            *slot = Some(cx.clone());
        }
        if CTRLC_INSTALLED.get().is_none() {
            match ctrlc::set_handler(|| {
                if let Ok(slot) = ACTIVE_CANCEL_CX.lock()
                    && let Some(active) = slot.as_ref()
                {
                    active.set_cancel_requested(true);
                }
            }) {
                Ok(()) | Err(ctrlc::Error::MultipleHandlers) => {
                    let _ = CTRLC_INSTALLED.set(());
                }
                Err(error) => {
                    if let Ok(mut slot) = ACTIVE_CANCEL_CX.lock() {
                        *slot = None;
                    }
                    return Err(FfsError::Io(std::io::Error::other(error)));
                }
            }
        }
        Ok(Self)
    }
}

impl Drop for ActiveCancelGuard {
    fn drop(&mut self) {
        if let Ok(mut slot) = ACTIVE_CANCEL_CX.lock() {
            *slot = None;
        }
    }
}

#[derive(Debug)]
struct ExtractedNativeSet {
    binding: NativeCommitBinding,
    topology_hint: Option<StorageSetTopology>,
}

fn checked_slice_len(file_len: u64, offset: u64, length: Option<u64>) -> Result<u64> {
    let available = file_len
        .checked_sub(offset)
        .ok_or_else(|| FfsError::Format("slice offset exceeds backing image length".into()))?;
    match length {
        Some(len) if len <= available => Ok(len),
        Some(_) => Err(FfsError::Format(
            "slice offset + length exceeds backing image length".into(),
        )),
        None => Ok(available),
    }
}

fn read_spec_range(spec: &StorageSetMemberSpec, rel_offset: u64, out: &mut [u8]) -> Result<u64> {
    let mut file = File::open(&spec.image_path)?;
    let file_len = file.metadata()?.len();
    let slice_len = checked_slice_len(file_len, spec.offset, spec.length)?;
    let rel_end = rel_offset
        .checked_add(u64::try_from(out.len()).unwrap_or(u64::MAX))
        .ok_or_else(|| FfsError::Format("range offset overflow".into()))?;
    if rel_end > slice_len {
        return Err(FfsError::Format(
            "image slice shorter than expected structure".into(),
        ));
    }
    let abs_offset = spec
        .offset
        .checked_add(rel_offset)
        .ok_or_else(|| FfsError::Format("slice absolute offset overflow".into()))?;
    file.seek(SeekFrom::Start(abs_offset))?;
    file.read_exact(out)?;
    Ok(slice_len)
}

fn extract_btrfs_native_binding(
    specs: &mut [StorageSetMemberSpec],
) -> Result<Option<ExtractedNativeSet>> {
    const BTRFS_SB_DEV_ITEM_OFFSET: usize = 0xC9;
    const BTRFS_SB_METADATA_UUID_OFFSET: usize = 0x23B;
    let mut region = vec![0_u8; BTRFS_SUPER_INFO_SIZE];
    let sb_offset = u64::try_from(BTRFS_SUPER_INFO_OFFSET).unwrap_or(65_536);
    let mut binding: Option<NativeCommitBinding> = None;
    let mut first_geometry = None;
    let mut seen_devids = BTreeSet::new();
    let mut seen_uuids = BTreeSet::new();
    let mut member_uuids = Vec::with_capacity(specs.len());

    for (idx, spec) in specs.iter().enumerate() {
        if spec.role != MemberRole::Data {
            return Err(FfsError::Format(format!(
                "Btrfs storage set does not support non-data member role at index {idx}"
            )));
        }
        // A single unrecognized image may use raw protection. For an explicitly
        // requested multi-device filesystem, every member must be identifiable.
        let slice_len = match read_spec_range(spec, sb_offset, &mut region) {
            Ok(len) => len,
            Err(_) if specs.len() == 1 => return Ok(None),
            Err(err) => return Err(err),
        };
        if let Err(err) = ffs_ondisk::btrfs::verify_superblock_checksum(&region) {
            if specs.len() == 1 {
                return Ok(None);
            }
            return Err(FfsError::Format(format!(
                "Btrfs member {idx} failed superblock checksum verification: {err}"
            )));
        }
        let sb = match BtrfsSuperblock::parse_superblock_region(&region) {
            Ok(sb) => sb,
            Err(_) if specs.len() == 1 => return Ok(None),
            Err(err) => {
                return Err(FfsError::Format(format!(
                    "Btrfs member {idx} failed superblock parsing: {err}"
                )));
            }
        };
        if u64::try_from(specs.len()).ok() != Some(sb.num_devices) {
            return Err(FfsError::Format(format!(
                "Btrfs member {idx} declares {} devices for a set of {}",
                sb.num_devices,
                specs.len()
            )));
        }
        let candidate = NativeCommitBinding::from(&sb);
        if binding.as_ref().is_some_and(|first| first != &candidate) {
            return Err(FfsError::Format(format!(
                "Btrfs member {idx} disagrees with member 0's native commit binding"
            )));
        }
        binding = Some(candidate);
        let item = ffs_ondisk::btrfs::parse_dev_item(&region[BTRFS_SB_DEV_ITEM_OFFSET..])
            .map_err(|err| FfsError::Format(format!("Btrfs member {idx} device item: {err}")))?;
        if sb.bytenr != sb_offset || item.total_bytes > slice_len {
            return Err(FfsError::Format(format!(
                "Btrfs member {idx} superblock location or declared device size disagrees with its slice"
            )));
        }
        // DEV_ITEM retains the metadata UUID when the public FSID changes.
        let metadata_uuid = if sb
            .incompat_features()
            .contains(ffs_ondisk::btrfs::BtrfsIncompatFeatures::METADATA_UUID)
        {
            &region[BTRFS_SB_METADATA_UUID_OFFSET..BTRFS_SB_METADATA_UUID_OFFSET + 16]
        } else {
            sb.fsid.as_slice()
        };
        if item.fsid == [0; 16] || item.fsid != metadata_uuid {
            return Err(FfsError::Format(format!(
                "Btrfs member {idx} DEV_ITEM belongs to another filesystem"
            )));
        }
        let geometry = (
            item.fsid,
            sb.sectorsize,
            sb.nodesize,
            sb.csum_type,
            sb.chunk_root_generation,
            sb.incompat_flags,
        );
        if first_geometry
            .replace(geometry)
            .is_some_and(|first| first != geometry)
        {
            return Err(FfsError::Format(format!(
                "Btrfs member {idx} disagrees with member 0's committed geometry"
            )));
        }
        if !seen_devids.insert(item.devid) {
            return Err(FfsError::Format(format!(
                "duplicate Btrfs device ID {} in storage set",
                item.devid
            )));
        }
        if item.uuid == [0; 16] || !seen_uuids.insert(item.uuid) {
            return Err(FfsError::Format(format!(
                "missing or duplicate Btrfs device UUID at member {idx}"
            )));
        }
        member_uuids.push(item.uuid);
    }
    let Some(binding) = binding else {
        return Ok(None);
    };
    let data_count = specs.len();
    for (spec, uuid) in specs.iter_mut().zip(member_uuids) {
        spec.native_member_id = uuid;
    }
    let topology_hint = if data_count > 1 {
        Some(StorageSetTopology::BtrfsDevices {
            num_devices: u32::try_from(data_count).unwrap_or(u32::MAX),
        })
    } else {
        None
    };
    Ok(Some(ExtractedNativeSet {
        binding,
        topology_hint,
    }))
}

/// Read the native clean-shutdown and hard-error markers for the selected slice.
/// These markers describe the last writer's state, independent of an allocation scan.
fn fat_native_clean(
    spec: &StorageSetMemberSpec,
    geom: &FatGeometry,
    boot: &[u8; 512],
) -> Result<bool> {
    let (state, mask) = match geom.kind() {
        FatKind::Fat16 => (37, 0xFFFF_u32),
        FatKind::Fat32 => (65, 0x0FFF_FFFF_u32),
    };
    let media = boot[21];
    if boot[state] != 0 || (media != 0xF0 && media < 0xF8) {
        return Ok(false);
    }
    if let Some(sector) = geom.backup_boot_sector() {
        let mut backup = [0_u8; 512];
        let offset = u64::from(sector) * u64::from(geom.sector_bytes());
        read_spec_range(spec, offset, &mut backup)?;
        if backup[state] != 0
            || backup[21] != media
            || FatGeometry::parse(&backup, geom.volume_bytes())
                .ok()
                .as_ref()
                != Some(geom)
        {
            return Ok(false);
        }
    }
    let copies = if geom.mirrored() {
        0..geom.fat_count()
    } else {
        geom.active_fat()..geom.active_fat() + 1
    };
    let width = geom.kind().entry_bytes();
    for copy in copies {
        let entry_two = geom
            .entry_offset(copy, 2)
            .map_err(|err| FfsError::Format(err.to_string()))?;
        let start = entry_two - 2 * u64::from(width);
        let mut header = [0_u8; 8];
        read_spec_range(spec, start, &mut header[..2 * width as usize])?;
        let (first, second) = match geom.kind() {
            FatKind::Fat16 => (
                u32::from(u16::from_le_bytes([header[0], header[1]])),
                u32::from(u16::from_le_bytes([header[2], header[3]])),
            ),
            FatKind::Fat32 => (
                u32::from_le_bytes([header[0], header[1], header[2], header[3]]) & mask,
                u32::from_le_bytes([header[4], header[5], header[6], header[7]]) & mask,
            ),
        };
        if first != ((mask & !0xFF) | u32::from(media)) || second != mask {
            return Ok(false);
        }
    }
    Ok(true)
}

#[allow(clippy::too_many_lines)]
fn extract_native_binding_for_set(
    filesystem: &str,
    specs: &mut [StorageSetMemberSpec],
) -> Result<Option<ExtractedNativeSet>> {
    // FAT and NTFS bind exactly one bounded volume. Additional members would
    // otherwise be sealed using a binding extracted solely from the first.
    if matches!(filesystem, "fat16" | "fat32" | "ntfs")
        && !matches!(specs, [member] if member.role == MemberRole::Data)
    {
        return Err(FfsError::Format(format!(
            "{filesystem} protection requires exactly one data member"
        )));
    }
    let Some(primary) = specs.first() else {
        return Ok(None);
    };
    match filesystem {
        "ext4" => {
            let mut data_count = 0_usize;
            let mut log_count = 0_usize;
            let mut primary_data = None;
            for spec in specs.iter() {
                match spec.role {
                    MemberRole::Data => {
                        data_count += 1;
                        if primary_data.is_none() {
                            primary_data = Some(spec);
                        }
                    }
                    MemberRole::Log => log_count += 1,
                    MemberRole::Special => {
                        return Err(FfsError::Format(
                            "ext4 protection does not support special-device members".into(),
                        ));
                    }
                }
            }
            if data_count != 1 || log_count > 1 {
                return Err(FfsError::Format(
                    "ext4 protection requires one data member and at most one external log member"
                        .into(),
                ));
            }
            let Some(data_spec) = primary_data else {
                return Ok(None);
            };
            let mut region = vec![0_u8; EXT4_SUPERBLOCK_SIZE];
            if read_spec_range(
                data_spec,
                u64::try_from(EXT4_SUPERBLOCK_OFFSET).unwrap_or(1024),
                &mut region,
            )
            .is_err()
            {
                return Ok(None);
            }
            let Ok(sb) = Ext4Superblock::parse_superblock_region(&region) else {
                return Ok(None);
            };
            if sb.validate_checksum(&region).is_err() {
                return Ok(None);
            }
            let has_external_journal = sb.has_compat(ffs_ondisk::Ext4CompatFeatures::HAS_JOURNAL)
                && sb.journal_inum == 0
                && sb.journal_uuid != [0_u8; 16];
            if has_external_journal && log_count == 0 {
                return Err(FfsError::Format(
                    "ext4 uses an external journal device (journal_inum == 0); supply --log-member to bind the complete storage set"
                        .into(),
                ));
            }
            if !has_external_journal && log_count > 0 {
                return Err(FfsError::Format(
                    "ext4 superblock does not declare an external journal; omit --log-member"
                        .into(),
                ));
            }
            let topology_hint = Some(if log_count == 1 {
                StorageSetTopology::Ext4WithExternalLog
            } else {
                StorageSetTopology::SingleData
            });
            Ok(Some(ExtractedNativeSet {
                binding: NativeCommitBinding::Ext4 {
                    uuid: sb.uuid,
                    blocks_count: sb.blocks_count,
                    journal_uuid: sb.journal_uuid,
                    journal_inum: sb.journal_inum,
                    state: sb.state,
                },
                topology_hint,
            }))
        }
        "btrfs" => extract_btrfs_native_binding(specs),
        "fat16" | "fat32" => {
            let mut boot = [0_u8; 512];
            let Ok(slice_len) = read_spec_range(primary, 0, &mut boot) else {
                return Ok(None);
            };
            let Ok(geom) = FatGeometry::parse(&boot, slice_len) else {
                return Ok(None);
            };
            let expected_kind = if filesystem == "fat32" {
                FatKind::Fat32
            } else {
                FatKind::Fat16
            };
            if geom.kind() != expected_kind {
                return Ok(None);
            }
            Ok(Some(ExtractedNativeSet {
                binding: NativeCommitBinding::from_fat_boot(
                    &geom,
                    &boot,
                    slice_len,
                    fat_native_clean(primary, &geom, &boot)?,
                ),
                topology_hint: None,
            }))
        }
        "ntfs" => {
            let mut boot = [0_u8; 512];
            let Ok(slice_len) = read_spec_range(primary, 0, &mut boot) else {
                return Ok(None);
            };
            let Ok(geo) = NtfsGeometry::parse(&boot, slice_len) else {
                return Ok(None);
            };
            let boot_blake3 = *blake3::hash(&boot).as_bytes();
            Ok(Some(ExtractedNativeSet {
                binding: NativeCommitBinding::Ntfs {
                    volume_serial: geo.serial(),
                    volume_bytes: geo.volume_bytes(),
                    cluster_bytes: geo.cluster_bytes(),
                    record_bytes: geo.record_bytes(),
                    index_bytes: geo.index_bytes(),
                    mft_cluster: geo.mft_cluster(),
                    mirror_cluster: geo.mirror_cluster(),
                    boot_blake3,
                    transaction_id: 0,
                    commit_lsn: 0,
                    checkpoint_lsn: None,
                    generation: 0,
                    operation_digest: [0_u8; 32],
                },
                topology_hint: None,
            }))
        }
        "zfs" => zfs::extract(specs),
        _ => Ok(None),
    }
}

fn collect_specs(
    data: &[PathBuf],
    logs: &[PathBuf],
    specials: &[PathBuf],
) -> Vec<StorageSetMemberSpec> {
    let mut specs = Vec::new();
    for pair in data.as_chunks::<2>().0 {
        specs.push(StorageSetMemberSpec {
            role: MemberRole::Data,
            image_path: pair[0].clone(),
            sidecar_path: pair[1].clone(),
            native_member_id: [0_u8; 16],
            offset: 0,
            length: None,
        });
    }
    for pair in logs.as_chunks::<2>().0 {
        specs.push(StorageSetMemberSpec {
            role: MemberRole::Log,
            image_path: pair[0].clone(),
            sidecar_path: pair[1].clone(),
            native_member_id: [0_u8; 16],
            offset: 0,
            length: None,
        });
    }
    for pair in specials.as_chunks::<2>().0 {
        specs.push(StorageSetMemberSpec {
            role: MemberRole::Special,
            image_path: pair[0].clone(),
            sidecar_path: pair[1].clone(),
            native_member_id: [0_u8; 16],
            offset: 0,
            length: None,
        });
    }
    specs
}

#[derive(Serialize)]
struct VerifySetJson<'a> {
    manifest: &'a ffs_repair::sidecar::StorageSetManifest,
    member_reports: &'a [ffs_repair::sidecar::SidecarReport],
    healthy: bool,
}

impl<'a> From<&'a StorageSetVerifyReport> for VerifySetJson<'a> {
    fn from(report: &'a StorageSetVerifyReport) -> Self {
        Self {
            manifest: &report.manifest,
            member_reports: &report.member_reports,
            healthy: report.is_healthy(),
        }
    }
}

fn emit(value: &impl Serialize) -> Result<()> {
    let json =
        serde_json::to_string_pretty(value).map_err(|error| FfsError::Format(error.to_string()))?;
    println!("{json}");
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn run(cli: Cli) -> Result<u8> {
    // The standalone consumer owns its capability root. All library work
    // receives this explicit context, including the cancellation signal.
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .blocking_threads(0, 0)
        .build()
        .map_err(|error| FfsError::Io(std::io::Error::other(error.to_string())))?;
    let cx = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    let _cancel_guard = ActiveCancelGuard::install(&cx)?;
    match cli.command {
        Command::Protect {
            image,
            sidecar,
            offline: _,
            block_size,
            group_blocks,
            repair_symbols,
        } => {
            let options = SidecarOptions {
                block_size,
                group_blocks,
                repair_symbols,
            };
            emit(&protect(&cx, &image, &sidecar, options)?)?;
            Ok(0)
        }
        Command::Verify { image, sidecar } => {
            let report = verify(&cx, &image, &sidecar)?;
            emit(&report)?;
            Ok(if report.is_healthy() { 0 } else { 2 })
        }
        Command::Restore {
            image,
            sidecar,
            output,
            offline: _,
        } => {
            emit(&restore(&cx, &image, &sidecar, &output)?)?;
            Ok(0)
        }
        Command::ProtectSet {
            manifest,
            members,
            log_members,
            special_members,
            filesystem,
            zfs_dataset,
            trust_key_file,
            offline: _,
            require_native_binding,
            offset,
            length,
            block_size,
            group_blocks,
            repair_symbols,
        } => {
            let signing_key = trust_key_file.as_deref().map(load_por_key).transpose()?;
            let mut specs = collect_specs(&members, &log_members, &special_members);
            if (offset.is_some() || length.is_some()) && specs.len() != 1 {
                return Err(FfsError::Format(
                    "--offset and --length are only supported for single-member storage sets"
                        .into(),
                ));
            }
            if let Some(primary) = specs.first_mut() {
                primary.offset = offset.unwrap_or(0);
                primary.length = length;
            }
            let filesystem = match (zfs_dataset.is_some(), filesystem.as_str()) {
                (true, "raw") => "zfs".to_owned(),
                (true, other) if other != "zfs" => {
                    return Err(FfsError::Format(
                        "--zfs-dataset requires a ZFS storage set".into(),
                    ));
                }
                _ => filesystem,
            };
            let (native_binding, topology_hint) = match extract_native_binding_for_set(
                &filesystem,
                &mut specs,
            )? {
                Some(extracted) => (extracted.binding, extracted.topology_hint),
                None if require_native_binding => {
                    return Err(FfsError::Format(format!(
                        "--require-native-binding failed: member image(s) did not parse as native '{filesystem}'"
                    )));
                }
                None => (NativeCommitBinding::UninterpretedRaw, None),
            };
            let view = zfs_dataset
                .as_deref()
                .map(ProtectedViewIdentity::from_zfs_dataset)
                .transpose()?
                .unwrap_or_default();
            let topology = if let Some(hint) = topology_hint {
                hint
            } else if specs.len() == 1 {
                StorageSetTopology::SingleData
            } else if filesystem == "ext4" {
                if specs.len() == 2 && log_members.len() == 2 && special_members.is_empty() {
                    StorageSetTopology::Ext4WithExternalLog
                } else {
                    return Err(FfsError::Format(
                        "ext4 protection requires one data member and at most one external log member"
                            .into(),
                    ));
                }
            } else if filesystem == "zfs" {
                let width = u8::try_from(specs.len()).map_err(|_| FfsError::Corruption {
                    block: 0,
                    detail: "ZFS mirror width exceeds u8".into(),
                })?;
                StorageSetTopology::ZfsMirror { width }
            } else {
                let count = u32::try_from(specs.len()).map_err(|_| FfsError::Corruption {
                    block: 0,
                    detail: "member count exceeds u32".into(),
                })?;
                StorageSetTopology::BtrfsDevices { num_devices: count }
            };
            let req = StorageSetProtectRequest {
                manifest_path: manifest,
                filesystem,
                topology,
                view,
                native_binding,
                members: specs,
                options: SidecarOptions {
                    block_size,
                    group_blocks,
                    repair_symbols,
                },
                signing_key,
            };
            emit(&protect_storage_set(&cx, &req)?)?;
            Ok(0)
        }
        Command::VerifySet {
            manifest,
            members,
            log_members,
            special_members,
            trust_key_file,
            require_trusted_root,
        } => {
            let specs = collect_specs(&members, &log_members, &special_members);
            let pairs: Vec<(PathBuf, PathBuf)> = specs
                .into_iter()
                .map(|s| (s.image_path, s.sidecar_path))
                .collect();
            let key = trust_key_file.as_deref().map(load_por_key).transpose()?;
            let policy = match (require_trusted_root, key) {
                (_, Some(k)) => TrustPolicy::RequireTrustedRoot { key: k },
                (true, None) => {
                    return Err(FfsError::Corruption {
                        block: 0,
                        detail: "--require-trusted-root requires --trust-key-file".into(),
                    });
                }
                (false, None) => TrustPolicy::AllowUnauthenticated,
            };
            let report = verify_storage_set(&cx, &manifest, &pairs, policy)?;
            emit(&VerifySetJson::from(&report))?;
            Ok(if report.is_healthy() { 0 } else { 2 })
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("ffs-image-repair: {error}");
            ExitCode::from(if matches!(error, FfsError::Cancelled) {
                130
            } else {
                4
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protect_set_rejects_extra_members_for_single_volume_formats_before_publication() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.img");
        let second = dir.path().join("second.img");
        let first_sidecar = dir.path().join("first.rq");
        let second_sidecar = dir.path().join("second.rq");
        let manifest = dir.path().join("set");
        std::fs::write(&first, [0; 8192]).unwrap();
        std::fs::write(&second, [0; 8192]).unwrap();
        for filesystem in ["fat16", "fat32", "ntfs"] {
            for role in ["--member", "--log-member", "--special-member"] {
                let args = Cli::try_parse_from([
                    "ffs-image-repair",
                    "protect-set",
                    manifest.to_str().unwrap(),
                    "--filesystem",
                    filesystem,
                    "--member",
                    first.to_str().unwrap(),
                    first_sidecar.to_str().unwrap(),
                    role,
                    second.to_str().unwrap(),
                    second_sidecar.to_str().unwrap(),
                    "--offline",
                ])
                .unwrap();
                let error = run(args).unwrap_err();
                assert!(error.to_string().contains("exactly one data member"));
                assert!(!manifest.exists() && !first_sidecar.exists() && !second_sidecar.exists());
            }
        }
    }

    #[test]
    fn protect_set_binds_the_selected_dataset_before_publication() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("member");
        let sidecar = dir.path().join("sidecar");
        let manifest = dir.path().join("manifest");
        std::fs::write(&image, [0x31; 8192]).unwrap();
        let run_for = |dataset: &str| {
            run(Cli::try_parse_from([
                "ffs-image-repair",
                "protect-set",
                manifest.to_str().unwrap(),
                "--member",
                image.to_str().unwrap(),
                sidecar.to_str().unwrap(),
                "--offline",
                "--zfs-dataset",
                dataset,
            ])
            .unwrap())
        };
        assert!(run_for("home/../users").is_err());
        assert!(!manifest.exists() && !sidecar.exists());
        assert_eq!(run_for("/home/users/").unwrap(), 0);
        let saved = ffs_repair::sidecar::StorageSetManifest::decode(
            &std::fs::read(&manifest).unwrap(),
            TrustPolicy::AllowUnauthenticated,
        )
        .unwrap();
        assert_eq!(saved.filesystem, "zfs");
        assert_eq!(saved.view.zfs_dataset, ["home", "users"]);
    }

    #[test]
    fn mutating_commands_require_an_explicit_offline_acknowledgement() {
        assert!(Cli::try_parse_from(["ffs-image-repair", "protect", "a", "b"]).is_err());
        assert!(Cli::try_parse_from(["ffs-image-repair", "restore", "a", "b", "c"]).is_err());
        assert!(
            Cli::try_parse_from(["ffs-image-repair", "restore", "a", "b", "c", "--offline"])
                .is_ok()
        );
        assert!(Cli::try_parse_from(["ffs-image-repair", "verify", "a", "b"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "ffs-image-repair",
                "protect-set",
                "m.manifest",
                "--member",
                "a",
                "b"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "ffs-image-repair",
                "protect-set",
                "m.manifest",
                "--member",
                "a",
                "b",
                "--offline"
            ])
            .is_ok()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn protect_set_extracts_native_ntfs_and_fat_bindings_and_fails_closed_when_required() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Valid NTFS VBR yields a real NativeCommitBinding::Ntfs with volume serial and boot_blake3.
        let ntfs_img = dir.path().join("vol.ntfs");
        let ntfs_rq = dir.path().join("vol.ntfs.ffsrq");
        let ntfs_manifest = dir.path().join("vol.ntfs.ffsrqsm");
        let ntfs_serial = 0x1122_3344_5566_7788_u64;
        let ntfs_boot =
            ffs_ondisk::ntfs::encode_ntfs_boot_sector(&ffs_ondisk::ntfs::NtfsBootSectorSpec {
                sector_bytes: 512,
                sectors_per_cluster: 8,
                total_sectors: 2047,
                mft_cluster: 4,
                mirror_cluster: 16,
                record_bytes: 1024,
                index_bytes: 4096,
                serial: ntfs_serial,
                hidden_sectors: 0,
            })
            .expect("encode ntfs boot sector");
        let mut ntfs_bytes = vec![0_u8; 2048 * 512];
        ntfs_bytes[..512].copy_from_slice(&ntfs_boot);
        std::fs::write(&ntfs_img, &ntfs_bytes).unwrap();
        assert_eq!(
            run(Cli::try_parse_from([
                "ffs-image-repair",
                "protect-set",
                ntfs_manifest.to_str().unwrap(),
                "--filesystem",
                "ntfs",
                "--member",
                ntfs_img.to_str().unwrap(),
                ntfs_rq.to_str().unwrap(),
                "--offline",
                "--require-native-binding",
            ])
            .unwrap())
            .unwrap(),
            0
        );
        let saved_ntfs = ffs_repair::sidecar::StorageSetManifest::decode(
            &std::fs::read(&ntfs_manifest).unwrap(),
            TrustPolicy::AllowUnauthenticated,
        )
        .unwrap();
        match saved_ntfs.native_binding {
            NativeCommitBinding::Ntfs {
                volume_serial,
                mft_cluster,
                boot_blake3,
                ..
            } => {
                assert_eq!(volume_serial, ntfs_serial);
                assert_eq!(mft_cluster, 4);
                assert_eq!(boot_blake3, *blake3::hash(&ntfs_boot).as_bytes());
            }
            other => panic!("expected NativeCommitBinding::Ntfs, got {other:?}"),
        }

        // 2. Valid FAT16 BPB yields NativeCommitBinding::Fat with real BS_VolID serial end-to-end.
        let fat16_img = dir.path().join("vol.fat16");
        let fat16_rq = dir.path().join("vol.fat16.ffsrq");
        let fat16_manifest = dir.path().join("vol.fat16.ffsrqsm");
        let fat16_serial = 0xCAFE_1234_u32;
        let fat16_sectors = 5_000_u16;
        let mut fat16_boot = [0_u8; 512];
        fat16_boot[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        fat16_boot[3..11].copy_from_slice(b"FRANKEN ");
        fat16_boot[11..13].copy_from_slice(&512_u16.to_le_bytes());
        fat16_boot[13] = 1; // sectors per cluster
        fat16_boot[14..16].copy_from_slice(&1_u16.to_le_bytes()); // reserved sectors
        fat16_boot[16] = 2; // FAT count
        fat16_boot[17..19].copy_from_slice(&512_u16.to_le_bytes()); // root entries
        fat16_boot[19..21].copy_from_slice(&fat16_sectors.to_le_bytes());
        fat16_boot[21] = 0xF8; // media
        fat16_boot[22..24].copy_from_slice(&20_u16.to_le_bytes()); // sectors per FAT
        fat16_boot[38] = 0x29; // extended boot sig (FAT16 ext_offset=36)
        fat16_boot[39..43].copy_from_slice(&fat16_serial.to_le_bytes());
        fat16_boot[43..54].copy_from_slice(b"FAT16BIND  ");
        fat16_boot[54..62].copy_from_slice(b"FAT16   ");
        fat16_boot[510..512].copy_from_slice(&[0x55, 0xAA]);
        let mut fat16_file = File::create(&fat16_img).unwrap();
        fat16_file.set_len(u64::from(fat16_sectors) * 512).unwrap();
        std::io::Write::write_all(&mut fat16_file, &fat16_boot).unwrap();
        // One clean primary copy cannot vouch for a dirty mirrored FAT.
        for (sector, state) in [(1_u64, 0xFFFF_u16), (21, 0x7FFF)] {
            fat16_file.seek(SeekFrom::Start(sector * 512)).unwrap();
            std::io::Write::write_all(&mut fat16_file, &[0xF8, 0xFF]).unwrap();
            std::io::Write::write_all(&mut fat16_file, &state.to_le_bytes()).unwrap();
        }
        drop(fat16_file);
        assert_eq!(
            run(Cli::try_parse_from([
                "ffs-image-repair",
                "protect-set",
                fat16_manifest.to_str().unwrap(),
                "--filesystem",
                "fat16",
                "--member",
                fat16_img.to_str().unwrap(),
                fat16_rq.to_str().unwrap(),
                "--offline",
                "--require-native-binding",
            ])
            .unwrap())
            .unwrap(),
            0
        );
        let saved_fat16 = ffs_repair::sidecar::StorageSetManifest::decode(
            &std::fs::read(&fat16_manifest).unwrap(),
            TrustPolicy::AllowUnauthenticated,
        )
        .unwrap();
        match saved_fat16.native_binding {
            NativeCommitBinding::Fat {
                kind,
                volume_id,
                total_sectors: bound_sectors,
                clean,
                ..
            } => {
                assert!(!clean);
                assert_eq!(kind, "fat16");
                assert_eq!(volume_id, fat16_serial);
                assert_eq!(bound_sectors, u64::from(fat16_sectors));
            }
            other => panic!("expected NativeCommitBinding::Fat (fat16), got {other:?}"),
        }

        // 3. Valid FAT32 BPB extracts BS_VolID at extended offset 64..71 directly.
        let fat32_img = dir.path().join("vol.fat32");
        let fat32_serial = 0xDEAD_BEEF_u32;
        let fat32_sectors = 70_000_u32;
        let mut fat32_boot = [0_u8; 512];
        fat32_boot[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        fat32_boot[3..11].copy_from_slice(b"FRANKEN ");
        fat32_boot[11..13].copy_from_slice(&512_u16.to_le_bytes());
        fat32_boot[13] = 1;
        fat32_boot[14..16].copy_from_slice(&32_u16.to_le_bytes());
        fat32_boot[16] = 2;
        fat32_boot[21] = 0xF8;
        fat32_boot[32..36].copy_from_slice(&fat32_sectors.to_le_bytes());
        fat32_boot[36..40].copy_from_slice(&550_u32.to_le_bytes());
        fat32_boot[40..42].copy_from_slice(&0x81_u16.to_le_bytes()); // only copy 1 is active
        fat32_boot[44..48].copy_from_slice(&2_u32.to_le_bytes());
        fat32_boot[48..50].copy_from_slice(&1_u16.to_le_bytes());
        fat32_boot[50..52].copy_from_slice(&6_u16.to_le_bytes());
        fat32_boot[66] = 0x29;
        fat32_boot[67..71].copy_from_slice(&fat32_serial.to_le_bytes());
        fat32_boot[71..82].copy_from_slice(b"FAT32BIND  ");
        fat32_boot[82..90].copy_from_slice(b"FAT32   ");
        fat32_boot[510..512].copy_from_slice(&[0x55, 0xAA]);
        let mut fat32_file = File::create(&fat32_img).unwrap();
        fat32_file.set_len(u64::from(fat32_sectors) * 512).unwrap();
        std::io::Write::write_all(&mut fat32_file, &fat32_boot).unwrap();
        fat32_file.seek(SeekFrom::Start(6 * 512)).unwrap();
        std::io::Write::write_all(&mut fat32_file, &fat32_boot).unwrap();
        // Inactive copy 0 stays zero. High FAT32 bits are reserved.
        fat32_file.seek(SeekFrom::Start((32 + 550) * 512)).unwrap();
        std::io::Write::write_all(&mut fat32_file, &0xFFFF_FFF8_u32.to_le_bytes()).unwrap();
        std::io::Write::write_all(&mut fat32_file, &0xFFFF_FFFF_u32.to_le_bytes()).unwrap();
        drop(fat32_file);
        let mut fat32_specs = vec![StorageSetMemberSpec {
            role: MemberRole::Data,
            image_path: fat32_img,
            sidecar_path: dir.path().join("vol.fat32.ffsrq"),
            native_member_id: [0_u8; 16],
            offset: 0,
            length: None,
        }];
        match extract_native_binding_for_set("fat32", &mut fat32_specs)
            .unwrap()
            .expect("FAT32 binding extracted")
            .binding
        {
            NativeCommitBinding::Fat {
                kind,
                volume_id,
                total_sectors: bound_sectors,
                clean,
                ..
            } => {
                assert!(clean);
                assert_eq!(kind, "fat32");
                assert_eq!(volume_id, fat32_serial);
                assert_eq!(bound_sectors, u64::from(fat32_sectors));
            }
            other => panic!("expected NativeCommitBinding::Fat (fat32), got {other:?}"),
        }

        let mut fat32_file = File::options()
            .write(true)
            .open(&fat32_specs[0].image_path)
            .unwrap();
        fat32_file.seek(SeekFrom::Start(6 * 512 + 65)).unwrap();
        std::io::Write::write_all(&mut fat32_file, &[1]).unwrap();
        drop(fat32_file);
        assert!(matches!(
            extract_native_binding_for_set("fat32", &mut fat32_specs)
                .unwrap()
                .unwrap()
                .binding,
            NativeCommitBinding::Fat { clean: false, .. }
        ));

        // 4. Ext4 + `--log-member` classifies topology as Ext4WithExternalLog (not BtrfsDevices).
        let ext4_data = dir.path().join("ext4_data.img");
        let ext4_data_rq = dir.path().join("ext4_data.ffsrq");
        let ext4_log = dir.path().join("ext4_log.img");
        let ext4_log_rq = dir.path().join("ext4_log.ffsrq");
        let ext4_manifest = dir.path().join("ext4_extlog.ffsrqsm");
        std::fs::write(&ext4_data, vec![0x11_u8; 8192]).unwrap();
        std::fs::write(&ext4_log, vec![0x22_u8; 8192]).unwrap();
        assert_eq!(
            run(Cli::try_parse_from([
                "ffs-image-repair",
                "protect-set",
                ext4_manifest.to_str().unwrap(),
                "--filesystem",
                "ext4",
                "--member",
                ext4_data.to_str().unwrap(),
                ext4_data_rq.to_str().unwrap(),
                "--log-member",
                ext4_log.to_str().unwrap(),
                ext4_log_rq.to_str().unwrap(),
                "--offline",
            ])
            .unwrap())
            .unwrap(),
            0
        );
        let saved_ext4 = ffs_repair::sidecar::StorageSetManifest::decode(
            &std::fs::read(&ext4_manifest).unwrap(),
            TrustPolicy::AllowUnauthenticated,
        )
        .unwrap();
        assert_eq!(saved_ext4.topology, StorageSetTopology::Ext4WithExternalLog);

        // 5. Negative control: `--require-native-binding` fails closed on non-ext4 bytes
        //    without creating either manifest or sidecar.
        let bad_img = dir.path().join("garbage.img");
        let bad_rq = dir.path().join("garbage.ffsrq");
        let bad_manifest = dir.path().join("garbage.ffsrqsm");
        std::fs::write(&bad_img, vec![0x42_u8; 8192]).unwrap();
        assert!(
            run(Cli::try_parse_from([
                "ffs-image-repair",
                "protect-set",
                bad_manifest.to_str().unwrap(),
                "--filesystem",
                "ext4",
                "--member",
                bad_img.to_str().unwrap(),
                bad_rq.to_str().unwrap(),
                "--offline",
                "--require-native-binding",
            ])
            .unwrap())
            .is_err()
        );
        assert!(!bad_manifest.exists() && !bad_rq.exists());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn protect_set_validates_btrfs_checksum_multi_device_fsid_and_dev_uuid() {
        fn build_btrfs_member_image(
            path: &Path,
            fsid: [u8; 16],
            devid: u64,
            dev_uuid: [u8; 16],
            corrupt_csum: bool,
        ) {
            let mut img = vec![0_u8; BTRFS_SUPER_INFO_OFFSET + BTRFS_SUPER_INFO_SIZE];
            let sb = &mut img[BTRFS_SUPER_INFO_OFFSET..];
            sb[0x20..0x30].copy_from_slice(&fsid);
            sb[0x30..0x38].copy_from_slice(&(BTRFS_SUPER_INFO_OFFSET as u64).to_le_bytes());
            sb[0x40..0x48].copy_from_slice(&ffs_types::BTRFS_MAGIC.to_le_bytes());
            sb[0x48..0x50].copy_from_slice(&7_u64.to_le_bytes()); // generation
            sb[0x50..0x58].copy_from_slice(&0x0010_0000_u64.to_le_bytes()); // root
            sb[0x58..0x60].copy_from_slice(&0x0020_0000_u64.to_le_bytes()); // chunk_root
            sb[0x70..0x78].copy_from_slice(&(16 * 1024 * 1024_u64).to_le_bytes()); // total_bytes
            sb[0x78..0x80].copy_from_slice(&(4096_u64).to_le_bytes()); // bytes_used
            sb[0x88..0x90].copy_from_slice(&2_u64.to_le_bytes()); // num_devices
            sb[0x90..0x94].copy_from_slice(&4096_u32.to_le_bytes()); // sectorsize
            sb[0x94..0x98].copy_from_slice(&16_384_u32.to_le_bytes()); // nodesize
            sb[0x9C..0xA0].copy_from_slice(&4096_u32.to_le_bytes()); // stripesize
            sb[0xC4..0xC6].copy_from_slice(&ffs_types::BTRFS_CSUM_TYPE_CRC32C.to_le_bytes());
            // Embedded DEV_ITEM at 0xC9 (98 bytes).
            let dev_item = &mut sb[0xC9..0xC9 + ffs_ondisk::btrfs::BTRFS_DEV_ITEM_SIZE];
            dev_item[0..8].copy_from_slice(&devid.to_le_bytes());
            dev_item[8..16].copy_from_slice(&(16 * 1024 * 1024_u64).to_le_bytes());
            dev_item[16..24].copy_from_slice(&4096_u64.to_le_bytes());
            dev_item[66..82].copy_from_slice(&dev_uuid);
            dev_item[82..98].copy_from_slice(&fsid);
            let mut csum = ffs_ondisk::btrfs::btrfs_csum(
                ffs_types::BTRFS_CSUM_TYPE_CRC32C,
                &sb[0x20..BTRFS_SUPER_INFO_SIZE],
            )
            .expect("crc32c btrfs csum");
            if corrupt_csum {
                csum[0] ^= 0xFF;
            }
            sb[0..32].copy_from_slice(&csum);
            std::fs::write(path, img).unwrap();
            File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_len(16 * 1024 * 1024)
                .unwrap();
        }

        let dir = tempfile::tempdir().unwrap();
        let primary_fsid = [0xA1_u8; 16];
        let foreign_fsid = [0xB2_u8; 16];
        let first_dev_uuid = [0x11_u8; 16];
        let second_dev_uuid = [0x22_u8; 16];

        let first_img = dir.path().join("btrfs_dev1.img");
        let second_img = dir.path().join("btrfs_dev2.img");
        let foreign_img = dir.path().join("btrfs_other_fs.img");
        let dup_uuid_img = dir.path().join("btrfs_dup_uuid.img");
        let bad_csum_img = dir.path().join("btrfs_bad_csum.img");

        build_btrfs_member_image(&first_img, primary_fsid, 1, first_dev_uuid, false);
        build_btrfs_member_image(&second_img, primary_fsid, 2, second_dev_uuid, false);
        build_btrfs_member_image(&foreign_img, foreign_fsid, 2, second_dev_uuid, false);
        build_btrfs_member_image(&dup_uuid_img, primary_fsid, 2, first_dev_uuid, false);
        build_btrfs_member_image(&bad_csum_img, primary_fsid, 1, first_dev_uuid, true);

        // 1. Valid 2-device Btrfs set binds fsid, topology, and both device UUIDs atomically.
        let mut good_specs = vec![
            StorageSetMemberSpec {
                role: MemberRole::Data,
                image_path: first_img.clone(),
                sidecar_path: dir.path().join("d1.ffsrq"),
                native_member_id: [0_u8; 16],
                offset: 0,
                length: None,
            },
            StorageSetMemberSpec {
                role: MemberRole::Data,
                image_path: second_img,
                sidecar_path: dir.path().join("d2.ffsrq"),
                native_member_id: [0_u8; 16],
                offset: 0,
                length: None,
            },
        ];
        let extracted = extract_native_binding_for_set("btrfs", &mut good_specs)
            .unwrap()
            .expect("valid 2-device Btrfs set must bind");
        assert_eq!(good_specs[0].native_member_id, first_dev_uuid);
        assert_eq!(good_specs[1].native_member_id, second_dev_uuid);
        assert_eq!(
            extracted.topology_hint,
            Some(StorageSetTopology::BtrfsDevices { num_devices: 2 })
        );
        match extracted.binding {
            NativeCommitBinding::Btrfs {
                fsid,
                generation,
                num_devices,
                ..
            } => {
                assert_eq!(fsid, primary_fsid);
                assert_eq!(generation, 7);
                assert_eq!(num_devices, 2);
            }
            other => panic!("expected NativeCommitBinding::Btrfs, got {other:?}"),
        }

        // 2. Cross-fsid member is rejected with an error without mutating specs.
        let mut cross_fs_specs = vec![
            StorageSetMemberSpec {
                role: MemberRole::Data,
                image_path: first_img.clone(),
                sidecar_path: dir.path().join("c1.ffsrq"),
                native_member_id: [0_u8; 16],
                offset: 0,
                length: None,
            },
            StorageSetMemberSpec {
                role: MemberRole::Data,
                image_path: foreign_img,
                sidecar_path: dir.path().join("c2.ffsrq"),
                native_member_id: [0_u8; 16],
                offset: 0,
                length: None,
            },
        ];
        assert!(extract_native_binding_for_set("btrfs", &mut cross_fs_specs).is_err());
        assert_eq!(cross_fs_specs[0].native_member_id, [0_u8; 16]);

        // 3. Duplicate device UUID is rejected with an error without mutating specs.
        let mut dup_uuid_specs = vec![
            StorageSetMemberSpec {
                role: MemberRole::Data,
                image_path: first_img,
                sidecar_path: dir.path().join("u1.ffsrq"),
                native_member_id: [0_u8; 16],
                offset: 0,
                length: None,
            },
            StorageSetMemberSpec {
                role: MemberRole::Data,
                image_path: dup_uuid_img,
                sidecar_path: dir.path().join("u2.ffsrq"),
                native_member_id: [0_u8; 16],
                offset: 0,
                length: None,
            },
        ];
        assert!(extract_native_binding_for_set("btrfs", &mut dup_uuid_specs).is_err());
        assert_eq!(dup_uuid_specs[0].native_member_id, [0_u8; 16]);

        // 4. Corrupted Btrfs superblock checksum refuses native binding (Ok(None)).
        let mut bad_csum_specs = vec![StorageSetMemberSpec {
            role: MemberRole::Data,
            image_path: bad_csum_img.clone(),
            sidecar_path: dir.path().join("bad.ffsrq"),
            native_member_id: [0_u8; 16],
            offset: 0,
            length: None,
        }];
        assert!(
            extract_native_binding_for_set("btrfs", &mut bad_csum_specs)
                .unwrap()
                .is_none()
        );

        // 5. Valid member 0 + corrupt-checksum member 1 fails closed with Err (never downgrades).
        let mut mixed_csum_specs = vec![
            StorageSetMemberSpec {
                role: MemberRole::Data,
                image_path: dir.path().join("btrfs_dev1.img"),
                sidecar_path: dir.path().join("m1.ffsrq"),
                native_member_id: [0_u8; 16],
                offset: 0,
                length: None,
            },
            StorageSetMemberSpec {
                role: MemberRole::Data,
                image_path: bad_csum_img,
                sidecar_path: dir.path().join("m2.ffsrq"),
                native_member_id: [0_u8; 16],
                offset: 0,
                length: None,
            },
        ];
        assert!(extract_native_binding_for_set("btrfs", &mut mixed_csum_specs).is_err());

        // 6. Incomplete 1-of-2 Btrfs storage set (sb.num_devices == 2) fails closed with Err.
        let mut incomplete_specs = vec![StorageSetMemberSpec {
            role: MemberRole::Data,
            image_path: dir.path().join("btrfs_dev1.img"),
            sidecar_path: dir.path().join("inc1.ffsrq"),
            native_member_id: [0_u8; 16],
            offset: 0,
            length: None,
        }];
        assert!(extract_native_binding_for_set("btrfs", &mut incomplete_specs).is_err());

        // 7. Non-data role on Btrfs fails closed with Err.
        let mut log_role_specs = vec![
            StorageSetMemberSpec {
                role: MemberRole::Data,
                image_path: dir.path().join("btrfs_dev1.img"),
                sidecar_path: dir.path().join("l1.ffsrq"),
                native_member_id: [0_u8; 16],
                offset: 0,
                length: None,
            },
            StorageSetMemberSpec {
                role: MemberRole::Log,
                image_path: dir.path().join("btrfs_dev2.img"),
                sidecar_path: dir.path().join("l2.ffsrq"),
                native_member_id: [0_u8; 16],
                offset: 0,
                length: None,
            },
        ];
        assert!(extract_native_binding_for_set("btrfs", &mut log_role_specs).is_err());

        // Even with a valid checksum and fsid, a stale or ambiguous final
        // member cannot establish a shared recovery point.
        let image = dir.path().join("btrfs_dev2.img");
        let mut file = File::options().read(true).write(true).open(&image).unwrap();
        let sb_offset = BTRFS_SUPER_INFO_OFFSET as u64;
        file.seek(SeekFrom::Start(sb_offset)).unwrap();
        let mut original = [0; BTRFS_SUPER_INFO_SIZE];
        file.read_exact(&mut original).unwrap();
        let mut candidates = good_specs;
        for (offset, value) in [
            (0x48, 6_u64),                // older generation
            (0x50, 0x0030_0000),          // divergent tree root
            (0x58, 0x0040_0000),          // divergent chunk root
            (0x60, 0x0050_0000),          // outstanding tree log
            (0x88, 1),                    // divergent device count
            (0xC9, 1),                    // same devid, different device UUID
            (0xC9, 0),                    // unparseable device item
            (0xC9 + 8, 32 * 1024 * 1024), // missing part of the claimed device
            (0xC9 + 82, 0),               // foreign embedded FSID
            (0xBC, 1 << 10),              // metadata UUID feature with missing native identity
            (0xA4, 9),                    // divergent chunk root generation
            (0x30, 0),                    // superblock copied from another address
        ] {
            let mut sb = original;
            sb[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            let checksum = ffs_ondisk::btrfs::btrfs_csum(
                ffs_types::BTRFS_CSUM_TYPE_CRC32C,
                &sb[0x20..BTRFS_SUPER_INFO_SIZE],
            )
            .unwrap();
            sb[..32].copy_from_slice(&checksum);
            file.seek(SeekFrom::Start(sb_offset)).unwrap();
            std::io::Write::write_all(&mut file, &sb).unwrap();
            for spec in &mut candidates {
                spec.native_member_id = [0; 16];
            }
            for _ in 0..2 {
                assert!(
                    extract_native_binding_for_set("btrfs", &mut candidates).is_err(),
                    "accepted inconsistent member at {offset:#x}"
                );
                assert!(candidates.iter().all(|s| s.native_member_id == [0; 16]));
                candidates.swap(0, 1);
            }
        }
        mixed_csum_specs.swap(0, 1);
        assert!(extract_native_binding_for_set("btrfs", &mut mixed_csum_specs).is_err());
    }

    #[test]
    fn protect_set_honors_bounded_slice_offset_and_length() {
        let dir = tempfile::tempdir().unwrap();
        let disk_img = dir.path().join("gpt_padded_fat16.img");
        let sidecar = dir.path().join("gpt_padded_fat16.ffsrq");
        let manifest = dir.path().join("gpt_padded_fat16.ffsrqsm");

        // Embed a valid FAT16 volume (4,927 clusters) at offset 32 KiB inside a padded disk image.
        let slice_offset = 32 * 1024_u64;
        let fat_sectors = 5_000_u16;
        let slice_len = u64::from(fat_sectors) * 512;
        let serial = 0x5152_5354_u32;
        let mut boot = [0_u8; 512];
        boot[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        boot[3..11].copy_from_slice(b"FRANKEN ");
        boot[11..13].copy_from_slice(&512_u16.to_le_bytes());
        boot[13] = 1;
        boot[14..16].copy_from_slice(&1_u16.to_le_bytes());
        boot[16] = 2;
        boot[17..19].copy_from_slice(&512_u16.to_le_bytes());
        boot[19..21].copy_from_slice(&fat_sectors.to_le_bytes());
        boot[21] = 0xF8;
        boot[22..24].copy_from_slice(&20_u16.to_le_bytes());
        boot[38] = 0x29;
        boot[39..43].copy_from_slice(&serial.to_le_bytes());
        boot[43..54].copy_from_slice(b"SLICE16    ");
        boot[54..62].copy_from_slice(b"FAT16   ");
        boot[510..512].copy_from_slice(&[0x55, 0xAA]);

        let mut disk = File::create(&disk_img).unwrap();
        disk.set_len(slice_offset + slice_len + 16 * 1024).unwrap();
        disk.seek(SeekFrom::Start(slice_offset)).unwrap();
        std::io::Write::write_all(&mut disk, &boot).unwrap();
        drop(disk);

        let cli = Cli::try_parse_from([
            "ffs-image-repair",
            "protect-set",
            manifest.to_str().unwrap(),
            "--filesystem",
            "fat16",
            "--member",
            disk_img.to_str().unwrap(),
            sidecar.to_str().unwrap(),
            "--offset",
            &slice_offset.to_string(),
            "--length",
            &slice_len.to_string(),
            "--offline",
            "--require-native-binding",
        ])
        .unwrap();
        assert_eq!(run(cli).unwrap(), 0);
        let decoded = ffs_repair::sidecar::StorageSetManifest::decode(
            &std::fs::read(&manifest).unwrap(),
            TrustPolicy::AllowUnauthenticated,
        )
        .unwrap();
        assert_eq!(decoded.members[0].geometry.offset, slice_offset);
        assert_eq!(decoded.members[0].geometry.length, slice_len);
        // Shrink the native volume by a sector while retaining its backing,
        // serial and FAT kind. A padded partition can fit either layout.
        let mut smaller_boot = boot;
        smaller_boot[19..21].copy_from_slice(&(fat_sectors - 1).to_le_bytes());
        let smaller = FatGeometry::parse(&smaller_boot, slice_len).unwrap();
        let changed = NativeCommitBinding::from_fat_boot(&smaller, &smaller_boot, slice_len, false);
        assert_ne!(decoded.native_binding, changed);
        match decoded.native_binding {
            NativeCommitBinding::Fat {
                kind,
                volume_id,
                total_sectors,
                ..
            } => {
                assert_eq!(kind, "fat16");
                assert_eq!(volume_id, serial);
                assert_eq!(total_sectors, u64::from(fat_sectors));
            }
            other => panic!("expected NativeCommitBinding::Fat (fat16), got {other:?}"),
        }

        // Negative control: --offset is rejected on multi-member sets.
        let other_img = dir.path().join("second.img");
        std::fs::write(&other_img, vec![0_u8; 8192]).unwrap();
        let multi_cli = Cli::try_parse_from([
            "ffs-image-repair",
            "protect-set",
            dir.path().join("multi_off.ffsrqsm").to_str().unwrap(),
            "--filesystem",
            "raw",
            "--member",
            disk_img.to_str().unwrap(),
            dir.path().join("m1.ffsrq").to_str().unwrap(),
            "--member",
            other_img.to_str().unwrap(),
            dir.path().join("m2.ffsrq").to_str().unwrap(),
            "--offset",
            "4096",
            "--offline",
        ])
        .unwrap();
        assert!(run(multi_cli).is_err());
    }

    #[test]
    fn protect_set_rejects_invalid_ext4_member_mixes_and_unpaired_external_journal() {
        let dir = tempfile::tempdir().unwrap();
        let data_img = dir.path().join("ext4_extjnl.img");
        let log_img = dir.path().join("ext4_log.img");
        let extra_img = dir.path().join("ext4_extra.img");
        let data_rq = dir.path().join("ext4_extjnl.ffsrq");
        let log_rq = dir.path().join("ext4_log.ffsrq");
        let extra_rq = dir.path().join("ext4_extra.ffsrq");

        // Valid minimal ext4 superblock advertising an external journal (HAS_JOURNAL, journal_inum=0, journal_uuid!=0).
        let mut ext4_bytes = vec![0_u8; 8192];
        let sb =
            &mut ext4_bytes[EXT4_SUPERBLOCK_OFFSET..EXT4_SUPERBLOCK_OFFSET + EXT4_SUPERBLOCK_SIZE];
        sb[0x04..0x08].copy_from_slice(&2_u32.to_le_bytes()); // blocks_lo
        sb[0x18..0x1C].copy_from_slice(&2_u32.to_le_bytes()); // log_block_size -> 4096
        sb[0x38..0x3A].copy_from_slice(&ffs_types::EXT4_SUPER_MAGIC.to_le_bytes());
        sb[0x3A..0x3C].copy_from_slice(&1_u16.to_le_bytes()); // EXT4_VALID_FS
        sb[0x5C..0x60]
            .copy_from_slice(&ffs_ondisk::Ext4CompatFeatures::HAS_JOURNAL.0.to_le_bytes());
        sb[0x68..0x78].copy_from_slice(&[0x33_u8; 16]); // fs uuid
        sb[0xD0..0xE0].copy_from_slice(&[0xAB_u8; 16]); // external journal_uuid
        sb[0xE0..0xE4].copy_from_slice(&0_u32.to_le_bytes()); // journal_inum == 0 (external)
        std::fs::write(&data_img, &ext4_bytes).unwrap();
        std::fs::write(&log_img, [0x44_u8; 8192]).unwrap();
        std::fs::write(&extra_img, [0x55_u8; 8192]).unwrap();

        // 1. Two ext4 data members fail closed without publishing manifest or sidecars.
        let two_data_manifest = dir.path().join("two_data.ffsrqsm");
        let err = run(Cli::try_parse_from([
            "ffs-image-repair",
            "protect-set",
            two_data_manifest.to_str().unwrap(),
            "--filesystem",
            "ext4",
            "--member",
            data_img.to_str().unwrap(),
            data_rq.to_str().unwrap(),
            "--member",
            extra_img.to_str().unwrap(),
            extra_rq.to_str().unwrap(),
            "--offline",
        ])
        .unwrap())
        .unwrap_err();
        assert!(err.to_string().contains("one data member"), "{err}");
        assert!(!two_data_manifest.exists() && !data_rq.exists() && !extra_rq.exists());

        // 2. Special member on ext4 fails closed without publishing manifest or sidecars.
        let special_manifest = dir.path().join("special.ffsrqsm");
        let err = run(Cli::try_parse_from([
            "ffs-image-repair",
            "protect-set",
            special_manifest.to_str().unwrap(),
            "--filesystem",
            "ext4",
            "--member",
            data_img.to_str().unwrap(),
            data_rq.to_str().unwrap(),
            "--special-member",
            extra_img.to_str().unwrap(),
            extra_rq.to_str().unwrap(),
            "--offline",
        ])
        .unwrap())
        .unwrap_err();
        assert!(err.to_string().contains("special-device"), "{err}");
        assert!(!special_manifest.exists() && !data_rq.exists() && !extra_rq.exists());

        // 3. External-journal ext4 without --log-member fails closed.
        let unpaired_manifest = dir.path().join("unpaired.ffsrqsm");
        let err = run(Cli::try_parse_from([
            "ffs-image-repair",
            "protect-set",
            unpaired_manifest.to_str().unwrap(),
            "--filesystem",
            "ext4",
            "--member",
            data_img.to_str().unwrap(),
            data_rq.to_str().unwrap(),
            "--offline",
        ])
        .unwrap())
        .unwrap_err();
        assert!(err.to_string().contains("external journal"), "{err}");
        assert!(!unpaired_manifest.exists() && !data_rq.exists());

        // 4. Pairing the external-journal ext4 with --log-member succeeds and binds Ext4WithExternalLog.
        let paired_manifest = dir.path().join("paired.ffsrqsm");
        assert_eq!(
            run(Cli::try_parse_from([
                "ffs-image-repair",
                "protect-set",
                paired_manifest.to_str().unwrap(),
                "--filesystem",
                "ext4",
                "--member",
                data_img.to_str().unwrap(),
                data_rq.to_str().unwrap(),
                "--log-member",
                log_img.to_str().unwrap(),
                log_rq.to_str().unwrap(),
                "--offline",
                "--require-native-binding",
            ])
            .unwrap())
            .unwrap(),
            0
        );
        let decoded = ffs_repair::sidecar::StorageSetManifest::decode(
            &std::fs::read(&paired_manifest).unwrap(),
            TrustPolicy::AllowUnauthenticated,
        )
        .unwrap();
        assert_eq!(decoded.topology, StorageSetTopology::Ext4WithExternalLog);
        assert!(matches!(
            decoded.native_binding,
            NativeCommitBinding::Ext4 {
                uuid,
                journal_uuid,
                journal_inum: 0,
                ..
            } if uuid == [0x33_u8; 16] && journal_uuid == [0xAB_u8; 16]
        ));

        // 5. Internal-journal ext4 paired with --log-member fails closed without publishing artifacts.
        let internal_img = dir.path().join("ext4_internal_jnl.img");
        let internal_rq = dir.path().join("ext4_internal_jnl.ffsrq");
        let internal_log_rq = dir.path().join("ext4_internal_log.ffsrq");
        let internal_manifest = dir.path().join("internal_with_log.ffsrqsm");
        let mut internal_bytes = ext4_bytes;
        internal_bytes[EXT4_SUPERBLOCK_OFFSET + 0xE0..EXT4_SUPERBLOCK_OFFSET + 0xE4]
            .copy_from_slice(&8_u32.to_le_bytes()); // internal journal inode 8
        std::fs::write(&internal_img, &internal_bytes).unwrap();
        let err = run(Cli::try_parse_from([
            "ffs-image-repair",
            "protect-set",
            internal_manifest.to_str().unwrap(),
            "--filesystem",
            "ext4",
            "--member",
            internal_img.to_str().unwrap(),
            internal_rq.to_str().unwrap(),
            "--log-member",
            log_img.to_str().unwrap(),
            internal_log_rq.to_str().unwrap(),
            "--offline",
        ])
        .unwrap())
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("does not declare an external journal"),
            "{err}"
        );
        assert!(!internal_manifest.exists() && !internal_rq.exists() && !internal_log_rq.exists());
    }
}
