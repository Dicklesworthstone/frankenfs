//! Unified six-format operator CLI routing, bounded MBR/GPT partition slice
//! discovery, native FAT formatting, NTFS alternate data stream inspection, and
//! ZFS pool/dataset inspection (`bd-unified-six-format-cli-partitions-and-doc-truth-x9kjz`).

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use asupersync::Cx;
use clap::{Args, Subcommand};
use ffs::{
    ImageSource, PartitionByteDevice, ReadOnlyBackend, ReadOnlyFs, ReadOnlyOpenOptions,
    ReadWriteBackend, ReadWriteOpenOptions, ZfsMissingMembers, ZfsReadOptions, ZfsRootSelection,
    ZfsWriteSelection, discover_partitions, open_partition_read_only, open_read_only,
    open_read_write,
};
use ffs_block::io_engine::VolumeAccess;
use ffs_block::{ByteBlockDevice, ByteDevice};
use ffs_core::{
    BtrfsMountSelection, DetectedFilesystem, Ext4JournalReplayMode, FileType, FsFlavor,
    FsFormatKind, FsOps, OpenFs, OpenOptions, RequestOp, RequestScope,
    detect_all_filesystems_at_path, detect_all_filesystems_on_device,
};
use ffs_error::FfsError;
use ffs_ondisk::fat::FatOemCodePage;
use ffs_ondisk::ntfs::{DATA, NtfsValue};
use ffs_ondisk::partition::{
    MAX_GPT_PARTITIONS, PartUuid, PartitionEntry, PartitionParseOptions, PartitionScheme,
    PartitionSelector, SyntheticGptPartitionSpec, write_gpt_partition_table,
};
use ffs_ondisk::zfs::{
    DATA_OFFSET, Endian, LABEL_BYTES, LABEL_CONFIG_BYTES, LABEL_CONFIG_OFFSET,
    UBERBLOCK_RING_BYTES, UBERBLOCK_RING_OFFSET, checksum as zfs_checksum, label_offsets,
};
use ffs_repair::scrub::{Ext4SuperblockValidator, Scrubber, Severity};
use ffs_types::InodeNumber;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tracing::info;

use crate::{
    Ext4OrphanDiagnosticsOutput, FreeSpaceMismatch, FsckCommandOptions, InfoCommandOptions,
    InspectOutput, MountCmdOptions, MountRuntimeMode, ScrubFindingOutput, ScrubOutput,
    choose_btrfs_scrub_block_size, cli_cx, count_blocks_at_severity_or_higher,
    ext4_quota_inodes_for_output, mkfs_cmd, print_scrub_output, scrub_validator,
};

/// Global CLI selector and admission flags shared across all six-format subcommands.
#[derive(Debug, Clone, Default, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "CLI global admission switches map 1:1 to explicit operator flags"
)]
pub struct SixFormatCliArgs {
    /// Select a validated MBR or GPT partition slice (`1`, `<partuuid>`, or `label:<name>`).
    #[arg(long, global = true, value_name = "SELECTOR")]
    pub partition: Option<String>,
    /// Allow falling back to the backup GPT header when the primary GPT fails CRC validation.
    #[arg(long = "allow-backup-gpt", global = true)]
    pub allow_backup_gpt: bool,
    /// Acknowledge that the backing image is offline and not concurrently modified by external writers.
    #[arg(long = "offline-image", global = true)]
    pub offline_image: bool,
    /// Admit a verified volatile NTFS `$LogFile` recovery view without mutating the backing image.
    #[arg(long = "recover-logfile", global = true)]
    pub recover_logfile: bool,
    /// Use NTFS `$I30` branch-selective lookup instead of full sibling verification.
    #[arg(long = "ntfs-indexed-lookup", global = true)]
    pub ntfs_indexed_lookup: bool,
    /// Project native NTFS SIDs to host IDs on `mount --rw`, including native chmod/chown.
    #[arg(long = "sid-map", global = true)]
    pub sid_map: bool,
    /// Enforce native NTFS DACLs on `mount --rw`; also enables SID projection.
    #[arg(long = "enforce-acl", global = true)]
    pub enforce_acl: bool,
    /// Explicit NTFS `<uid>=<SID>` mapping for `mount --rw` (repeatable).
    #[arg(long = "uid-map", global = true, value_name = "UID=SID")]
    pub uid_maps: Vec<String>,
    /// Explicit NTFS `<gid>=<SID>` mapping for `mount --rw` (repeatable).
    #[arg(long = "gid-map", global = true, value_name = "GID=SID")]
    pub gid_maps: Vec<String>,
    /// Automatically select the highest-TXG active/exported ZFS uberblock across labels.
    #[arg(long = "zfs-auto-import", global = true)]
    pub zfs_auto_import: bool,
    /// Bind ZFS pool selection to an explicit nonzero pool GUID.
    #[arg(long = "pool-guid", global = true, value_name = "GUID")]
    pub pool_guid: Option<u64>,
    /// Explicit ZFS vdev label index (`0..=3`) for candidate selection.
    #[arg(long = "zfs-label", global = true, value_name = "INDEX")]
    pub zfs_label: Option<usize>,
    /// Explicit ZFS uberblock ring slot index for candidate selection.
    #[arg(long = "zfs-slot", global = true, value_name = "SLOT")]
    pub zfs_slot: Option<usize>,
    /// Additional immutable ZFS vdev member image (repeatable).
    #[arg(long = "zfs-member", global = true, value_name = "PATH")]
    pub zfs_members: Vec<PathBuf>,
    /// Explicitly absent ZFS mirror child GUID (repeatable).
    #[arg(long = "missing-mirror-member", global = true, value_name = "GUID")]
    pub missing_mirror_members: Vec<u64>,
    /// Explicitly absent ZFS RAIDZ child GUID (repeatable).
    #[arg(long = "missing-raidz-member", global = true, value_name = "GUID")]
    pub missing_raidz_members: Vec<u64>,
    /// Relative ZFS head dataset name inside the pool (empty = pool root).
    #[arg(long = "zfs-dataset", global = true, value_name = "DATASET")]
    pub zfs_dataset: Option<String>,
    /// ZFS snapshot name within the selected head dataset.
    #[arg(long = "zfs-snapshot", global = true, value_name = "SNAPSHOT")]
    pub zfs_snapshot: Option<String>,
    /// Replay uncommitted ZFS ZIL records into a volatile read-only overlay.
    #[arg(long = "zfs-replay-zil", global = true)]
    pub zfs_replay_zil: bool,
    /// Host file containing the selected ZFS dataset's exact 32-byte raw wrapping key.
    #[arg(long, global = true, value_name = "PATH", conflicts_with_all = ["zfs_key_hex_file", "zfs_passphrase_file"])]
    pub zfs_key_file: Option<PathBuf>,
    /// Host file containing 64 ASCII hexadecimal digits for the selected ZFS dataset.
    #[arg(long, global = true, value_name = "PATH", conflicts_with_all = ["zfs_key_file", "zfs_passphrase_file"])]
    pub zfs_key_hex_file: Option<PathBuf>,
    /// Host file containing the selected ZFS dataset's 8..=512-byte passphrase.
    #[arg(long, global = true, value_name = "PATH", conflicts_with_all = ["zfs_key_file", "zfs_key_hex_file"])]
    pub zfs_passphrase_file: Option<PathBuf>,
}

impl SixFormatCliArgs {
    #[must_use]
    pub const fn partition_parse_options(&self) -> PartitionParseOptions {
        PartitionParseOptions {
            logical_block_bytes: 512,
            max_gpt_entries: MAX_GPT_PARTITIONS,
            allow_backup_gpt_fallback: self.allow_backup_gpt,
        }
    }

    pub fn partition_selector(&self) -> Result<Option<PartitionSelector>> {
        self.partition
            .as_deref()
            .map(|raw| {
                PartitionSelector::from_str(raw)
                    .map_err(|err| anyhow::anyhow!("invalid --partition selector {raw:?}: {err}"))
            })
            .transpose()
    }

    #[must_use]
    pub fn has_zfs_flags(&self) -> bool {
        self.zfs_auto_import
            || self.pool_guid.is_some()
            || self.zfs_label.is_some()
            || self.zfs_slot.is_some()
            || !self.zfs_members.is_empty()
            || !self.missing_mirror_members.is_empty()
            || !self.missing_raidz_members.is_empty()
            || self.zfs_dataset.is_some()
            || self.zfs_snapshot.is_some()
            || self.zfs_replay_zil
            || self.zfs_key_file.is_some()
            || self.zfs_key_hex_file.is_some()
            || self.zfs_passphrase_file.is_some()
    }

    #[must_use]
    pub const fn has_ntfs_flags(&self) -> bool {
        self.recover_logfile || self.ntfs_indexed_lookup || self.has_ntfs_security_flags()
    }

    #[must_use]
    pub const fn has_ntfs_security_flags(&self) -> bool {
        self.sid_map || self.enforce_acl || !self.uid_maps.is_empty() || !self.gid_maps.is_empty()
    }

    pub fn validate_ntfs_security_command(
        &self,
        writable_mount: bool,
        allow_other: bool,
    ) -> Result<()> {
        if self.has_ntfs_security_flags() && !writable_mount {
            bail!(
                "NTFS SID/ACL flags (--sid-map, --enforce-acl, --uid-map, --gid-map) require mount --rw"
            );
        }
        if self.has_ntfs_security_flags() && allow_other {
            bail!(
                "NTFS SID/ACL mounts cannot use --allow-other: native policy uses the mount caller's identity"
            );
        }
        Ok(())
    }

    pub fn validate_format_compatibility(&self, kind: FsFormatKind) -> Result<()> {
        if self.has_ntfs_flags() && kind != FsFormatKind::Ntfs {
            bail!(
                "NTFS flags (--recover-logfile, --ntfs-indexed-lookup and SID/ACL mappings) are only valid for NTFS images (detected {})",
                kind.as_str()
            );
        }
        if self.has_zfs_flags() && kind != FsFormatKind::Zfs {
            bail!(
                "ZFS pool/dataset flags are only valid for ZFS images (detected {})",
                kind.as_str()
            );
        }
        if matches!(kind, FsFormatKind::Ntfs | FsFormatKind::Zfs) && !self.offline_image {
            bail!(
                "--offline-image is required for {} operations; advisory file locks do not exclude external OS/hypervisor writers",
                kind.as_str()
            );
        }
        Ok(())
    }

    pub fn build_zfs_read_options(&self) -> Result<ZfsReadOptions> {
        self.validate_format_compatibility(FsFormatKind::Zfs)?;
        if !self.missing_mirror_members.is_empty() && !self.missing_raidz_members.is_empty() {
            bail!("--missing-mirror-member and --missing-raidz-member are mutually exclusive");
        }
        let missing = if !self.missing_mirror_members.is_empty() {
            ZfsMissingMembers::Mirror(self.missing_mirror_members.clone())
        } else if !self.missing_raidz_members.is_empty() {
            ZfsMissingMembers::Raidz(self.missing_raidz_members.clone())
        } else {
            ZfsMissingMembers::None
        };
        let root = match (self.pool_guid, self.zfs_label, self.zfs_slot) {
            (Some(pool_guid), Some(label), Some(slot)) => ZfsRootSelection::Candidate {
                pool_guid,
                label,
                slot,
            },
            (Some(pool_guid), None, None) => ZfsRootSelection::Pool(pool_guid),
            (None, None, None) => ZfsRootSelection::Auto,
            _ => bail!(
                "explicit ZFS candidate selection requires all three of --pool-guid, --zfs-label, and --zfs-slot"
            ),
        };
        let dataset = parse_zfs_dataset_components(self.zfs_dataset.as_deref().unwrap_or(""))?;
        let additional_images = self
            .zfs_members
            .iter()
            .map(|member| ImageSource {
                path: member.clone(),
                offset: 0,
                length: None,
            })
            .collect();
        Ok(ZfsReadOptions {
            additional_images,
            root,
            dataset,
            snapshot: self.zfs_snapshot.as_ref().map(|s| s.as_bytes().to_vec()),
            replay_zil: self.zfs_replay_zil,
            missing,
            key_material: self.load_zfs_key_material()?,
            keyring: ffs_zfs::ZfsKeyRing::default(),
        })
    }

    fn load_zfs_key_material(&self) -> Result<Option<ffs_zfs::ZfsKeyMaterial>> {
        crate::zfs_key_files::load_key_material_from_files(
            self.zfs_key_file.as_deref(),
            self.zfs_key_hex_file.as_deref(),
            self.zfs_passphrase_file.as_deref(),
        )
    }

    pub fn build_read_only_options(
        &self,
        kind: FsFormatKind,
        btrfs_root: Option<BtrfsMountSelection>,
        btrfs_devices: &[PathBuf],
        uid: u32,
        gid: u32,
    ) -> Result<ReadOnlyOpenOptions> {
        self.validate_format_compatibility(kind)?;
        self.validate_ntfs_security_command(false, false)?;
        let partition = self.partition_selector()?;
        let backend = match kind {
            FsFormatKind::Ext4 => ReadOnlyBackend::Ext4 {
                external_journal: None,
            },
            FsFormatKind::Btrfs => ReadOnlyBackend::Btrfs {
                root: btrfs_root.unwrap_or(BtrfsMountSelection::DefaultRoot),
                additional_devices: btrfs_devices
                    .iter()
                    .map(|path| ImageSource {
                        path: path.clone(),
                        offset: 0,
                        length: None,
                    })
                    .collect(),
            },
            FsFormatKind::Fat16 | FsFormatKind::Fat32 => ReadOnlyBackend::Fat {
                oem_code_page: FatOemCodePage::Ascii,
            },
            FsFormatKind::Ntfs => ReadOnlyBackend::Ntfs {
                indexed_lookup: self.ntfs_indexed_lookup,
                recover_logfile: self.recover_logfile,
            },
            FsFormatKind::Zfs => ReadOnlyBackend::Zfs(self.build_zfs_read_options()?),
        };
        Ok(ReadOnlyOpenOptions {
            offset: 0,
            length: None,
            partition,
            allow_backup_gpt: self.allow_backup_gpt,
            uid,
            gid,
            backend,
            budget: ffs::ResourceBudget::default(),
        })
    }

    pub fn build_read_write_options(
        &self,
        kind: FsFormatKind,
        btrfs_root: Option<BtrfsMountSelection>,
        btrfs_devices: &[PathBuf],
        uid: u32,
        gid: u32,
    ) -> Result<ReadWriteOpenOptions> {
        self.validate_format_compatibility(kind)?;
        if !self.offline_image {
            bail!(
                "--offline-image is required when mounting {} images read-write",
                kind.as_str()
            );
        }
        let partition = self.partition_selector()?;
        let backend = match kind {
            FsFormatKind::Ext4 => ReadWriteBackend::Ext4,
            FsFormatKind::Btrfs => {
                if !btrfs_devices.is_empty() {
                    bail!(
                        "--rw mount via six-format/partition facade only supports single-device Btrfs images (additional --btrfs-device paths require read-only mount)"
                    );
                }
                ReadWriteBackend::Btrfs {
                    root: btrfs_root.unwrap_or(BtrfsMountSelection::DefaultRoot),
                }
            }
            FsFormatKind::Fat16 | FsFormatKind::Fat32 => ReadWriteBackend::Fat {
                oem_code_page: FatOemCodePage::Ascii,
            },
            FsFormatKind::Ntfs => {
                if self.recover_logfile {
                    bail!(
                        "--recover-logfile is a read-only volatile overlay flag; recover an offline NTFS image first before --rw mount"
                    );
                }
                if self.ntfs_indexed_lookup {
                    bail!(
                        "--ntfs-indexed-lookup is a read-only lookup optimization flag and is refused on --rw NTFS mounts"
                    );
                }
                ReadWriteBackend::Ntfs {
                    recover_dirty: false,
                    security_policy: Some(crate::ntfs_mount_policy::build_mount_sid_policy(
                        uid,
                        gid,
                        self.sid_map,
                        self.enforce_acl,
                        &self.uid_maps,
                        &self.gid_maps,
                    )?),
                }
            }
            FsFormatKind::Zfs => {
                if self.zfs_auto_import
                    || self.zfs_replay_zil
                    || self.zfs_snapshot.is_some()
                    || !self.missing_mirror_members.is_empty()
                    || !self.missing_raidz_members.is_empty()
                {
                    bail!(
                        "--rw ZFS mount refuses --zfs-auto-import, --zfs-replay-zil, --zfs-snapshot, and degraded missing-member modes"
                    );
                }
                let (Some(pool_guid), Some(label), Some(slot)) =
                    (self.pool_guid, self.zfs_label, self.zfs_slot)
                else {
                    bail!(
                        "--rw ZFS mount requires explicit --pool-guid, --zfs-label, and --zfs-slot admission"
                    );
                };
                let dataset =
                    parse_zfs_dataset_components(self.zfs_dataset.as_deref().unwrap_or(""))?;
                let additional_images = self
                    .zfs_members
                    .iter()
                    .map(|member| ImageSource {
                        path: member.clone(),
                        offset: 0,
                        length: None,
                    })
                    .collect();
                ReadWriteBackend::Zfs(ZfsWriteSelection {
                    pool_guid,
                    label,
                    slot,
                    dataset,
                    additional_images,
                    mount_options: ffs_zfs::ZfsMountWriteOptions {
                        allow_mode_and_owner_setattr: true,
                    },
                    key_material: self.load_zfs_key_material()?,
                    keyring: ffs_zfs::ZfsKeyRing::default(),
                })
            }
        };
        Ok(ReadWriteOpenOptions {
            offline_image: true,
            allow_write: true,
            offset: 0,
            length: None,
            partition,
            allow_backup_gpt: self.allow_backup_gpt,
            uid,
            gid,
            backend,
        })
    }
}

#[derive(Debug, Subcommand)]
pub enum PoolCommand {
    /// Inspect ZFS vdev labels and checksum-valid uberblock candidates.
    Inspect {
        /// Path to the ZFS image or partitioned whole-disk image.
        image: PathBuf,
        /// Output in JSON format.
        #[arg(long)]
        json: bool,
    },
    /// Show read-only ZFS pool status, active TXG, and dataset count.
    Status {
        /// Path to the ZFS image or partitioned whole-disk image.
        image: PathBuf,
        /// Output in JSON format.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum DatasetCommand {
    /// List ZFS head datasets beneath the selected pool MOS.
    List {
        /// Path to the ZFS image or partitioned whole-disk image.
        image: PathBuf,
        /// Output in JSON format.
        #[arg(long)]
        json: bool,
    },
    /// List snapshots of a ZFS head dataset.
    Snapshots {
        /// Path to the ZFS image or partitioned whole-disk image.
        image: PathBuf,
        /// Relative ZFS head dataset name (empty = pool root).
        #[arg(long, default_value = "")]
        dataset: String,
        /// Output in JSON format.
        #[arg(long)]
        json: bool,
    },
    /// Scrub allocated DMU blocks of a ZFS dataset or snapshot without mutating the image.
    Scrub {
        /// Path to the ZFS image or partitioned whole-disk image.
        image: PathBuf,
        /// Relative ZFS head dataset name (empty = pool root).
        #[arg(long, default_value = "")]
        dataset: String,
        /// Optional snapshot name within the selected dataset.
        #[arg(long)]
        snapshot: Option<String>,
        /// Also verify ordinary DVA copies and RAIDZ parity columns.
        #[arg(long)]
        verify_redundancy: bool,
        /// Output in JSON format.
        #[arg(long)]
        json: bool,
    },
}

#[must_use]
pub fn partition_id_label(entry: Option<&PartitionEntry>) -> String {
    entry.map_or_else(
        || "whole_image".to_owned(),
        |part| {
            part.label.as_ref().map_or_else(
                || {
                    part.part_uuid.map_or_else(
                        || format!("p{}", part.index),
                        |uuid| format!("p{}:{uuid}", part.index),
                    )
                },
                |label| format!("p{}:{label}", part.index),
            )
        },
    )
}

/// Maximum backing-image size (64 MiB) hashed inline before/after read-only CLI
/// commands solely for `six_format_router_complete` telemetry. Larger regular
/// files (e.g., 1 GiB+ images) and block devices skip full-image SHA-256
/// telemetry so `ffs mount` / `info` / `inspect` startup and unmount stay O(1).
pub const ROUTER_TELEMETRY_SHA256_MAX_BYTES: u64 = 64 * 1024 * 1024;

pub fn sha256_regular_file(path: &Path) -> Option<[u8; 32]> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize().into())
}

pub fn sha256_regular_file_for_telemetry(path: &Path) -> Option<[u8; 32]> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > ROUTER_TELEMETRY_SHA256_MAX_BYTES {
        return None;
    }
    sha256_regular_file(path)
}

pub fn emit_router_telemetry(
    command: &'static str,
    format: &'static str,
    partition: Option<&PartitionEntry>,
    capability_admitted: bool,
    before_sha256: Option<[u8; 32]>,
    image_path: &Path,
) {
    let partition_id = partition_id_label(partition);
    if let Some(before) = before_sha256 {
        let after_sha256 = sha256_regular_file_for_telemetry(image_path);
        let backing_unchanged = after_sha256 == Some(before);
        info!(
            target: "ffs::cli::router",
            command,
            format,
            partition_id = %partition_id,
            capability_admitted,
            backing_sha256_unchanged = backing_unchanged,
            "six_format_router_complete"
        );
    } else {
        info!(
            target: "ffs::cli::router",
            command,
            format,
            partition_id = %partition_id,
            capability_admitted,
            "six_format_router_complete"
        );
    }
}

pub fn detect_target_format(
    cx: &Cx,
    path: &Path,
    six: &SixFormatCliArgs,
) -> Result<(
    FsFormatKind,
    DetectedFilesystem,
    Option<PartitionEntry>,
    Option<PartitionByteDevice>,
)> {
    if let Some(selector) = six.partition_selector()? {
        let (_table, part_dev) =
            open_partition_read_only(cx, path, &selector, &six.partition_parse_options())
                .with_context(|| {
                    format!(
                        "failed to select partition {:?} in {}",
                        six.partition,
                        path.display()
                    )
                })?;
        let entry = part_dev.entry().clone();
        let detected = detect_all_filesystems_on_device(cx, &part_dev).with_context(|| {
            format!(
                "failed to detect filesystem in partition #{} of {}",
                entry.index,
                path.display()
            )
        })?;
        Ok((detected.kind(), detected, Some(entry), Some(part_dev)))
    } else {
        let detected = detect_all_filesystems_at_path(cx, path)
            .with_context(|| format!("failed to detect filesystem in {}", path.display()))?;
        Ok((detected.kind(), detected, None, None))
    }
}

pub fn parse_zfs_dataset_components(name: &str) -> Result<Vec<Vec<u8>>> {
    if name.is_empty() {
        return Ok(Vec::new());
    }
    if name.len() > 65_536 {
        bail!("ZFS dataset path is too long");
    }
    let mut out = Vec::new();
    for part in name.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.contains(['\0', '@', '#']) {
            bail!(
                "expected a relative ZFS head dataset name (e.g. 'app/db'), not a snapshot or host path"
            );
        }
        out.push(part.as_bytes().to_vec());
        if out.len() > 64 {
            bail!("ZFS dataset path exceeds 64 components");
        }
    }
    Ok(out)
}

#[derive(Debug, Serialize)]
struct PartitionRowOutput {
    index: u32,
    scheme: &'static str,
    start_lba: u64,
    end_lba_inclusive: u64,
    start_byte: u64,
    byte_len: u64,
    mbr_type: Option<String>,
    mbr_bootable: bool,
    type_guid: Option<String>,
    part_uuid: Option<String>,
    label: Option<String>,
    filesystem: Option<String>,
}

#[derive(Debug, Serialize)]
struct PartitionTableOutput {
    image: String,
    scheme: &'static str,
    logical_block_bytes: u32,
    disk_guid: Option<String>,
    used_backup_gpt: bool,
    partitions: Vec<PartitionRowOutput>,
}

const fn partition_scheme_str(scheme: PartitionScheme) -> &'static str {
    match scheme {
        PartitionScheme::Mbr => "mbr",
        PartitionScheme::Gpt => "gpt",
    }
}

pub fn partitions_cmd(path: &Path, json: bool, six: &SixFormatCliArgs) -> Result<()> {
    let cx = cli_cx();
    let before = sha256_regular_file_for_telemetry(path);
    let opts = six.partition_parse_options();
    let table = discover_partitions(&cx, path, &opts)
        .with_context(|| format!("failed to discover partition table in {}", path.display()))?;
    let mut rows = Vec::with_capacity(table.partitions.len());
    for entry in &table.partitions {
        let selector = PartitionSelector::Index(entry.index);
        let fs_kind = open_partition_read_only(&cx, path, &selector, &opts)
            .ok()
            .and_then(|(_, dev)| detect_all_filesystems_on_device(&cx, &dev).ok())
            .map(|detected| detected.kind().as_str().to_owned());
        rows.push(PartitionRowOutput {
            index: entry.index,
            scheme: partition_scheme_str(entry.scheme),
            start_lba: entry.start_lba,
            end_lba_inclusive: entry.end_lba_inclusive,
            start_byte: entry.start_byte,
            byte_len: entry.byte_len,
            mbr_type: entry.mbr_type.map(|code| format!("0x{code:02x}")),
            mbr_bootable: entry.mbr_bootable,
            type_guid: entry.type_guid.map(|g| g.to_string()),
            part_uuid: entry.part_uuid.map(|g| g.to_string()),
            label: entry.label.clone(),
            filesystem: fs_kind,
        });
    }
    let output = PartitionTableOutput {
        image: path.display().to_string(),
        scheme: partition_scheme_str(table.scheme),
        logical_block_bytes: table.logical_block_bytes,
        disk_guid: table.disk_guid.map(|g| g.to_string()),
        used_backup_gpt: table.used_backup_gpt_header,
        partitions: rows,
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&output).context("serialize partition table")?
        );
    } else {
        println!(
            "Partition table: {} (sector={}B, entries={}, backup_gpt={})",
            output.scheme,
            output.logical_block_bytes,
            output.partitions.len(),
            output.used_backup_gpt
        );
        for row in &output.partitions {
            println!(
                "  #{:<3} lba={}..={} start={}B len={}B fs={} uuid={} label={}",
                row.index,
                row.start_lba,
                row.end_lba_inclusive,
                row.start_byte,
                row.byte_len,
                row.filesystem.as_deref().unwrap_or("unknown"),
                row.part_uuid.as_deref().unwrap_or("-"),
                row.label.as_deref().unwrap_or("-"),
            );
        }
    }
    emit_router_telemetry("partitions", output.scheme, None, true, before, path);
    Ok(())
}

pub fn inspect_partitioned_cmd(
    path: &Path,
    json: bool,
    list_subvolumes: bool,
    list_snapshots: bool,
    six: &SixFormatCliArgs,
) -> Result<()> {
    let cx = cli_cx();
    let before = sha256_regular_file_for_telemetry(path);
    let (kind, detected, part_entry, part_dev) = detect_target_format(&cx, path, six)?;
    six.validate_format_compatibility(kind)?;
    let part_dev = part_dev.context("partitioned inspect requires --partition")?;
    let open_opts = OpenOptions {
        ext4_journal_replay_mode: Ext4JournalReplayMode::SimulateOverlay,
        ..OpenOptions::default()
    };

    if list_subvolumes || list_snapshots {
        if !matches!(detected, DetectedFilesystem::Btrfs(_)) {
            bail!("--subvolumes and --snapshots are only supported for btrfs images");
        }
        let fs = OpenFs::from_devices(
            &cx,
            Box::new(part_dev),
            &open_opts,
            VolumeAccess::ReadOnly,
            None,
            Vec::new(),
        )
        .context("open partitioned btrfs slice")?;
        let root_entries = fs
            .walk_btrfs_root_tree(&cx)
            .context("walk btrfs root tree")?;
        if list_subvolumes {
            let subvols = ffs_btrfs::enumerate_subvolumes(&root_entries);
            if json {
                let rows: Vec<_> = subvols
                    .iter()
                    .map(|s| {
                        serde_json::json!({
                            "id": s.id,
                            "parent_id": s.parent_id,
                            "name": s.name,
                            "generation": s.generation,
                            "read_only": s.read_only,
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                println!("Subvolumes ({} found):", subvols.len());
                for s in &subvols {
                    println!(
                        "  id={} parent={} gen={} ro={} name={}",
                        s.id, s.parent_id, s.generation, s.read_only, s.name
                    );
                }
            }
        }
        if list_snapshots {
            let snaps = ffs_btrfs::enumerate_snapshots(&root_entries);
            if json {
                let rows: Vec<_> = snaps
                    .iter()
                    .map(|s| {
                        serde_json::json!({
                            "id": s.id,
                            "source_id": s.source_id,
                            "name": s.name,
                            "generation": s.generation,
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                println!("Snapshots ({} found):", snaps.len());
                for s in &snaps {
                    println!(
                        "  id={} source={} gen={} name={}",
                        s.id, s.source_id, s.generation, s.name
                    );
                }
            }
        }
        emit_router_telemetry(
            "inspect",
            kind.as_str(),
            part_entry.as_ref(),
            true,
            before,
            path,
        );
        return Ok(());
    }

    let output = match &detected {
        DetectedFilesystem::Ext4(sb) => {
            let open_fs = OpenFs::from_devices(
                &cx,
                Box::new(part_dev),
                &open_opts,
                VolumeAccess::ReadOnly,
                None,
                Vec::new(),
            )
            .context("open partitioned ext4 slice")?;
            let summary = open_fs.free_space_summary(&cx)?;
            let orphans = open_fs.read_ext4_orphan_list(&cx)?;
            let orphan_diagnostics =
                (!orphans.inodes.is_empty()).then(|| Ext4OrphanDiagnosticsOutput {
                    count: u32::try_from(orphans.count()).unwrap_or(u32::MAX),
                    sample_inodes: orphans.inodes.iter().take(16).map(|ino| ino.0).collect(),
                });
            let mismatch =
                (summary.blocks_mismatch || summary.inodes_mismatch).then_some(FreeSpaceMismatch {
                    gd_free_blocks: summary.gd_free_blocks_total,
                    gd_free_inodes: summary.gd_free_inodes_total,
                });
            InspectOutput::Ext4 {
                block_size: sb.block_size,
                inodes_count: sb.inodes_count,
                blocks_count: sb.blocks_count,
                volume_name: sb.volume_name.clone(),
                free_blocks_total: summary.free_blocks_total,
                free_inodes_total: summary.free_inodes_total,
                quota_inodes: ext4_quota_inodes_for_output(sb),
                free_space_mismatch: mismatch,
                orphan_diagnostics,
            }
        }
        DetectedFilesystem::Btrfs(sb) => InspectOutput::Btrfs {
            sectorsize: sb.sectorsize,
            nodesize: sb.nodesize,
            generation: sb.generation,
            label: sb.label.clone(),
        },
        DetectedFilesystem::Fat16(fat) => InspectOutput::Fat16 {
            sector_bytes: fat.sector_bytes,
            cluster_bytes: fat.cluster_bytes,
            cluster_count: fat.cluster_count,
            volume_bytes: fat.volume_bytes,
            fat_count: fat.fat_count,
            active_fat: fat.active_fat,
            mirrored: fat.mirrored,
        },
        DetectedFilesystem::Fat32(fat) => InspectOutput::Fat32 {
            sector_bytes: fat.sector_bytes,
            cluster_bytes: fat.cluster_bytes,
            cluster_count: fat.cluster_count,
            volume_bytes: fat.volume_bytes,
            fat_count: fat.fat_count,
            active_fat: fat.active_fat,
            mirrored: fat.mirrored,
            root_cluster: fat.root_cluster,
            fs_info_sector: fat.fs_info_sector,
            backup_boot_sector: fat.backup_boot_sector,
        },
        DetectedFilesystem::Ntfs(ntfs) => InspectOutput::Ntfs {
            sector_bytes: ntfs.sector_bytes,
            cluster_bytes: ntfs.cluster_bytes,
            volume_bytes: ntfs.volume_bytes,
            cluster_count: ntfs.cluster_count,
            mft_cluster: ntfs.mft_cluster,
            mirror_cluster: ntfs.mirror_cluster,
            record_bytes: ntfs.record_bytes,
            index_bytes: ntfs.index_bytes,
            serial: ntfs.serial,
        },
        DetectedFilesystem::Zfs(zfs) => InspectOutput::Zfs {
            valid_labels: zfs.valid_labels,
            pool_name: zfs.pool_name.clone(),
            pool_guid: zfs.pool_guid.map(|g| g.to_string()),
            leaf_guid: zfs.leaf_guid.map(|g| g.to_string()),
            version: zfs.version,
            state: zfs.state,
            config_txg: zfs.config_txg,
            vdev_type: zfs.vdev_type.clone(),
            highest_uberblock_txg: zfs.highest_uberblock_txg,
            candidate_uberblocks: zfs.candidate_uberblocks,
        },
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        crate::cmd_inspect::print_inspect_output(&output);
    }
    emit_router_telemetry(
        "inspect",
        kind.as_str(),
        part_entry.as_ref(),
        true,
        before,
        path,
    );
    Ok(())
}

pub fn maybe_route_info_cmd(
    path: &PathBuf,
    options: InfoCommandOptions,
    six: &SixFormatCliArgs,
) -> Result<bool> {
    let cx = cli_cx();
    let before = sha256_regular_file_for_telemetry(path);
    let (kind, detected, part_entry, _part_dev) = detect_target_format(&cx, path, six)?;
    six.validate_format_compatibility(kind)?;
    if part_entry.is_none() && matches!(kind, FsFormatKind::Ext4 | FsFormatKind::Btrfs) {
        return Ok(false);
    }

    let ro_opts = six.build_read_only_options(kind, None, &[], 0, 0)?;
    let opened = open_read_only(&cx, path, &ro_opts)
        .with_context(|| format!("failed to open {} for info", path.display()))?;
    let mut scope = RequestScope::empty();
    let stat = opened
        .filesystem
        .statfs(&cx, &mut scope, InodeNumber(1))
        .context("statfs root for info")?;

    let partition_json = part_entry.as_ref().map(|entry| {
        serde_json::json!({
            "index": entry.index,
            "scheme": partition_scheme_str(entry.scheme),
            "start_byte": entry.start_byte,
            "byte_len": entry.byte_len,
            "part_uuid": entry.part_uuid.map(|u| u.to_string()),
            "label": entry.label,
        })
    });

    let details = match &detected {
        DetectedFilesystem::Ext4(sb) => serde_json::json!({
            "block_size": sb.block_size,
            "blocks_count": sb.blocks_count,
            "inodes_count": sb.inodes_count,
            "volume_name": sb.volume_name,
        }),
        DetectedFilesystem::Btrfs(sb) => serde_json::json!({
            "sectorsize": sb.sectorsize,
            "nodesize": sb.nodesize,
            "generation": sb.generation,
            "label": sb.label,
        }),
        DetectedFilesystem::Fat16(fat) => serde_json::json!({
            "sector_bytes": fat.sector_bytes,
            "cluster_bytes": fat.cluster_bytes,
            "cluster_count": fat.cluster_count,
            "volume_bytes": fat.volume_bytes,
            "fat_count": fat.fat_count,
            "mirrored": fat.mirrored,
        }),
        DetectedFilesystem::Fat32(fat) => serde_json::json!({
            "sector_bytes": fat.sector_bytes,
            "cluster_bytes": fat.cluster_bytes,
            "cluster_count": fat.cluster_count,
            "volume_bytes": fat.volume_bytes,
            "root_cluster": fat.root_cluster,
            "fs_info_sector": fat.fs_info_sector,
            "backup_boot_sector": fat.backup_boot_sector,
        }),
        DetectedFilesystem::Ntfs(ntfs) => {
            let (vol_flags, logfile_recovered) = opened.ntfs_volume().map_or((0, false), |v| {
                (v.volume_flags, v.logfile_recovery.is_some())
            });
            serde_json::json!({
                "sector_bytes": ntfs.sector_bytes,
                "cluster_bytes": ntfs.cluster_bytes,
                "cluster_count": ntfs.cluster_count,
                "volume_bytes": ntfs.volume_bytes,
                "mft_cluster": ntfs.mft_cluster,
                "mirror_cluster": ntfs.mirror_cluster,
                "record_bytes": ntfs.record_bytes,
                "serial": format!("0x{:016x}", ntfs.serial),
                "volume_flags": vol_flags,
                "logfile_recovered": logfile_recovered,
            })
        }
        DetectedFilesystem::Zfs(zfs) => serde_json::json!({
            "pool_name": zfs.pool_name,
            "pool_guid": zfs.pool_guid.map(|g| g.to_string()),
            "leaf_guid": zfs.leaf_guid.map(|g| g.to_string()),
            "valid_labels": zfs.valid_labels,
            "version": zfs.version,
            "vdev_type": zfs.vdev_type,
            "highest_uberblock_txg": zfs.highest_uberblock_txg,
            "candidate_uberblocks": zfs.candidate_uberblocks,
        }),
    };

    let payload = serde_json::json!({
        "filesystem": kind.as_str(),
        "read_only": true,
        "partition": partition_json,
        "statfs": {
            "blocks": stat.blocks,
            "bfree": stat.blocks_free,
            "bavail": stat.blocks_available,
            "files": stat.files,
            "ffree": stat.files_free,
            "bsize": stat.block_size,
            "namelen": stat.name_max,
        },
        "superblock": details,
    });

    if options.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!("FrankenFS Info ({})", kind.as_str());
        if let Some(part) = &part_entry {
            println!(
                "  partition: #{} ({}, start={}B, len={}B, label={})",
                part.index,
                partition_scheme_str(part.scheme),
                part.start_byte,
                part.byte_len,
                part.label.as_deref().unwrap_or("-")
            );
        }
        println!(
            "  statfs: blocks={} free={} bsize={} files={} ffree={}",
            stat.blocks, stat.blocks_free, stat.block_size, stat.files, stat.files_free
        );
        println!("  metadata: {details}");
    }
    drop(opened);
    emit_router_telemetry(
        "info",
        kind.as_str(),
        part_entry.as_ref(),
        true,
        before,
        path,
    );
    Ok(true)
}

fn resolve_readonly_path(cx: &Cx, opened: &ReadOnlyFs, file_path: &str) -> Result<InodeNumber> {
    let mut ino = InodeNumber(1);
    for comp in file_path.split('/').filter(|c| !c.is_empty()) {
        let mut scope = opened
            .filesystem
            .begin_request_scope(cx, RequestOp::Lookup)?;
        let attr = opened
            .filesystem
            .lookup(cx, &mut scope, ino, OsStr::new(comp))
            .with_context(|| format!("failed to resolve {file_path:?} at component {comp:?}"))?;
        ino = attr.ino;
    }
    Ok(ino)
}

pub fn maybe_route_read_cmd(
    path: &PathBuf,
    file_path: &str,
    discard: bool,
    bench_evidence: bool,
    six: &SixFormatCliArgs,
) -> Result<bool> {
    if bench_evidence && six.partition.is_none() {
        return Ok(false);
    }
    let cx = cli_cx();
    let (kind, _detected, part_entry, _part_dev) = detect_target_format(&cx, path, six)?;
    six.validate_format_compatibility(kind)?;
    if part_entry.is_none() && matches!(kind, FsFormatKind::Ext4 | FsFormatKind::Btrfs) {
        return Ok(false);
    }
    if bench_evidence {
        bail!("--bench-evidence is only supported on unpartitioned ext4/btrfs read benchmarks");
    }

    let before = sha256_regular_file_for_telemetry(path);
    let ro_opts = six.build_read_only_options(kind, None, &[], 0, 0)?;
    let opened = open_read_only(&cx, path, &ro_opts)
        .with_context(|| format!("failed to open {} ({})", path.display(), kind.as_str()))?;
    let ino = resolve_readonly_path(&cx, &opened, file_path)?;
    let mut stat_scope = opened
        .filesystem
        .begin_request_scope(&cx, RequestOp::Getattr)?;
    let size = opened
        .filesystem
        .getattr(&cx, &mut stat_scope, ino)
        .with_context(|| format!("failed to stat {file_path}"))?
        .size;
    drop(stat_scope);

    let mut out = io::stdout().lock();
    let mut off = 0_u64;
    let mut total = 0_u64;
    let chunk_bytes: u32 = 1024 * 1024;
    while off < size {
        let want = u32::try_from((size - off).min(u64::from(chunk_bytes))).unwrap_or(chunk_bytes);
        let mut read_scope = opened
            .filesystem
            .begin_request_scope(&cx, RequestOp::Read)?;
        let data = opened
            .filesystem
            .read(&cx, &mut read_scope, ino, off, want)
            .with_context(|| format!("failed to read {file_path} at offset {off}"))?;
        if data.is_empty() {
            break;
        }
        let n = u64::try_from(data.len()).unwrap_or(0);
        off += n;
        total += n;
        if !discard {
            out.write_all(&data)
                .context("failed to write file bytes to stdout")?;
        }
    }
    out.flush().context("flush stdout")?;
    if discard {
        eprintln!("read {total} bytes from {file_path}");
    }
    drop(opened);
    emit_router_telemetry(
        "read",
        kind.as_str(),
        part_entry.as_ref(),
        true,
        before,
        path,
    );
    Ok(true)
}

#[derive(Debug, Serialize)]
struct LsEntryOutput {
    name: String,
    ino: u64,
    kind: String,
    size: u64,
    perm: u16,
}

pub fn ls_cmd(path: &Path, dir_path: &str, json: bool, six: &SixFormatCliArgs) -> Result<()> {
    let cx = cli_cx();
    let before = sha256_regular_file_for_telemetry(path);
    let (kind, _detected, part_entry, _part_dev) = detect_target_format(&cx, path, six)?;
    let ro_opts = six.build_read_only_options(kind, None, &[], 0, 0)?;
    let opened = open_read_only(&cx, path, &ro_opts)
        .with_context(|| format!("failed to open {} ({})", path.display(), kind.as_str()))?;
    let dir_ino = resolve_readonly_path(&cx, &opened, dir_path)?;
    let mut entries_out = Vec::new();
    let mut offset = 0_u64;
    let mut seen_offsets = std::collections::BTreeSet::new();
    loop {
        let mut scope = opened
            .filesystem
            .begin_request_scope(&cx, RequestOp::Readdir)?;
        let batch = opened
            .filesystem
            .readdir(&cx, &mut scope, dir_ino, offset)
            .with_context(|| format!("failed to list directory {dir_path:?}"))?;
        drop(scope);
        if batch.is_empty() {
            break;
        }
        let mut next_offset = offset;
        for entry in &batch {
            next_offset = entry.offset;
            if entry.name == b"." || entry.name == b".." {
                continue;
            }
            let name = String::from_utf8_lossy(&entry.name).into_owned();
            let mut attr_scope = opened
                .filesystem
                .begin_request_scope(&cx, RequestOp::Getattr)?;
            let (size, perm) = opened
                .filesystem
                .getattr(&cx, &mut attr_scope, entry.ino)
                .map_or((0, 0), |attr| (attr.size, attr.perm));
            entries_out.push(LsEntryOutput {
                name,
                ino: entry.ino.0,
                kind: format!("{:?}", entry.kind),
                size,
                perm,
            });
        }
        if next_offset == 0 || !seen_offsets.insert(next_offset) {
            break;
        }
        offset = next_offset;
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&entries_out)?);
    } else {
        for row in &entries_out {
            println!(
                "{:<12} {:>10} 0{:04o} ino={:<8} {}",
                row.kind, row.size, row.perm, row.ino, row.name
            );
        }
    }
    drop(opened);
    emit_router_telemetry("ls", kind.as_str(), part_entry.as_ref(), true, before, path);
    Ok(())
}

/// CLI selection for a bounded native walk.
///
/// Existing raw ext4/btrfs invocations retain their optimized walker. JSON or
/// any explicit limit selects the bounded implementation on those images too.
#[derive(Debug, Clone, Default, Args)]
pub struct WalkCliOptions {
    /// Skip per-entry attributes, unless --read-data needs a file size.
    #[arg(long)]
    pub no_stat: bool,
    /// Process independent directory pages concurrently, with at most 16 workers.
    #[arg(long)]
    pub parallel: bool,
    /// Read every regular file through its declared EOF.
    #[arg(long)]
    pub read_data: bool,
    /// Select the bounded walker and print deterministic JSON counts.
    #[arg(long)]
    pub json: bool,
    /// Maximum entries examined, including filtered entries (bounded default: 1000000).
    #[arg(long, value_name = "COUNT")]
    pub max_entries: Option<u64>,
    /// Maximum depth below the root (bounded default: 256).
    #[arg(long, value_name = "DEPTH")]
    pub max_depth: Option<u32>,
    /// Maximum coordinator queue and individual page entries (bounded default: 65536).
    #[arg(long, value_name = "COUNT")]
    pub max_pending: Option<usize>,
}

impl WalkCliOptions {
    fn bounded_requested(&self) -> bool {
        self.json
            || self.max_entries.is_some()
            || self.max_depth.is_some()
            || self.max_pending.is_some()
    }

    fn resolve(&self) -> Result<WalkOptions> {
        let defaults = WalkOptions::default();
        let options = WalkOptions {
            no_stat: self.no_stat,
            parallel: self.parallel,
            read_data: self.read_data,
            json: self.json,
            max_entries: self.max_entries.unwrap_or(defaults.max_entries),
            max_depth: self.max_depth.unwrap_or(defaults.max_depth),
            max_pending: self.max_pending.unwrap_or(defaults.max_pending),
        };
        options.validate()?;
        Ok(options)
    }
}

/// Resolved limits for a bounded read-only walk on every native filesystem.
#[derive(Debug, Clone)]
pub struct WalkOptions {
    pub no_stat: bool,
    pub parallel: bool,
    pub read_data: bool,
    pub json: bool,
    pub max_entries: u64,
    pub max_depth: u32,
    pub max_pending: usize,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            no_stat: false,
            parallel: false,
            read_data: false,
            json: false,
            max_entries: 1_000_000,
            max_depth: 256,
            max_pending: 65_536,
        }
    }
}

impl WalkOptions {
    fn validate(&self) -> Result<()> {
        if self.max_entries == 0 || self.max_pending == 0 {
            bail!("walk --max-entries and --max-pending must be nonzero");
        }
        Ok(())
    }

    fn worker_count(&self) -> usize {
        if !self.parallel {
            return 1;
        }
        let available = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        std::env::var("FFS_WALK_PARALLEL_THREADS")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|count| *count != 0)
            .unwrap_or(available)
            .clamp(1, available.clamp(1, 16))
    }
}

/// Stable counts only: elapsed time and scheduling do not change JSON output.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct WalkSummary {
    pub directories: u64,
    pub files: u64,
    pub stats: u64,
    pub bytes: u64,
}

impl WalkSummary {
    fn add(&mut self, other: Self) -> Result<()> {
        self.directories = self
            .directories
            .checked_add(other.directories)
            .context("walk directory count overflow")?;
        self.files = self
            .files
            .checked_add(other.files)
            .context("walk file count overflow")?;
        self.stats = self
            .stats
            .checked_add(other.stats)
            .context("walk stat count overflow")?;
        self.bytes = self
            .bytes
            .checked_add(other.bytes)
            .context("walk byte count overflow")?;
        Ok(())
    }
}

/// Constant-space cycle detection for opaque, possibly nonmonotonic cookies.
#[derive(Debug, Default)]
struct WalkCursor {
    offset: u64,
    checkpoint: u64,
    distance: u64,
    period: u64,
}

impl WalkCursor {
    fn advance(&mut self, ino: InodeNumber, next: u64) -> Result<()> {
        if next == 0 || next == self.offset || next == self.checkpoint {
            bail!(
                "cyclic directory continuation cookie {next} at inode {}",
                ino.0
            );
        }
        self.offset = next;
        self.distance += 1;
        if self.distance >= self.period.max(1) {
            self.checkpoint = next;
            self.distance = 0;
            self.period = self.period.max(1).saturating_mul(2);
        }
        Ok(())
    }
}

#[derive(Debug)]
struct WalkTask {
    ino: InodeNumber,
    depth: u32,
    cursor: WalkCursor,
}

impl WalkTask {
    fn new(ino: InodeNumber, depth: u32) -> Self {
        Self {
            ino,
            depth,
            cursor: WalkCursor::default(),
        }
    }
}

#[derive(Debug, Default)]
struct WalkPage {
    summary: WalkSummary,
    children: Vec<WalkTask>,
    continuation: Option<WalkTask>,
}

/// The signal is released even when a worker returns an error or unwinds.
struct WalkCompletion(Option<asupersync::channel::oneshot::Sender<()>>);

impl Drop for WalkCompletion {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send_blocking(());
        }
    }
}

fn walk_checkpoint(cx: &Cx) -> Result<()> {
    cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
    Ok(())
}

fn walk_read_file(
    cx: &Cx,
    filesystem: &dyn FsOps,
    scope: &mut RequestScope,
    ino: InodeNumber,
    size: u64,
) -> Result<u64> {
    const CHUNK_BYTES: u32 = 262_144;
    let mut offset = 0_u64;
    while offset < size {
        walk_checkpoint(cx)?;
        let want = u32::try_from((size - offset).min(u64::from(CHUNK_BYTES)))?;
        let data = filesystem.read(cx, scope, ino, offset, want)?;
        let received = u64::try_from(data.len())?;
        if received == 0 || received > u64::from(want) {
            bail!(
                "incomplete walk read at inode {} offset {offset}: expected 1..={want} bytes, got {received}",
                ino.0
            );
        }
        // received <= want <= size - offset; short nonempty reads continue.
        offset += received;
    }
    Ok(offset)
}

/// Always releases a managed read scope, including during a worker unwind.
struct WalkRequestScope<'a> {
    filesystem: &'a dyn FsOps,
    cx: &'a Cx,
    scope: Option<RequestScope>,
}

impl WalkRequestScope<'_> {
    fn finish(mut self) -> Result<()> {
        if let Some(scope) = self.scope.take() {
            self.filesystem
                .end_request_scope(self.cx, RequestOp::Readdir, scope)?;
        }
        Ok(())
    }
}

impl Drop for WalkRequestScope<'_> {
    fn drop(&mut self) {
        if let Some(scope) = self.scope.take() {
            let _ = self
                .filesystem
                .end_request_scope(self.cx, RequestOp::Readdir, scope);
        }
    }
}

fn walk_directory_page(
    cx: &Cx,
    filesystem: &dyn FsOps,
    mut task: WalkTask,
    options: &WalkOptions,
    kind: FsFormatKind,
    examined: &std::sync::atomic::AtomicU64,
) -> Result<WalkPage> {
    walk_checkpoint(cx)?;
    let mut request = WalkRequestScope {
        filesystem,
        cx,
        scope: Some(filesystem.begin_request_scope(cx, RequestOp::Readdir)?),
    };
    let scope = request
        .scope
        .as_mut()
        .context("walk request scope missing")?;
    let result = (|| -> Result<WalkPage> {
        let entries = filesystem.readdir(cx, scope, task.ino, task.cursor.offset)?;
        if entries.is_empty() {
            return Ok(WalkPage::default());
        }
        if entries.len() > options.max_pending {
            bail!(
                "walk directory page exceeds --max-pending at inode {}",
                task.ino.0
            );
        }
        let count = u64::try_from(entries.len())?;
        examined
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current
                    .checked_add(count)
                    .filter(|next| *next <= options.max_entries)
            })
            .map_err(|_| anyhow::anyhow!("walk exceeded --max-entries"))?;
        let next = entries
            .last()
            .context("nonempty walk directory page lost its last entry")?
            .offset;
        task.cursor.advance(task.ino, next)?;

        let mut page = WalkPage::default();
        for entry in &entries {
            walk_checkpoint(cx)?;
            if entry.name == b"." || entry.name == b".." {
                continue;
            }
            // ZFS's root snapshot control directory is not part of the
            // selected dataset view. Ordinary .zfs names are still walked.
            if kind == FsFormatKind::Zfs
                && task.depth == 0
                && entry.kind == FileType::Directory
                && entry.name == b".zfs"
            {
                continue;
            }
            let attr = if !options.no_stat || options.read_data {
                let attr = filesystem.getattr(cx, scope, entry.ino)?;
                if attr.ino != entry.ino || attr.kind != entry.kind {
                    bail!(
                        "directory entry and inode {} disagree during walk",
                        entry.ino.0
                    );
                }
                page.summary.stats += 1;
                Some(attr)
            } else {
                None
            };
            if entry.kind == FileType::Directory {
                let depth = task.depth.checked_add(1).context("walk depth overflow")?;
                if depth > options.max_depth {
                    bail!("walk exceeded --max-depth at inode {}", entry.ino.0);
                }
                page.children.try_reserve(1)?;
                page.children.push(WalkTask::new(entry.ino, depth));
            } else {
                page.summary.files += 1;
                if options.read_data && entry.kind == FileType::RegularFile {
                    let size = attr.as_ref().context("walk file attributes missing")?.size;
                    let bytes = walk_read_file(cx, filesystem, scope, entry.ino, size)?;
                    page.summary.bytes = page
                        .summary
                        .bytes
                        .checked_add(bytes)
                        .context("walk byte count overflow")?;
                }
            }
        }
        page.continuation = Some(task);
        Ok(page)
    })()
    .and_then(|page| {
        filesystem.commit_request_scope(cx, scope)?;
        Ok(page)
    });
    // Dropping RequestScope alone does not release a backend snapshot or gate.
    // Cleanup is required even after read, validation, or cancellation failure.
    let cleanup = request.finish();
    match result {
        Err(error) => Err(error),
        Ok(page) => {
            cleanup?;
            Ok(page)
        }
    }
}

fn merge_walk_page(
    page: WalkPage,
    options: &WalkOptions,
    summary: &mut WalkSummary,
    queue: &mut std::collections::VecDeque<WalkTask>,
    visited: &mut std::collections::HashSet<InodeNumber>,
    in_flight: usize,
) -> Result<()> {
    let added = page.children.len() + usize::from(page.continuation.is_some());
    if queue
        .len()
        .checked_add(in_flight)
        .and_then(|len| len.checked_add(added))
        .is_none_or(|len| len > options.max_pending)
    {
        bail!("walk exceeded --max-pending; increase the bounded frontier limit");
    }
    queue.try_reserve(added)?;
    visited.try_reserve(page.children.len())?;
    for child in page.children {
        if !visited.insert(child.ino) {
            bail!(
                "cyclic or multiply linked directory at inode {}",
                child.ino.0
            );
        }
        summary.directories = summary
            .directories
            .checked_add(1)
            .context("walk directory count overflow")?;
        queue.push_back(child);
    }
    if let Some(continuation) = page.continuation {
        queue.push_back(continuation);
    }
    summary.add(page.summary)
}

pub fn walk_filesystem(
    cx: &Cx,
    filesystem: &Arc<dyn FsOps>,
    kind: FsFormatKind,
    options: &WalkOptions,
) -> Result<WalkSummary> {
    walk_filesystem_with_workers(cx, filesystem, kind, options, options.worker_count())
}

fn walk_filesystem_with_workers(
    cx: &Cx,
    filesystem: &Arc<dyn FsOps>,
    kind: FsFormatKind,
    options: &WalkOptions,
    workers: usize,
) -> Result<WalkSummary> {
    options.validate()?;
    walk_checkpoint(cx)?;
    let workers = workers.clamp(1, 16);
    let examined = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut queue = std::collections::VecDeque::from([WalkTask::new(InodeNumber(1), 0)]);
    let mut visited = std::collections::HashSet::from([InodeNumber(1)]);
    let mut summary = WalkSummary {
        directories: 1,
        ..WalkSummary::default()
    };
    // MountIoWorker attaches to the caller Cx's runtime. Reuse the CLI runtime
    // handle required by its API; creating another pool would not own these
    // workers. The batch size bounds submissions, and every child region is
    // drained before the filesystem is released.
    let runtime = (workers > 1).then(crate::cli_runtime);
    while !queue.is_empty() {
        walk_checkpoint(cx)?;
        if let Some(runtime) = runtime {
            let count = workers.min(queue.len());
            let mut pending = Vec::with_capacity(count);
            for _ in 0..count {
                let task = queue
                    .pop_front()
                    .context("walk work queue unexpectedly empty")?;
                let fs = Arc::clone(filesystem);
                let limits = options.clone();
                let charged = Arc::clone(&examined);
                let (sender, receiver) = asupersync::channel::oneshot::channel();
                let completion = WalkCompletion(Some(sender));
                let worker = crate::MountIoWorker::start(cx, runtime, move |worker_cx| {
                    let _completion = completion;
                    walk_directory_page(worker_cx, fs.as_ref(), task, &limits, kind, &charged)
                })?;
                pending.push((worker, receiver));
            }
            // Consume in submission order. Scheduling affects neither counts
            // nor the order in which children enter the next bounded batch.
            // MountIoWorker's Drop cancels and drains all remaining regions on
            // any early return, including startup and completion failures.
            for (index, (mut worker, mut ready)) in pending.into_iter().enumerate() {
                while !ready.is_ready() && !ready.is_closed() {
                    walk_checkpoint(cx)?;
                    std::thread::sleep(Duration::from_millis(1));
                }
                let page = worker.stop()?.ok_or(FfsError::Cancelled)?;
                let _ = ready.try_recv();
                merge_walk_page(
                    page,
                    options,
                    &mut summary,
                    &mut queue,
                    &mut visited,
                    count - index - 1,
                )?;
            }
        } else {
            let task = queue
                .pop_front()
                .context("walk work queue unexpectedly empty")?;
            let page =
                walk_directory_page(cx, filesystem.as_ref(), task, options, kind, &examined)?;
            merge_walk_page(page, options, &mut summary, &mut queue, &mut visited, 0)?;
        }
    }
    walk_checkpoint(cx)?;
    Ok(summary)
}

fn print_walk_summary(
    kind: FsFormatKind,
    summary: WalkSummary,
    options: &WalkOptions,
    elapsed: Duration,
) -> Result<()> {
    let timing = format!(
        "walk ({}) dirs={} files={} stats={} bytes={} elapsed_ms={:.2}",
        kind.as_str(),
        summary.directories,
        summary.files,
        summary.stats,
        summary.bytes,
        elapsed.as_secs_f64() * 1000.0,
    );
    if options.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "filesystem": kind.as_str(),
                "directories": summary.directories,
                "files": summary.files,
                "stats": summary.stats,
                "bytes": summary.bytes,
            }))?
        );
        eprintln!("{timing}");
    } else {
        // Preserve the native-router text record for existing CLI consumers.
        println!("{timing}");
    }
    Ok(())
}

pub fn maybe_route_walk_cmd(
    path: &PathBuf,
    options: &WalkCliOptions,
    six: &SixFormatCliArgs,
) -> Result<bool> {
    let limits = options.resolve()?;
    let cx = cli_cx();
    let (kind, _detected, part_entry, _part_dev) = detect_target_format(&cx, path, six)?;
    six.validate_format_compatibility(kind)?;
    if part_entry.is_none()
        && matches!(kind, FsFormatKind::Ext4 | FsFormatKind::Btrfs)
        && !options.bounded_requested()
    {
        return Ok(false);
    }

    let before = sha256_regular_file_for_telemetry(path);
    let started = std::time::Instant::now();
    let ro_opts = six.build_read_only_options(kind, None, &[], 0, 0)?;
    let opened = open_read_only(&cx, path, &ro_opts)
        .with_context(|| format!("failed to open {} ({})", path.display(), kind.as_str()))?;
    let filesystem: Arc<dyn FsOps> = Arc::from(opened.filesystem);
    let summary = walk_filesystem(&cx, &filesystem, kind, &limits)?;
    print_walk_summary(kind, summary, &limits, started.elapsed())?;
    emit_router_telemetry(
        "walk",
        kind.as_str(),
        part_entry.as_ref(),
        true,
        before,
        path,
    );
    Ok(true)
}

pub fn open_zfs_pool_and_objects(
    cx: &Cx,
    path: &Path,
    part_entry: Option<&PartitionEntry>,
    six: &SixFormatCliArgs,
) -> Result<(ffs_zfs::reader::Pool, ffs_zfs::reader::dmu::Objects)> {
    open_zfs_pool_and_objects_for_dataset(cx, path, part_entry, six, None)
}

fn open_zfs_pool_and_objects_for_dataset(
    cx: &Cx,
    path: &Path,
    part_entry: Option<&PartitionEntry>,
    six: &SixFormatCliArgs,
    dataset: Option<&[Vec<u8>]>,
) -> Result<(ffs_zfs::reader::Pool, ffs_zfs::reader::dmu::Objects)> {
    let selection = six.build_zfs_read_options()?;
    let (offset, length) = part_entry.map_or((0, None), |p| (p.start_byte, Some(p.byte_len)));
    let primary = ffs_zfs::reader::Leaf::open(cx, path, offset, length)
        .with_context(|| format!("opening ZFS leaf {}", path.display()))?;
    let mut leaves = Vec::with_capacity(six.zfs_members.len() + 1);
    leaves.push(primary);
    for member in &six.zfs_members {
        if part_entry.is_some() {
            bail!("--zfs-member cannot be combined with --partition");
        }
        leaves.push(
            ffs_zfs::reader::Leaf::open(cx, member, 0, None)
                .with_context(|| format!("opening ZFS member {}", member.display()))?,
        );
    }
    let pool = if !six.missing_raidz_members.is_empty() {
        ffs_zfs::reader::Pool::from_raidz_survivors(cx, leaves, six.missing_raidz_members.clone())?
    } else if !six.missing_mirror_members.is_empty() {
        ffs_zfs::reader::Pool::from_mirror_survivors(
            cx,
            leaves,
            six.missing_mirror_members.clone(),
        )?
    } else {
        ffs_zfs::reader::Pool::from_leaves(leaves)?
    };

    let objects = match (six.pool_guid, six.zfs_label, six.zfs_slot) {
        (Some(pool_guid), Some(label), Some(slot)) => pool.objects(cx, label, slot, pool_guid)?,
        (pool_guid, None, None) => pool.import_objects(cx, pool_guid)?,
        _ => bail!(
            "explicit ZFS candidate selection requires all three of --pool-guid, --zfs-label, and --zfs-slot"
        ),
    };
    let mut objects = objects.with_keyring(selection.keyring);
    if let Some(material) = &selection.key_material {
        objects.load_key(cx, dataset.unwrap_or(&selection.dataset), material)?;
    }
    Ok((pool, objects))
}

fn scrub_zfs_dataset(
    cx: &Cx,
    path: &Path,
    partition: Option<&PartitionEntry>,
    six: &SixFormatCliArgs,
    dataset: &str,
    snapshot: Option<&str>,
    limits: ffs_zfs::reader::dmu::scrub::ScrubLimits,
) -> Result<ffs_zfs::reader::dmu::scrub::ScrubReport> {
    let components = parse_zfs_dataset_components(dataset)?;
    let (_pool, mut objects) =
        open_zfs_pool_and_objects_for_dataset(cx, path, partition, six, Some(&components))?;
    Ok(objects.scrub_dataset(cx, &components, snapshot.map(str::as_bytes), limits)?)
}

fn check_ntfs_target(
    cx: &Cx,
    path: &Path,
    partition: Option<PartitionByteDevice>,
) -> Result<(bool, serde_json::Value)> {
    let limits = ffs_ntfs::NtfsCheckLimits::default();
    let report = if let Some(device) = partition {
        let length = device.len_bytes();
        ffs_ntfs::check_volume_device(cx, Arc::new(device), 0, length, limits)?
    } else {
        ffs_ntfs::check_image_file(cx, path, 0, None, limits)?
    };
    // Preserve the original public summary fields using the same pass that
    // checked the boot copies, journal, ownership, security and namespace.
    let mut details = serde_json::to_value(&report.counts)?;
    details["allocation_consistent"] = report.allocation.consistent.into();
    details["mft_mirror_consistent"] = report.mirror.consistent.into();
    details["record_ownership_consistent"] = report.ownership.consistent.into();
    details["namespace_consistent"] = report.namespace.consistent.into();
    let clean = report.clean;
    details["native_check"] = serde_json::to_value(report)?;
    Ok((clean, details))
}

pub fn maybe_route_fsck_cmd(
    path: &Path,
    options: FsckCommandOptions,
    six: &SixFormatCliArgs,
) -> Result<bool> {
    let cx = cli_cx();
    let (kind, detected, part_entry, part_dev) = detect_target_format(&cx, path, six)?;
    six.validate_format_compatibility(kind)?;
    if part_entry.is_none() && matches!(kind, FsFormatKind::Ext4 | FsFormatKind::Btrfs) {
        return Ok(false);
    }

    let repair = options.flags.repair();
    let json_out = options.flags.json();
    if repair && part_entry.is_some() {
        bail!(
            "--repair on a --partition slice is refused; extract or repair an offline standalone volume"
        );
    }
    if repair && matches!(kind, FsFormatKind::Zfs) {
        bail!(
            "--repair is not supported for zfs via fsck (use native ZFS pool scrub/resilver or sidecar protection)"
        );
    }

    let before = (!repair)
        .then(|| sha256_regular_file_for_telemetry(path))
        .flatten();
    let (offset, length) = part_entry
        .as_ref()
        .map_or((0_u64, None), |p| (p.start_byte, Some(p.byte_len)));

    let (clean, report_json) = match kind {
        FsFormatKind::Fat16 | FsFormatKind::Fat32 => {
            if repair {
                if !six.offline_image {
                    bail!("--offline-image is required for FAT fsck --repair");
                }
                let rec_args = ffs_fat::reader::recovery::RecoverArgs {
                    image: ffs_fat::ImageArgs {
                        image: path.to_path_buf(),
                        offset: 0,
                        length: None,
                        oem_code_page: FatOemCodePage::Ascii,
                        sidecar: None,
                    },
                    offline_image: true,
                    reclaim_lost: true,
                    discard_orphan_lfn: true,
                    repair_mirrors_from: None,
                    repair_boot_from: None,
                    salvage_to: None,
                    dry_run: false,
                };
                let rec = ffs_fat::reader::recovery::recover(&cx, &rec_args)?;
                let chk = ffs_fat::reader::recovery::check(&cx, &rec_args.image)?;
                (
                    chk.clean,
                    serde_json::json!({ "recover": rec, "post_check": chk }),
                )
            } else {
                let img = ffs_fat::ImageArgs {
                    image: path.to_path_buf(),
                    offset,
                    length,
                    oem_code_page: FatOemCodePage::Ascii,
                    sidecar: None,
                };
                let chk = ffs_fat::reader::recovery::check(&cx, &img)?;
                (chk.clean, serde_json::to_value(&chk)?)
            }
        }
        FsFormatKind::Ntfs => {
            if repair {
                if !six.offline_image {
                    bail!("--offline-image is required for NTFS fsck --repair");
                }
                let (plan, after) = ffs_ntfs::apply_bounded_repair(
                    &cx,
                    path,
                    0,
                    None,
                    true,
                    true,
                    ffs_ntfs::NtfsCheckLimits::default(),
                )?;
                (
                    after.clean,
                    serde_json::json!({ "repair_plan": plan, "post_repair_check": after }),
                )
            } else {
                check_ntfs_target(&cx, path, part_dev)?
            }
        }
        FsFormatKind::Zfs => {
            let scrub = scrub_zfs_dataset(
                &cx,
                path,
                part_entry.as_ref(),
                six,
                six.zfs_dataset.as_deref().unwrap_or(""),
                six.zfs_snapshot.as_deref(),
                ffs_zfs::reader::dmu::scrub::ScrubLimits::default(),
            )?;
            let clean = scrub.is_clean();
            (clean, serde_json::to_value(&scrub)?)
        }
        FsFormatKind::Ext4 | FsFormatKind::Btrfs => {
            let part_dev = part_dev.context("partitioned ext4/btrfs fsck requires partition")?;
            let (flavor, block_size) = match &detected {
                DetectedFilesystem::Ext4(sb) => (FsFlavor::Ext4(sb.clone()), sb.block_size),
                DetectedFilesystem::Btrfs(sb) => {
                    let bs = choose_btrfs_scrub_block_size(
                        part_dev.len_bytes(),
                        sb.nodesize,
                        sb.sectorsize,
                    )?;
                    (FsFlavor::Btrfs(sb.clone()), bs)
                }
                _ => unreachable!(),
            };
            let block_dev = ByteBlockDevice::new(part_dev, block_size)?;
            let validator: Box<dyn ffs_repair::scrub::BlockValidator> = match &flavor {
                FsFlavor::Ext4(_) => Box::new(Ext4SuperblockValidator::new(block_size)),
                FsFlavor::Btrfs(_) => scrub_validator(&flavor, block_size),
            };
            let report = Scrubber::new(&block_dev, &*validator).scrub_all(&cx)?;
            let errs = count_blocks_at_severity_or_higher(&report, Severity::Error);
            let clean = errs == 0;
            let summary = serde_json::json!({
                "blocks_scanned": report.blocks_scanned,
                "blocks_corrupt": report.blocks_corrupt,
                "blocks_error_or_higher": errs,
            });
            (clean, summary)
        }
    };

    let exit_code = i32::from(!clean);
    let out_doc = serde_json::json!({
        "filesystem": kind.as_str(),
        "partition": part_entry.as_ref().map(|p| p.index),
        "clean": clean,
        "exit_code": exit_code,
        "details": report_json,
    });
    if json_out {
        println!("{}", serde_json::to_string_pretty(&out_doc)?);
    } else {
        println!(
            "FrankenFS fsck ({}): status={} (exit_code={exit_code})",
            kind.as_str(),
            if clean { "clean" } else { "errors_detected" }
        );
    }
    emit_router_telemetry(
        "fsck",
        kind.as_str(),
        part_entry.as_ref(),
        true,
        before,
        path,
    );
    if !clean {
        std::process::exit(exit_code);
    }
    Ok(true)
}

pub fn maybe_route_scrub_cmd(path: &Path, json: bool, six: &SixFormatCliArgs) -> Result<bool> {
    let cx = cli_cx();
    let (kind, detected, part_entry, part_dev) = detect_target_format(&cx, path, six)?;
    six.validate_format_compatibility(kind)?;
    if part_entry.is_none() && matches!(kind, FsFormatKind::Ext4 | FsFormatKind::Btrfs) {
        return Ok(false);
    }

    let before = sha256_regular_file_for_telemetry(path);
    let (offset, length) = part_entry
        .as_ref()
        .map_or((0_u64, None), |p| (p.start_byte, Some(p.byte_len)));

    let mut zfs_report = None;
    let (scanned, corrupt, findings) = match kind {
        FsFormatKind::Zfs => {
            let report = scrub_zfs_dataset(
                &cx,
                path,
                part_entry.as_ref(),
                six,
                six.zfs_dataset.as_deref().unwrap_or(""),
                six.zfs_snapshot.as_deref(),
                ffs_zfs::reader::dmu::scrub::ScrubLimits::default(),
            )?;
            let findings: Vec<ScrubFindingOutput> = report
                .issues
                .iter()
                .map(|issue| ScrubFindingOutput {
                    block: issue.block.unwrap_or(issue.object),
                    kind: issue.category.to_owned(),
                    severity: "error".to_owned(),
                    detail: issue.detail.clone(),
                })
                .collect();
            let counts = (report.verified_blocks, report.errors, findings);
            zfs_report = Some(report);
            counts
        }
        FsFormatKind::Fat16 | FsFormatKind::Fat32 => {
            let img = ffs_fat::ImageArgs {
                image: path.to_path_buf(),
                offset,
                length,
                oem_code_page: FatOemCodePage::Ascii,
                sidecar: None,
            };
            let chk = ffs_fat::reader::recovery::check(&cx, &img)?;
            let corrupt = u64::from(!chk.clean);
            let findings = if chk.clean {
                Vec::new()
            } else {
                vec![ScrubFindingOutput {
                    block: 0,
                    kind: "fat_consistency".to_owned(),
                    severity: "error".to_owned(),
                    detail: chk.status.to_owned(),
                }]
            };
            (chk.allocated_clusters, corrupt, findings)
        }
        FsFormatKind::Ntfs => {
            let volume = ffs_ntfs::NtfsVolume::open_with_options(&cx, path, offset, length, false)?;
            let alloc = volume.check_allocations(
                &cx,
                ffs_ntfs::reader::allocation::AllocationLimits::default(),
            )?;
            let mirror = volume.check_mft_mirror(
                &cx,
                ffs_ntfs::reader::allocation::RecordOwnershipLimits::default(),
            )?;
            let mut findings: Vec<ScrubFindingOutput> = alloc
                .issues
                .iter()
                .map(|issue| ScrubFindingOutput {
                    block: issue.first_cluster.unwrap_or(0),
                    kind: issue.category.to_owned(),
                    severity: "error".to_owned(),
                    detail: issue.detail.clone(),
                })
                .collect();
            if !mirror.is_consistent() {
                findings.push(ScrubFindingOutput {
                    block: volume.geometry.mirror_cluster(),
                    kind: "mft_mirror_mismatch".to_owned(),
                    severity: "error".to_owned(),
                    detail: format!("different_records={}", mirror.different_records),
                });
            }
            let corrupt = u64::from(!(alloc.is_consistent() && mirror.is_consistent()));
            (alloc.referenced_clusters, corrupt, findings)
        }
        FsFormatKind::Ext4 | FsFormatKind::Btrfs => {
            let part_dev = part_dev.context("partitioned scrub requires partition")?;
            let (flavor, block_size) = match &detected {
                DetectedFilesystem::Ext4(sb) => (FsFlavor::Ext4(sb.clone()), sb.block_size),
                DetectedFilesystem::Btrfs(sb) => {
                    let bs = choose_btrfs_scrub_block_size(
                        part_dev.len_bytes(),
                        sb.nodesize,
                        sb.sectorsize,
                    )?;
                    (FsFlavor::Btrfs(sb.clone()), bs)
                }
                _ => unreachable!(),
            };
            let block_dev = ByteBlockDevice::new(part_dev, block_size)?;
            let validator: Box<dyn ffs_repair::scrub::BlockValidator> = match &flavor {
                FsFlavor::Ext4(_) => Box::new(Ext4SuperblockValidator::new(block_size)),
                FsFlavor::Btrfs(_) => scrub_validator(&flavor, block_size),
            };
            let report = Scrubber::new(&block_dev, &*validator).scrub_all(&cx)?;
            let errs = count_blocks_at_severity_or_higher(&report, Severity::Error);
            let out = ScrubOutput {
                blocks_scanned: report.blocks_scanned,
                blocks_corrupt: report.blocks_corrupt,
                blocks_error_or_higher: errs,
                blocks_io_error: report.blocks_io_error,
                findings: report
                    .findings
                    .iter()
                    .map(|f| ScrubFindingOutput {
                        block: f.block.0,
                        kind: f.kind.to_string(),
                        severity: f.severity.to_string(),
                        detail: f.detail.clone(),
                    })
                    .collect(),
            };
            print_scrub_output(json, &out, &report)?;
            emit_router_telemetry(
                "scrub",
                kind.as_str(),
                part_entry.as_ref(),
                true,
                before,
                path,
            );
            if errs > 0 {
                std::process::exit(2);
            }
            return Ok(true);
        }
    };

    let out = ScrubOutput {
        blocks_scanned: scanned,
        blocks_corrupt: corrupt,
        blocks_error_or_higher: corrupt,
        blocks_io_error: 0,
        findings,
    };
    let clean = zfs_report.as_ref().map_or(
        corrupt == 0,
        ffs_zfs::reader::dmu::scrub::ScrubReport::is_clean,
    );
    if let Some(report) = zfs_report {
        if json {
            let mut details = serde_json::to_value(&out)?;
            details["clean"] = serde_json::json!(clean);
            details["report"] = serde_json::to_value(report)?;
            println!("{}", serde_json::to_string_pretty(&details)?);
        } else {
            println!(
                "Scrub (zfs): clean={clean} verified_blocks={} errors={} unsupported={} incomplete_subtrees={} limit={}",
                report.verified_blocks,
                report.errors,
                report.unsupported,
                report.incomplete_subtrees,
                report.limit_reached.unwrap_or("none")
            );
        }
    } else if json {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "Scrub ({}): scanned={} corrupt={}",
            kind.as_str(),
            out.blocks_scanned,
            out.blocks_corrupt
        );
    }
    emit_router_telemetry(
        "scrub",
        kind.as_str(),
        part_entry.as_ref(),
        true,
        before,
        path,
    );
    if !clean {
        std::process::exit(2);
    }
    Ok(true)
}

pub fn maybe_route_mount_cmd(
    image_path: &Path,
    mountpoint: &Path,
    options: &MountCmdOptions,
    six: &SixFormatCliArgs,
) -> Result<bool> {
    six.validate_ntfs_security_command(options.read_write, options.allow_other)?;
    if six.partition.is_none() && options.runtime.validate().is_err() {
        return Ok(false);
    }
    let cx = cli_cx();
    let (kind, _detected, part_entry, _part_dev) = match detect_target_format(&cx, image_path, six)
    {
        Ok(target) => target,
        Err(_err) if six.partition.is_none() && !six.has_ntfs_flags() && !six.has_zfs_flags() => {
            return Ok(false);
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed to open filesystem image: {}", image_path.display())
            });
        }
    };
    six.validate_format_compatibility(kind)?;
    if part_entry.is_none() && matches!(kind, FsFormatKind::Ext4 | FsFormatKind::Btrfs) {
        return Ok(false);
    }
    options.runtime.validate()?;

    if !six.offline_image
        && (!matches!(kind, FsFormatKind::Ext4 | FsFormatKind::Btrfs) || options.read_write)
    {
        bail!(
            "--offline-image is required when mounting {} images{}",
            kind.as_str(),
            if options.read_write {
                " read-write"
            } else {
                ""
            }
        );
    }
    let uid = nix::unistd::Uid::current().as_raw();
    let gid = nix::unistd::Gid::current().as_raw();
    let write_opts = if options.read_write {
        Some(six.build_read_write_options(
            kind,
            Some(options.btrfs_mount_selection.clone()),
            &options.btrfs_device_paths,
            uid,
            gid,
        )?)
    } else {
        None
    };

    let mountpoint_canon = mountpoint
        .canonicalize()
        .with_context(|| format!("resolve mountpoint {}", mountpoint.display()))?;
    if !mountpoint_canon.is_dir()
        || fs::read_dir(&mountpoint_canon)?
            .next()
            .transpose()?
            .is_some()
    {
        bail!(
            "mountpoint {} must be an existing empty directory",
            mountpoint.display()
        );
    }
    if image_path.canonicalize()?.starts_with(&mountpoint_canon) {
        bail!("mountpoint would hide the backing image");
    }
    for member in &six.zfs_members {
        if member.canonicalize()?.starts_with(&mountpoint_canon) {
            bail!("mountpoint would hide a ZFS member image");
        }
    }
    for extra_dev in &options.btrfs_device_paths {
        if extra_dev.canonicalize()?.starts_with(&mountpoint_canon) {
            bail!("mountpoint would hide a Btrfs device image");
        }
    }

    let mut fuse_opts = ffs_fuse::MountOptions {
        read_only: !options.read_write,
        allow_other: options.allow_other,
        auto_unmount: options.fuseblk_device.is_none(),
        fuseblk: options.fuseblk_device.is_some(),
        fsname: options.fsname.clone(),
        subtype: options.subtype.clone(),
        atime: options.atime,
        dev: options.dev,
        suid: options.suid,
        ..ffs_fuse::MountOptions::default()
    };
    if let Some(ReadWriteOpenOptions {
        backend:
            ReadWriteBackend::Ntfs {
                security_policy: Some(policy),
                ..
            },
        ..
    }) = write_opts.as_ref()
    {
        crate::ntfs_mount_policy::restrict_mount_to_caller(policy, &mut fuse_opts)?;
    }

    let before = (!options.read_write)
        .then(|| sha256_regular_file_for_telemetry(image_path))
        .flatten();

    let fs_ops: Box<dyn ffs_core::FsOps> = if let Some(write_opts) = write_opts {
        open_read_write(&cx, image_path, &write_opts)?.filesystem
    } else {
        let read_opts = six.build_read_only_options(
            kind,
            Some(options.btrfs_mount_selection.clone()),
            &options.btrfs_device_paths,
            uid,
            gid,
        )?;
        open_read_only(&cx, image_path, &read_opts)?.filesystem
    };

    let commit_interval = options.commit_interval_secs.map(Duration::from_secs);
    match options.runtime.mode {
        MountRuntimeMode::Standard => {
            options.console.reject_unsupported_runtime(true)?;
            ffs_fuse::mount_with_commit_interval(
                &cx,
                fs_ops,
                &mountpoint_canon,
                &fuse_opts,
                commit_interval,
            )?;
        }
        MountRuntimeMode::Managed | MountRuntimeMode::PerCore => {
            let mut config = ffs_fuse::MountConfig {
                options: fuse_opts,
                unmount_timeout: Duration::from_secs(
                    options.runtime.managed_unmount_timeout_secs(),
                ),
                commit_interval,
                ..ffs_fuse::MountConfig::default()
            };
            let mount_started = std::time::SystemTime::now();
            let handle = if options.runtime.mode == MountRuntimeMode::PerCore {
                if config.options.resolved_thread_count() < 2 {
                    config.options.worker_threads = 2;
                }
                ffs_fuse::mount_managed_per_core(&cx, fs_ops, &mountpoint_canon, &config)?
            } else {
                ffs_fuse::mount_managed(&cx, fs_ops, &mountpoint_canon, &config)?
            };
            let stop_sig = Arc::clone(handle.shutdown_flag());
            let _ = ctrlc::set_handler(move || {
                stop_sig.store(true, Ordering::SeqCst);
            });
            let (metrics, per_core) = if let Some(interval) = options.console.live_refresh() {
                use std::io::IsTerminal;

                let started = std::time::Instant::now();
                let mut collector = ffs_tui::LiveTelemetryCollector::new();
                let mountpoint_label = mountpoint_canon.display().to_string();
                let stdout = io::stdout();
                let terminal = stdout.is_terminal();
                let mut output = stdout.lock();
                handle
                    .wait_with_observer(interval, |metrics| {
                        let elapsed = started.elapsed();
                        let snapshot = collector.sample_six_format_live(
                            kind.as_str(),
                            &mountpoint_label,
                            elapsed,
                            metrics.bytes_read,
                            0,
                        );
                        if terminal {
                            write!(output, "\x1b[H\x1b[2J")?;
                        }
                        writeln!(
                            output,
                            "Source: {}\nSample: {} ms | Requests: {} | Read: {} bytes",
                            image_path.display(),
                            elapsed.as_millis(),
                            metrics.requests_total,
                            metrics.bytes_read,
                        )?;
                        write!(
                            output,
                            "{}",
                            ffs_tui::Dashboard::with_snapshot(snapshot).render_ascii()
                        )?;
                        output.flush()
                    })
                    .context("six-format live dashboard failed during observation or unmount")?
            } else if options.runtime.mode == MountRuntimeMode::PerCore {
                handle.wait_with_per_core_metrics()?
            } else {
                (handle.wait()?, None)
            };
            let mount_shutdown = std::time::SystemTime::now();
            if options.console.is_enabled() {
                let observation = build_six_format_console_observation(&SixFormatConsoleInput {
                    kind,
                    image_path,
                    mountpoint: &mountpoint_canon,
                    runtime: options.runtime,
                    read_write: options.read_write,
                    metrics: &metrics,
                    per_core: per_core.as_ref(),
                    started_at: mount_started,
                    shutdown_at: mount_shutdown,
                });
                crate::mount_console::emit_mount_console(&options.console, &observation)?;
            }
            if options.runtime.mode == MountRuntimeMode::PerCore {
                let lanes = per_core.as_ref().map_or(0, |m| m.cpus.len());
                let total_requests: u64 = per_core
                    .as_ref()
                    .map_or(0, |m| m.requests.iter().copied().sum());
                tracing::info!(
                    target: "ffs::cli::mount",
                    lanes,
                    total_requests,
                    "six_format_per_core_shutdown"
                );
            }
        }
    }

    emit_router_telemetry(
        "mount",
        kind.as_str(),
        part_entry.as_ref(),
        true,
        before,
        image_path,
    );
    Ok(true)
}

struct SixFormatConsoleInput<'a> {
    kind: FsFormatKind,
    image_path: &'a Path,
    mountpoint: &'a Path,
    runtime: crate::MountRuntimeConfig,
    read_write: bool,
    metrics: &'a ffs_fuse::MetricsSnapshot,
    per_core: Option<&'a ffs_fuse::PerCoreTransportMetrics>,
    started_at: std::time::SystemTime,
    shutdown_at: std::time::SystemTime,
}

fn build_six_format_console_observation(
    input: &SixFormatConsoleInput<'_>,
) -> crate::mount_console::MountConsoleObservation {
    let uptime = input
        .shutdown_at
        .duration_since(input.started_at)
        .unwrap_or_default();
    let mountpoint_label = input.mountpoint.display().to_string();
    let runtime_mode = if input.runtime.mode == MountRuntimeMode::PerCore {
        ffs_harness::runtime_console_report::RuntimeConsoleMode::PerCore
    } else {
        ffs_harness::runtime_console_report::RuntimeConsoleMode::Managed
    };
    let per_core_rows: Vec<crate::mount_console::MountConsoleCore> = if input.runtime.mode
        == MountRuntimeMode::PerCore
        && let Some(transport) = input.per_core
        && transport.requests.iter().any(|&reqs| reqs > 0)
    {
        transport
            .requests
            .iter()
            .enumerate()
            .map(
                |(lane_idx, &requests)| crate::mount_console::MountConsoleCore {
                    core_id: u32::try_from(lane_idx).unwrap_or(u32::MAX),
                    requests,
                    cache_hits: 0,
                    cache_misses: 0,
                },
            )
            .collect()
    } else {
        Vec::new()
    };
    let dashboard_snapshot = Some(ffs_tui::DashboardSnapshot::from_six_format_live(
        input.kind.as_str(),
        &mountpoint_label,
        uptime.as_secs(),
        input.metrics.bytes_read,
        0,
    ));
    crate::mount_console::MountConsoleObservation {
        operation_id: format!("six-format-mount-{}", input.kind.as_str()),
        scenario_id: format!("six_format_mount_{}", input.kind.as_str()),
        runtime_mode,
        read_write: input.read_write,
        started_at: input.started_at,
        shutdown_at: input.shutdown_at,
        requests_total: input.metrics.requests_total,
        requests_err: input.metrics.requests_err,
        bytes_read: input.metrics.bytes_read,
        requests_throttled: input.metrics.requests_throttled,
        requests_shed: input.metrics.requests_shed,
        degradation_level: ffs_core::degradation::DegradationLevel::Normal,
        per_core: per_core_rows,
        clean_shutdown: true,
        reproduction_command: crate::mount_runtime_reproduction_command(
            input.image_path,
            input.mountpoint,
            input.runtime,
            input.read_write,
        ),
        dashboard_snapshot,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "CLI format subcommand forwards explicit format arguments directly"
)]
pub fn format_cmd(
    output: &Path,
    filesystem: &str,
    size_mib: u64,
    label: Option<&str>,
    block_size: Option<u32>,
    sectors_per_cluster: Option<u8>,
    delegate_host_mkfs: bool,
    json: bool,
) -> Result<()> {
    let cx = cli_cx();
    let fs_norm = filesystem.trim().to_ascii_lowercase();
    match fs_norm.as_str() {
        "fat16" | "fat32" => {
            if let Some(bs) = block_size
                && bs != 512
            {
                bail!("native FAT formatter uses 512-byte logical sectors (got --block-size {bs})");
            }
            let kind = if fs_norm == "fat16" {
                ffs_fat::formatter::FormatKind::Fat16
            } else {
                ffs_fat::formatter::FormatKind::Fat32
            };
            let args = ffs_fat::formatter::FormatArgs {
                image: output.to_path_buf(),
                kind,
                size_mib,
                sectors_per_cluster,
                label: label.map(str::to_owned),
                serial: Some(0x4646_5331),
                source_dir: None,
                sidecar: None,
            };
            let report = ffs_fat::formatter::create(&cx, &args).with_context(|| {
                format!("failed to format native {fs_norm} at {}", output.display())
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Formatted native {} image at {} ({} MiB)",
                    fs_norm,
                    output.display(),
                    size_mib
                );
            }
            info!(
                target: "ffs::cli::router",
                command = "format",
                format = %fs_norm,
                partition_id = "whole_image",
                capability_admitted = true,
                native_rust_formatter = true,
                "six_format_router_complete"
            );
            Ok(())
        }
        "ext4" => {
            if !delegate_host_mkfs {
                bail!(
                    "native Rust ext4 formatting is not yet implemented; pass --delegate-host-mkfs to explicitly invoke host mkfs.ext4 (or use --filesystem fat16|fat32|ntfs|zfs for pure-Rust formatting)"
                );
            }
            mkfs_cmd(
                output,
                size_mib,
                block_size.unwrap_or(4096),
                label.unwrap_or("frankenfs"),
                json,
                true,
            )
        }
        "btrfs" => {
            if !delegate_host_mkfs {
                bail!(
                    "native Rust btrfs formatting is not yet implemented; pass --delegate-host-mkfs to explicitly invoke host mkfs.btrfs"
                );
            }
            let size_bytes = size_mib
                .checked_mul(1024 * 1024)
                .context("size_mib overflow")?;
            let f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(output)
                .with_context(|| format!("create new btrfs image {}", output.display()))?;
            f.set_len(size_bytes)?;
            drop(f);
            let mut cmd = ProcessCommand::new("mkfs.btrfs");
            cmd.args(["-f", "-q"]);
            if let Some(lbl) = label {
                cmd.args(["-L", lbl]);
            }
            let out = cmd.arg(output).output().context("invoke host mkfs.btrfs")?;
            if !out.status.success() {
                bail!(
                    "mkfs.btrfs failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            let verified = OpenFs::open(&cx, output)?;
            let generation = match &verified.flavor {
                FsFlavor::Btrfs(sb) => sb.generation,
                FsFlavor::Ext4(_) => bail!("expected btrfs image after mkfs.btrfs"),
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "filesystem": "btrfs",
                        "path": output.display().to_string(),
                        "size_bytes": size_bytes,
                        "generation": generation,
                        "delegated_host_mkfs": true,
                    }))?
                );
            } else {
                println!(
                    "Formatted btrfs image (via host mkfs.btrfs) at {} ({size_mib} MiB)",
                    output.display()
                );
            }
            Ok(())
        }
        "ntfs" | "ntfs31" | "ntfs30" => {
            let version = if fs_norm == "ntfs30" {
                ffs_ntfs::NtfsFormatVersion::V3_0
            } else {
                ffs_ntfs::NtfsFormatVersion::V3_1
            };
            let sector_bytes = block_size.unwrap_or(512);
            let cluster_bytes = sectors_per_cluster.map(|spc| u32::from(spc) * sector_bytes);
            let opts = ffs_ntfs::NtfsFormatOptions {
                image: output.to_path_buf(),
                allow_existing_target: false,
                offline_image: false,
                size_bytes: None,
                size_mib: Some(size_mib),
                sector_bytes,
                cluster_bytes,
                version,
                label: label.map(str::to_owned),
                serial: None,
                logfile_bytes: None,
                timestamp_100ns: None,
            };
            let report = ffs_ntfs::format_image_file(&cx, &opts, None).with_context(|| {
                format!("failed to format native {fs_norm} at {}", output.display())
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Formatted native {} ({}) image at {} ({} MiB)",
                    fs_norm,
                    version.as_str(),
                    output.display(),
                    size_mib
                );
            }
            info!(
                target: "ffs::cli::router",
                command = "format",
                format = %fs_norm,
                partition_id = "whole_image",
                capability_admitted = true,
                native_rust_formatter = true,
                "six_format_router_complete"
            );
            Ok(())
        }
        "zfs" => {
            if size_mib < 64 {
                bail!(
                    "native ZFS single-leaf pool formatting requires --size-mib >= 64 (got {size_mib})"
                );
            }
            let ashift = match block_size {
                None | Some(4096) => 12_u8,
                Some(512) => 9_u8,
                Some(8192) => 13_u8,
                Some(other) => {
                    bail!(
                        "native ZFS pool formatting supports --block-size 512, 4096, or 8192 (got {other})"
                    );
                }
            };
            let size_bytes = size_mib
                .checked_mul(1024 * 1024)
                .context("size_mib overflow")?;
            let pool_name = label.unwrap_or("frankenpool").to_owned();
            if pool_name.is_empty()
                || pool_name.len() > 255
                || matches!(pool_name.as_str(), "." | "..")
                || pool_name.starts_with('$')
                || !pool_name.is_ascii()
                || pool_name
                    .bytes()
                    .any(|b| matches!(b, 0 | b'/' | b'@' | b'#') || b.is_ascii_whitespace())
            {
                bail!("invalid ZFS pool name {pool_name:?}");
            }
            // Deterministic non-zero pool GUID derived from the pool name.
            let mut hasher = Sha256::new();
            hasher.update(b"frankenfs-zfs-pool-guid-v1:");
            hasher.update(pool_name.as_bytes());
            let digest = hasher.finalize();
            let raw_guid = u64::from_le_bytes(digest[..8].try_into().unwrap());
            let pool_guid = raw_guid | 1;

            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(output)
                .with_context(|| format!("create new ZFS pool image {}", output.display()))?;
            file.set_len(size_bytes)
                .with_context(|| format!("size new ZFS pool image {}", output.display()))?;
            drop(file);

            let spec = ffs_zfs::ZfsPoolCreateSpec {
                pool_name: pool_name.clone(),
                pool_guid,
                ashift,
                hostid: 0x0046_4653,
                hostname: "frankenfs".to_owned(),
                vdevs: vec![ffs_zfs::ZfsCreateVdevSpec {
                    kind: ffs_zfs::ZfsCreateVdevKind::Leaf,
                    alloc_class: ffs_zfs::AllocClass::Normal,
                }],
                spare_count: 0,
                exported: true,
            };
            let report = ffs_zfs::create_pool_files(&cx, &[output], &spec)
                .with_context(|| format!("failed to format native zfs at {}", output.display()))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Formatted native ZFS v5000 pool '{pool_name}' at {} ({size_mib} MiB, ashift={ashift}, guid=0x{pool_guid:016x})",
                    output.display()
                );
            }
            info!(
                target: "ffs::cli::router",
                command = "format",
                format = "zfs",
                partition_id = "whole_image",
                capability_admitted = true,
                native_rust_formatter = true,
                "six_format_router_complete"
            );
            Ok(())
        }
        other => bail!(
            "unsupported --filesystem {other:?}; expected one of: fat16, fat32, ext4, btrfs, ntfs, ntfs31, ntfs30, zfs"
        ),
    }
}

/// Non-destructively resize an offline FAT16, FAT32, or NTFS image into a
/// brand-new standalone output image without modifying the source.
#[expect(
    clippy::too_many_arguments,
    reason = "CLI resize subcommand forwards explicit operator resize flags directly"
)]
pub fn resize_cmd(
    source_image: &Path,
    output: &Path,
    size_mib: u64,
    relocate: bool,
    root_entries: Option<u16>,
    dry_run: bool,
    json: bool,
    six: &SixFormatCliArgs,
) -> Result<()> {
    if !six.offline_image {
        bail!("--offline-image is required for offline resize");
    }
    let cx = cli_cx();
    let (offset, length, partition_id) = if let Some(selector) = six.partition_selector()? {
        let (_table, part_dev) =
            open_partition_read_only(&cx, source_image, &selector, &six.partition_parse_options())?;
        let entry = part_dev.entry();
        (
            entry.start_byte,
            Some(entry.byte_len),
            format!("partition:{}", entry.index),
        )
    } else {
        (0_u64, None, "whole_image".to_owned())
    };

    let dev = ffs_block::FileByteDevice::open_read_only(source_image)
        .with_context(|| format!("open resize source {}", source_image.display()))?;
    let detected = if let Some(len) = length {
        let slice = ffs_block::io_engine::VolumeDevice::new(
            Arc::new(dev),
            ffs_types::ByteOffset(offset),
            len,
            VolumeAccess::ReadOnly,
        )?;
        detect_all_filesystems_on_device(&cx, &slice)?
    } else {
        detect_all_filesystems_on_device(&cx, &dev)?
    };
    let kind = detected.kind();

    match kind {
        FsFormatKind::Fat16 | FsFormatKind::Fat32 => {
            let args = ffs_fat::resize::ResizeArgs {
                image: ffs_fat::ImageArgs {
                    image: source_image.to_path_buf(),
                    offset,
                    length,
                    oem_code_page: FatOemCodePage::Ascii,
                    sidecar: None,
                },
                output: output.to_path_buf(),
                size_mib,
                relocate,
                root_entries,
                offline_image: true,
                dry_run,
            };
            let report = ffs_fat::resize::run(&cx, &args).with_context(|| {
                format!(
                    "failed to resize {} image {} -> {}",
                    kind.as_str(),
                    source_image.display(),
                    output.display()
                )
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Resized native {} image {} -> {} ({size_mib} MiB, dry_run={dry_run})",
                    kind.as_str(),
                    source_image.display(),
                    output.display()
                );
            }
            info!(
                target: "ffs::cli::router",
                command = "resize",
                format = %kind.as_str(),
                partition_id = %partition_id,
                capability_admitted = true,
                dry_run,
                "six_format_router_complete"
            );
            Ok(())
        }
        FsFormatKind::Ntfs => {
            if root_entries.is_some() {
                bail!("--root-entries is valid only for FAT16 resize, not NTFS");
            }
            let opts = ffs_ntfs::resize::NtfsResizeOptions {
                source_image: source_image.to_path_buf(),
                source_offset: offset,
                source_length: length,
                output: output.to_path_buf(),
                size_bytes: None,
                size_mib: Some(size_mib),
                relocate,
                offline_image: true,
                dry_run,
            };
            let report = ffs_ntfs::resize::run_resize(&cx, &opts, None).with_context(|| {
                format!(
                    "failed to resize NTFS image {} -> {}",
                    source_image.display(),
                    output.display()
                )
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Resized native NTFS image {} -> {} ({size_mib} MiB, dry_run={dry_run})",
                    source_image.display(),
                    output.display()
                );
            }
            info!(
                target: "ffs::cli::router",
                command = "resize",
                format = "ntfs",
                partition_id = %partition_id,
                capability_admitted = true,
                dry_run,
                "six_format_router_complete"
            );
            Ok(())
        }
        FsFormatKind::Ext4 | FsFormatKind::Btrfs | FsFormatKind::Zfs => {
            bail!(
                "unified `ffs resize` currently supports offline FAT16, FAT32, and NTFS images (detected `{}`; for ZFS zvols use `ffs-zfs tx-zvol-resize`)",
                kind.as_str()
            )
        }
    }
}

pub fn streams_cmd(
    image: &Path,
    target: &str,
    stream: Option<&str>,
    by_record: bool,
    json: bool,
    six: &SixFormatCliArgs,
) -> Result<()> {
    let cx = cli_cx();
    let before = sha256_regular_file_for_telemetry(image);
    let (kind, _detected, part_entry, _part_dev) = detect_target_format(&cx, image, six)?;
    if kind != FsFormatKind::Ntfs {
        bail!(
            "ffs streams requires an NTFS volume (detected {})",
            kind.as_str()
        );
    }
    six.validate_format_compatibility(kind)?;
    let (offset, length) = part_entry
        .as_ref()
        .map_or((0_u64, None), |p| (p.start_byte, Some(p.byte_len)));
    let volume =
        ffs_ntfs::NtfsVolume::open_with_options(&cx, image, offset, length, six.recover_logfile)?;
    let record = if by_record {
        let rec_no: u64 = target
            .parse()
            .with_context(|| format!("invalid MFT record number {target:?}"))?;
        volume.record(&cx, rec_no, None)?
    } else if six.ntfs_indexed_lookup {
        volume.resolve_indexed_no_follow(&cx, target)?
    } else {
        volume.resolve_no_follow(&cx, target)?
    };

    if let Some(stream_name) = stream {
        let units: Vec<u16> = stream_name.encode_utf16().collect();
        let data_stream = volume
            .data_stream(&cx, &record, &units)
            .with_context(|| format!("locating NTFS DATA stream {stream_name:?}"))?;
        let mut out = io::stdout().lock();
        let mut pos = 0_u64;
        while pos < data_stream.size {
            let want = usize::try_from((data_stream.size - pos).min(65_536)).unwrap_or(65_536);
            let chunk = volume.read(&cx, &data_stream, pos, want)?;
            if chunk.is_empty() {
                break;
            }
            out.write_all(&chunk)?;
            pos += u64::try_from(chunk.len()).unwrap_or(0);
        }
        out.flush()?;
    } else {
        let catalog: Vec<_> = volume
            .data_streams(&cx, &record)?
            .into_iter()
            .map(|entry| {
                let name = String::from_utf16(&entry.name).ok();
                let profile = match entry.read_profile {
                    Ok(meta) => serde_json::json!({
                        "admitted": true,
                        "resident": meta.resident,
                        "size": meta.size,
                        "initialized": meta.initialized,
                        "allocated_bytes": meta.allocated,
                    }),
                    Err(err) => serde_json::json!({
                        "admitted": false,
                        "error": err,
                    }),
                };
                serde_json::json!({
                    "name": name,
                    "name_utf16": entry.name,
                    "attribute_extents": entry.attribute_extents,
                    "read_profile": profile,
                })
            })
            .collect();
        let doc = serde_json::json!({
            "filesystem": "ntfs",
            "record": record.number,
            "sequence": record.sequence,
            "streams": catalog,
        });
        if json {
            println!("{}", serde_json::to_string_pretty(&doc)?);
        } else {
            println!(
                "NTFS DATA streams for record {} (count={}):",
                record.number,
                doc["streams"].as_array().map_or(0, Vec::len)
            );
            for item in doc["streams"].as_array().into_iter().flatten() {
                let name_disp = item["name"].as_str().unwrap_or("<non-utf8>");
                let label = if name_disp.is_empty() {
                    "::$DATA (unnamed)"
                } else {
                    name_disp
                };
                println!(
                    "  stream={label} size={} resident={}",
                    item["read_profile"]["size"], item["read_profile"]["resident"]
                );
            }
        }
    }

    emit_router_telemetry("streams", "ntfs", part_entry.as_ref(), true, before, image);
    Ok(())
}

pub fn pool_cmd(command: &PoolCommand, six: &SixFormatCliArgs) -> Result<()> {
    let cx = cli_cx();
    match command {
        PoolCommand::Inspect { image, json } => {
            let before = sha256_regular_file_for_telemetry(image);
            let (kind, _detected, part_entry, _part_dev) = detect_target_format(&cx, image, six)?;
            if kind != FsFormatKind::Zfs {
                bail!(
                    "ffs pool inspect requires a ZFS image (detected {})",
                    kind.as_str()
                );
            }
            six.validate_format_compatibility(kind)?;
            let (offset, length) = part_entry
                .as_ref()
                .map_or((0_u64, None), |p| (p.start_byte, Some(p.byte_len)));
            let leaf = ffs_zfs::reader::Leaf::open(&cx, image, offset, length)?;
            let mut labels = Vec::new();
            let mut valid = 0_usize;
            for idx in 0..4 {
                match leaf.label(&cx, idx) {
                    Ok(lbl) => {
                        valid += 1;
                        let mut candidates = 0_usize;
                        for slot in 0..(UBERBLOCK_RING_BYTES / lbl.slot_bytes) {
                            if leaf.uberblock(&cx, &lbl, slot).is_ok() {
                                candidates += 1;
                            }
                        }
                        labels.push(serde_json::json!({
                            "label": idx,
                            "checksum_valid": true,
                            "pool_name": lbl.config.text("name"),
                            "pool_guid": lbl.config.unsigned("pool_guid").map(|g| g.to_string()),
                            "leaf_guid": lbl.config.unsigned("guid").map(|g| g.to_string()),
                            "version": lbl.config.unsigned("version"),
                            "state": lbl.config.unsigned("state"),
                            "config_txg": lbl.config.unsigned("txg"),
                            "candidate_uberblocks": candidates,
                        }));
                    }
                    Err(FfsError::Cancelled) => return Err(FfsError::Cancelled.into()),
                    Err(err) => labels.push(serde_json::json!({
                        "label": idx,
                        "checksum_valid": false,
                        "error": err.to_string(),
                    })),
                }
            }
            let doc = serde_json::json!({
                "filesystem": "zfs",
                "operation": "pool_inspect",
                "valid_labels": valid,
                "labels": labels,
            });
            if *json {
                println!("{}", serde_json::to_string_pretty(&doc)?);
            } else {
                println!("ZFS Pool Inspect: valid_labels={valid}");
                for l in &labels {
                    println!("  label {}: {l}", l["label"]);
                }
            }
            emit_router_telemetry("pool", "zfs", part_entry.as_ref(), true, before, image);
            Ok(())
        }
        PoolCommand::Status { image, json } => {
            let before = sha256_regular_file_for_telemetry(image);
            let (kind, _detected, part_entry, _part_dev) = detect_target_format(&cx, image, six)?;
            if kind != FsFormatKind::Zfs {
                bail!(
                    "ffs pool status requires a ZFS image (detected {})",
                    kind.as_str()
                );
            }
            let (_pool, mut objects) =
                open_zfs_pool_and_objects(&cx, image, part_entry.as_ref(), six)?;
            let datasets = objects.datasets(&cx)?;
            let doc = serde_json::json!({
                "filesystem": "zfs",
                "operation": "pool_status",
                "pool_guid": objects.pool_guid().to_string(),
                "txg": objects.txg,
                "datasets_count": datasets.len(),
                "missing_mirror_members": six.missing_mirror_members,
                "missing_raidz_members": six.missing_raidz_members,
            });
            if *json {
                println!("{}", serde_json::to_string_pretty(&doc)?);
            } else {
                println!(
                    "ZFS Pool Status: pool_guid={} txg={} datasets={}",
                    objects.pool_guid(),
                    objects.txg,
                    datasets.len()
                );
            }
            emit_router_telemetry("pool", "zfs", part_entry.as_ref(), true, before, image);
            Ok(())
        }
    }
}

pub fn dataset_cmd(command: &DatasetCommand, six: &SixFormatCliArgs) -> Result<()> {
    let cx = cli_cx();
    match command {
        DatasetCommand::List { image, json } => {
            let before = sha256_regular_file_for_telemetry(image);
            let (kind, _detected, part_entry, _part_dev) = detect_target_format(&cx, image, six)?;
            if kind != FsFormatKind::Zfs {
                bail!(
                    "ffs dataset list requires a ZFS image (detected {})",
                    kind.as_str()
                );
            }
            let (_pool, mut objects) =
                open_zfs_pool_and_objects(&cx, image, part_entry.as_ref(), six)?;
            let rows: Vec<_> = objects
                .datasets(&cx)?
                .into_iter()
                .map(|ds| {
                    let name = ds
                        .components
                        .iter()
                        .map(|c| String::from_utf8_lossy(c))
                        .collect::<Vec<_>>()
                        .join("/");
                    serde_json::json!({
                        "name": name,
                        "directory_object": ds.directory_object,
                        "head_object": ds.head_object,
                        "guid": ds.guid.to_string(),
                        "creation_txg": ds.creation_txg,
                        "objectset_kind": ds.objectset_kind,
                    })
                })
                .collect();
            let doc = serde_json::json!({
                "filesystem": "zfs",
                "pool_guid": objects.pool_guid().to_string(),
                "txg": objects.txg,
                "datasets": rows,
            });
            if *json {
                println!("{}", serde_json::to_string_pretty(&doc)?);
            } else {
                println!(
                    "ZFS Datasets (pool_guid={}, txg={}, count={}):",
                    objects.pool_guid(),
                    objects.txg,
                    doc["datasets"].as_array().map_or(0, Vec::len)
                );
                for ds in doc["datasets"].as_array().into_iter().flatten() {
                    let disp = ds["name"].as_str().unwrap_or("");
                    println!(
                        "  dataset={:?} guid={} creation_txg={}",
                        disp, ds["guid"], ds["creation_txg"]
                    );
                }
            }
            emit_router_telemetry("dataset", "zfs", part_entry.as_ref(), true, before, image);
            Ok(())
        }
        DatasetCommand::Snapshots {
            image,
            dataset,
            json,
        } => {
            let before = sha256_regular_file_for_telemetry(image);
            let (kind, _detected, part_entry, _part_dev) = detect_target_format(&cx, image, six)?;
            if kind != FsFormatKind::Zfs {
                bail!(
                    "ffs dataset snapshots requires a ZFS image (detected {})",
                    kind.as_str()
                );
            }
            let comps = parse_zfs_dataset_components(dataset)?;
            let (_pool, mut objects) = open_zfs_pool_and_objects_for_dataset(
                &cx,
                image,
                part_entry.as_ref(),
                six,
                Some(&comps),
            )?;
            let snaps: Vec<_> = objects
                .snapshots(&cx, &comps)?
                .into_iter()
                .map(|s| {
                    serde_json::json!({
                        "name": String::from_utf8_lossy(&s.name),
                        "object": s.object,
                        "guid": s.guid.to_string(),
                        "creation_txg": s.creation_txg,
                        "creation_time": s.creation_time,
                    })
                })
                .collect();
            let doc = serde_json::json!({
                "filesystem": "zfs",
                "pool_guid": objects.pool_guid().to_string(),
                "dataset": dataset,
                "snapshots": snaps,
            });
            if *json {
                println!("{}", serde_json::to_string_pretty(&doc)?);
            } else {
                println!(
                    "ZFS Snapshots for dataset {:?} (count={}):",
                    dataset,
                    doc["snapshots"].as_array().map_or(0, Vec::len)
                );
                for s in doc["snapshots"].as_array().into_iter().flatten() {
                    println!(
                        "  @{} guid={} creation_txg={}",
                        s["name"].as_str().unwrap_or("?"),
                        s["guid"],
                        s["creation_txg"]
                    );
                }
            }
            emit_router_telemetry("dataset", "zfs", part_entry.as_ref(), true, before, image);
            Ok(())
        }
        DatasetCommand::Scrub {
            image,
            dataset,
            snapshot,
            verify_redundancy,
            json,
        } => {
            let before = sha256_regular_file_for_telemetry(image);
            let (kind, _detected, part_entry, _part_dev) = detect_target_format(&cx, image, six)?;
            if kind != FsFormatKind::Zfs {
                bail!(
                    "ffs dataset scrub requires a ZFS image (detected {})",
                    kind.as_str()
                );
            }
            let report = scrub_zfs_dataset(
                &cx,
                image,
                part_entry.as_ref(),
                six,
                dataset,
                snapshot.as_deref(),
                ffs_zfs::reader::dmu::scrub::ScrubLimits {
                    copy_bytes: verify_redundancy.then_some(1_u64 << 40),
                    ..Default::default()
                },
            )?;
            let clean = report.is_clean();
            let doc = serde_json::json!({
                "filesystem": "zfs",
                "pool_guid": report.pool_guid.to_string(),
                "dataset": dataset,
                "snapshot": snapshot,
                "clean": clean,
                "report": report,
            });
            if *json {
                println!("{}", serde_json::to_string_pretty(&doc)?);
            } else {
                println!(
                    "ZFS Dataset Scrub ({:?}): clean={} verified_blocks={} errors={}",
                    dataset, clean, report.verified_blocks, report.errors
                );
            }
            emit_router_telemetry("dataset", "zfs", part_entry.as_ref(), true, before, image);
            if !clean {
                bail!("ZFS dataset scrub detected errors");
            }
            Ok(())
        }
    }
}

// ── Deterministic Pure-Rust Six-Format + GPT Fixture Synthesis ──────────────

fn ntfs_resident_attr(kind: u32, id: u16, name: &str, value: &[u8]) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let start = (24 + units.len() * 2).next_multiple_of(8);
    let length = (start + value.len()).next_multiple_of(8);
    let mut attr = vec![0_u8; length];
    attr[..4].copy_from_slice(&kind.to_le_bytes());
    attr[4..8].copy_from_slice(&u32::try_from(length).unwrap().to_le_bytes());
    attr[9] = u8::try_from(units.len()).unwrap();
    attr[10..12].copy_from_slice(&24_u16.to_le_bytes());
    attr[14..16].copy_from_slice(&id.to_le_bytes());
    attr[16..20].copy_from_slice(&u32::try_from(value.len()).unwrap().to_le_bytes());
    attr[20..22].copy_from_slice(&u16::try_from(start).unwrap().to_le_bytes());
    for (idx, unit) in units.iter().enumerate() {
        attr[24 + idx * 2..26 + idx * 2].copy_from_slice(&unit.to_le_bytes());
    }
    attr[start..start + value.len()].copy_from_slice(value);
    attr
}

fn ntfs_mapped_attr(kind: u32, id: u16, pairs: &[u8], clusters: u64, size: u64) -> Vec<u8> {
    let start = 64_usize;
    let length = (start + pairs.len()).next_multiple_of(8);
    let mut attr = vec![0_u8; length];
    attr[..4].copy_from_slice(&kind.to_le_bytes());
    attr[4..8].copy_from_slice(&u32::try_from(length).unwrap().to_le_bytes());
    attr[8] = 1;
    attr[14..16].copy_from_slice(&id.to_le_bytes());
    attr[24..32].copy_from_slice(&(clusters - 1).to_le_bytes());
    attr[32..34].copy_from_slice(&u16::try_from(start).unwrap().to_le_bytes());
    attr[40..48].copy_from_slice(&(clusters * 512).to_le_bytes());
    attr[48..56].copy_from_slice(&size.to_le_bytes());
    attr[56..64].copy_from_slice(&size.to_le_bytes());
    attr[start..start + pairs.len()].copy_from_slice(pairs);
    attr
}

fn ntfs_record(number: u32, directory: bool, links: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
    const SEQ: u16 = 7;
    let mut raw = vec![0_u8; 1024];
    raw[..4].copy_from_slice(b"FILE");
    raw[4..6].copy_from_slice(&48_u16.to_le_bytes());
    raw[6..8].copy_from_slice(&3_u16.to_le_bytes());
    raw[16..18].copy_from_slice(&SEQ.to_le_bytes());
    raw[18..20].copy_from_slice(&links.to_le_bytes());
    raw[20..22].copy_from_slice(&56_u16.to_le_bytes());
    raw[22..24].copy_from_slice(&(if directory { 3_u16 } else { 1 }).to_le_bytes());
    raw[28..32].copy_from_slice(&1024_u32.to_le_bytes());
    raw[44..48].copy_from_slice(&number.to_le_bytes());
    let mut at = 56_usize;
    for attr in attrs {
        raw[at..at + attr.len()].copy_from_slice(attr);
        at += attr.len();
    }
    raw[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    raw[24..28].copy_from_slice(&u32::try_from(at + 8).unwrap().to_le_bytes());
    raw[48..50].copy_from_slice(&0x1234_u16.to_le_bytes());
    for part in 1..=2 {
        let saved = [raw[part * 512 - 2], raw[part * 512 - 1]];
        raw[48 + part * 2..50 + part * 2].copy_from_slice(&saved);
        raw[part * 512 - 2..part * 512].copy_from_slice(&0x1234_u16.to_le_bytes());
    }
    raw
}

#[must_use]
pub fn build_synthetic_ntfs_image() -> Vec<u8> {
    const SEQ: u16 = 7;
    const UNIX_FILETIME: u64 = 116_444_736_000_000_000;
    let mut image = vec![0_u8; 1024 * 512];

    // Boot sector: 1024 sectors (total_sectors_minus_1 = 1023 -> 1024 clusters of 512B).
    let boot = &mut image[..512];
    boot[3..11].copy_from_slice(b"NTFS    ");
    boot[11..13].copy_from_slice(&512_u16.to_le_bytes());
    boot[13] = 1;
    boot[21] = 0xF8;
    boot[40..48].copy_from_slice(&1023_u64.to_le_bytes());
    boot[48..56].copy_from_slice(&4_u64.to_le_bytes()); // $MFT at LCN 4
    boot[56..64].copy_from_slice(&128_u64.to_le_bytes()); // $MFTMirr at LCN 128
    boot[64] = 0xF6; // 1024-byte MFT records (-10)
    boot[68] = 0xF4; // 4096-byte index blocks (-12)
    boot[72..80].copy_from_slice(&0x4646_5336_2026_1111_u64.to_le_bytes());
    boot[510..512].copy_from_slice(&[0x55, 0xAA]);

    let standard = || {
        let mut info = [0_u8; 72];
        for (idx, t) in [UNIX_FILETIME; 4].iter().enumerate() {
            info[idx * 8..idx * 8 + 8].copy_from_slice(&t.to_le_bytes());
        }
        ntfs_resident_attr(0x10, 0, "", &info)
    };
    let filename = |parent: u64, name: &str, ns: u8| {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut raw = vec![0_u8; 66 + units.len() * 2];
        raw[..8].copy_from_slice(&((u64::from(SEQ) << 48) | parent).to_le_bytes());
        raw[64] = u8::try_from(units.len()).unwrap();
        raw[65] = ns;
        for (i, u) in units.iter().enumerate() {
            raw[66 + i * 2..68 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        raw
    };
    let index_root = |children: &[(u32, &str, u8)], parent: u64| {
        let mut root = vec![0_u8; 32];
        root[..4].copy_from_slice(&0x30_u32.to_le_bytes());
        root[4..8].copy_from_slice(&1_u32.to_le_bytes());
        root[8..12].copy_from_slice(&4096_u32.to_le_bytes());
        root[12] = 8;
        root[16..20].copy_from_slice(&16_u32.to_le_bytes());
        for &(rec, name, ns) in children {
            let val = filename(parent, name, ns);
            let len = (16 + val.len()).next_multiple_of(8);
            let mut entry = vec![0_u8; len];
            entry[..8].copy_from_slice(&((u64::from(SEQ) << 48) | u64::from(rec)).to_le_bytes());
            entry[8..10].copy_from_slice(&u16::try_from(len).unwrap().to_le_bytes());
            entry[10..12].copy_from_slice(&u16::try_from(val.len()).unwrap().to_le_bytes());
            entry[16..16 + val.len()].copy_from_slice(&val);
            root.extend(entry);
        }
        let mut last = [0_u8; 16];
        last[8] = 16;
        last[12] = 2;
        root.extend(last);
        let used = u32::try_from(root.len() - 16).unwrap();
        root[20..24].copy_from_slice(&used.to_le_bytes());
        root[24..28].copy_from_slice(&used.to_le_bytes());
        ntfs_resident_attr(0x90, 2, "$I30", &root)
    };
    let put_rec = |img: &mut [u8], num: u32, raw: &[u8]| {
        let at = 4 * 512 + (num as usize) * 1024;
        img[at..at + 1024].copy_from_slice(raw);
    };

    // Allocated MFT slots: 0 ($MFT), 1 ($MFTMirr), 2 ($LogFile), 3 ($Volume),
    // 5 (root "."), 6 ($Bitmap), 10 ($UpCase), 24 (hello.txt).
    // 40 logical records in $MFT (80 clusters * 512B / 1024B = 40 records -> 5 bitmap bytes).
    let mut mft_bitmap = [0_u8; 5];
    for slot in [0_usize, 1, 2, 3, 5, 6, 10, 24] {
        mft_bitmap[slot / 8] |= 1_u8 << (slot % 8);
    }
    let mft_rec = ntfs_record(
        0,
        false,
        0,
        &[
            standard(),
            ntfs_mapped_attr(DATA, 1, &[0x11, 80, 4, 0], 80, 40_960),
            ntfs_resident_attr(0xB0, 2, "", &mft_bitmap),
        ],
    );
    let mft_mirr_rec = ntfs_record(
        1,
        false,
        0,
        &[
            standard(),
            // 8 clusters at LCN 128 = 4096 bytes = mirror of records 0..4!
            ntfs_mapped_attr(DATA, 1, &[0x21, 8, 128, 0, 0], 8, 4096),
        ],
    );
    let logfile_rec = ntfs_record(
        2,
        false,
        0,
        &[
            standard(),
            ntfs_mapped_attr(DATA, 1, &[0x21, 64, 192, 0, 0], 64, 32_768),
        ],
    );
    let mut vol_info = [0_u8; 12];
    vol_info[8..10].copy_from_slice(&[3, 1]);
    let volume_rec = ntfs_record(
        3,
        false,
        0,
        &[standard(), ntfs_resident_attr(0x70, 1, "", &vol_info)],
    );

    // Root directory (record 5) carries its self-referencing "." FILE_NAME (links=1)
    // and indexes user entry "hello.txt" (record 24); system records 0, 1, 2, 3, 6, 10
    // have links=0 and no FILE_NAME attribute.
    let root_children = [(24_u32, "hello.txt", 1_u8)];
    let root_dir_rec = ntfs_record(
        5,
        true,
        1,
        &[
            standard(),
            ntfs_resident_attr(0x30, 1, "", &filename(5, ".", 3)),
            index_root(&root_children, 5),
        ],
    );

    // Volume $Bitmap: 1023 clusters -> 128 bytes.
    // Claimed cluster ranges:
    // - $MFT: 4..84 (80 clusters)
    // - $MFTMirr: 128..136 (8 clusters)
    // - $LogFile: 192..256 (64 clusters)
    // - $UpCase: 300..556 (256 clusters)
    let mut vol_bitmap = [0_u8; 128];
    for c in (4..84).chain(128..136).chain(192..256).chain(300..556) {
        vol_bitmap[c / 8] |= 1_u8 << (c % 8);
    }
    let bitmap_rec = ntfs_record(
        6,
        false,
        0,
        &[standard(), ntfs_resident_attr(DATA, 1, "", &vol_bitmap)],
    );
    let upcase_rec = ntfs_record(
        10,
        false,
        0,
        &[
            standard(),
            ntfs_mapped_attr(DATA, 1, &[0x22, 0, 1, 44, 1, 0], 256, 131_072),
        ],
    );
    // Record 24: /hello.txt with unnamed DATA + named ADS "note"!
    // Attributes in ascending (type, name) order: 0x10, 0x30, 0x80 (""), 0x80 ("note").
    let hello_file_rec = ntfs_record(
        24,
        false,
        1,
        &[
            standard(),
            ntfs_resident_attr(0x30, 1, "", &filename(5, "hello.txt", 1)),
            ntfs_resident_attr(DATA, 2, "", b"hello from ntfs\n"),
            ntfs_resident_attr(DATA, 3, "note", b"secret alternate stream\n"),
        ],
    );

    put_rec(&mut image, 0, &mft_rec);
    put_rec(&mut image, 1, &mft_mirr_rec);
    put_rec(&mut image, 2, &logfile_rec);
    put_rec(&mut image, 3, &volume_rec);
    put_rec(&mut image, 5, &root_dir_rec);
    put_rec(&mut image, 6, &bitmap_rec);
    put_rec(&mut image, 10, &upcase_rec);
    put_rec(&mut image, 24, &hello_file_rec);

    // Copy records 0..4 (4096 bytes) to $MFTMirr at LCN 128!
    let mft_head = image[4 * 512..4 * 512 + 4096].to_vec();
    image[128 * 512..128 * 512 + 4096].copy_from_slice(&mft_head);

    // Fill $LogFile (LCN 192..256) with 0xFF (clean erased state).
    image[192 * 512..256 * 512].fill(0xFF);

    // Populate $UpCase table at LCN 300..556 (65536 u16 entries = 131072 bytes).
    for unit in 0..=u16::MAX {
        let upper = if (u16::from(b'a')..=u16::from(b'z')).contains(&unit) {
            unit - 32
        } else {
            unit
        };
        let at = 300 * 512 + usize::from(unit) * 2;
        image[at..at + 2].copy_from_slice(&upper.to_le_bytes());
    }

    let _ = NtfsValue::Resident(&[]); // keep import used
    image
}

#[must_use]
#[allow(clippy::too_many_lines)]
pub fn build_synthetic_zfs_image() -> Vec<u8> {
    const LENGTH: usize = 8 * 1024 * 1024;
    const POOL_GUID: u64 = 424_242;
    const LEAF_GUID: u64 = 1_001;
    let order = Endian::Little;
    let mut image = vec![0_u8; LENGTH];

    let xstring = |val: &str| -> Vec<u8> {
        let mut b = u32::try_from(val.len()).unwrap().to_be_bytes().to_vec();
        b.extend_from_slice(val.as_bytes());
        b.resize(b.len().next_multiple_of(4), 0);
        b
    };
    let nv_pair = |name: &str, kind: u32, data: &[u8]| -> Vec<u8> {
        let mut b = vec![0_u8; 8];
        b.extend_from_slice(&xstring(name));
        b.extend_from_slice(&kind.to_be_bytes());
        b.extend_from_slice(&1_u32.to_be_bytes());
        b.extend_from_slice(data);
        let len = u32::try_from(b.len()).unwrap();
        b[..4].copy_from_slice(&len.to_be_bytes());
        b[4..8].copy_from_slice(&64_u32.to_be_bytes());
        b
    };
    let nv_uint = |name: &str, val: u64| nv_pair(name, 8, &val.to_be_bytes());
    let nv_list = |pairs: &[Vec<u8>]| -> Vec<u8> {
        let mut b = vec![0, 0, 0, 0, 0, 0, 0, 1];
        for p in pairs {
            b.extend_from_slice(p);
        }
        b.extend_from_slice(&[0; 8]);
        b
    };
    let stamp = |block: &mut [u8], offset: u64| {
        let at = block.len() - 40;
        block[at..at + 8].copy_from_slice(&order.encode(0x0210_da7a_b10c_7a11));
        block[at + 8..].fill(0);
        block[at + 8..at + 16].copy_from_slice(&order.encode(offset));
        let digest = Sha256::digest(&*block);
        for i in 0..4 {
            let word = u64::from_be_bytes(std::array::from_fn(|n| digest[i * 8 + n]));
            block[at + 8 + i * 8..at + 16 + i * 8].copy_from_slice(&order.encode(word));
        }
    };
    let bp = |raw: &[u8], at: u64, kind: u8, level: u8, birth: u64| -> Vec<u8> {
        let sectors = u64::try_from(raw.len() / 512).unwrap();
        let mut words = [0_u64; 16];
        words[0] = sectors;
        words[1] = (at - DATA_OFFSET) / 512;
        words[6] = (sectors - 1)
            | ((sectors - 1) << 16)
            | (2 << 32)
            | (7 << 40)
            | (u64::from(kind) << 48)
            | (u64::from(level) << 56)
            | (1_u64 << 63);
        words[10] = birth;
        words[12..].copy_from_slice(&zfs_checksum(raw, 7, order).unwrap());
        words.into_iter().flat_map(|w| order.encode(w)).collect()
    };
    let dnode = |kind: u8,
                 block: usize,
                 levels: u8,
                 max_blk: u64,
                 bonus: &[u8],
                 bonus_type: u8|
     -> Vec<u8> {
        let mut raw = vec![0_u8; 512];
        raw[0] = kind;
        raw[1] = 12;
        raw[2] = levels;
        raw[3] = 1;
        raw[4] = bonus_type;
        raw[7] = 1;
        raw[8..10].copy_from_slice(&u16::try_from(block / 512).unwrap().to_le_bytes());
        raw[10..12].copy_from_slice(&u16::try_from(bonus.len()).unwrap().to_le_bytes());
        raw[16..24].copy_from_slice(&order.encode(max_blk));
        raw[192..192 + bonus.len()].copy_from_slice(bonus);
        raw
    };
    let micro_zap = |entries: &[(&[u8], u64)]| -> Vec<u8> {
        let mut raw = vec![0_u8; 512];
        raw[..8].copy_from_slice(&order.encode((1_u64 << 63) + 3));
        for (i, (name, val)) in entries.iter().enumerate() {
            let at = 64 + i * 64;
            raw[at..at + 8].copy_from_slice(&order.encode(*val));
            raw[at + 14..at + 14 + name.len()].copy_from_slice(name);
        }
        raw
    };
    let legacy_znode = |mode: u64, size: u64, parent: u64| -> Vec<u8> {
        let mut raw = vec![0_u8; 264];
        for (at, val) in [
            (0_usize, 1_700_000_000_u64),
            (8, 0),
            (64, 10),
            (72, mode),
            (80, size),
            (88, parent),
            (96, 1),
            (128, 0),
            (136, 0),
        ] {
            raw[at..at + 8].copy_from_slice(&order.encode(val));
        }
        raw
    };

    let store = |img: &mut [u8], at: u64, data: &[u8]| {
        let start = usize::try_from(at).unwrap();
        img[start..start + data.len()].copy_from_slice(data);
    };

    // Build ZPL object set (OS_AT): master node (obj 1), root dir (obj 2), hello.txt (obj 3).
    let master_zap = micro_zap(&[(b"ROOT", 2), (b"VERSION", 4)]);
    let root_dir_zap = micro_zap(&[(b"hello.txt", (8_u64 << 60) | 3)]);
    let mut file_block = vec![0_u8; 512];
    let payload = b"hello from zfs\n";
    file_block[..payload.len()].copy_from_slice(payload);

    let master_at = DATA_OFFSET + 0x25_000;
    let root_dir_at = DATA_OFFSET + 0x26_000;
    let file_data_at = DATA_OFFSET + 0x28_000;
    let zpl_table_at = DATA_OFFSET + 0x20_000;
    let os_at = DATA_OFFSET + 0x18_000;

    store(&mut image, master_at, &master_zap);
    store(&mut image, root_dir_at, &root_dir_zap);
    store(&mut image, file_data_at, &file_block);

    let mut zpl_table = vec![0_u8; 16_384];
    let mut obj1 = dnode(21, 512, 1, 0, &[], 0);
    obj1[64..192].copy_from_slice(&bp(&master_zap, master_at, 21, 0, 20));
    zpl_table[512..1024].copy_from_slice(&obj1);

    let mut obj2 = dnode(20, 512, 1, 0, &legacy_znode(0o040_755, 3, 2), 17);
    obj2[64..192].copy_from_slice(&bp(&root_dir_zap, root_dir_at, 20, 0, 20));
    zpl_table[1024..1536].copy_from_slice(&obj2);

    let mut obj3 = dnode(
        19,
        512,
        1,
        0,
        &legacy_znode(0o100_644, payload.len() as u64, 2),
        17,
    );
    obj3[24..32].copy_from_slice(&order.encode(512));
    obj3[64..192].copy_from_slice(&bp(&file_block, file_data_at, 19, 0, 20));
    zpl_table[1536..2048].copy_from_slice(&obj3);
    store(&mut image, zpl_table_at, &zpl_table);

    let mut os = vec![0_u8; 1024];
    let mut os_meta = dnode(10, 16_384, 1, 0, &[], 0);
    os_meta[64..192].copy_from_slice(&bp(&zpl_table, zpl_table_at, 10, 0, 30));
    os[..512].copy_from_slice(&os_meta);
    os[704..712].copy_from_slice(&order.encode(2)); // DMU_OST_ZFS = 2
    store(&mut image, os_at, &os);

    // Build MOS table:
    // obj 1: pool dir ("root_dataset" -> 2)
    // obj 2: root DSL dir (head=3, parent=0, children=6)
    // obj 3: root head DSL dataset (dir=2, prev=5, prev_txg=35, names=4, creation_txg=45, guid=987001)
    // obj 4: root snapnames ZAP ("snap1" -> 5)
    // obj 5: snapshot DSL dataset (dir=2, next=3, children=1, creation_txg=35, guid=987000)
    // obj 6: child dir map ZAP ("app" -> 7)
    // obj 7: child DSL dir (head=8, parent=2, children=0)
    // obj 8: child head DSL dataset (dir=7, names=9, creation_txg=46, guid=987002)
    // obj 9: empty snapnames ZAP for child
    let pool_dir_zap = micro_zap(&[(b"root_dataset", 2)]);
    let snapnames_zap = micro_zap(&[(b"snap1", 5)]);
    let child_map_zap = micro_zap(&[(b"app", 7)]);
    let empty_zap = micro_zap(&[]);

    let pool_dir_at = DATA_OFFSET + 0x14_000;
    let snapnames_at = DATA_OFFSET + 0x15_000;
    let child_map_at = DATA_OFFSET + 0x16_000;
    let empty_zap_at = DATA_OFFSET + 0x17_000;
    let mos_table_at = DATA_OFFSET + 0x10_000;
    let mos_os_at = DATA_OFFSET + 0x0C_000;

    store(&mut image, pool_dir_at, &pool_dir_zap);
    store(&mut image, snapnames_at, &snapnames_zap);
    store(&mut image, child_map_at, &child_map_zap);
    store(&mut image, empty_zap_at, &empty_zap);

    let mut mos_table = vec![0_u8; 16_384];
    let mut mos_obj1 = dnode(1, 512, 1, 0, &[], 0);
    mos_obj1[64..192].copy_from_slice(&bp(&pool_dir_zap, pool_dir_at, 1, 0, 20));
    mos_table[512..1024].copy_from_slice(&mos_obj1);

    let mut root_dsl_dir = vec![0_u8; 256];
    root_dsl_dir[8..16].copy_from_slice(&order.encode(3)); // head = 3
    root_dsl_dir[32..40].copy_from_slice(&order.encode(6)); // children = 6
    mos_table[1024..1536].copy_from_slice(&dnode(12, 512, 1, 0, &root_dsl_dir, 12));

    let os_bp = bp(&os, os_at, 11, 0, 30);
    let mut root_ds = vec![0_u8; 320];
    for (at, val) in [
        (0_usize, 2_u64), // dir = 2
        (8, 5),           // prev = 5 (snap1)
        (16, 35),         // prev_txg = 35
        (32, 4),          // snapnames = 4
        (48, 1_700_000_010),
        (56, 45), // creation_txg = 45
        (112, 987_001),
    ] {
        root_ds[at..at + 8].copy_from_slice(&order.encode(val));
    }
    root_ds[128..256].copy_from_slice(&os_bp);
    mos_table[1536..2048].copy_from_slice(&dnode(16, 512, 1, 0, &root_ds, 16));

    let mut mos_obj4 = dnode(196, 512, 1, 0, &[], 0);
    mos_obj4[64..192].copy_from_slice(&bp(&snapnames_zap, snapnames_at, 196, 0, 35));
    mos_table[2048..2560].copy_from_slice(&mos_obj4);

    let mut snap_ds = vec![0_u8; 320];
    for (at, val) in [
        (0_usize, 2_u64), // dir = 2
        (24, 3),          // next = 3
        (40, 1),          // numclones + 1 = 1
        (48, 1_700_000_000),
        (56, 35), // creation_txg = 35
        (112, 987_000),
    ] {
        snap_ds[at..at + 8].copy_from_slice(&order.encode(val));
    }
    snap_ds[128..256].copy_from_slice(&os_bp);
    mos_table[2560..3072].copy_from_slice(&dnode(16, 512, 1, 0, &snap_ds, 16));

    let mut mos_obj6 = dnode(13, 512, 1, 0, &[], 0);
    mos_obj6[64..192].copy_from_slice(&bp(&child_map_zap, child_map_at, 13, 0, 40));
    mos_table[3072..3584].copy_from_slice(&mos_obj6);

    let mut app_dsl_dir = vec![0_u8; 256];
    app_dsl_dir[8..16].copy_from_slice(&order.encode(8)); // head = 8
    app_dsl_dir[16..24].copy_from_slice(&order.encode(2)); // parent = 2
    mos_table[3584..4096].copy_from_slice(&dnode(12, 512, 1, 0, &app_dsl_dir, 12));

    let mut app_ds = vec![0_u8; 320];
    for (at, val) in [
        (0_usize, 7_u64), // dir = 7
        (32, 9),          // snapnames = 9
        (48, 1_700_000_020),
        (56, 46),
        (112, 987_002),
    ] {
        app_ds[at..at + 8].copy_from_slice(&order.encode(val));
    }
    app_ds[128..256].copy_from_slice(&os_bp);
    mos_table[4096..4608].copy_from_slice(&dnode(16, 512, 1, 0, &app_ds, 16));

    let mut mos_obj9 = dnode(196, 512, 1, 0, &[], 0);
    mos_obj9[64..192].copy_from_slice(&bp(&empty_zap, empty_zap_at, 196, 0, 46));
    mos_table[4608..5120].copy_from_slice(&mos_obj9);

    store(&mut image, mos_table_at, &mos_table);

    let mut mos_os = vec![0_u8; 1024];
    let mut mos_meta = dnode(10, 16_384, 1, 0, &[], 0);
    mos_meta[64..192].copy_from_slice(&bp(&mos_table, mos_table_at, 10, 0, 55));
    mos_os[..512].copy_from_slice(&mos_meta);
    mos_os[704..712].copy_from_slice(&order.encode(1)); // DMU_OST_META = 1
    store(&mut image, mos_os_at, &mos_os);

    // Label nvlist config (version = 28 -> historical SPA version without feature-ZAP mandate) + uberblock.
    let vdev_tree = nv_list(&[
        nv_pair("type", 9, &xstring("file")),
        nv_uint("id", 0),
        nv_uint("guid", LEAF_GUID),
        nv_uint("ashift", 9),
        nv_uint("asize", LENGTH as u64 - DATA_OFFSET - 2 * LABEL_BYTES),
        nv_uint("is_log", 0),
    ]);
    let mut cfg = vec![1, 1, 0, 0];
    cfg.extend_from_slice(&nv_list(&[
        nv_uint("version", 28),
        nv_uint("state", 1), // POOL_STATE_EXPORTED
        nv_uint("txg", 60),
        nv_uint("pool_guid", POOL_GUID),
        nv_uint("guid", LEAF_GUID),
        nv_uint("top_guid", LEAF_GUID),
        nv_uint("vdev_children", 1),
        nv_pair("name", 9, &xstring("tank")),
        nv_pair("vdev_tree", 19, &vdev_tree),
    ]));

    let mos_bp = bp(&mos_os, mos_os_at, 11, 0, 60);
    let mut ub = vec![0_u8; 1024];
    for (at, val) in [
        (0_usize, 0x00ba_b10c_u64),
        (8, 28),
        (16, 60),
        (24, POOL_GUID + LEAF_GUID),
        (32, 1_700_000_100),
    ] {
        ub[at..at + 8].copy_from_slice(&order.encode(val));
    }
    ub[40..168].copy_from_slice(&mos_bp);

    for lbl_off in label_offsets(LENGTH as u64).unwrap() {
        let cfg_off = lbl_off + LABEL_CONFIG_OFFSET;
        let mut cfg_blk = vec![0_u8; LABEL_CONFIG_BYTES];
        cfg_blk[..cfg.len()].copy_from_slice(&cfg);
        stamp(&mut cfg_blk, cfg_off);
        store(&mut image, cfg_off, &cfg_blk);

        let ub_off = lbl_off + UBERBLOCK_RING_OFFSET;
        let mut ub_blk = ub.clone();
        stamp(&mut ub_blk, ub_off);
        store(&mut image, ub_off, &ub_blk);
    }

    image
}

fn write_hello_via_openfs(cx: &Cx, image_path: &Path, payload: &[u8]) -> Result<()> {
    let mut fs = OpenFs::open_read_write(cx, image_path, &OpenOptions::default())?;
    fs.enable_writes(cx)?;
    let mut create_scope = FsOps::begin_request_scope(&fs, cx, RequestOp::Create)?;
    let created = FsOps::create(
        &fs,
        cx,
        &mut create_scope,
        InodeNumber(1),
        OsStr::new("hello.txt"),
        0o644,
        0,
        0,
    )?;
    FsOps::commit_request_scope(&fs, cx, &mut create_scope)?;
    FsOps::end_request_scope(&fs, cx, RequestOp::Create, create_scope)?;
    let mut write_scope = FsOps::begin_request_scope(&fs, cx, RequestOp::Write)?;
    let written = FsOps::write(&fs, cx, &mut write_scope, created.ino, 0, payload)?;
    if usize::try_from(written).unwrap_or(0) != payload.len() {
        bail!("short OpenFs fixture write: {written} != {}", payload.len());
    }
    FsOps::commit_request_scope(&fs, cx, &mut write_scope)?;
    FsOps::end_request_scope(&fs, cx, RequestOp::Write, write_scope)?;
    fs.sync_all_to_device(cx)?;
    Ok(())
}

pub fn synthesize_six_format_fixtures_cmd(output_dir: &Path, json: bool) -> Result<()> {
    fs::create_dir_all(output_dir)
        .with_context(|| format!("create fixture directory {}", output_dir.display()))?;
    let cx = cli_cx();

    // 1. FAT16 (8 MiB) + /hello.txt
    let fat16_path = output_dir.join("fat16.img");
    if !fat16_path.exists() {
        format_cmd(
            &fat16_path,
            "fat16",
            8,
            Some("FAT16VOL"),
            None,
            None,
            false,
            true,
        )?;
        let args = ffs_fat::ImageArgs {
            image: fat16_path.clone(),
            offset: 0,
            length: None,
            oem_code_page: FatOemCodePage::Ascii,
            sidecar: None,
        };
        let vol = ffs_fat::reader::replacement::open_volume(&cx, &args, true)?;
        ffs_fat::reader::replacement::create_in_volume(
            &cx,
            &vol,
            "/hello.txt",
            b"hello from fat16\n",
            1_700_000_000,
            false,
        )?;
    }

    // 2. FAT32 (64 MiB) + /hello.txt
    let fat32_path = output_dir.join("fat32.img");
    if !fat32_path.exists() {
        format_cmd(
            &fat32_path,
            "fat32",
            64,
            Some("FAT32VOL"),
            None,
            None,
            false,
            true,
        )?;
        let args = ffs_fat::ImageArgs {
            image: fat32_path.clone(),
            offset: 0,
            length: None,
            oem_code_page: FatOemCodePage::Ascii,
            sidecar: None,
        };
        let vol = ffs_fat::reader::replacement::open_volume(&cx, &args, true)?;
        ffs_fat::reader::replacement::create_in_volume(
            &cx,
            &vol,
            "/hello.txt",
            b"hello from fat32\n",
            1_700_000_000,
            false,
        )?;
    }

    // 3. NTFS (512 KiB) with /hello.txt + ADS "note"
    let ntfs_path = output_dir.join("ntfs.img");
    if !ntfs_path.exists() {
        fs::write(&ntfs_path, build_synthetic_ntfs_image())?;
    }

    // 4. ZFS (8 MiB) pool "tank" (GUID 424242) with root + "app" dataset + "@snap1" + /hello.txt
    let zfs_path = output_dir.join("zfs.img");
    if !zfs_path.exists() {
        fs::write(&zfs_path, build_synthetic_zfs_image())?;
    }

    // 5. Ext4 (16 MiB) + /hello.txt
    let ext4_path = output_dir.join("ext4.img");
    if !ext4_path.exists() {
        format_cmd(
            &ext4_path,
            "ext4",
            16,
            Some("ext4vol"),
            Some(4096),
            None,
            true,
            true,
        )?;
        write_hello_via_openfs(&cx, &ext4_path, b"hello from ext4\n")?;
    }

    // 6. Btrfs (128 MiB) + /hello.txt
    let btrfs_path = output_dir.join("btrfs.img");
    if !btrfs_path.exists() {
        format_cmd(
            &btrfs_path,
            "btrfs",
            128,
            Some("btrfsvol"),
            None,
            None,
            true,
            true,
        )?;
        write_hello_via_openfs(&cx, &btrfs_path, b"hello from btrfs\n")?;
    }

    // 7. GPT whole-disk image packing FAT16 (p1), Ext4 (p2), NTFS (p3), ZFS (p4)!
    let gpt_path = output_dir.join("gpt_multi.img");
    if !gpt_path.exists() {
        let p1_bytes = fs::read(&fat16_path)?;
        let p2_bytes = fs::read(&ext4_path)?;
        let p3_bytes = fs::read(&ntfs_path)?;
        let p4_bytes = fs::read(&zfs_path)?;

        let p1_lba_start = 64_u64;
        let p1_lbas = u64::try_from(p1_bytes.len() / 512).unwrap();
        let p2_lba_start = p1_lba_start + p1_lbas + 8;
        let p2_lbas = u64::try_from(p2_bytes.len() / 512).unwrap();
        let p3_lba_start = p2_lba_start + p2_lbas + 8;
        let p3_lbas = u64::try_from(p3_bytes.len() / 512).unwrap();
        let p4_lba_start = p3_lba_start + p3_lbas + 8;
        let p4_lbas = u64::try_from(p4_bytes.len() / 512).unwrap();
        let total_lbas = p4_lba_start + p4_lbas + 64;

        let mut disk = vec![0_u8; usize::try_from(total_lbas * 512).unwrap()];
        let disk_guid = PartUuid::from_str("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        let basic_type = PartUuid::from_str("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").unwrap();
        let linux_type = PartUuid::from_str("0fc63daf-8483-4772-8e79-3d69d8477de4").unwrap();
        let specs = [
            SyntheticGptPartitionSpec {
                type_guid: basic_type,
                part_uuid: PartUuid::from_str("11111111-2222-3333-4444-555555555501").unwrap(),
                start_lba: p1_lba_start,
                end_lba_inclusive: p1_lba_start + p1_lbas - 1,
                attributes: 0,
                label: "EFI-FAT16".to_owned(),
            },
            SyntheticGptPartitionSpec {
                type_guid: linux_type,
                part_uuid: PartUuid::from_str("11111111-2222-3333-4444-555555555502").unwrap(),
                start_lba: p2_lba_start,
                end_lba_inclusive: p2_lba_start + p2_lbas - 1,
                attributes: 0,
                label: "LINUX-EXT4".to_owned(),
            },
            SyntheticGptPartitionSpec {
                type_guid: basic_type,
                part_uuid: PartUuid::from_str("11111111-2222-3333-4444-555555555503").unwrap(),
                start_lba: p3_lba_start,
                end_lba_inclusive: p3_lba_start + p3_lbas - 1,
                attributes: 0,
                label: "WIN-NTFS".to_owned(),
            },
            SyntheticGptPartitionSpec {
                type_guid: linux_type,
                part_uuid: PartUuid::from_str("11111111-2222-3333-4444-555555555504").unwrap(),
                start_lba: p4_lba_start,
                end_lba_inclusive: p4_lba_start + p4_lbas - 1,
                attributes: 0,
                label: "SOLARIS-ZFS".to_owned(),
            },
        ];
        write_gpt_partition_table(&mut disk, disk_guid, &specs)
            .map_err(|err| anyhow::anyhow!("write GPT table: {err}"))?;
        for (start_lba, payload) in [
            (p1_lba_start, &p1_bytes),
            (p2_lba_start, &p2_bytes),
            (p3_lba_start, &p3_bytes),
            (p4_lba_start, &p4_bytes),
        ] {
            let off = usize::try_from(start_lba * 512).unwrap();
            disk[off..off + payload.len()].copy_from_slice(payload);
        }
        fs::write(&gpt_path, disk)?;
    }

    let manifest = serde_json::json!({
        "ext4": ext4_path.display().to_string(),
        "btrfs": btrfs_path.display().to_string(),
        "fat16": fat16_path.display().to_string(),
        "fat32": fat32_path.display().to_string(),
        "ntfs": ntfs_path.display().to_string(),
        "zfs": zfs_path.display().to_string(),
        "gpt_multi": gpt_path.display().to_string(),
    });
    if json {
        println!("{}", serde_json::to_string_pretty(&manifest)?);
    } else {
        println!(
            "Synthesized six-format + GPT fixtures in {}",
            output_dir.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct KeyOptionsCli {
        #[command(flatten)]
        six: SixFormatCliArgs,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum WalkFault {
        None,
        RepeatedCookie,
        CookieCycle,
        ZeroCookie,
        DirectoryCycle,
        FilteredPages,
        EarlyEof,
        OversizedRead,
        AttributeFailure,
        CommitFailure,
        CleanupFailure,
        AttributePanic,
        ChildFailure,
    }

    struct WalkFixture {
        fault: WalkFault,
        overlap: Option<Arc<WalkOverlap>>,
        began: std::sync::atomic::AtomicU64,
        ended: std::sync::atomic::AtomicU64,
        committed: std::sync::atomic::AtomicU64,
    }

    #[derive(Debug, Default)]
    struct WalkOverlap {
        arrivals: std::sync::Mutex<usize>,
        changed: std::sync::Condvar,
    }

    impl WalkOverlap {
        fn enter(&self) -> ffs_error::Result<()> {
            let mut arrivals = self.arrivals.lock().unwrap();
            *arrivals += 1;
            self.changed.notify_all();
            let (arrivals, _) = self
                .changed
                .wait_timeout_while(arrivals, Duration::from_secs(5), |count| *count < 2)
                .unwrap();
            if *arrivals < 2 {
                return Err(FfsError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "parallel walk did not overlap two directory reads",
                )));
            }
            Ok(())
        }
    }

    impl WalkFixture {
        fn new(fault: WalkFault) -> Arc<Self> {
            Arc::new(Self {
                fault,
                overlap: None,
                began: std::sync::atomic::AtomicU64::new(0),
                ended: std::sync::atomic::AtomicU64::new(0),
                committed: std::sync::atomic::AtomicU64::new(0),
            })
        }

        fn entry(ino: u64, name: &[u8], offset: u64) -> ffs_core::DirEntry {
            ffs_core::DirEntry {
                ino: InodeNumber(ino),
                offset,
                kind: if ino <= 3 {
                    FileType::Directory
                } else {
                    FileType::RegularFile
                },
                name: name.to_vec(),
            }
        }

        fn assert_drained(&self) {
            assert_eq!(
                self.began.load(Ordering::Acquire),
                self.ended.load(Ordering::Acquire),
                "every opened read scope must be ended"
            );
        }
    }

    impl FsOps for WalkFixture {
        fn getattr(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            ino: InodeNumber,
        ) -> ffs_error::Result<ffs_core::InodeAttr> {
            if self.fault == WalkFault::AttributeFailure {
                return Err(FfsError::PermissionDenied);
            }
            assert_ne!(self.fault, WalkFault::AttributePanic, "planted walk panic");
            let size = match ino.0 {
                1..=3 => 0,
                4 => 7,
                5 => 5,
                6 => 2,
                _ => return Err(FfsError::NotFound("walk fixture inode".to_owned())),
            };
            Ok(ffs_core::InodeAttr {
                ino,
                size,
                blocks: 0,
                atime: std::time::UNIX_EPOCH,
                mtime: std::time::UNIX_EPOCH,
                ctime: std::time::UNIX_EPOCH,
                crtime: std::time::UNIX_EPOCH,
                kind: if ino.0 <= 3 {
                    FileType::Directory
                } else {
                    FileType::RegularFile
                },
                perm: 0o644,
                nlink: 1,
                uid: 1000,
                gid: 1000,
                rdev: 0,
                blksize: 4096,
                generation: 1,
            })
        }

        fn lookup(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _parent: InodeNumber,
            _name: &OsStr,
        ) -> ffs_error::Result<ffs_core::InodeAttr> {
            Err(FfsError::NotFound("walk fixture inode".to_owned()))
        }

        fn readdir(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            ino: InodeNumber,
            offset: u64,
        ) -> ffs_error::Result<ffs_core::ReaddirPage> {
            if offset == 0 && matches!(ino.0, 2 | 3) {
                if let Some(overlap) = &self.overlap {
                    overlap.enter()?;
                }
                if self.fault == WalkFault::ChildFailure && ino == InodeNumber(2) {
                    return Err(FfsError::PermissionDenied);
                }
            }
            if ino == InodeNumber(1) {
                let broken = match self.fault {
                    WalkFault::RepeatedCookie => Some(1),
                    WalkFault::CookieCycle => Some(match offset {
                        0 => 9,
                        9 | 7 => 4,
                        _ => 7,
                    }),
                    WalkFault::ZeroCookie => Some(0),
                    WalkFault::FilteredPages => Some(offset + 1),
                    _ => None,
                };
                if let Some(cookie) = broken {
                    return Ok(ffs_core::ReaddirPage::new(vec![Self::entry(
                        1, b".", cookie,
                    )]));
                }
            }
            if self.fault == WalkFault::DirectoryCycle && ino == InodeNumber(2) && offset == 0 {
                return Ok(ffs_core::ReaddirPage::new(vec![Self::entry(1, b"back", 1)]));
            }
            let entries = match (ino.0, offset) {
                (1, 0) => vec![Self::entry(2, b"child", 11), Self::entry(3, b".zfs", 7)],
                (1, 7) => vec![Self::entry(4, b"root.bin", 3)],
                (2, 0) => vec![Self::entry(5, b"nested.bin", 1)],
                (3, 0) => vec![Self::entry(6, b"hidden.bin", 1)],
                _ => Vec::new(),
            };
            Ok(ffs_core::ReaddirPage::new(entries))
        }

        fn read(
            &self,
            cx: &Cx,
            scope: &mut RequestScope,
            ino: InodeNumber,
            offset: u64,
            size: u32,
        ) -> ffs_error::Result<Vec<u8>> {
            if self.fault == WalkFault::EarlyEof {
                return Ok(Vec::new());
            }
            if self.fault == WalkFault::OversizedRead {
                return Ok(vec![0; usize::try_from(size).unwrap() + 1]);
            }
            let attr = self.getattr(cx, scope, ino)?;
            let count = attr.size.saturating_sub(offset).min(u64::from(size)).min(2);
            Ok(vec![0x5A; usize::try_from(count).unwrap()])
        }

        fn readlink(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<Vec<u8>> {
            Err(FfsError::NotFound("walk fixture inode".to_owned()))
        }

        fn begin_request_scope(&self, _cx: &Cx, _op: RequestOp) -> ffs_error::Result<RequestScope> {
            self.began.fetch_add(1, Ordering::AcqRel);
            Ok(RequestScope::empty())
        }

        fn commit_request_scope(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
        ) -> ffs_error::Result<ffs_types::CommitSeq> {
            if self.fault == WalkFault::CommitFailure {
                return Err(FfsError::PermissionDenied);
            }
            self.committed.fetch_add(1, Ordering::AcqRel);
            Ok(ffs_types::CommitSeq(0))
        }

        fn end_request_scope(
            &self,
            _cx: &Cx,
            _op: RequestOp,
            _scope: RequestScope,
        ) -> ffs_error::Result<()> {
            self.ended.fetch_add(1, Ordering::AcqRel);
            if self.fault == WalkFault::CleanupFailure {
                return Err(FfsError::PermissionDenied);
            }
            Ok(())
        }
    }

    #[test]
    fn bounded_walk_parallel_overlaps_directory_reads_and_drains_after_failure() {
        for fault in [WalkFault::None, WalkFault::ChildFailure] {
            let overlap = Arc::new(WalkOverlap::default());
            let mut fixture = WalkFixture::new(fault);
            Arc::get_mut(&mut fixture).unwrap().overlap = Some(Arc::clone(&overlap));
            let result = walk_filesystem_with_workers(
                &cli_cx(),
                &(fixture.clone() as Arc<dyn FsOps>),
                FsFormatKind::Fat16,
                &WalkOptions {
                    no_stat: true,
                    ..WalkOptions::default()
                },
                2,
            );
            assert_eq!(*overlap.arrivals.lock().unwrap(), 2);
            if fault == WalkFault::None {
                assert_eq!(
                    result.unwrap(),
                    WalkSummary {
                        directories: 3,
                        files: 3,
                        stats: 0,
                        bytes: 0,
                    }
                );
            } else {
                assert!(result.is_err());
            }
            fixture.assert_drained();
        }
    }

    #[test]
    fn bounded_walk_cancelled_parent_starts_no_scope() {
        for workers in [1, 2] {
            let cx = Cx::for_testing();
            cx.set_cancel_requested(true);
            let fixture = WalkFixture::new(WalkFault::None);
            let error = walk_filesystem_with_workers(
                &cx,
                &(fixture.clone() as Arc<dyn FsOps>),
                FsFormatKind::Ext4,
                &WalkOptions::default(),
                workers,
            )
            .unwrap_err();
            assert!(matches!(
                error.downcast_ref::<FfsError>(),
                Some(FfsError::Cancelled)
            ));
            assert_eq!(fixture.began.load(Ordering::Acquire), 0);
            fixture.assert_drained();
        }
    }

    #[test]
    fn walk_cli_explicit_default_limits_select_bounded_traversal() {
        assert!(!WalkCliOptions::default().bounded_requested());
        let cli = crate::Cli::try_parse_from([
            "ffs-cli",
            "walk",
            "image.img",
            "--max-entries",
            "1000000",
        ])
        .unwrap();
        let crate::Command::Walk { options, .. } = cli.command else {
            panic!("expected walk command");
        };
        assert!(options.bounded_requested());
        assert_eq!(options.resolve().unwrap().max_entries, 1_000_000);
        for options in [
            WalkCliOptions {
                max_entries: Some(0),
                ..WalkCliOptions::default()
            },
            WalkCliOptions {
                max_pending: Some(0),
                ..WalkCliOptions::default()
            },
        ] {
            assert!(options.resolve().is_err());
        }
    }

    #[test]
    fn bounded_walk_parallel_matches_serial_with_short_reads_and_opaque_cookies() {
        let cx = cli_cx();
        for workers in [1, 2] {
            let fixture = WalkFixture::new(WalkFault::None);
            let filesystem: Arc<dyn FsOps> = fixture.clone();
            let summary = walk_filesystem_with_workers(
                &cx,
                &filesystem,
                FsFormatKind::Fat16,
                &WalkOptions {
                    no_stat: true,
                    read_data: true,
                    ..WalkOptions::default()
                },
                workers,
            )
            .unwrap();
            assert_eq!(
                summary,
                WalkSummary {
                    directories: 3,
                    files: 3,
                    stats: 5,
                    bytes: 14,
                }
            );
            fixture.assert_drained();
            assert_eq!(
                fixture.began.load(Ordering::Acquire),
                fixture.committed.load(Ordering::Acquire)
            );
        }
    }

    #[test]
    fn bounded_walk_only_excludes_zfs_root_control_directory() {
        let cx = cli_cx();
        let fixture = WalkFixture::new(WalkFault::None);
        let summary = walk_filesystem(
            &cx,
            &(fixture.clone() as Arc<dyn FsOps>),
            FsFormatKind::Zfs,
            &WalkOptions {
                read_data: true,
                ..WalkOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            summary,
            WalkSummary {
                directories: 2,
                files: 2,
                stats: 3,
                bytes: 12,
            }
        );
        fixture.assert_drained();
    }

    #[test]
    fn bounded_walk_rejects_incomplete_traversal_and_releases_every_scope() {
        let cx = cli_cx();
        for workers in [1, 2] {
            for fault in [
                WalkFault::RepeatedCookie,
                WalkFault::CookieCycle,
                WalkFault::ZeroCookie,
                WalkFault::DirectoryCycle,
                WalkFault::FilteredPages,
                WalkFault::EarlyEof,
                WalkFault::OversizedRead,
                WalkFault::AttributeFailure,
                WalkFault::CommitFailure,
                WalkFault::CleanupFailure,
            ] {
                let fixture = WalkFixture::new(fault);
                let result = walk_filesystem_with_workers(
                    &cx,
                    &(fixture.clone() as Arc<dyn FsOps>),
                    FsFormatKind::Fat32,
                    &WalkOptions {
                        read_data: true,
                        max_entries: 12,
                        ..WalkOptions::default()
                    },
                    workers,
                );
                assert!(result.is_err(), "{fault:?} must refuse incomplete success");
                fixture.assert_drained();
            }
        }
    }

    #[test]
    fn bounded_walk_honors_depth_entry_and_frontier_limits_in_both_modes() {
        let cx = cli_cx();
        for workers in [1, 2] {
            for (options, expected) in [
                (
                    WalkOptions {
                        max_depth: 0,
                        ..WalkOptions::default()
                    },
                    "--max-depth",
                ),
                (
                    WalkOptions {
                        max_entries: 1,
                        ..WalkOptions::default()
                    },
                    "--max-entries",
                ),
                (
                    WalkOptions {
                        max_pending: 2,
                        ..WalkOptions::default()
                    },
                    "--max-pending",
                ),
            ] {
                let fixture = WalkFixture::new(WalkFault::None);
                let error = walk_filesystem_with_workers(
                    &cx,
                    &(fixture.clone() as Arc<dyn FsOps>),
                    FsFormatKind::Ext4,
                    &options,
                    workers,
                )
                .unwrap_err();
                assert!(error.to_string().contains(expected), "{error:#}");
                fixture.assert_drained();
            }
        }
    }

    #[test]
    fn bounded_walk_unwind_releases_the_current_scope() {
        let fixture = WalkFixture::new(WalkFault::AttributePanic);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            walk_filesystem(
                &cli_cx(),
                &(fixture.clone() as Arc<dyn FsOps>),
                FsFormatKind::Ext4,
                &WalkOptions::default(),
            )
        }));
        assert!(result.is_err());
        fixture.assert_drained();
    }

    #[test]
    fn walk_cli_parses_limits_and_json_for_all_routes() {
        let parsed = crate::Cli::try_parse_from([
            "ffs-cli",
            "--partition",
            "1",
            "walk",
            "image.img",
            "--parallel",
            "--json",
            "--no-stat",
            "--read-data",
            "--max-entries",
            "123",
            "--max-depth",
            "9",
            "--max-pending",
            "17",
        ])
        .unwrap();
        let crate::Command::Walk { options, .. } = parsed.command else {
            panic!("expected walk command");
        };
        assert!(options.parallel && options.json && options.no_stat && options.read_data);
        assert_eq!(options.max_entries, Some(123));
        assert_eq!(options.max_depth, Some(9));
        assert_eq!(options.max_pending, Some(17));
    }

    #[test]
    fn bounded_walk_reads_real_native_fat_ntfs_and_zfs_images_in_both_modes() {
        let cx = cli_cx();
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        fs::create_dir_all(source.join("child")).unwrap();
        fs::create_dir_all(source.join(".zfs")).unwrap();
        fs::write(source.join("root.bin"), b"1234567").unwrap();
        fs::write(source.join("child/nested.bin"), b"12345").unwrap();
        fs::write(source.join(".zfs/hidden.bin"), b"12").unwrap();
        let offline = SixFormatCliArgs {
            offline_image: true,
            ..SixFormatCliArgs::default()
        };
        let mut cases = Vec::new();
        for (kind, native_kind, size_mib) in [
            (
                FsFormatKind::Fat16,
                ffs_fat::formatter::FormatKind::Fat16,
                8,
            ),
            (
                FsFormatKind::Fat32,
                ffs_fat::formatter::FormatKind::Fat32,
                64,
            ),
        ] {
            let image = directory.path().join(format!("{}.img", kind.as_str()));
            ffs_fat::formatter::create(
                &cx,
                &ffs_fat::formatter::FormatArgs {
                    image: image.clone(),
                    kind: native_kind,
                    size_mib,
                    sectors_per_cluster: None,
                    label: None,
                    serial: Some(0x1234_5678),
                    source_dir: Some(source.clone()),
                    sidecar: None,
                },
            )
            .unwrap();
            cases.push((image, kind, 3, 3, 14));
        }
        let ntfs = directory.path().join("ntfs.img");
        fs::write(&ntfs, build_synthetic_ntfs_image()).unwrap();
        cases.push((ntfs, FsFormatKind::Ntfs, 1, 1, 15));
        let zfs = directory.path().join("zfs.img");
        fs::write(&zfs, build_synthetic_zfs_image()).unwrap();
        cases.push((zfs, FsFormatKind::Zfs, 1, 1, 14));

        for (image, kind, directories, files, bytes) in cases {
            let before = sha256_regular_file(&image).unwrap();
            let options = offline
                .build_read_only_options(kind, None, &[], 0, 0)
                .unwrap();
            let opened = open_read_only(&cx, &image, &options).unwrap();
            let filesystem: Arc<dyn FsOps> = Arc::from(opened.filesystem);
            let limits = WalkOptions {
                read_data: true,
                ..WalkOptions::default()
            };
            for workers in [1, 2] {
                let summary =
                    walk_filesystem_with_workers(&cx, &filesystem, kind, &limits, workers).unwrap();
                assert_eq!(summary.directories, directories, "{kind:?}");
                assert_eq!(summary.files, files, "{kind:?}");
                assert_eq!(summary.bytes, bytes, "{kind:?}");
                assert_eq!(summary.stats, directories - 1 + files, "{kind:?}");
            }
            drop(filesystem);
            assert_eq!(sha256_regular_file(&image).unwrap(), before);
        }
    }

    #[test]
    fn bounded_walk_preserves_gpt_and_neighboring_partition_bytes() {
        let cx = cli_cx();
        let directory = tempfile::tempdir().unwrap();
        let (image, _, _, _) = build_gpt_with_fat16_and_sentinel(&cx, directory.path());
        let six = SixFormatCliArgs {
            offline_image: true,
            partition: Some("1".to_owned()),
            ..SixFormatCliArgs::default()
        };
        let options = six
            .build_read_write_options(FsFormatKind::Fat16, None, &[], 1000, 1000)
            .unwrap();
        let writer = open_read_write(&cx, &image, &options).unwrap();
        let mut scope = RequestScope::empty();
        let file = writer
            .filesystem
            .create(
                &cx,
                &mut scope,
                InodeNumber(1),
                OsStr::new("payload"),
                0o644,
                1000,
                1000,
            )
            .unwrap();
        assert_eq!(
            writer
                .filesystem
                .write(&cx, &mut scope, file.ino, 0, b"partition")
                .unwrap(),
            9
        );
        writer.sync(&cx).unwrap();
        drop(writer);

        let before = fs::read(&image).unwrap();
        let options = six
            .build_read_only_options(FsFormatKind::Fat16, None, &[], 0, 0)
            .unwrap();
        let opened = open_read_only(&cx, &image, &options).unwrap();
        let filesystem: Arc<dyn FsOps> = Arc::from(opened.filesystem);
        for workers in [1, 2] {
            assert_eq!(
                walk_filesystem_with_workers(
                    &cx,
                    &filesystem,
                    FsFormatKind::Fat16,
                    &WalkOptions {
                        read_data: true,
                        ..WalkOptions::default()
                    },
                    workers,
                )
                .unwrap(),
                WalkSummary {
                    directories: 1,
                    files: 1,
                    stats: 1,
                    bytes: 9,
                }
            );
        }
        drop(filesystem);
        assert_eq!(fs::read(&image).unwrap(), before);
    }

    #[test]
    fn ntfs_mount_security_flags_route_and_reject_inapplicable_commands() {
        use ffs_ntfs::NtfsSidPolicy;
        use ffs_ondisk::ntfs_security::NtfsSid;

        let args = KeyOptionsCli::try_parse_from([
            "ffs",
            "--offline-image",
            "--sid-map",
            "--enforce-acl",
            "--uid-map",
            "1001=S-1-5-21-42-1001",
            "--uid-map",
            "1002=S-1-5-21-42-1002",
            "--gid-map",
            "2000=S-1-5-32-545",
        ])
        .unwrap()
        .six;
        let options = args
            .build_read_write_options(FsFormatKind::Ntfs, None, &[], 1001, 2000)
            .unwrap();
        let ReadWriteBackend::Ntfs {
            recover_dirty: false,
            security_policy:
                Some(NtfsSidPolicy::Mapped {
                    caller_uid,
                    caller_gid,
                    map,
                }),
        } = options.backend
        else {
            panic!("NTFS writable policy must reach the facade")
        };
        assert_eq!((caller_uid, caller_gid), (1001, 2000));
        assert!(map.enforce_acl);
        assert_eq!(map.uid_to_sid.len(), 2);
        assert_eq!(
            map.sid_for_gid(2000).unwrap(),
            NtfsSid::parse_str("S-1-5-32-545").unwrap()
        );
        assert!(args.validate_ntfs_security_command(true, false).is_ok());
        assert!(args.validate_ntfs_security_command(false, false).is_err());
        assert!(args.validate_ntfs_security_command(true, true).is_err());
        assert!(
            args.build_read_only_options(FsFormatKind::Ntfs, None, &[], 1001, 2000)
                .unwrap_err()
                .to_string()
                .contains("require mount --rw")
        );
        for kind in [
            FsFormatKind::Ext4,
            FsFormatKind::Btrfs,
            FsFormatKind::Fat16,
            FsFormatKind::Fat32,
            FsFormatKind::Zfs,
        ] {
            assert!(
                args.build_read_write_options(kind, None, &[], 1001, 2000)
                    .unwrap_err()
                    .to_string()
                    .contains("only valid for NTFS")
            );
        }
        let defaults = SixFormatCliArgs {
            offline_image: true,
            ..Default::default()
        };
        assert!(matches!(
            defaults
                .build_read_write_options(FsFormatKind::Ntfs, None, &[], 1001, 2000)
                .unwrap()
                .backend,
            ReadWriteBackend::Ntfs {
                security_policy: Some(NtfsSidPolicy::Synthetic {
                    uid: 1001,
                    gid: 2000
                }),
                ..
            }
        ));
    }

    #[test]
    fn ntfs_mount_security_routes_native_projection_and_durable_access_denial() {
        let cx = cli_cx();
        let directory = tempfile::tempdir().unwrap();
        let image = directory.path().join("mapped.ntfs");
        ffs_ntfs::format_image_file(
            &cx,
            &ffs_ntfs::NtfsFormatOptions::new_image(image.clone(), 16),
            None,
        )
        .unwrap();
        let mut args = KeyOptionsCli::try_parse_from([
            "ffs",
            "--offline-image",
            "--sid-map",
            "--uid-map",
            "1001=S-1-5-21-42-1001",
            "--uid-map",
            "1002=S-1-5-21-42-1002",
            "--gid-map",
            "2000=S-1-5-32-545",
        ])
        .unwrap()
        .six;
        let options = args
            .build_read_write_options(FsFormatKind::Ntfs, None, &[], 1001, 2000)
            .unwrap();
        let opened = open_read_write(&cx, &image, &options).unwrap();
        let mut scope = RequestScope::empty();
        let created = opened
            .filesystem
            .create(
                &cx,
                &mut scope,
                InodeNumber(1),
                OsStr::new("private.txt"),
                0o600,
                1001,
                2000,
            )
            .unwrap();
        assert_eq!(
            (created.uid, created.gid, created.perm & 0o777),
            (1001, 2000, 0o600)
        );
        opened
            .filesystem
            .write(&cx, &mut scope, created.ino, 0, b"private data")
            .unwrap();
        opened.sync(&cx).unwrap();
        drop(opened);

        args.enforce_acl = true;
        for (caller, allowed) in [(1001, true), (1002, false)] {
            let options = args
                .build_read_write_options(FsFormatKind::Ntfs, None, &[], caller, 2000)
                .unwrap();
            let opened = open_read_write(&cx, &image, &options).unwrap();
            let entry = opened
                .filesystem
                .lookup(&cx, &mut scope, InodeNumber(1), OsStr::new("private.txt"))
                .unwrap();
            assert_eq!(
                (entry.uid, entry.gid, entry.perm & 0o777),
                (1001, 2000, 0o600)
            );
            let before = sha256_regular_file(&image).unwrap();
            let read = opened.filesystem.read(&cx, &mut scope, entry.ino, 0, 64);
            if allowed {
                assert_eq!(read.unwrap(), b"private data");
            } else {
                assert!(matches!(read, Err(FfsError::PermissionDenied)));
                assert!(matches!(
                    opened
                        .filesystem
                        .write(&cx, &mut scope, entry.ino, 0, b"changed"),
                    Err(FfsError::PermissionDenied)
                ));
            }
            opened.sync(&cx).unwrap();
            assert_eq!(sha256_regular_file(&image).unwrap(), before);
            drop(opened);
        }
    }

    #[test]
    fn ntfs_mount_security_rejects_read_only_dispatch_before_image_io() {
        for arguments in [
            vec![
                "ffs",
                "mount",
                "absent.img",
                "absent.mount",
                "--enforce-acl",
            ],
            vec!["ffs", "inspect", "absent.img", "--uid-map", "1001=S-1-5-18"],
        ] {
            let cli = crate::Cli::try_parse_from(arguments).unwrap();
            let error =
                crate::execute_command(cli.command, &cli.six_format, crate::LogFormat::Human)
                    .unwrap_err();
            assert!(error.to_string().contains("require mount --rw"));
        }
        let cli = crate::Cli::try_parse_from([
            "ffs",
            "mount",
            "absent.img",
            "absent.mount",
            "--rw",
            "--sid-map",
            "--allow-other",
        ])
        .unwrap();
        let error = crate::execute_command(cli.command, &cli.six_format, crate::LogFormat::Human)
            .unwrap_err();
        assert!(error.to_string().contains("cannot use --allow-other"));
    }

    #[test]
    fn zfs_key_flags_route_material_and_reject_unsafe_selections_before_key_io() {
        let directory = tempfile::tempdir().unwrap();
        let key_path = directory.path().join("key");
        fs::write(&key_path, [0x7B; 32]).unwrap();
        let args = KeyOptionsCli::try_parse_from([
            "ffs",
            "--offline-image",
            "--zfs-dataset",
            "vault/child",
            "--zfs-key-file",
            key_path.to_str().unwrap(),
        ])
        .unwrap()
        .six;
        let options = args
            .build_read_only_options(FsFormatKind::Zfs, None, &[], 0, 0)
            .unwrap();
        let ReadOnlyBackend::Zfs(selection) = options.backend else {
            panic!("ZFS backend")
        };
        assert_eq!(
            selection.dataset,
            vec![b"vault".to_vec(), b"child".to_vec()]
        );
        assert!(
            matches!(selection.key_material.as_ref(), Some(ffs_zfs::ZfsKeyMaterial::Raw(bytes)) if *bytes == [0x7B; 32])
        );

        let mut writable = args.clone();
        writable.pool_guid = Some(123);
        writable.zfs_label = Some(0);
        writable.zfs_slot = Some(7);
        let options = writable
            .build_read_write_options(FsFormatKind::Zfs, None, &[], 0, 0)
            .unwrap();
        let ReadWriteBackend::Zfs(selection) = options.backend else {
            panic!("ZFS writer")
        };
        assert!(
            matches!(selection.key_material.as_ref(), Some(ffs_zfs::ZfsKeyMaterial::Raw(bytes)) if *bytes == [0x7B; 32])
        );

        for (left, right) in [
            ("--zfs-key-file", "--zfs-key-hex-file"),
            ("--zfs-key-file", "--zfs-passphrase-file"),
            ("--zfs-key-hex-file", "--zfs-passphrase-file"),
        ] {
            assert!(KeyOptionsCli::try_parse_from(["ffs", left, "a", right, "b"]).is_err());
        }
        let mut missing = args;
        missing.zfs_key_file = Some(directory.path().join("absent"));
        let error = missing
            .build_read_only_options(FsFormatKind::Fat32, None, &[], 0, 0)
            .unwrap_err();
        assert!(error.to_string().contains("only valid for ZFS"));
        missing.offline_image = false;
        assert!(
            missing
                .build_zfs_read_options()
                .unwrap_err()
                .to_string()
                .contains("--offline-image")
        );
        missing.offline_image = true;
        let error = missing
            .build_read_write_options(FsFormatKind::Zfs, None, &[], 0, 0)
            .unwrap_err();
        assert!(error.to_string().contains("requires explicit"));
    }

    #[test]
    fn zfs_dataset_command_unlocks_its_positional_target_with_explicit_key_file() {
        let cx = Cx::for_testing();
        let directory = tempfile::tempdir().unwrap();
        let image = directory.path().join("pool.img");
        File::create(&image)
            .unwrap()
            .set_len(64 * 1024 * 1024)
            .unwrap();
        let pool_guid = 0xC11C_CAFE_2026_1201;
        let created = ffs_zfs::create_pool_files(
            &cx,
            &[&image],
            &ffs_zfs::ZfsPoolCreateSpec::single_leaf("cli-crypto", pool_guid),
        )
        .unwrap();
        let mut engine = ffs_zfs::ZfsTransactionEngine::open_files(
            &cx,
            &[&image],
            ffs_zfs::ZfsWriteOptions {
                offline_image: true,
                allow_write: true,
                pool_guid,
                label: 0,
                slot: created.initial_slot,
                reconcile_torn_uberblocks: false,
            },
        )
        .unwrap();
        let time = ffs_ondisk::zfs_zpl::Timestamp {
            seconds: 1_736_500_001,
            nanos: 0,
        };
        engine
            .create_encrypted_dataset(
                &cx,
                &[],
                b"vault",
                &[],
                &ffs_zfs::ZfsEncryptionCreateOptions {
                    suite: ffs_ondisk::zfs::crypto::ZioEncrypt::Aes256Gcm,
                    key_material: Some(ffs_zfs::ZfsKeyMaterial::Raw([0x7B; 32])),
                    keylocation: Some(b"prompt".to_vec()),
                    pbkdf2_iters: None,
                    extra_entropy: b"six-format-key-file-regression".to_vec(),
                },
                time,
            )
            .into_result()
            .unwrap();
        drop(engine);
        let key_path = directory.path().join("key");
        fs::write(&key_path, [0x7B; 32]).unwrap();
        let args = SixFormatCliArgs {
            offline_image: true,
            zfs_key_file: Some(key_path.clone()),
            ..SixFormatCliArgs::default()
        };
        let before = sha256_regular_file(&image).unwrap();
        let dataset = vec![b"vault".to_vec()];
        // The global selector defaults to the unencrypted pool root. A dataset
        // command must unlock its positional target instead of that default.
        let (_, mut objects) =
            open_zfs_pool_and_objects_for_dataset(&cx, &image, None, &args, Some(&dataset))
                .unwrap();
        assert!(objects.zpl(&cx, &dataset).is_ok());
        drop(objects);
        assert!(open_zfs_pool_and_objects(&cx, &image, None, &args).is_err());
        fs::write(&key_path, [0x7C; 32]).unwrap();
        assert!(
            open_zfs_pool_and_objects_for_dataset(&cx, &image, None, &args, Some(&dataset))
                .is_err()
        );
        assert_eq!(sha256_regular_file(&image).unwrap(), before);
    }

    #[test]
    fn scrub_volume_head_and_snapshot_through_the_unified_commands() {
        use ffs_zfs::reader::dmu::scrub::ScrubLimits;
        let cx = Cx::for_testing();
        let directory = tempfile::tempdir().unwrap();
        let image = directory.path().join("volume-pool.img");
        File::create(&image).unwrap().set_len(64 << 20).unwrap();
        let spec = ffs_zfs::ZfsPoolCreateSpec::single_leaf("volumes", 0x1234_4567);
        let created = ffs_zfs::create_pool_files(&cx, &[&image], &spec).unwrap();
        let mut engine = ffs_zfs::ZfsTransactionEngine::open_files(
            &cx,
            &[&image],
            ffs_zfs::ZfsWriteOptions {
                offline_image: true,
                allow_write: true,
                pool_guid: spec.pool_guid,
                label: 0,
                slot: created.initial_slot,
                reconcile_torn_uberblocks: false,
            },
        )
        .unwrap();
        let opts = ffs_zfs::ZfsZvolCreateOptions {
            volsize: 64 << 10,
            sparse: true,
            ..Default::default()
        };
        let dataset = vec![b"disk".to_vec()];
        engine
            .zvol_create(&cx, &[], b"disk", &opts)
            .into_result()
            .unwrap();
        engine
            .zvol_write_at(
                &cx,
                &dataset,
                0,
                &[7; 512],
                ffs_zfs::ZfsDataChecksum::Sha256,
            )
            .into_result()
            .unwrap();
        engine
            .create_snapshot(&cx, &dataset, b"saved", opts.timestamp)
            .into_result()
            .unwrap();
        engine
            .zvol_write_at(
                &cx,
                &dataset,
                0,
                &[8; 512],
                ffs_zfs::ZfsDataChecksum::Sha256,
            )
            .into_result()
            .unwrap();
        drop(engine);
        let before = sha256_regular_file(&image).unwrap();
        let six = SixFormatCliArgs {
            offline_image: true,
            zfs_dataset: Some("disk".into()),
            ..Default::default()
        };
        assert!(
            maybe_route_fsck_cmd(
                &image,
                FsckCommandOptions {
                    flags: crate::FsckFlags::empty().with_json(true),
                    block_group: None,
                },
                &six
            )
            .unwrap()
        );
        assert!(maybe_route_scrub_cmd(&image, true, &six).unwrap());
        let saved = scrub_zfs_dataset(
            &cx,
            &image,
            None,
            &six,
            "disk",
            Some("saved"),
            ScrubLimits::default(),
        )
        .unwrap();
        assert!(saved.is_clean() && saved.verified_blocks > 0);
        let head = scrub_zfs_dataset(
            &cx,
            &image,
            None,
            &six,
            "disk",
            None,
            ScrubLimits {
                objects: 1,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(saved.view_txg < head.view_txg);
        assert_eq!(head.errors, 0);
        assert!(head.limit_reached.is_some() && !head.is_clean());
        assert_eq!(sha256_regular_file(&image).unwrap(), before);
    }

    #[test]
    fn synthetic_ntfs_and_zfs_fixtures_pass_full_consistency_and_ads_dataset_workflows() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ntfs_path = dir.path().join("ntfs.img");
        let zfs_path = dir.path().join("zfs.img");
        fs::write(&ntfs_path, build_synthetic_ntfs_image()).expect("write ntfs");
        fs::write(&zfs_path, build_synthetic_zfs_image()).expect("write zfs");

        let ntfs_before = sha256_regular_file(&ntfs_path).expect("hash ntfs");
        let zfs_before = sha256_regular_file(&zfs_path).expect("hash zfs");

        // Admission: NTFS and ZFS must fail closed without --offline-image.
        let missing_offline = SixFormatCliArgs::default();
        assert!(
            missing_offline
                .validate_format_compatibility(FsFormatKind::Ntfs)
                .is_err()
        );
        assert!(
            missing_offline
                .validate_format_compatibility(FsFormatKind::Zfs)
                .is_err()
        );

        let offline = SixFormatCliArgs {
            offline_image: true,
            ..SixFormatCliArgs::default()
        };

        // This namespace fixture deliberately omits native system metadata.
        // Being able to read its streams does not establish structural health.
        let (clean, details) = check_ntfs_target(&cli_cx(), &ntfs_path, None).unwrap();
        assert!(!clean);
        assert_eq!(details["native_check"]["write_calls"], 0);
        assert_ne!(
            details["native_check"]["issues"]
                .as_array()
                .unwrap()
                .as_slice(),
            &[] as &[serde_json::Value]
        );
        streams_cmd(&ntfs_path, "/hello.txt", None, false, true, &offline).expect("ntfs streams");
        ls_cmd(&ntfs_path, "/", true, &offline).expect("ntfs ls");
        assert!(maybe_route_read_cmd(&ntfs_path, "/hello.txt", true, false, &offline).unwrap());
        assert!(
            maybe_route_walk_cmd(
                &ntfs_path,
                &WalkCliOptions {
                    read_data: true,
                    ..WalkCliOptions::default()
                },
                &offline,
            )
            .unwrap()
        );

        // ZFS pool, dataset list/snapshots/scrub, fsck, read, walk:
        pool_cmd(
            &PoolCommand::Inspect {
                image: zfs_path.clone(),
                json: true,
            },
            &offline,
        )
        .expect("zfs pool inspect");
        pool_cmd(
            &PoolCommand::Status {
                image: zfs_path.clone(),
                json: true,
            },
            &offline,
        )
        .expect("zfs pool status");
        dataset_cmd(
            &DatasetCommand::List {
                image: zfs_path.clone(),
                json: true,
            },
            &offline,
        )
        .expect("zfs dataset list");
        dataset_cmd(
            &DatasetCommand::Snapshots {
                image: zfs_path.clone(),
                dataset: String::new(),
                json: true,
            },
            &offline,
        )
        .expect("zfs dataset snapshots");
        dataset_cmd(
            &DatasetCommand::Scrub {
                image: zfs_path.clone(),
                dataset: String::new(),
                snapshot: None,
                verify_redundancy: false,
                json: true,
            },
            &offline,
        )
        .expect("zfs dataset scrub");
        assert!(maybe_route_read_cmd(&zfs_path, "/hello.txt", true, false, &offline).unwrap());
        assert!(
            maybe_route_walk_cmd(
                &zfs_path,
                &WalkCliOptions {
                    read_data: true,
                    ..WalkCliOptions::default()
                },
                &offline,
            )
            .unwrap()
        );

        assert_eq!(sha256_regular_file(&ntfs_path), Some(ntfs_before));
        assert_eq!(sha256_regular_file(&zfs_path), Some(zfs_before));
    }

    #[test]
    fn format_cmd_formats_native_fat_and_requires_explicit_delegation_for_ext4() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fat16 = dir.path().join("native_fat16.img");
        format_cmd(&fat16, "fat16", 8, Some("TEST16"), None, None, false, true)
            .expect("native fat16 format");

        let ntfs31 = dir.path().join("native_ntfs31.img");
        format_cmd(
            &ntfs31,
            "ntfs",
            8,
            Some("TESTNTFS"),
            None,
            None,
            false,
            true,
        )
        .expect("native ntfs31 format");
        let chk = ffs_ntfs::check_image_file(
            &cli_cx(),
            &ntfs31,
            0,
            None,
            ffs_ntfs::NtfsCheckLimits::default(),
        )
        .expect("check native formatted ntfs31");
        assert!(
            chk.clean,
            "formatted ntfs31 must pass check: {:?}",
            chk.issues
        );

        let ext4 = dir.path().join("refused_ext4.img");
        let err = format_cmd(
            &ext4,
            "ext4",
            16,
            Some("ext4"),
            Some(4096),
            None,
            false,
            true,
        )
        .expect_err("ext4 format without --delegate-host-mkfs must fail closed");
        assert!(err.to_string().contains("--delegate-host-mkfs"));
        assert!(!ext4.exists());
    }

    #[test]
    fn format_zfs_resize_fat_ntfs_and_six_format_tui_snapshots() {
        let cx = cli_cx();
        let dir = tempfile::tempdir().expect("tempdir");

        // 1. Native Rust ZFS pool creation via unified `ffs format -t zfs` + negative size guard.
        let tiny_zfs = dir.path().join("too_small.zfs");
        let tiny_err = format_cmd(
            &tiny_zfs,
            "zfs",
            16,
            Some("tiny"),
            Some(4096),
            None,
            false,
            true,
        )
        .expect_err("ZFS format < 64 MiB must fail closed");
        assert!(tiny_err.to_string().contains(">= 64"));
        assert!(!tiny_zfs.exists());

        for bad_label in ["", "bad/pool", "bad@pool", "has space", "$reserved"] {
            let bad_zfs = dir.path().join("bad_name.zfs");
            let bad_err = format_cmd(
                &bad_zfs,
                "zfs",
                64,
                Some(bad_label),
                Some(4096),
                None,
                false,
                true,
            )
            .expect_err("invalid ZFS pool name must fail closed before creating output file");
            assert!(
                bad_err.to_string().contains("invalid ZFS pool name"),
                "unexpected error for {bad_label:?}: {bad_err:#}"
            );
            assert!(
                !bad_zfs.exists(),
                "invalid ZFS pool name {bad_label:?} must not leave an orphan image"
            );
        }

        let zfs_img = dir.path().join("native_pool.zfs");
        format_cmd(
            &zfs_img,
            "zfs",
            64,
            Some("unifiedpool"),
            Some(4096),
            None,
            false,
            true,
        )
        .expect("native zfs format");
        let zfs_detected = detect_all_filesystems_at_path(&cx, &zfs_img).expect("detect zfs");
        assert_eq!(zfs_detected.kind(), FsFormatKind::Zfs);

        // 2. Unified `ffs resize` on FAT16 + NTFS (dry-run + real grow + negative controls).
        let fat16_src = dir.path().join("resize_src.fat16");
        format_cmd(
            &fat16_src,
            "fat16",
            8,
            Some("RESZ16"),
            None,
            None,
            false,
            true,
        )
        .expect("format fat16 source");
        let fat16_sha = sha256_regular_file(&fat16_src).expect("fat16 sha");
        let offline = SixFormatCliArgs {
            offline_image: true,
            ..SixFormatCliArgs::default()
        };
        let online = SixFormatCliArgs::default();

        let fat16_dry = dir.path().join("resize_dry.fat16");
        resize_cmd(
            &fat16_src, &fat16_dry, 16, false, None, true, true, &offline,
        )
        .expect("fat16 dry-run resize");
        assert!(!fat16_dry.exists(), "dry-run resize must not create output");

        let fat16_grown = dir.path().join("resize_grown.fat16");
        let online_err = resize_cmd(
            &fat16_src,
            &fat16_grown,
            16,
            false,
            None,
            false,
            true,
            &online,
        )
        .expect_err("resize without --offline-image must fail closed");
        assert!(online_err.to_string().contains("--offline-image"));

        resize_cmd(
            &fat16_src,
            &fat16_grown,
            16,
            false,
            None,
            false,
            true,
            &offline,
        )
        .expect("fat16 grow resize");
        assert_eq!(sha256_regular_file(&fat16_src), Some(fat16_sha));
        let fat_chk = ffs_fat::reader::recovery::check(
            &cx,
            &ffs_fat::ImageArgs {
                image: fat16_grown,
                offset: 0,
                length: None,
                oem_code_page: FatOemCodePage::Ascii,
                sidecar: None,
            },
        )
        .expect("check grown fat16");
        assert!(fat_chk.clean, "grown fat16 must pass check");

        let ntfs_src = dir.path().join("resize_src.ntfs");
        format_cmd(
            &ntfs_src,
            "ntfs",
            8,
            Some("RESZNT"),
            None,
            None,
            false,
            true,
        )
        .expect("format ntfs source");
        let ntfs_sha = sha256_regular_file(&ntfs_src).expect("ntfs sha");

        let ntfs_bad_root = dir.path().join("resize_bad.ntfs");
        let root_err = resize_cmd(
            &ntfs_src,
            &ntfs_bad_root,
            16,
            false,
            Some(512),
            false,
            true,
            &offline,
        )
        .expect_err("--root-entries must be refused on NTFS resize");
        assert!(root_err.to_string().contains("--root-entries"));

        let ntfs_grown = dir.path().join("resize_grown.ntfs");
        resize_cmd(
            &ntfs_src,
            &ntfs_grown,
            16,
            false,
            None,
            false,
            true,
            &offline,
        )
        .expect("ntfs grow resize");
        assert_eq!(sha256_regular_file(&ntfs_src), Some(ntfs_sha));
        let ntfs_chk = ffs_ntfs::check_image_file(
            &cx,
            &ntfs_grown,
            0,
            None,
            ffs_ntfs::NtfsCheckLimits::default(),
        )
        .expect("check grown ntfs");
        assert!(
            ntfs_chk.clean,
            "grown ntfs must pass check: {:?}",
            ntfs_chk.issues
        );

        // 2b. Unified `ffs fsck --repair` on NTFS repairs bounded backup-boot corruption and refuses without `--offline-image`.
        let ntfs_repair_img = dir.path().join("repair_ntfs.img");
        fs::copy(&ntfs_src, &ntfs_repair_img).expect("copy ntfs for bounded repair test");
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&ntfs_repair_img)
                .expect("open ntfs copy");
            let len = f.metadata().expect("metadata").len();
            f.seek(SeekFrom::Start(len - 512))
                .expect("seek backup boot");
            f.write_all(&[0xEE_u8; 512]).expect("corrupt backup boot");
            f.sync_all().expect("sync corrupt backup boot");
        }
        let corrupt_chk = ffs_ntfs::check_image_file(
            &cx,
            &ntfs_repair_img,
            0,
            None,
            ffs_ntfs::NtfsCheckLimits::default(),
        )
        .expect("check damaged ntfs");
        assert!(
            !corrupt_chk.clean,
            "corrupted backup boot sector must be detected"
        );
        let repair_flags = crate::FsckFlags::empty().with_repair(true).with_json(true);
        let damaged_sha = sha256_regular_file(&ntfs_repair_img).expect("damaged sha");
        let (clean, details) = check_ntfs_target(&cx, &ntfs_repair_img, None).unwrap();
        assert!(
            !clean,
            "a damaged backup boot sector must fail read-only fsck"
        );
        assert_eq!(details["native_check"]["backup_boot_matches"], false);
        assert_eq!(details["native_check"]["sync_calls"], 0);
        assert_eq!(sha256_regular_file(&ntfs_repair_img), Some(damaged_sha));
        maybe_route_fsck_cmd(
            &ntfs_repair_img,
            FsckCommandOptions {
                flags: repair_flags,
                block_group: None,
            },
            &online,
        )
        .expect_err("NTFS fsck --repair without --offline-image must fail closed");
        assert_eq!(
            sha256_regular_file(&ntfs_repair_img),
            Some(damaged_sha),
            "refused NTFS fsck --repair must not mutate image"
        );
        assert!(
            maybe_route_fsck_cmd(
                &ntfs_repair_img,
                FsckCommandOptions {
                    flags: repair_flags,
                    block_group: None,
                },
                &offline,
            )
            .expect("NTFS fsck --repair --offline-image")
        );
        let repaired_chk = ffs_ntfs::check_image_file(
            &cx,
            &ntfs_repair_img,
            0,
            None,
            ffs_ntfs::NtfsCheckLimits::default(),
        )
        .expect("check repaired ntfs");
        assert!(
            repaired_chk.clean,
            "repaired ntfs must pass full structural check: {:?}",
            repaired_chk.issues
        );

        let zfs_resize_out = dir.path().join("resize_refused.zfs");
        let zfs_resize_err = resize_cmd(
            &zfs_img,
            &zfs_resize_out,
            128,
            false,
            None,
            false,
            true,
            &offline,
        )
        .expect_err("ZFS whole-pool resize must fail closed cleanly");
        assert!(zfs_resize_err.to_string().contains("tx-zvol-resize"));

        // 3. Unified six-format `ffs tui --snapshot-json` across FAT16, NTFS, and ZFS.
        for (path, expected_fs_type) in [
            (&fat16_src, "fat16"),
            (&ntfs_src, "ntfs"),
            (&zfs_img, "zfs"),
        ] {
            let before = sha256_regular_file(path).expect("pre-tui sha");
            let snap = crate::build_live_tui_snapshot(path, true)
                .unwrap_or_else(|e| panic!("TUI snapshot for {expected_fs_type}: {e:#}"));
            assert_eq!(snap.fs_type, expected_fs_type);
            assert!(
                snap.bytes_read_total > 0,
                "{expected_fs_type} TUI snapshot must record observed physical I/O bytes"
            );
            assert!(
                snap.scrub_blocks_scanned > 0,
                "{expected_fs_type} TUI scrub snapshot must scan blocks/clusters"
            );
            assert_eq!(snap.scrub_blocks_corrupt, 0);
            assert_eq!(
                sha256_regular_file(path),
                Some(before),
                "{expected_fs_type} TUI snapshot must not mutate image"
            );
        }

        // 4. Verify `build_live_tui_snapshot_with_six_format` enforces six-format compatibility
        //    and respects `--offline-image` + `--zfs-dataset` without dropping flags.
        let wrong_flags = SixFormatCliArgs {
            offline_image: true,
            recover_logfile: true,
            ..SixFormatCliArgs::default()
        };
        crate::build_live_tui_snapshot_with_six_format(&zfs_img, false, &wrong_flags)
            .expect_err("NTFS-only --recover-logfile must fail closed on ZFS TUI snapshot");
        let zfs_six = SixFormatCliArgs {
            offline_image: true,
            zfs_dataset: Some(String::new()),
            ..SixFormatCliArgs::default()
        };
        let zfs_snap = crate::build_live_tui_snapshot_with_six_format(&zfs_img, true, &zfs_six)
            .expect("ZFS TUI snapshot with explicit six_format flags");
        assert_eq!(zfs_snap.fs_type, "zfs");
        assert!(zfs_snap.scrub_blocks_scanned > 0);
        assert_eq!(zfs_snap.scrub_blocks_corrupt, 0);

        // 5. Verify `LiveTelemetryCollector::sample_six_format_live` drives live
        //    six-format mount dashboard rendering and rolling I/O throughput history.
        let mut live_collector = ffs_tui::LiveTelemetryCollector::new();
        let s1 = live_collector.sample_six_format_live(
            "ntfs",
            "/mnt/ntfs",
            Duration::from_millis(500),
            4096,
            0,
        );
        assert_eq!(s1.fs_type, "ntfs");
        assert_eq!(s1.bytes_read_total, 4096);
        let s2 = live_collector.sample_six_format_live(
            "ntfs",
            "/mnt/ntfs",
            Duration::from_millis(1500),
            1_052_672,
            0,
        );
        assert_eq!(s2.bytes_read_total, 1_052_672);
        assert!(
            ffs_tui::Dashboard::with_snapshot(s2)
                .render_ascii()
                .contains("ntfs")
        );

        // 6. Verify six-format managed & per-core console observation + emission
        //    writes real runtime console JSON and Markdown artifacts (and omits idle lanes).
        let json_out = dir.path().join("six_format_console.json");
        let md_out = dir.path().join("six_format_console.md");
        let console_cfg = crate::mount_console::MountConsoleConfig::from_cli(
            true,
            Some(json_out.clone()),
            Some(md_out.clone()),
        )
        .expect("console config");
        console_cfg
            .reject_unsupported_runtime(true)
            .expect_err("standard runtime must reject --console");
        let started_at = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let shutdown_at = started_at + Duration::from_secs(3);
        let sample_metrics = ffs_fuse::MetricsSnapshot {
            requests_total: 12,
            requests_err: 0,
            bytes_read: 65_536,
            requests_throttled: 0,
            requests_shed: 0,
            ..ffs_fuse::MetricsSnapshot::default()
        };
        let active_per_core = ffs_fuse::PerCoreTransportMetrics {
            cpus: vec![0, 2],
            requests: vec![7, 5],
            stolen_from: vec![0, 0],
            stolen_to: vec![0, 0],
        };
        let pc_runtime = crate::MountRuntimeConfig {
            mode: MountRuntimeMode::PerCore,
            managed_unmount_timeout_secs: None,
        };
        let obs = build_six_format_console_observation(&SixFormatConsoleInput {
            kind: FsFormatKind::Zfs,
            image_path: &zfs_img,
            mountpoint: dir.path(),
            runtime: pc_runtime,
            read_write: false,
            metrics: &sample_metrics,
            per_core: Some(&active_per_core),
            started_at,
            shutdown_at,
        });
        assert_eq!(obs.per_core.len(), 2);
        assert_eq!(obs.per_core[0].core_id, 0);
        assert_eq!(obs.per_core[0].requests, 7);
        assert_eq!(obs.per_core[1].core_id, 1);
        assert_eq!(obs.per_core[1].requests, 5);
        assert_eq!(
            obs.dashboard_snapshot.as_ref().map(|s| s.fs_type.as_str()),
            Some("zfs")
        );
        crate::mount_console::emit_mount_console(&console_cfg, &obs)
            .expect("emit six-format runtime console report");
        let report_json = fs::read_to_string(&json_out).expect("read emitted console json");
        assert!(report_json.contains("six-format-mount-zfs"));
        let parsed_report: ffs_harness::runtime_console_report::RuntimeConsoleReport =
            serde_json::from_str(&report_json).expect("parse emitted runtime console report JSON");
        let validation =
            ffs_harness::runtime_console_report::validate_runtime_console_report(&parsed_report);
        assert!(
            validation.valid,
            "emitted six-format per-core console report must pass schema validation: {:?}",
            validation.issues
        );
        assert!(
            fs::read_to_string(&md_out)
                .expect("read emitted console md")
                .contains("per_core")
        );

        // Idle per-core transport must omit zeroed lane rows.
        let idle_per_core = ffs_fuse::PerCoreTransportMetrics {
            cpus: vec![0, 1],
            requests: vec![0, 0],
            stolen_from: vec![0, 0],
            stolen_to: vec![0, 0],
        };
        let idle_obs = build_six_format_console_observation(&SixFormatConsoleInput {
            kind: FsFormatKind::Ntfs,
            image_path: &ntfs_src,
            mountpoint: dir.path(),
            runtime: pc_runtime,
            read_write: false,
            metrics: &ffs_fuse::MetricsSnapshot::default(),
            per_core: Some(&idle_per_core),
            started_at,
            shutdown_at,
        });
        assert_eq!(idle_obs.per_core, Vec::new());
    }

    #[test]
    fn build_read_write_options_refuses_unsafe_flag_combinations() {
        let dir = tempfile::tempdir().expect("tempdir");

        let no_offline = SixFormatCliArgs {
            partition: Some("1".to_owned()),
            ..SixFormatCliArgs::default()
        };
        assert!(
            no_offline
                .build_read_write_options(FsFormatKind::Fat16, None, &[], 1000, 1000)
                .is_err()
        );
        assert!(
            no_offline
                .build_read_write_options(FsFormatKind::Ext4, None, &[], 1000, 1000)
                .is_err()
        );

        let ntfs_recover = SixFormatCliArgs {
            offline_image: true,
            recover_logfile: true,
            ..SixFormatCliArgs::default()
        };
        assert!(
            ntfs_recover
                .build_read_write_options(FsFormatKind::Ntfs, None, &[], 1000, 1000)
                .is_err()
        );

        let ntfs_indexed = SixFormatCliArgs {
            offline_image: true,
            ntfs_indexed_lookup: true,
            ..SixFormatCliArgs::default()
        };
        assert!(
            ntfs_indexed
                .build_read_write_options(FsFormatKind::Ntfs, None, &[], 1000, 1000)
                .is_err()
        );

        let zfs_auto = SixFormatCliArgs {
            offline_image: true,
            zfs_auto_import: true,
            pool_guid: Some(42),
            zfs_label: Some(0),
            zfs_slot: Some(0),
            ..SixFormatCliArgs::default()
        };
        assert!(
            zfs_auto
                .build_read_write_options(FsFormatKind::Zfs, None, &[], 1000, 1000)
                .is_err()
        );

        let zfs_missing_root = SixFormatCliArgs {
            offline_image: true,
            pool_guid: Some(42),
            ..SixFormatCliArgs::default()
        };
        assert!(
            zfs_missing_root
                .build_read_write_options(FsFormatKind::Zfs, None, &[], 1000, 1000)
                .is_err()
        );

        let offline_only = SixFormatCliArgs {
            offline_image: true,
            ..SixFormatCliArgs::default()
        };
        assert!(
            offline_only
                .build_read_write_options(
                    FsFormatKind::Btrfs,
                    None,
                    &[dir.path().join("extra.btrfs")],
                    1000,
                    1000,
                )
                .is_err()
        );
    }

    fn build_gpt_with_fat16_and_sentinel(cx: &Cx, dir: &Path) -> (PathBuf, Vec<u8>, usize, usize) {
        let fat_src = dir.join("part1.fat16");
        ffs_fat::formatter::create(
            cx,
            &ffs_fat::formatter::FormatArgs {
                image: fat_src.clone(),
                kind: ffs_fat::formatter::FormatKind::Fat16,
                size_mib: 8,
                sectors_per_cluster: None,
                label: Some("RWPART".to_owned()),
                serial: Some(0x1234_5678),
                source_dir: None,
                sidecar: None,
            },
        )
        .expect("format fat16 partition image");
        let fat_bytes = fs::read(&fat_src).expect("read fat16 bytes");
        let first_start_lba = 64_u64;
        let first_sector_count = u64::try_from(fat_bytes.len() / 512).unwrap();
        let sentinel_start_lba = first_start_lba + first_sector_count + 8;
        let sentinel_sector_count = 64_u64;
        let total_lbas = sentinel_start_lba + sentinel_sector_count + 64;
        let mut disk = vec![0xA5_u8; usize::try_from(total_lbas * 512).unwrap()];
        let disk_guid = PartUuid::from_str("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        let basic_type = PartUuid::from_str("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").unwrap();
        let specs = [
            SyntheticGptPartitionSpec {
                type_guid: basic_type,
                part_uuid: PartUuid::from_str("11111111-2222-3333-4444-555555555501").unwrap(),
                start_lba: first_start_lba,
                end_lba_inclusive: first_start_lba + first_sector_count - 1,
                attributes: 0,
                label: "RW-FAT16".to_owned(),
            },
            SyntheticGptPartitionSpec {
                type_guid: basic_type,
                part_uuid: PartUuid::from_str("11111111-2222-3333-4444-555555555502").unwrap(),
                start_lba: sentinel_start_lba,
                end_lba_inclusive: sentinel_start_lba + sentinel_sector_count - 1,
                attributes: 0,
                label: "SENTINEL".to_owned(),
            },
        ];
        write_gpt_partition_table(&mut disk, disk_guid, &specs).expect("write GPT");
        let slice_start = usize::try_from(first_start_lba * 512).unwrap();
        let slice_end = slice_start + fat_bytes.len();
        disk[slice_start..slice_end].copy_from_slice(&fat_bytes);
        let gpt_path = dir.join("gpt_rw.img");
        fs::write(&gpt_path, &disk).expect("write gpt disk");
        (gpt_path, disk, slice_start, slice_end)
    }

    #[test]
    fn partitioned_rw_mount_options_and_gpt_slice_isolation() {
        let cx = Cx::for_testing();
        let dir = tempfile::tempdir().expect("tempdir");
        let (gpt_path, raw_before, slice_start, slice_end) =
            build_gpt_with_fat16_and_sentinel(&cx, dir.path());

        // Open partition 1 read-write via `build_read_write_options` + `open_read_write`,
        // create + sync a file, and prove every byte outside partition 1 is untouched.
        let rw_six = SixFormatCliArgs {
            partition: Some("1".to_owned()),
            offline_image: true,
            ..SixFormatCliArgs::default()
        };
        let write_opts = rw_six
            .build_read_write_options(FsFormatKind::Fat16, None, &[], 1000, 1000)
            .expect("build partitioned rw options");
        let opened =
            open_read_write(&cx, &gpt_path, &write_opts).expect("open partitioned rw fat16");
        assert_eq!(opened.format, FsFormatKind::Fat16);
        let mut scope = RequestScope::empty();
        let payload = b"partitioned-rw-facade-bytes";
        let created = opened
            .filesystem
            .create(
                &cx,
                &mut scope,
                InodeNumber(1),
                OsStr::new("HELLO.TXT"),
                0o644,
                1000,
                1000,
            )
            .expect("create file in GPT partition 1");
        let written = opened
            .filesystem
            .write(&cx, &mut scope, created.ino, 0, payload)
            .expect("write payload");
        assert_eq!(usize::try_from(written).unwrap(), payload.len());
        opened.sync(&cx).expect("sync partitioned rw fat16");
        drop(opened);

        let raw_after = fs::read(&gpt_path).expect("read gpt disk after rw");
        assert_ne!(
            &raw_after[slice_start..slice_end],
            &raw_before[slice_start..slice_end],
            "writes must reach partition 1 on disk"
        );
        assert_eq!(
            &raw_after[..slice_start],
            &raw_before[..slice_start],
            "bytes before partition 1 (GPT header/table/gap) must stay bit-for-bit identical"
        );
        assert_eq!(
            &raw_after[slice_end..],
            &raw_before[slice_end..],
            "bytes after partition 1 (sentinel partition + backup GPT) must stay bit-for-bit identical"
        );

        let read_opts = rw_six
            .build_read_only_options(FsFormatKind::Fat16, None, &[], 1000, 1000)
            .expect("build partitioned ro options");
        let reopened = open_read_only(&cx, &gpt_path, &read_opts).expect("reopen partitioned ro");
        let entry = reopened
            .filesystem
            .lookup(&cx, &mut scope, InodeNumber(1), OsStr::new("HELLO.TXT"))
            .expect("lookup written file");
        let readback = reopened
            .filesystem
            .read(
                &cx,
                &mut scope,
                entry.ino,
                0,
                u32::try_from(payload.len()).unwrap(),
            )
            .expect("readback written file");
        assert_eq!(readback, payload);
    }

    #[test]
    fn sha256_regular_file_for_telemetry_caps_large_images() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let small = tmp.path().join("small.img");
        fs::write(&small, b"frankenfs-telemetry-small").expect("write small");
        assert_eq!(
            sha256_regular_file_for_telemetry(&small),
            sha256_regular_file(&small),
            "images within the 64 MiB telemetry cap must be hashed"
        );

        let large_sparse = tmp.path().join("large_sparse.img");
        let file = File::create(&large_sparse).expect("create large_sparse");
        file.set_len(ROUTER_TELEMETRY_SHA256_MAX_BYTES + 4096)
            .expect("size large_sparse");
        drop(file);
        assert!(
            sha256_regular_file_for_telemetry(&large_sparse).is_none(),
            "images above the 64 MiB telemetry cap must skip full-file SHA-256 hashing"
        );
    }
}
