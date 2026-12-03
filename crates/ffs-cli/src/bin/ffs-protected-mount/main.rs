#![forbid(unsafe_code)]
#![recursion_limit = "256"]
//! Explicitly authorized, sidecar-protected FUSE mounts.
//!
//! All format reads and writes go through the same admitted repair device.
//! Caller writes require --rw; read-only remains the default. The ordinary
//! mount command is unchanged, and startup differences never authorize rollback.

use ffs_fat as fat;
use ffs_ntfs as ntfs;
use ffs_zfs as zfs;

#[path = "../../mount_worker.rs"]
mod mount_worker;
mod scrub;

use anyhow::{Context, Result, bail};
use asupersync::Cx;
use clap::Parser;
use ffs_block::ByteDevice;
use ffs_core::{
    DetectedFilesystem, Ext4JournalReplayMode, FsOps, OpenFs, OpenOptions, RequestScope,
    detect_all_filesystems_on_device,
};
use ffs_error::FfsError;
use ffs_fuse::{MountConfig, MountOptions, mount_managed};
use ffs_ondisk::EXT4_VALID_FS;
use ffs_repair::decision::RepairLossCalibration;
use ffs_repair::por::PorKey;
use ffs_repair::sidecar::live::{
    ProtectedStorageSet, SharedEvidenceLedger, SidecarImageDevice, StorageSetOpenOptions,
    blake3_digest, open_shared_evidence_ledger,
};
use ffs_repair::sidecar::{
    MemberRole, NativeCommitBinding, ProtectedViewIdentity, StorageSetTopology, TrustPolicy,
};
use ffs_types::{ByteOffset, InodeNumber};
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Parser)]
#[command(
    name = "ffs-protected-mount",
    about = "Mount a clean image or storage set with RaptorQ protection (read-only unless --rw)"
)]
struct Args {
    image: PathBuf,
    sidecar: PathBuf,
    /// Existing empty directory. Omit only with --check.
    #[arg(required_unless_present = "check")]
    mountpoint: Option<PathBuf>,
    #[command(flatten)]
    authority: Authority,
    #[command(flatten)]
    scrub: scrub::Options,
    #[command(flatten)]
    set: SetOptions,
    /// Validate admission and filesystem opening without mounting or enabling writes.
    #[arg(long, conflicts_with = "mountpoint")]
    check: bool,
    /// Allow filesystem writes. Durability barriers also refresh sidecar protection.
    #[arg(long, conflicts_with = "check")]
    rw: bool,
    /// Periodic commit interval (ext4: 5s, btrfs: 30s); 0 disables the timer.
    #[arg(long, requires = "rw", conflicts_with = "check")]
    commit_interval_secs: Option<u64>,
    /// Let other users access the mount, subject to normal file permissions.
    #[arg(long, conflicts_with = "check")]
    allow_other: bool,
}

#[derive(Debug, clap::Args)]
struct Authority {
    /// Confirm no kernel mount or other program will access this image.
    #[arg(long, required = true)]
    exclusive_image: bool,
    /// Authorize verified repair writes to the image, even on a read-only mount.
    #[arg(long, required = true)]
    allow_repair: bool,
}

#[derive(Debug, Default, clap::Args)]
struct SetOptions {
    /// Whole-storage-set manifest (FFSRQSM3). Required for multi-member topologies.
    #[arg(long)]
    manifest: Option<PathBuf>,
    /// Additional data/mirror member pairs (<IMAGE> <SIDECAR>) in manifest order after member 0.
    #[arg(long = "member", num_args = 2, value_names = ["IMAGE", "SIDECAR"])]
    extra_members: Vec<PathBuf>,
    /// External log member pairs (<IMAGE> <SIDECAR>).
    #[arg(long = "log-member", num_args = 2, value_names = ["IMAGE", "SIDECAR"])]
    log_members: Vec<PathBuf>,
    /// Special/metadata member pairs (<IMAGE> <SIDECAR>).
    #[arg(long = "special-member", num_args = 2, value_names = ["IMAGE", "SIDECAR"])]
    special_members: Vec<PathBuf>,
    /// Partition/slice byte offset inside a standalone single-member image.
    #[arg(long)]
    offset: Option<u64>,
    /// Partition/slice byte length inside a standalone single-member image.
    #[arg(long)]
    length: Option<u64>,
    /// ZPL dataset path relative to the pool root. Defaults to the manifest view, or root without a manifest.
    #[arg(long)]
    zfs_dataset: Option<String>,
    /// Expected ZFS pool GUID (optional; verified against on-disk labels).
    #[arg(long)]
    pool_guid: Option<u64>,
    /// Explicit ZFS label index (0..=3) for writable TXG admission.
    #[arg(long)]
    zfs_label: Option<usize>,
    /// Explicit ZFS Uberblock ring slot for writable TXG admission.
    #[arg(long)]
    zfs_slot: Option<usize>,
    /// 32-byte raw or 64-hex PorKey file for cryptographic manifest provenance.
    #[arg(long)]
    trust_key_file: Option<PathBuf>,
    /// Require authenticated trusted-root provenance (refuses unkeyed checksums).
    #[arg(long)]
    require_trusted_root: bool,
    /// JSON string, file path, or "none" for two-stage repair loss calibration.
    #[arg(long)]
    repair_calibration: Option<String>,
    /// Append-only JSONL file path for protected repair gate and commit-ACK audit records.
    #[arg(long)]
    evidence_ledger: Option<PathBuf>,
}

/// Caller-write authority is independent of read-repair authority. Both modes
/// retain the same device and inode locks for every format I/O operation.
#[cfg(test)]
#[derive(Debug)]
struct ProtectedDevice {
    inner: Arc<SidecarImageDevice>,
    writable: bool,
}

#[cfg(test)]
impl ByteDevice for ProtectedDevice {
    fn len_bytes(&self) -> u64 {
        self.inner.len_bytes()
    }

    fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, out: &mut [u8]) -> ffs_error::Result<()> {
        self.inner.read_exact_at(cx, offset, out)
    }

    fn write_all_at(&self, cx: &Cx, offset: ByteOffset, data: &[u8]) -> ffs_error::Result<()> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        if !self.writable {
            return Err(FfsError::ReadOnly);
        }
        // The device durably fences the old protection before the first source
        // mutation and tracks the intended bytes until a successful sync.
        self.inner.write_all_at(cx, offset, data)
    }

    fn sync(&self, cx: &Cx) -> ffs_error::Result<()> {
        // Do not reduce this to source-file fsync: success must also mean that
        // the current repair archive was verified and durably published.
        self.inner.sync(cx)
    }

    fn begin_durability_commit(&self, cx: &Cx) -> ffs_error::Result<()> {
        if !self.writable {
            return Err(FfsError::ReadOnly);
        }
        self.inner.begin_durability_commit(cx)
    }

    fn complete_durability_commit(&self) {
        self.inner.complete_durability_commit();
    }

    fn abort_durability_commit(&self) {
        self.inner.abort_durability_commit();
    }
}

pub enum ProtectedFs {
    Core(Box<OpenFs>),
    Fat {
        fs: Box<fat::filesystem::FatFs>,
        writable: bool,
    },
    Ntfs(Box<ntfs::reader::filesystem::NtfsFs>),
    Zfs(Box<zfs::filesystem::ZfsFs>),
}

impl ProtectedFs {
    pub fn is_writable(&self) -> bool {
        match self {
            Self::Core(fs) => fs.is_writable(),
            Self::Fat { writable, .. } => *writable,
            Self::Ntfs(fs) => fs.is_writable(),
            Self::Zfs(fs) => fs.is_writable().unwrap_or(false),
        }
    }

    fn as_ops(&self) -> &dyn FsOps {
        match self {
            Self::Core(fs) => fs.as_ref(),
            Self::Fat { fs, .. } => fs.as_ref(),
            Self::Ntfs(fs) => fs.as_ref(),
            Self::Zfs(fs) => fs.as_ref(),
        }
    }
}

impl mount_worker::PeriodicCommitTarget for ProtectedFs {
    fn default_commit_interval(&self) -> Option<std::time::Duration> {
        match self {
            Self::Core(fs) => {
                mount_worker::PeriodicCommitTarget::default_commit_interval(fs.as_ref())
            }
            Self::Fat { fs, .. } => FsOps::default_commit_interval(fs.as_ref()),
            Self::Ntfs(fs) => FsOps::default_commit_interval(fs.as_ref()),
            Self::Zfs(fs) => FsOps::default_commit_interval(fs.as_ref()),
        }
    }

    fn periodic_commit(&self, cx: &Cx) -> ffs_error::Result<bool> {
        match self {
            Self::Core(fs) => fs.periodic_commit(cx),
            Self::Fat { fs, .. } => FsOps::periodic_commit(fs.as_ref(), cx),
            Self::Ntfs(fs) => FsOps::periodic_commit(fs.as_ref(), cx),
            Self::Zfs(fs) => FsOps::periodic_commit(fs.as_ref(), cx),
        }
    }
}

#[allow(clippy::too_many_arguments)]
impl FsOps for ProtectedFs {
    ffs_core::delegate_fs_ops!(self, self.as_ops());
}

struct Prepared {
    fs: Arc<ProtectedFs>,
    device: Arc<SidecarImageDevice>,
    storage_set: Arc<ProtectedStorageSet>,
    filesystem: &'static str,
    pool_guid: Option<u64>,
    mountpoint: Option<PathBuf>,
}

impl Prepared {
    fn finish(self, cx: &Cx) -> Result<()> {
        // Managed unmount can time out. Do NOT announce a clean shutdown or
        // release our final ownership while a dispatch thread still owns ops.
        let fs = Arc::try_unwrap(self.fs).map_err(|_| {
            anyhow::anyhow!("FUSE still owns the filesystem after unmount; shutdown is incomplete")
        })?;
        if fs.is_writable() {
            // Drain retained unlinked inodes/orphans and native durability state
            // while the filesystem still exists and dispatch is quiescent.
            (|| -> ffs_error::Result<()> {
                FsOps::flush_on_destroy(&fs, cx)?;
                FsOps::fsyncdir(
                    &fs,
                    cx,
                    &mut RequestScope::empty(),
                    InodeNumber(1),
                    0,
                    false,
                )?;
                Ok(())
            })()
            .context("checkpoint protected filesystem before shutdown")?;
        }
        drop(fs);
        let binding =
            compute_live_native_binding(cx, &self.storage_set, self.filesystem, self.pool_guid)
                .context("extract native commit binding before final seal")?;
        self.storage_set
            .seal_committed(cx, binding)
            .context("final protected-device sync")
    }
}

fn load_por_key(path: &Path) -> Result<PorKey> {
    let raw = std::fs::read(path).with_context(|| format!("read trust key {}", path.display()))?;
    if raw.len() == 32 {
        let mut key = [0_u8; 32];
        key.copy_from_slice(&raw);
        return Ok(key);
    }
    let trimmed = std::str::from_utf8(&raw)
        .context("trust key file must be 32 raw bytes or 64 hex characters")?
        .trim();
    if trimmed.len() != 64 {
        bail!("trust key file must be 32 raw bytes or 64 hex characters");
    }
    let mut key = [0_u8; 32];
    for (idx, slot) in key.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[idx * 2..idx * 2 + 2], 16)
            .context("invalid hex digit in trust key file")?;
    }
    Ok(key)
}

fn load_calibration(spec: Option<&str>) -> Result<Option<RepairLossCalibration>> {
    let Some(raw_spec) = spec else {
        return Ok(Some(RepairLossCalibration::default_operator_exclusive()));
    };
    if raw_spec.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    let payload = if Path::new(raw_spec).is_file() {
        std::fs::read_to_string(raw_spec)
            .with_context(|| format!("read repair calibration file {raw_spec}"))?
    } else {
        raw_spec.to_owned()
    };
    let parsed: RepairLossCalibration =
        serde_json::from_str(&payload).context("parse repair loss calibration JSON")?;
    parsed
        .validate()
        .map_err(|err| anyhow::anyhow!("invalid repair loss calibration: {err}"))?;
    Ok(Some(parsed))
}

fn open_evidence_ledger(path: Option<&Path>) -> Result<Option<SharedEvidenceLedger>> {
    path.map(|p| {
        open_shared_evidence_ledger(p)
            .with_context(|| format!("open evidence ledger {}", p.display()))
    })
    .transpose()
}

#[derive(Debug)]
struct CheckedInputs {
    member_paths: Vec<(PathBuf, PathBuf)>,
    manifest: Option<PathBuf>,
    mountpoint: Option<PathBuf>,
}

fn checked_paths(args: &Args) -> Result<CheckedInputs> {
    args.scrub.validate(args.check)?;
    if !args.authority.exclusive_image || !args.authority.allow_repair {
        bail!("--exclusive-image and --allow-repair are required");
    }
    if args.check && args.rw {
        bail!("--check cannot enable filesystem writes; omit --rw");
    }
    if args.commit_interval_secs.is_some() && !args.rw {
        bail!("--commit-interval-secs requires --rw");
    }
    if args.check == args.mountpoint.is_some() {
        bail!("choose a mountpoint or --check, but not both");
    }
    let has_extra_members = !args.set.extra_members.is_empty()
        || !args.set.log_members.is_empty()
        || !args.set.special_members.is_empty();
    if has_extra_members && args.set.manifest.is_none() {
        bail!("multi-member protected mounts require --manifest binding the complete storage set");
    }
    if args.set.manifest.is_some() && (args.set.offset.is_some() || args.set.length.is_some()) {
        bail!("--offset/--length cannot override slice geometry bound in --manifest");
    }
    let mountpoint = args
        .mountpoint
        .as_deref()
        .map(|path| -> Result<PathBuf> {
            let path = path.canonicalize().context("resolve mountpoint")?;
            if !path.is_dir() {
                bail!("mountpoint is not a directory");
            }
            if let Some(entry) = std::fs::read_dir(&path)?.next() {
                entry?;
                bail!("protected mount requires an empty mountpoint");
            }
            Ok(path)
        })
        .transpose()?;
    let mut member_paths = Vec::new();
    let primary_img = args.image.canonicalize().context("resolve image")?;
    let primary_rq = args.sidecar.canonicalize().context("resolve sidecar")?;
    member_paths.push((primary_img, primary_rq));
    for pair in args
        .set
        .extra_members
        .as_chunks::<2>()
        .0
        .iter()
        .chain(args.set.log_members.as_chunks::<2>().0.iter())
        .chain(args.set.special_members.as_chunks::<2>().0.iter())
    {
        let img = pair[0].canonicalize().context("resolve member image")?;
        let rq = pair[1].canonicalize().context("resolve member sidecar")?;
        member_paths.push((img, rq));
    }
    let manifest = args
        .set
        .manifest
        .as_deref()
        .map(|p| p.canonicalize().context("resolve storage-set manifest"))
        .transpose()?;
    if let Some(mp) = &mountpoint {
        for (img, rq) in &member_paths {
            if img.starts_with(mp) || rq.starts_with(mp) {
                bail!("mountpoint would hide a member image or repair archive");
            }
        }
        if let Some(manifest_path) = &manifest
            && manifest_path.starts_with(mp)
        {
            bail!("mountpoint would hide the storage-set manifest");
        }
    }
    Ok(CheckedInputs {
        member_paths,
        manifest,
        mountpoint,
    })
}

fn protected_dataset_components(
    filesystem: &str,
    requested: Option<&str>,
    bound: Option<&ProtectedViewIdentity>,
) -> Result<Vec<Vec<u8>>> {
    if filesystem != "zfs"
        && (requested.is_some() || bound.is_some_and(|view| !view.zfs_dataset.is_empty()))
    {
        bail!("a ZFS dataset view requires a ZFS pool");
    }
    let requested = requested
        .map(ProtectedViewIdentity::from_zfs_dataset)
        .transpose()?;
    if let (Some(view), Some(requested)) = (bound, &requested)
        && requested.zfs_dataset != view.zfs_dataset
    {
        bail!("requested ZFS dataset differs from the view bound in the storage-set manifest");
    }
    Ok(bound
        .or(requested.as_ref())
        .into_iter()
        .flat_map(|view| &view.zfs_dataset)
        .map(|part| part.as_bytes().to_vec())
        .collect())
}

fn clean_single_slice(
    cx: &Cx,
    device: &dyn ByteDevice,
    member_count: usize,
) -> Result<&'static str> {
    match detect_all_filesystems_on_device(cx, device).context("detect protected filesystem")? {
        DetectedFilesystem::Ext4(sb) => {
            if sb.has_incompat(ffs_ondisk::Ext4IncompatFeatures::RECOVER)
                || sb.state != EXT4_VALID_FS
                || sb.last_orphan != 0
            {
                bail!("ext4 needs recovery; reconcile offline and create fresh protection");
            }
            if sb.has_compat(ffs_ondisk::Ext4CompatFeatures::HAS_JOURNAL)
                && sb.journal_inum == 0
                && sb.journal_uuid != [0_u8; 16]
            {
                bail!(
                    "ext4 uses an external journal device (journal_inum == 0); external split-device journal recovery is not admitted"
                );
            }
            if member_count != 1 {
                bail!("ext4 requires a single data member");
            }
            Ok("ext4")
        }
        DetectedFilesystem::Btrfs(sb) => {
            if sb.log_root != 0 {
                bail!("btrfs has an active log tree; reconcile offline before protected mount");
            }
            if Some(sb.num_devices) != u64::try_from(member_count).ok() {
                bail!("protected btrfs mount requires every declared device");
            }
            Ok("btrfs")
        }
        DetectedFilesystem::Fat16(_) => {
            if member_count != 1 {
                bail!("FAT16 requires a single data member");
            }
            Ok("fat16")
        }
        DetectedFilesystem::Fat32(_) => {
            if member_count != 1 {
                bail!("FAT32 requires a single data member");
            }
            Ok("fat32")
        }
        DetectedFilesystem::Ntfs(_) => {
            if member_count != 1 {
                bail!("NTFS requires a single data member");
            }
            Ok("ntfs")
        }
        DetectedFilesystem::Zfs(_) => Ok("zfs"),
    }
}

fn first_valid_zfs_label(
    cx: &Cx,
    leaf: &zfs::reader::Leaf,
) -> ffs_error::Result<zfs::reader::Label> {
    let mut selected: Option<zfs::reader::Label> = None;
    let mut last_err = None;
    for idx in 0..4 {
        match leaf.label(cx, idx) {
            Ok(label) => {
                if let Some(existing) = &selected
                    && existing.config != label.config
                {
                    return Err(FfsError::Corruption {
                        block: 0,
                        detail: "ZFS vdev label copies disagree; reconcile offline before protected mount"
                            .into(),
                    });
                }
                if selected.is_none() {
                    selected = Some(label);
                }
            }
            Err(FfsError::Cancelled) => return Err(FfsError::Cancelled),
            Err(err) => last_err = Some(err),
        }
    }
    selected.ok_or_else(|| {
        last_err.unwrap_or_else(|| FfsError::Corruption {
            block: 0,
            detail: "no valid ZFS vdev label in copies 0..4".into(),
        })
    })
}

fn zfs_normal_vdev(tree: &ffs_ondisk::zfs::nvlist::NvList) -> bool {
    use ffs_ondisk::zfs::nvlist::Value;
    [
        "is_log",
        "is_spare",
        "not_present",
        "offline",
        "faulted",
        "removed",
        "removing",
        "degraded",
        "unspare",
        "is_hole",
        "resilver_txg",
        "rebuild_txg",
        "resilver_defer",
    ]
    .iter()
    .all(|&key| {
        matches!(
            tree.fields.get(key),
            None | Some(Value::Unsigned(0) | Value::Unsigned32(0))
        )
    }) && !tree.fields.contains_key("allocation_bias")
}

#[derive(Debug, PartialEq, Eq)]
struct ZfsTopVdev {
    id: u64,
    guid: u64,
    kind: String,
    ashift: u8,
    asize: u64,
    children: Vec<u64>,
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedZfsMemberLabel {
    pool_guid: u64,
    leaf_guid: u64,
    version: u64,
    label_txg: u64,
    vdev_children: u64,
    state: Option<u64>,
    read_features: Option<ffs_ondisk::zfs::nvlist::NvList>,
    top: ZfsTopVdev,
}

#[derive(Debug, PartialEq, Eq)]
struct VerifiedZfsMembers {
    pool_guid: u64,
    top_guid: u64,
    member_guids: Vec<u64>,
    guid_sum: u64,
    version: u64,
    ashift: u8,
    asize: u64,
    label_txg: u64,
    topology: StorageSetTopology,
}

fn parse_zfs_member_label(
    config: &ffs_ondisk::zfs::nvlist::NvList,
) -> ffs_error::Result<ParsedZfsMemberLabel> {
    use ffs_ondisk::zfs::nvlist::Value;

    let format_err = |detail: &str| FfsError::Format(format!("protected ZFS: {detail}"));
    let req_u64 = |list: &ffs_ondisk::zfs::nvlist::NvList, key: &str| -> ffs_error::Result<u64> {
        list.unsigned(key)
            .ok_or_else(|| format_err(&format!("missing native {key}")))
    };
    let req_guid = |list: &ffs_ondisk::zfs::nvlist::NvList, key: &str| -> ffs_error::Result<u64> {
        let value = req_u64(list, key)?;
        if value == 0 {
            return Err(format_err(&format!("zero native {key}")));
        }
        Ok(value)
    };

    let pool_guid = req_guid(config, "pool_guid")?;
    let leaf_guid = req_guid(config, "guid")?;
    let top_guid = req_guid(config, "top_guid")?;
    let version = req_u64(config, "version")?;
    let label_txg = req_u64(config, "txg")?;
    let vdev_children = req_u64(config, "vdev_children")?;
    let state = config.unsigned("state");
    let read_features = config.list("features_for_read").cloned();
    if state.is_some_and(|s| s > 1)
        || label_txg == 0
        || vdev_children == 0
        || (!(1..=28).contains(&version) && version != 5000)
        || config.fields.contains_key("hole_array")
    {
        return Err(format_err(
            "uninitialized or unsupported pool configuration",
        ));
    }
    let tree = config
        .list("vdev_tree")
        .ok_or_else(|| format_err("missing vdev_tree"))?;
    if !zfs_normal_vdev(tree) {
        return Err(FfsError::UnsupportedFeature(
            "separate log, spare, or degraded ZFS vdev is outside the protected ZFS profile".into(),
        ));
    }
    if req_guid(tree, "guid")? != top_guid {
        return Err(format_err("top GUID disagrees with vdev_tree"));
    }
    let top_id = req_u64(tree, "id")?;
    if top_id >= vdev_children {
        return Err(format_err("top-level vdev id exceeds vdev_children"));
    }
    let kind = tree
        .text("type")
        .ok_or_else(|| format_err("missing vdev type"))?;
    let children = match (kind, tree.fields.get("children")) {
        ("disk" | "file", None) if leaf_guid == top_guid => vec![leaf_guid],
        ("mirror" | "raidz" | "draid", Some(Value::Lists(items))) if items.len() >= 2 => {
            let mut child_guids = Vec::with_capacity(items.len());
            for (index, child) in items.iter().enumerate() {
                if !zfs_normal_vdev(child)
                    || !matches!(child.text("type"), Some("disk" | "file"))
                    || child.fields.contains_key("children")
                    || usize::try_from(req_u64(child, "id")?).ok() != Some(index)
                {
                    return Err(format_err("invalid physical child vdev type or slot"));
                }
                child_guids.push(req_guid(child, "guid")?);
            }
            if !child_guids.contains(&leaf_guid) {
                return Err(format_err("member GUID is absent from its vdev_tree"));
            }
            child_guids
        }
        _ => {
            return Err(format_err("unsupported or inconsistent physical vdev_tree"));
        }
    };
    let ashift =
        u8::try_from(req_u64(tree, "ashift")?).map_err(|_| format_err("invalid ashift"))?;
    ffs_ondisk::zfs::uberblock_bytes(ashift).map_err(|err| format_err(&err.to_string()))?;
    let asize = req_u64(tree, "asize")?;
    if asize == 0 || !asize.is_multiple_of(1_u64 << ashift) {
        return Err(format_err("invalid top-level allocation size"));
    }
    Ok(ParsedZfsMemberLabel {
        pool_guid,
        leaf_guid,
        version,
        label_txg,
        vdev_children,
        state,
        read_features,
        top: ZfsTopVdev {
            id: top_id,
            guid: top_guid,
            kind: kind.to_owned(),
            ashift,
            asize,
            children,
        },
    })
}

fn verify_complete_zfs_member_labels(
    configs: &[&ffs_ondisk::zfs::nvlist::NvList],
) -> ffs_error::Result<VerifiedZfsMembers> {
    use std::collections::{BTreeMap, BTreeSet};

    let format_err = |detail: &str| FfsError::Format(format!("protected ZFS: {detail}"));
    let parsed: Vec<ParsedZfsMemberLabel> = configs
        .iter()
        .map(|cfg| parse_zfs_member_label(cfg))
        .collect::<ffs_error::Result<_>>()?;
    let first = parsed
        .first()
        .ok_or_else(|| format_err("empty ZFS storage set"))?;

    let mut max_label_txg = first.label_txg;
    let mut member_guids = Vec::with_capacity(parsed.len());
    let mut supplied = BTreeSet::new();
    let mut tops: BTreeMap<u64, (u64, &ZfsTopVdev)> = BTreeMap::new();

    for member in &parsed {
        if member.pool_guid != first.pool_guid
            || member.version != first.version
            || member.vdev_children != first.vdev_children
            || member.state != first.state
            || member.read_features != first.read_features
        {
            return Err(format_err(
                "ZFS members disagree on pool GUID, version, state, features, or vdev_children",
            ));
        }
        if !supplied.insert(member.leaf_guid) {
            return Err(format_err(
                "duplicate ZFS physical leaf GUID in storage set",
            ));
        }
        if let Some(prev) = tops.insert(member.top.id, (member.label_txg, &member.top))
            && prev != (member.label_txg, &member.top)
        {
            return Err(format_err(
                "ZFS labels disagree on their shared top-level vdev",
            ));
        }
        max_label_txg = max_label_txg.max(member.label_txg);
        member_guids.push(member.leaf_guid);
    }

    if usize::try_from(first.vdev_children).ok() != Some(tops.len()) {
        return Err(FfsError::UnsupportedFeature(
            "multi-member ZFS pool requires a complete storage-set manifest (--manifest + --member) covering every top-level vdev"
                .into(),
        ));
    }
    let mut identities = BTreeSet::from([first.pool_guid]);
    let mut expected_leaves = BTreeSet::new();
    for (_, top) in tops.into_values() {
        if !identities.insert(top.guid) {
            return Err(format_err(
                "top-level GUID aliases another native pool identity",
            ));
        }
        let multi_child = top.children.len() > 1;
        for &child in &top.children {
            if !expected_leaves.insert(child) || (multi_child && !identities.insert(child)) {
                return Err(format_err("duplicate or aliased physical ZFS leaf GUID"));
            }
        }
    }
    if supplied != expected_leaves {
        return Err(FfsError::UnsupportedFeature(
            "multi-member ZFS pool requires a complete storage-set manifest (--manifest + --member) covering every vdev member"
                .into(),
        ));
    }
    let topology = if first.vdev_children == 1 && member_guids.len() == 1 {
        StorageSetTopology::ZfsSingleLeaf
    } else if first.vdev_children == 1 && first.top.kind == "mirror" {
        StorageSetTopology::ZfsMirror {
            width: u8::try_from(member_guids.len())
                .map_err(|_| format_err("ZFS mirror width exceeds u8"))?,
        }
    } else {
        StorageSetTopology::ZfsMultiMemberReadOnly {
            vdev_children: u32::try_from(first.vdev_children)
                .map_err(|_| format_err("ZFS vdev_children exceeds u32"))?,
            member_count: u32::try_from(member_guids.len())
                .map_err(|_| format_err("ZFS member count exceeds u32"))?,
        }
    };
    let guid_sum = identities.into_iter().fold(0_u64, u64::wrapping_add);
    Ok(VerifiedZfsMembers {
        pool_guid: first.pool_guid,
        top_guid: first.top.guid,
        member_guids,
        guid_sum,
        version: first.version,
        ashift: first.top.ashift,
        asize: first.top.asize,
        label_txg: max_label_txg,
        topology,
    })
}

fn compute_live_native_binding(
    cx: &Cx,
    storage_set: &ProtectedStorageSet,
    filesystem: &str,
    pool_guid_hint: Option<u64>,
) -> ffs_error::Result<NativeCommitBinding> {
    compute_live_native_binding_with_topology(cx, storage_set, filesystem, pool_guid_hint)
        .map(|(binding, _)| binding)
}

fn compute_live_native_binding_with_topology(
    cx: &Cx,
    storage_set: &ProtectedStorageSet,
    filesystem: &str,
    pool_guid_hint: Option<u64>,
) -> ffs_error::Result<(NativeCommitBinding, Option<StorageSetTopology>)> {
    let primary = storage_set.members()[0].open_bounded_device(false)?;
    let len = storage_set.members()[0].length;
    match filesystem {
        "ext4" => match detect_all_filesystems_on_device(cx, primary.as_ref())
            .map_err(|err| FfsError::Format(err.to_string()))?
        {
            DetectedFilesystem::Ext4(sb) => Ok((
                NativeCommitBinding::Ext4 {
                    uuid: sb.uuid,
                    blocks_count: sb.blocks_count,
                    journal_uuid: sb.journal_uuid,
                    journal_inum: sb.journal_inum,
                    state: sb.state,
                },
                None,
            )),
            _ => Err(FfsError::Format("expected ext4 superblock".into())),
        },
        "btrfs" => match detect_all_filesystems_on_device(cx, primary.as_ref())
            .map_err(|err| FfsError::Format(err.to_string()))?
        {
            DetectedFilesystem::Btrfs(sb) => Ok((NativeCommitBinding::from(sb.as_ref()), None)),
            _ => Err(FfsError::Format("expected btrfs superblock".into())),
        },
        "fat16" | "fat32" => {
            let mut boot = [0_u8; 512];
            primary.read_exact_at(cx, ByteOffset(0), &mut boot)?;
            let volume = fat::reader::FatVolume::from_device(cx, primary, 0, len)?;
            let check = volume.check(cx)?;
            Ok((
                NativeCommitBinding::from_fat_boot(&volume.geometry, &boot, len, check.clean),
                None,
            ))
        }
        "ntfs" => {
            let mut boot = [0_u8; 512];
            primary.read_exact_at(cx, ByteOffset(0), &mut boot)?;
            let boot_blake3 = blake3_digest(&boot);
            let volume = ntfs::reader::NtfsVolume::from_device(cx, primary, 0, len)?;
            let geo = &volume.geometry;
            // Protection must bind to the validated native durable boundary.
            // Reading only two small restart pages loses checkpoint validation,
            // larger page geometries and partially erased logs. In particular,
            // a parse/I/O failure is never evidence of an untouched generation.
            let log_state = volume.inspect_log_state(cx)?;
            if !log_state.clean {
                return Err(FfsError::Corruption {
                    block: 0,
                    detail: "NTFS journal requires recovery before sealing native protection"
                        .into(),
                });
            }
            let restart_lsn = log_state.current_lsn;
            Ok((
                NativeCommitBinding::Ntfs {
                    volume_serial: geo.serial(),
                    volume_bytes: geo.volume_bytes(),
                    cluster_bytes: geo.cluster_bytes(),
                    record_bytes: geo.record_bytes(),
                    index_bytes: geo.index_bytes(),
                    mft_cluster: geo.mft_cluster(),
                    mirror_cluster: geo.mirror_cluster(),
                    boot_blake3,
                    transaction_id: 0,
                    commit_lsn: restart_lsn,
                    checkpoint_lsn: (log_state.client_restart_lsn != 0)
                        .then_some(log_state.client_restart_lsn),
                    generation: restart_lsn,
                    operation_digest: [0_u8; 32],
                },
                None,
            ))
        }
        "zfs" => {
            let mut leaves = Vec::with_capacity(storage_set.members().len());
            let mut labels = Vec::with_capacity(storage_set.members().len());
            for m in storage_set.members() {
                if m.role != MemberRole::Data {
                    return Err(FfsError::UnsupportedFeature(
                        "separate ZFS log/special devices are outside the protected ZFS profile"
                            .into(),
                    ));
                }
                let dev = m.open_bounded_device(false)?;
                let leaf = zfs::reader::Leaf::from_device(cx, dev, 0, m.length)?;
                let lbl = first_valid_zfs_label(cx, &leaf)?;
                labels.push(lbl);
                leaves.push(leaf);
            }
            let configs: Vec<_> = labels.iter().map(|lbl| &lbl.config).collect();
            let verified = verify_complete_zfs_member_labels(&configs)?;
            let pool = zfs::reader::Pool::from_leaves(leaves)?;
            let (_, active_slot, root_block) = pool.import_active(cx, pool_guid_hint)?;
            if root_block.uberblock.guid_sum != verified.guid_sum {
                return Err(FfsError::Corruption {
                    block: 0,
                    detail: format!(
                        "ZFS active uberblock guid_sum ({:#x}) disagrees with complete storage set ({:#x})",
                        root_block.uberblock.guid_sum, verified.guid_sum
                    ),
                });
            }
            if root_block.uberblock.txg < verified.label_txg {
                return Err(FfsError::Corruption {
                    block: 0,
                    detail: format!(
                        "ZFS active uberblock txg ({}) predates label config txg ({})",
                        root_block.uberblock.txg, verified.label_txg
                    ),
                });
            }
            let root_bp_blake3 =
                blake3_digest(format!("{:?}", root_block.uberblock.root).as_bytes());
            let published_slot = u32::try_from(active_slot).unwrap_or(u32::MAX);
            Ok((
                NativeCommitBinding::Zfs {
                    pool_guid: verified.pool_guid,
                    top_guid: verified.top_guid,
                    member_guids: verified.member_guids,
                    guid_sum: root_block.uberblock.guid_sum,
                    version: verified.version,
                    ashift: verified.ashift,
                    asize: verified.asize,
                    label_txg: verified.label_txg,
                    committed_txg: root_block.uberblock.txg,
                    published_slot,
                    root_bp_blake3,
                    generation: root_block.uberblock.txg,
                    operation_digest: [0_u8; 32],
                },
                Some(verified.topology),
            ))
        }
        other => Err(FfsError::UnsupportedFeature(format!(
            "unsupported protected filesystem {other}"
        ))),
    }
}

fn verify_manifest_native_binding(
    manifest_fs: &str,
    expected: &NativeCommitBinding,
    actual_fs: &str,
    actual: &NativeCommitBinding,
) -> Result<()> {
    if manifest_fs != "raw" && manifest_fs != actual_fs {
        bail!("storage-set manifest binds filesystem '{manifest_fs}', but detected '{actual_fs}'");
    }
    match (expected, actual) {
        (NativeCommitBinding::UninterpretedRaw, _) => Ok(()),
        (
            NativeCommitBinding::Ext4 {
                uuid: eu,
                blocks_count: eb,
                journal_uuid: expected_journal_uuid,
                journal_inum: ej,
                ..
            },
            NativeCommitBinding::Ext4 {
                uuid: au,
                blocks_count: ab,
                journal_uuid: actual_journal_uuid,
                journal_inum: aj,
                ..
            },
        ) => {
            if eu != au
                || eb != ab
                || ej != aj
                || (*expected_journal_uuid != [0_u8; 16]
                    && expected_journal_uuid != actual_journal_uuid)
            {
                bail!("storage-set manifest Ext4 identity disagrees with on-disk superblock");
            }
            Ok(())
        }
        (
            NativeCommitBinding::Btrfs {
                fsid: ef,
                generation: eg,
                root_bytenr: er,
                chunk_root_bytenr: expected_chunk_root,
                num_devices: expected_num_devices,
                log_root: expected_log_root,
            },
            NativeCommitBinding::Btrfs {
                fsid: af,
                generation: ag,
                root_bytenr: ar,
                chunk_root_bytenr: actual_chunk_root,
                num_devices: actual_num_devices,
                log_root: actual_log_root,
            },
        ) => {
            if ef != af
                || eg != ag
                || er != ar
                || expected_log_root != actual_log_root
                || (*expected_chunk_root != 0 && expected_chunk_root != actual_chunk_root)
                || (*expected_num_devices != 0 && expected_num_devices != actual_num_devices)
            {
                bail!(
                    "storage-set manifest Btrfs generation/fsid disagrees with on-disk superblock"
                );
            }
            Ok(())
        }
        (
            NativeCommitBinding::Fat {
                kind: ek,
                volume_id: ev,
                total_sectors: es,
                bpb_blake3: expected_bpb,
                clean: expected_clean,
            },
            NativeCommitBinding::Fat {
                kind: ak,
                volume_id: av,
                total_sectors: as_,
                bpb_blake3: actual_bpb,
                clean: actual_clean,
            },
        ) => {
            if ek != ak
                || es != as_
                || ev != av
                || (expected_bpb.is_some() && expected_bpb != actual_bpb)
            {
                bail!(
                    "storage-set manifest FAT geometry or volume serial disagrees with on-disk boot sector"
                );
            }
            if expected_clean != actual_clean {
                bail!("storage-set manifest FAT clean state disagrees with the admitted volume");
            }
            Ok(())
        }
        (
            NativeCommitBinding::Ntfs {
                volume_serial: es,
                volume_bytes: eb,
                cluster_bytes: ec,
                record_bytes: er,
                index_bytes: expected_index_bytes,
                mft_cluster: em,
                mirror_cluster: expected_mirror_cluster,
                boot_blake3: expected_boot_hash,
                commit_lsn: el,
                checkpoint_lsn: expected_checkpoint_lsn,
                ..
            },
            NativeCommitBinding::Ntfs {
                volume_serial: as_,
                volume_bytes: ab,
                cluster_bytes: ac,
                record_bytes: ar,
                index_bytes: actual_index_bytes,
                mft_cluster: am,
                mirror_cluster: actual_mirror_cluster,
                boot_blake3: actual_boot_hash,
                commit_lsn: al,
                checkpoint_lsn: actual_checkpoint_lsn,
                ..
            },
        ) => {
            if es != as_
                || eb != ab
                || (*ec != 0 && ec != ac)
                || (*er != 0 && er != ar)
                || (*expected_index_bytes != 0 && expected_index_bytes != actual_index_bytes)
                || (*em != 0 && em != am)
                || (*expected_mirror_cluster != 0
                    && expected_mirror_cluster != actual_mirror_cluster)
                || (*expected_boot_hash != [0_u8; 32] && expected_boot_hash != actual_boot_hash)
                || (*el != 0 && el != al)
                || (expected_checkpoint_lsn.is_some()
                    && expected_checkpoint_lsn != actual_checkpoint_lsn)
            {
                bail!(
                    "storage-set manifest NTFS volume identity, boot digest, or committed LSN disagrees with on-disk volume"
                );
            }
            Ok(())
        }
        (
            NativeCommitBinding::Zfs {
                pool_guid: ep,
                top_guid: et,
                member_guids: em,
                guid_sum: expected_guid_sum,
                version: expected_version,
                ashift: expected_ashift,
                asize: expected_asize,
                label_txg: expected_label_txg,
                committed_txg: ex,
                root_bp_blake3: expected_root_digest,
                ..
            },
            NativeCommitBinding::Zfs {
                pool_guid: ap,
                top_guid: at,
                member_guids: am,
                guid_sum: actual_guid_sum,
                version: actual_version,
                ashift: actual_ashift,
                asize: actual_asize,
                label_txg: actual_label_txg,
                committed_txg: ax,
                root_bp_blake3: actual_root_digest,
                ..
            },
        ) => {
            if ep != ap
                || et != at
                || em != am
                || (*expected_guid_sum != 0 && expected_guid_sum != actual_guid_sum)
                || (*expected_version != 0 && expected_version != actual_version)
                || (*expected_ashift != 0 && expected_ashift != actual_ashift)
                || (*expected_asize != 0 && expected_asize != actual_asize)
                || (*expected_label_txg != 0 && expected_label_txg != actual_label_txg)
                || ex != ax
                || (*expected_root_digest != [0_u8; 32]
                    && expected_root_digest != actual_root_digest)
            {
                bail!(
                    "storage-set manifest ZFS pool/member GUIDs, topology, root digest, or committed TXG ({ex} vs {ax}) disagrees with on-disk pool"
                );
            }
            Ok(())
        }
        _ => bail!("storage-set manifest native commit binding kind disagrees with filesystem"),
    }
}

fn verify_manifest_member_identities(
    cx: &Cx,
    storage_set: &ProtectedStorageSet,
    filesystem: &str,
    live_binding: &NativeCommitBinding,
) -> Result<()> {
    let multi_btrfs = filesystem == "btrfs" && storage_set.members().len() > 1;
    let multi_zfs = filesystem == "zfs" && storage_set.members().len() > 1;
    if filesystem == "zfs"
        && let NativeCommitBinding::Zfs { member_guids, .. } = live_binding
        && member_guids.len() != storage_set.members().len()
    {
        bail!(
            "storage-set manifest ZFS member count ({}) disagrees with live ZFS member GUID list ({})",
            storage_set.members().len(),
            member_guids.len()
        );
    }
    let mut devids = std::collections::BTreeSet::new();
    let mut uuids = std::collections::BTreeSet::new();
    let mut zfs_guids = std::collections::BTreeSet::new();
    for (idx, member) in storage_set.members().iter().enumerate() {
        if member.native_member_id == [0_u8; 16] {
            if multi_btrfs {
                bail!("protected btrfs member {idx} has no bound device UUID");
            }
            if multi_zfs {
                bail!("protected ZFS member {idx} has no bound physical leaf GUID");
            }
            continue;
        }
        match (filesystem, live_binding) {
            ("zfs", NativeCommitBinding::Zfs { member_guids, .. }) => {
                if member.native_member_id[8..] != [0_u8; 8] {
                    bail!(
                        "storage-set manifest member {idx} has unexpected trailing bytes in ZFS native GUID"
                    );
                }
                let Some(&actual_guid) = member_guids.get(idx) else {
                    bail!(
                        "storage-set manifest member {idx} is missing from live ZFS member GUID list"
                    );
                };
                if !zfs_guids.insert(actual_guid) {
                    bail!("duplicate ZFS physical leaf GUID at member {idx}");
                }
                let mut expected_guid_bytes = [0_u8; 8];
                expected_guid_bytes.copy_from_slice(&member.native_member_id[..8]);
                if u64::from_le_bytes(expected_guid_bytes) != actual_guid {
                    bail!(
                        "storage-set manifest member {idx} native GUID disagrees with physical ZFS label"
                    );
                }
            }
            ("btrfs", NativeCommitBinding::Btrfs { .. }) => {
                let dev = member
                    .open_bounded_device(false)
                    .with_context(|| format!("open bounded btrfs member {idx} slice"))?;
                let mut sb_bytes = [0_u8; ffs_types::BTRFS_SUPER_INFO_SIZE];
                let sb_offset = u64::try_from(ffs_types::BTRFS_SUPER_INFO_OFFSET).unwrap_or(65_536);
                dev.read_exact_at(cx, ByteOffset(sb_offset), &mut sb_bytes)
                    .with_context(|| format!("read btrfs superblock for member {idx}"))?;
                ffs_ondisk::btrfs::verify_superblock_checksum(&sb_bytes)
                    .map_err(|err| anyhow::anyhow!("member {idx} btrfs checksum invalid: {err}"))?;
                let sb = ffs_ondisk::BtrfsSuperblock::parse_superblock_region(&sb_bytes).map_err(
                    |err| anyhow::anyhow!("member {idx} btrfs superblock invalid: {err}"),
                )?;
                if NativeCommitBinding::from(&sb) != *live_binding {
                    bail!("btrfs member {idx} disagrees with the primary native commit binding");
                }
                let dev_item_end = 0xC9 + ffs_ondisk::btrfs::BTRFS_DEV_ITEM_SIZE;
                let dev_item = ffs_ondisk::btrfs::parse_dev_item(&sb_bytes[0xC9..dev_item_end])
                    .map_err(|err| anyhow::anyhow!("member {idx} btrfs dev_item invalid: {err}"))?;
                if !devids.insert(dev_item.devid) || !uuids.insert(dev_item.uuid) {
                    bail!("duplicate btrfs physical device identity at member {idx}");
                }
                if dev_item.uuid != member.native_member_id {
                    bail!(
                        "storage-set manifest member {idx} btrfs dev_item UUID disagrees with physical superblock"
                    );
                }
            }
            _ => {}
        }
    }
    Ok(())
}

type NativeBindingExtractor =
    Arc<dyn Fn(&Cx) -> ffs_error::Result<NativeCommitBinding> + Send + Sync>;

fn verify_storage_set_manifest_admission(
    filesystem: &str,
    rw: bool,
    storage_set: &ProtectedStorageSet,
    manifest: Option<&ffs_repair::sidecar::StorageSetManifest>,
    live_zfs_topology: Option<&StorageSetTopology>,
) -> Result<()> {
    let count = storage_set.members().len();
    let all_data_members = storage_set
        .members()
        .iter()
        .all(|member| member.role == MemberRole::Data);
    if !all_data_members {
        bail!(
            "protected {filesystem} storage sets require data-only members until split-device recovery is admitted"
        );
    }
    if filesystem == "zfs" {
        if let Some(live_topology @ StorageSetTopology::ZfsMultiMemberReadOnly { .. }) =
            live_zfs_topology
            && rw
        {
            bail!(
                "protected multi-member ZFS topology {live_topology:?} supports read-only filesystem access"
            );
        }
        if count == 1 {
            if let Some(bound) = manifest
                && (!matches!(
                    bound.topology,
                    StorageSetTopology::ZfsSingleLeaf | StorageSetTopology::SingleData
                ) || live_zfs_topology != Some(&StorageSetTopology::ZfsSingleLeaf))
            {
                bail!(
                    "storage-set manifest topology {:?} disagrees with live ZFS topology {:?}",
                    bound.topology,
                    live_zfs_topology
                );
            }
            return Ok(());
        }
        let Some(bound) = manifest else {
            bail!("protected multi-member ZFS requires a native storage-set manifest");
        };
        let Some(live_topology) = live_zfs_topology else {
            bail!("missing live ZFS topology verification for multi-member storage set");
        };
        if &bound.topology != live_topology {
            bail!(
                "storage-set manifest ZFS topology {:?} disagrees with on-disk ZFS topology {live_topology:?}",
                bound.topology
            );
        }
        let topology_matches = match bound.topology {
            StorageSetTopology::ZfsMirror { width } => usize::from(width) == count,
            StorageSetTopology::ZfsMultiMemberReadOnly { member_count, .. } => {
                usize::try_from(member_count).ok() == Some(count)
            }
            _ => false,
        };
        if !topology_matches
            || !matches!(
                bound.native_binding,
                NativeCommitBinding::Zfs { .. } | NativeCommitBinding::UninterpretedRaw
            )
        {
            bail!("protected multi-member ZFS requires a manifest binding every data member");
        }
        return Ok(());
    }
    if count <= 1 {
        if let Some(bound) = manifest {
            let valid_single = match filesystem {
                "btrfs" => matches!(
                    bound.topology,
                    StorageSetTopology::SingleData
                        | StorageSetTopology::BtrfsDevices { num_devices: 1 }
                ),
                _ => bound.topology == StorageSetTopology::SingleData,
            };
            if !valid_single {
                bail!(
                    "storage-set manifest topology {:?} disagrees with single-member {filesystem} image",
                    bound.topology
                );
            }
        }
        return Ok(());
    }
    if filesystem == "btrfs" {
        if rw {
            bail!("protected multi-device btrfs supports read-only filesystem access");
        }
        let Some(bound) = manifest else {
            bail!("protected multi-device btrfs requires a native storage-set manifest");
        };
        let expected = StorageSetTopology::BtrfsDevices {
            num_devices: u32::try_from(count)?,
        };
        if bound.topology != expected
            || !matches!(bound.native_binding, NativeCommitBinding::Btrfs { .. })
        {
            bail!("protected btrfs requires a native manifest binding every data member");
        }
    } else {
        bail!("protected {filesystem} does not admit multi-member storage sets");
    }
    Ok(())
}

fn verify_zfs_uberblock_selection(
    filesystem: &str,
    rw: bool,
    requested_label: Option<usize>,
    requested_slot: Option<usize>,
    active: Option<(usize, usize)>,
) -> Result<()> {
    if requested_label.is_none() && requested_slot.is_none() {
        return Ok(());
    }
    if filesystem != "zfs" {
        bail!("--zfs-label and --zfs-slot require a ZFS pool");
    }
    if !rw {
        bail!("--zfs-label and --zfs-slot are only valid with --rw");
    }
    if let Some((active_label, active_slot)) = active {
        if let Some(label) = requested_label
            && label != active_label
        {
            bail!(
                "--zfs-label {label} disagrees with verified active ZFS uberblock label {active_label}; refusing stale rollback"
            );
        }
        if let Some(slot) = requested_slot
            && slot != active_slot
        {
            bail!(
                "--zfs-slot {slot} disagrees with verified active ZFS uberblock slot {active_slot}; refusing stale rollback"
            );
        }
    }
    Ok(())
}

fn prepare(cx: &Cx, args: &Args) -> Result<Prepared> {
    cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
    let checked = checked_paths(args)?;
    let signing_key = args
        .set
        .trust_key_file
        .as_deref()
        .map(load_por_key)
        .transpose()?;
    let trust_policy = match (args.set.require_trusted_root, signing_key) {
        (_, Some(key)) => TrustPolicy::RequireTrustedRoot { key },
        (true, None) => TrustPolicy::RequireTrustedRoot { key: [0_u8; 32] },
        (false, None) => TrustPolicy::AllowUnauthenticated,
    };
    if args.set.require_trusted_root && signing_key.is_none() {
        bail!(
            "trusted-root provenance required (--require-trusted-root), but no --trust-key-file was supplied"
        );
    }
    let calibration = load_calibration(args.set.repair_calibration.as_deref())?;
    let evidence_ledger = open_evidence_ledger(args.set.evidence_ledger.as_deref())?;
    let open_opts = StorageSetOpenOptions {
        read_only: false,
        allow_automatic_repair: args.authority.allow_repair,
        trust_policy,
        signing_key,
        calibration,
        evidence_ledger,
    };

    let storage_set = Arc::new(if let Some(manifest_path) = &checked.manifest {
        ProtectedStorageSet::open_manifest(cx, manifest_path, &checked.member_paths, &open_opts)
            .context("admit storage-set manifest and member sidecars")?
    } else {
        ProtectedStorageSet::open_standalone(
            cx,
            &checked.member_paths[0].0,
            &checked.member_paths[0].1,
            args.set.offset.unwrap_or(0),
            args.set.length,
            &open_opts,
        )
        .context("admit image and existing repair protection")?
    });

    if !args.set.log_members.is_empty() || !args.set.special_members.is_empty() {
        bail!(
            "external log/special member topologies are refused until native split-device recovery is admitted"
        );
    }

    let device = Arc::clone(storage_set.primary_device());
    let probe_slice = storage_set.members()[0]
        .open_bounded_device(false)
        .context("open bounded primary member slice")?;
    let filesystem = clean_single_slice(cx, probe_slice.as_ref(), storage_set.members().len())?;
    drop(probe_slice);
    verify_zfs_uberblock_selection(
        filesystem,
        args.rw,
        args.set.zfs_label,
        args.set.zfs_slot,
        None,
    )?;

    let manifest = storage_set.manifest();
    let multi_btrfs = filesystem == "btrfs" && storage_set.members().len() > 1;
    let dataset_components = protected_dataset_components(
        filesystem,
        args.set.zfs_dataset.as_deref(),
        manifest.as_ref().map(|m| &m.view),
    )?;
    let (live_binding, live_zfs_topology) =
        compute_live_native_binding_with_topology(cx, &storage_set, filesystem, args.set.pool_guid)
            .context("verify native filesystem commit identity across storage set")?;
    verify_storage_set_manifest_admission(
        filesystem,
        args.rw,
        &storage_set,
        manifest.as_ref(),
        live_zfs_topology.as_ref(),
    )?;
    if let Some(manifest) = manifest {
        verify_manifest_native_binding(
            &manifest.filesystem,
            &manifest.native_binding,
            filesystem,
            &live_binding,
        )?;
        verify_manifest_member_identities(cx, &storage_set, filesystem, &live_binding)?;
    }
    storage_set.record_native_commit(&live_binding);

    let extractor_set = Arc::clone(&storage_set);
    let pool_guid_hint = args.set.pool_guid;
    let extractor: NativeBindingExtractor = Arc::new(move |seal_cx: &Cx| {
        compute_live_native_binding(seal_cx, &extractor_set, filesystem, pool_guid_hint)
    });

    let primary_len = storage_set.members()[0].length;
    let uid = nix::unistd::Uid::current().as_raw();
    let gid = nix::unistd::Gid::current().as_raw();
    let fs = match filesystem {
        "ext4" | "btrfs" => {
            let protected_device = storage_set
                .open_member_device_with_auto_seal(0, args.rw, Arc::clone(&extractor))
                .context("open primary protected device")?;
            let options = OpenOptions {
                ext4_journal_replay_mode: Ext4JournalReplayMode::Skip,
                ..OpenOptions::default()
            };
            let mut fs = if multi_btrfs {
                let mut additional = Vec::with_capacity(storage_set.members().len() - 1);
                for idx in 1..storage_set.members().len() {
                    let dev = storage_set
                        .open_member_device_with_auto_seal(idx, false, Arc::clone(&extractor))
                        .with_context(|| format!("open protected btrfs device {idx}"))?;
                    additional.push(Arc::from(dev));
                }
                OpenFs::from_devices(
                    cx,
                    protected_device,
                    &options,
                    ffs_core::VolumeAccess::ReadOnly,
                    None,
                    additional,
                )
            } else {
                OpenFs::from_device(cx, protected_device, &options)
            }
            .context("open filesystem through the protected storage set")?;
            if multi_btrfs
                && (!fs.btrfs_device_inventory_verified()
                    || fs.btrfs_superblock().map(|sb| sb.num_devices)
                        != u64::try_from(storage_set.members().len()).ok())
            {
                bail!("committed btrfs inventory differs from the protected storage set");
            }
            FsOps::getattr(&fs, cx, &mut RequestScope::empty(), InodeNumber(1))
                .context("read protected filesystem root")?;
            if args.rw {
                fs.attach_ext4_internal_jbd2_writer(cx)
                    .context("attach the protected ext4 internal JBD2 writer")?;
                if fs
                    .ext4_superblock()
                    .is_some_and(|sb| sb.has_compat(ffs_ondisk::Ext4CompatFeatures::HAS_JOURNAL))
                    && !fs.has_jbd2_writer()
                {
                    bail!(
                        "refusing writable journalled ext4 mount: no JBD2 writer is attached, so the durability checkpoint would skip the journal's descriptor and commit blocks"
                    );
                }
                fs.enable_writes(cx)
                    .context("enable protected filesystem writes")?;
            }
            ProtectedFs::Core(Box::new(fs))
        }
        "fat16" | "fat32" => {
            let protected_device = storage_set
                .open_member_device_with_auto_seal(0, args.rw, Arc::clone(&extractor))
                .context("open primary protected FAT device")?;
            let volume = fat::reader::FatVolume::from_device(cx, protected_device, 0, primary_len)
                .context("open FAT volume through the protected device")?;
            if args.rw {
                let check = volume
                    .check(cx)
                    .context("check FAT volume before enabling protected writes")?;
                if !check.clean || !check.complete || !check.namespace_complete {
                    bail!("FAT volume is dirty or incomplete; reconcile offline before --rw");
                }
            }
            let fat_fs = fat::filesystem::FatFs::new_with_mode(cx, volume, uid, gid, args.rw)
                .context("initialize protected FAT filesystem")?;
            FsOps::getattr(&fat_fs, cx, &mut RequestScope::empty(), InodeNumber(1))
                .context("read protected FAT filesystem root")?;
            ProtectedFs::Fat {
                fs: Box::new(fat_fs),
                writable: args.rw,
            }
        }
        "ntfs" => {
            let protected_device = storage_set
                .open_member_device_with_auto_seal(0, args.rw, Arc::clone(&extractor))
                .context("open primary protected NTFS device")?;
            let ntfs_fs = if args.rw {
                let engine = ntfs::transaction::NtfsTransactionEngine::from_device(
                    cx,
                    protected_device.into(),
                    0,
                    primary_len,
                    ntfs::NtfsWriteOptions {
                        offline_image: args.authority.exclusive_image,
                        allow_write: true,
                        recover_dirty: false,
                    },
                )
                .context("admit clean NTFS volume for protected native writes")?;
                ntfs::reader::filesystem::NtfsFs::from_engine(cx, engine, uid, gid)
                    .context("initialize writable protected NTFS filesystem")?
            } else {
                let volume =
                    ntfs::reader::NtfsVolume::from_device(cx, protected_device, 0, primary_len)
                        .context("open NTFS volume through the protected device")?;
                ntfs::reader::filesystem::NtfsFs::new(cx, volume, uid, gid)
                    .context("initialize protected NTFS filesystem")?
            };
            FsOps::getattr(&ntfs_fs, cx, &mut RequestScope::empty(), InodeNumber(1))
                .context("read protected NTFS filesystem root")?;
            ProtectedFs::Ntfs(Box::new(ntfs_fs))
        }
        "zfs" => {
            let zfs_fs = if args.rw {
                let mut probe_leaves = Vec::with_capacity(storage_set.members().len());
                let mut member_devices = Vec::with_capacity(storage_set.members().len());
                for idx in 0..storage_set.members().len() {
                    let member_len = storage_set.members()[idx].length;
                    let probe_dev = storage_set.members()[idx]
                        .open_bounded_device(false)
                        .with_context(|| format!("open probe ZFS member {idx}"))?;
                    let leaf = zfs::reader::Leaf::from_device(cx, probe_dev, 0, member_len)
                        .with_context(|| format!("admit protected ZFS leaf {idx}"))?;
                    probe_leaves.push(leaf);
                    let mutable_dev = storage_set
                        .open_member_device_with_auto_seal(idx, true, Arc::clone(&extractor))
                        .with_context(|| format!("open writable protected ZFS member {idx}"))?;
                    member_devices.push(mutable_dev);
                }
                let NativeCommitBinding::Zfs {
                    pool_guid: verified_pool_guid,
                    ..
                } = live_binding
                else {
                    bail!("missing verified ZFS pool GUID for writable protected mount");
                };
                let probe_pool = zfs::reader::Pool::from_leaves(probe_leaves)
                    .context("admit complete ZFS pool topology for protected writes")?;
                let (active_label, active_slot, _) = probe_pool
                    .import_active(cx, args.set.pool_guid)
                    .context("discover active ZFS Uberblock across protected storage set")?;
                verify_zfs_uberblock_selection(
                    filesystem,
                    args.rw,
                    args.set.zfs_label,
                    args.set.zfs_slot,
                    Some((active_label, active_slot)),
                )?;
                let write_opts = zfs::ZfsWriteOptions {
                    offline_image: args.authority.exclusive_image,
                    allow_write: true,
                    pool_guid: args.set.pool_guid.unwrap_or(verified_pool_guid),
                    label: active_label,
                    slot: active_slot,
                    reconcile_torn_uberblocks: false,
                };
                let engine =
                    zfs::ZfsTransactionEngine::from_devices(cx, member_devices, write_opts)
                        .context("admit ZFS transaction engine across protected storage set")?;
                zfs::filesystem::ZfsFs::with_writer_options(
                    cx,
                    engine,
                    dataset_components,
                    zfs::filesystem::ZfsMountWriteOptions {
                        allow_mode_and_owner_setattr: true,
                    },
                )
                .context("initialize writable protected ZFS filesystem")?
            } else {
                let mut leaves = Vec::with_capacity(storage_set.members().len());
                for idx in 0..storage_set.members().len() {
                    let member_len = storage_set.members()[idx].length;
                    let member_dev = storage_set
                        .open_member_device_with_auto_seal(idx, false, Arc::clone(&extractor))
                        .with_context(|| format!("open protected ZFS member {idx}"))?;
                    let leaf = zfs::reader::Leaf::from_device(cx, member_dev, 0, member_len)
                        .with_context(|| format!("admit protected ZFS leaf {idx}"))?;
                    leaves.push(leaf);
                }
                let pool = zfs::reader::Pool::from_leaves(leaves)
                    .context("admit complete protected ZFS pool")?;
                let mut objects = pool.import_objects(cx, args.set.pool_guid).context(
                    "import active ZFS MOS object set through the protected storage set",
                )?;
                let view = objects
                    .zpl(cx, &dataset_components)
                    .context("open ZPL dataset through the protected storage set")?;
                zfs::filesystem::ZfsFs::new(cx, view, uid, gid)
                    .context("initialize protected ZFS filesystem")?
            };
            FsOps::getattr(&zfs_fs, cx, &mut RequestScope::empty(), InodeNumber(1))
                .context("read protected ZFS filesystem root")?;
            ProtectedFs::Zfs(Box::new(zfs_fs))
        }
        other => bail!("unsupported protected filesystem {other}"),
    };
    Ok(Prepared {
        fs: Arc::new(fs),
        device,
        storage_set,
        filesystem,
        pool_guid: args.set.pool_guid,
        mountpoint: checked.mountpoint,
    })
}

fn mount_options(args: &Args) -> MountOptions {
    MountOptions {
        read_only: !args.rw,
        allow_other: args.allow_other,
        auto_unmount: true,
        ..MountOptions::default()
    }
}

#[derive(Serialize)]
struct Status<'a> {
    event: &'a str,
    filesystem: &'a str,
    image_bytes: u64,
    member_count: usize,
    read_only: bool,
    repair_writes_authorized: bool,
    authenticated_provenance: bool,
}

fn emit(event: &str, prepared: &Prepared) -> Result<()> {
    let status = Status {
        event,
        filesystem: prepared.filesystem,
        image_bytes: prepared.device.len_bytes(),
        member_count: prepared.storage_set.members().len(),
        read_only: !prepared.fs.is_writable(),
        repair_writes_authorized: true,
        authenticated_provenance: prepared.storage_set.is_authenticated(),
    };
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(&mut out, &status)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

fn serve(
    cx: &Cx,
    runtime: Option<&Arc<asupersync::runtime::Runtime>>,
    args: &Args,
    prepared: &Prepared,
    stopped: &AtomicBool,
    shutdown: &Mutex<Option<Arc<AtomicBool>>>,
) -> Result<()> {
    if args.check {
        return emit("checked_not_mounted", prepared);
    }
    if (args.rw || args.scrub.interval_secs.is_some()) && runtime.is_none() {
        bail!("protected background workers require their mount runtime");
    }
    cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
    let mountpoint = prepared.mountpoint.as_ref().context("missing mountpoint")?;
    let config = MountConfig {
        options: mount_options(args),
        commit_interval: Some(std::time::Duration::ZERO),
        ..MountConfig::default()
    };
    let handle = mount_managed(cx, Box::new(Arc::clone(&prepared.fs)), mountpoint, &config)
        .context("mount protected filesystem")?;
    let flag = Arc::clone(handle.shutdown_flag());
    *shutdown
        .lock()
        .map_err(|_| anyhow::anyhow!("shutdown state poisoned"))? = Some(Arc::clone(&flag));
    if stopped.load(Ordering::Acquire) {
        flag.store(true, Ordering::Release);
    }
    let announce = emit("mounted", prepared);
    let mut periodic = if announce.is_ok() && !flag.load(Ordering::Acquire) && args.rw {
        mount_worker::start_periodic_commit(
            cx,
            runtime.context("protected periodic commit requires its mount runtime")?,
            &prepared.fs,
            args.commit_interval_secs
                .map(std::time::Duration::from_secs),
            "protected-mount",
        )
    } else {
        Ok(None)
    };
    let background: Result<Vec<scrub::ScrubGuard>> =
        if announce.is_ok() && !flag.load(Ordering::Acquire) {
            if let Some(seconds) = args.scrub.interval_secs {
                let rt = runtime.context("protected scrub requires its mount runtime")?;
                let mut guards = Vec::with_capacity(prepared.storage_set.members().len());
                let mut start_err = None;
                for member in prepared.storage_set.members() {
                    match scrub::ScrubGuard::start(
                        cx,
                        rt,
                        Arc::clone(&member.device),
                        Arc::clone(&flag),
                        std::time::Duration::from_secs(seconds),
                        args.scrub.parity,
                    ) {
                        Ok(g) => guards.push(g),
                        Err(e) => {
                            start_err = Some(e);
                            break;
                        }
                    }
                }
                if let Some(err) = start_err {
                    flag.store(true, Ordering::Release);
                    for mut g in guards {
                        let _ = g.stop();
                    }
                    Err(err)
                } else {
                    Ok(guards)
                }
            } else {
                Ok(Vec::new())
            }
        } else {
            Ok(Vec::new())
        };
    if announce.is_err() || periodic.is_err() || background.is_err() {
        flag.store(true, Ordering::Release);
    }
    let mount_result = handle.wait().context("protected FUSE mount cleanup failed");
    // Cancel both workers before draining either. Final filesystem cleanup must
    // not race a periodic boundary or lose either worker's completion receipt.
    let commit_cancel = match periodic.as_ref() {
        Ok(Some(worker)) => worker.request_stop(),
        _ => Ok(()),
    };
    let mut scrub_cancel = Ok(());
    if let Ok(guards) = background.as_ref() {
        for guard in guards {
            if let Err(err) = guard.request_stop()
                && scrub_cancel.is_ok()
            {
                scrub_cancel = Err(err);
            }
        }
    }
    let commit_result = match periodic.as_mut() {
        Ok(Some(worker)) => worker.stop().map(|_| ()),
        _ => Ok(()),
    };
    let scrub_result = match background {
        Ok(mut guards) => {
            let mut first_err = Ok(());
            for guard in &mut guards {
                if let Err(err) = guard.stop()
                    && first_err.is_ok()
                {
                    first_err = Err(err);
                }
            }
            first_err
        }
        Err(error) => Err(error),
    };
    announce?;
    drop(periodic?);
    commit_cancel?;
    scrub_cancel?;
    mount_result?;
    commit_result.and(scrub_result)
}

fn run(args: &Args) -> Result<()> {
    let runtime = (!args.check)
        .then(mount_worker::mount_background_runtime)
        .transpose()?;
    let fallback_runtime = if runtime.is_none() {
        Some(
            asupersync::runtime::RuntimeBuilder::current_thread()
                .blocking_threads(0, 0)
                .build()
                .context("failed to create protected mount request runtime")?,
        )
    } else {
        None
    };
    let cx_runtime = runtime
        .as_deref()
        .or(fallback_runtime.as_ref())
        .expect("runtime or fallback_runtime must exist");
    let cx = cx_runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    let cancellation = cx.clone();
    let stopped = Arc::new(AtomicBool::new(false));
    let shutdown: Arc<Mutex<Option<Arc<AtomicBool>>>> = Arc::new(Mutex::new(None));
    let signal_stopped = Arc::clone(&stopped);
    let signal_shutdown = Arc::clone(&shutdown);
    ctrlc::set_handler(move || {
        signal_stopped.store(true, Ordering::Release);
        cancellation.cancel_with(
            asupersync::types::CancelKind::User,
            Some("protected mount stopping"),
        );
        if let Ok(target) = signal_shutdown.lock()
            && let Some(flag) = target.as_ref()
        {
            flag.store(true, Ordering::Release);
        }
    })
    .context("install shutdown handler")?;

    let prepared = prepare(&cx, args)?;
    let operation = serve(&cx, runtime.as_ref(), args, &prepared, &stopped, &shutdown);
    // Every exit after successful preparation attempts cleanup, including
    // mount failure, announcement failure and startup cancellation. Cleanup
    // has its own capability; Ctrl-C must not cancel the durability barrier.
    let cleanup_cx = cx_runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    let cleanup = prepared.finish(&cleanup_cx);
    match (operation, cleanup) {
        (Ok(()), cleanup) => cleanup,
        (Err(operation), Ok(())) => Err(operation),
        (Err(operation), Err(cleanup)) => {
            Err(cleanup).context(format!("protected operation also failed: {operation:#}"))
        }
    }
}

fn main() -> ExitCode {
    // Shared mount workers report failed commits here as they do for ordinary
    // mounts; debug logging also exposes successful periodic boundaries.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    match run(&Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ffs-protected-mount: {error:#}");
            ExitCode::from(
                if error.chain().any(|cause| {
                    cause
                        .downcast_ref::<FfsError>()
                        .is_some_and(|error| matches!(error, FfsError::Cancelled))
                }) {
                    130
                } else {
                    4
                },
            )
        }
    }
}

#[cfg(test)]
mod tests;
