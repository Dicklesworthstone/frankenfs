//! Pure safe-Rust reference FUSE filesystems (`PassthroughFs` and `NullFuseFs`)
//! for `bd-risyk`: separating `/dev/fuse` + vendored `fuser` transport cost
//! from FrankenFS engine cost in the mounted kernel comparator.
//!
//! Both reference backends bypass `FrankenFuse`, `OpenFs`, MVCC, and `Cx`
//! completely — implementing `fuser::Filesystem` directly while negotiating the
//! exact same mount options, INIT capabilities, TTLs (`ATTR_TTL`,
//! `NEGATIVE_ENTRY_TTL`), worker pool / serial pinning, splice, receive-spin,
//! and `io_uring` transport as FrankenFS from the same ELF.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{
    FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink as unix_symlink,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ffs_core::vfs::XattrPresence;
use fuser::consts as fuse_consts;
use fuser::{
    FUSE_ROOT_ID, FileAttr, FileType, Filesystem, KernelConfig, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyDirectoryPlus, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite,
    ReplyXattr, Request, TimeOrNow,
};
use parking_lot::RwLock;
use tracing::{debug, info, warn};

use crate::{
    ATTR_TTL, FuseError, MountOptions, NEGATIVE_ENTRY_TTL, PARALLEL_DIROPS_CAPABILITY,
    XATTR_PROVEN_ABSENT, XATTR_SWITCH, XattrHandler, XattrSwitchSetting, build_mount_options,
    build_owner_only_fallback_options, capability_shortcircuit_evidence,
    capability_shortcircuit_from_env, crossings, emit_capability_shortcircuit_evidence,
    emit_crossing_evidence, emit_xattr_suppression_evidence, fuse_worker_queue_limits,
    no_flush_enabled_for_mount, posix_acl_capability_from_env, readdirplus_capabilities_from_env,
    should_retry_owner_only_without_auto_unmount, splice_enabled, validate_mount_options,
    validate_mountpoint, xattr_suppression_allowed, xattr_suppression_evidence, xattr_switch_errno,
    xattr_switch_setting_from_value, xattr_unsupported_from_env,
    zero_message_open_measurement_enabled, zero_message_opendir_enabled,
};

#[cfg(target_os = "linux")]
use crate::{
    io_uring_enabled, io_uring_kernel_enabled, io_uring_payload_bytes, io_uring_queue_depth,
    pin_serial_dispatch_thread,
};

fn io_err_to_errno(err: &std::io::Error) -> i32 {
    err.raw_os_error().unwrap_or_else(|| match err.kind() {
        ErrorKind::NotFound => libc::ENOENT,
        ErrorKind::PermissionDenied => libc::EACCES,
        ErrorKind::AlreadyExists => libc::EEXIST,
        ErrorKind::InvalidInput => libc::EINVAL,
        ErrorKind::IsADirectory => libc::EISDIR,
        ErrorKind::NotADirectory => libc::ENOTDIR,
        ErrorKind::DirectoryNotEmpty => libc::ENOTEMPTY,
        ErrorKind::ReadOnlyFilesystem => libc::EROFS,
        ErrorKind::StorageFull => libc::ENOSPC,
        _ => libc::EIO,
    })
}

fn system_time_from_unix(secs: i64, nsecs: i64) -> SystemTime {
    let nanos = u32::try_from(nsecs.clamp(0, 999_999_999)).unwrap_or(0);
    if secs >= 0 {
        UNIX_EPOCH
            .checked_add(Duration::new(secs.cast_unsigned(), nanos))
            .unwrap_or(UNIX_EPOCH)
    } else {
        UNIX_EPOCH
            .checked_sub(Duration::new(secs.unsigned_abs(), nanos))
            .unwrap_or(UNIX_EPOCH)
    }
}

fn metadata_to_file_type(meta: &Metadata) -> FileType {
    let ft = meta.file_type();
    if ft.is_dir() {
        FileType::Directory
    } else if ft.is_symlink() {
        FileType::Symlink
    } else if ft.is_block_device() {
        FileType::BlockDevice
    } else if ft.is_char_device() {
        FileType::CharDevice
    } else if ft.is_fifo() {
        FileType::NamedPipe
    } else if ft.is_socket() {
        FileType::Socket
    } else {
        FileType::RegularFile
    }
}

fn metadata_to_file_attr(fuse_ino: u64, meta: &Metadata) -> FileAttr {
    FileAttr {
        ino: fuse_ino,
        size: meta.size(),
        blocks: meta.blocks(),
        atime: system_time_from_unix(meta.atime(), meta.atime_nsec()),
        mtime: system_time_from_unix(meta.mtime(), meta.mtime_nsec()),
        ctime: system_time_from_unix(meta.ctime(), meta.ctime_nsec()),
        crtime: system_time_from_unix(meta.ctime(), meta.ctime_nsec()),
        kind: metadata_to_file_type(meta),
        perm: u16::try_from(meta.mode() & 0o7777).unwrap_or(0o644),
        nlink: u32::try_from(meta.nlink()).unwrap_or(u32::MAX),
        uid: meta.uid(),
        gid: meta.gid(),
        rdev: u32::try_from(meta.rdev()).unwrap_or(0),
        blksize: u32::try_from(meta.blksize()).unwrap_or(4096),
        flags: 0,
    }
}

fn negative_entry_attr() -> FileAttr {
    FileAttr {
        ino: 0,
        size: 0,
        blocks: 0,
        atime: UNIX_EPOCH,
        mtime: UNIX_EPOCH,
        ctime: UNIX_EPOCH,
        crtime: UNIX_EPOCH,
        kind: FileType::RegularFile,
        perm: 0,
        nlink: 0,
        uid: 0,
        gid: 0,
        rdev: 0,
        blksize: 4096,
        flags: 0,
    }
}

fn negotiate_reference_init(
    config: &mut KernelConfig,
    worker_threads: usize,
    writeback_cache: bool,
    parallel_dirops: bool,
    zero_message_open: &AtomicBool,
    zero_message_opendir: &AtomicBool,
) -> Result<(), libc::c_int> {
    if worker_threads > 1 {
        let (max_background, congestion_threshold) = fuse_worker_queue_limits(worker_threads);
        if let Err(nearest) = config.set_max_background(max_background) {
            debug!(
                max_background,
                nearest, "reference FUSE max_background declined"
            );
        }
        if let Err(nearest) = config.set_congestion_threshold(congestion_threshold) {
            debug!(
                congestion_threshold,
                nearest, "reference FUSE congestion_threshold declined"
            );
        }
    }
    let splice_caps = if splice_enabled() {
        fuse_consts::FUSE_SPLICE_READ
            | fuse_consts::FUSE_SPLICE_WRITE
            | fuse_consts::FUSE_SPLICE_MOVE
    } else {
        0
    };
    let _ = config.add_capabilities(splice_caps);
    let _ = config.add_capabilities(readdirplus_capabilities_from_env());
    if writeback_cache
        && config
            .add_capabilities(fuse_consts::FUSE_WRITEBACK_CACHE)
            .is_err()
    {
        warn!("reference FUSE mount: kernel declined FUSE_WRITEBACK_CACHE");
        return Err(libc::ENOSYS);
    }
    let posix_acl = posix_acl_capability_from_env();
    if posix_acl != 0 && config.add_capabilities(posix_acl).is_ok() {
        let _ = config.add_capabilities(fuse_consts::FUSE_DONT_MASK);
        let _ = config.add_capabilities(fuse_consts::FUSE_SETXATTR_EXT);
    }
    let _ = config.add_capabilities(fuse_consts::FUSE_EXPORT_SUPPORT);
    if zero_message_open_measurement_enabled()
        && config
            .add_capabilities(fuse_consts::FUSE_NO_OPEN_SUPPORT)
            .is_ok()
    {
        zero_message_open.store(true, Ordering::Relaxed);
    }
    if zero_message_opendir_enabled()
        && config
            .add_capabilities(fuse_consts::FUSE_NO_OPENDIR_SUPPORT)
            .is_ok()
    {
        zero_message_opendir.store(true, Ordering::Relaxed);
    }
    if parallel_dirops {
        let _ = config.add_capabilities(PARALLEL_DIROPS_CAPABILITY);
    }
    let _ = config.add_capabilities(fuse_consts::FUSE_HANDLE_KILLPRIV_V2);
    Ok(())
}

fn resolve_reference_xattr_suppression(read_only: bool) {
    let setting =
        xattr_switch_setting_from_value(std::env::var("FFS_FUSE_XATTR_NO_SUPPORT").ok().as_deref());
    let shortcircuit_requested = capability_shortcircuit_from_env();
    if setting == XattrSwitchSetting::Off && !shortcircuit_requested {
        XATTR_SWITCH.store(false, Ordering::Relaxed);
        XATTR_PROVEN_ABSENT.store(false, Ordering::Relaxed);
        emit_xattr_suppression_evidence(&xattr_suppression_evidence(setting, None, false));
        emit_capability_shortcircuit_evidence(&capability_shortcircuit_evidence(
            false, None, read_only, false,
        ));
        return;
    }
    let presence = XattrPresence::Unknown;
    let allowed = xattr_suppression_allowed(setting, presence, read_only);
    XATTR_SWITCH.store(allowed, Ordering::Relaxed);
    XATTR_PROVEN_ABSENT.store(false, Ordering::Relaxed);
    emit_xattr_suppression_evidence(&xattr_suppression_evidence(
        setting,
        Some(presence),
        allowed,
    ));
    emit_capability_shortcircuit_evidence(&capability_shortcircuit_evidence(
        shortcircuit_requested,
        Some(presence),
        read_only,
        false,
    ));
}

fn reply_xattr_bytes(bytes: &[u8], size: u32, reply: ReplyXattr) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    if size == 0 {
        reply.size(len);
    } else if bytes.len() <= usize::try_from(size).unwrap_or(usize::MAX) {
        reply.data(bytes);
    } else {
        reply.error(libc::ERANGE);
    }
}

fn time_or_now_to_system_time(t: TimeOrNow) -> SystemTime {
    match t {
        TimeOrNow::SpecificTime(st) => st,
        TimeOrNow::Now => SystemTime::now(),
    }
}

fn time_or_now_to_timespec(t: Option<TimeOrNow>) -> nix::sys::time::TimeSpec {
    match t {
        None => nix::sys::time::TimeSpec::UTIME_OMIT,
        Some(TimeOrNow::Now) => nix::sys::time::TimeSpec::UTIME_NOW,
        Some(TimeOrNow::SpecificTime(st)) => match st.duration_since(UNIX_EPOCH) {
            Ok(dur) => nix::sys::time::TimeSpec::new(
                i64::try_from(dur.as_secs()).unwrap_or(i64::MAX),
                i64::from(dur.subsec_nanos()),
            ),
            Err(err) => {
                let dur = err.duration();
                let secs = i64::try_from(dur.as_secs()).unwrap_or(i64::MAX);
                let nanos = i64::from(dur.subsec_nanos());
                if nanos == 0 {
                    nix::sys::time::TimeSpec::new(-secs, 0)
                } else {
                    nix::sys::time::TimeSpec::new(-secs - 1, 1_000_000_000 - nanos)
                }
            }
        },
    }
}

thread_local! {
    /// Per-thread scratch buffer reused by `PassthroughFs::read` so repeated
    /// 256 KiB reads do not pay fresh heap allocation + zero-fill per request.
    static PASSTHROUGH_READ_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

// ── PassthroughFs ───────────────────────────────────────────────────────────

#[derive(Debug)]
struct PassthroughNode {
    path: PathBuf,
    dev_ino: (u64, u64),
    lookups: u64,
}

#[derive(Debug)]
struct PassthroughTable {
    next_ino: u64,
    nodes: HashMap<u64, PassthroughNode>,
    dev_ino_index: HashMap<(u64, u64), u64>,
}

impl PassthroughTable {
    fn new(root: PathBuf, root_meta: &Metadata) -> Self {
        let dev_ino = (root_meta.dev(), root_meta.ino());
        let mut nodes = HashMap::new();
        let mut dev_ino_index = HashMap::new();
        nodes.insert(
            FUSE_ROOT_ID,
            PassthroughNode {
                path: root,
                dev_ino,
                lookups: 1,
            },
        );
        dev_ino_index.insert(dev_ino, FUSE_ROOT_ID);
        Self {
            next_ino: FUSE_ROOT_ID + 1,
            nodes,
            dev_ino_index,
        }
    }

    fn path(&self, ino: u64) -> Option<PathBuf> {
        self.nodes.get(&ino).map(|node| node.path.clone())
    }

    fn register_lookup(&mut self, path: PathBuf, meta: &Metadata) -> u64 {
        let key = (meta.dev(), meta.ino());
        if let Some(&ino) = self.dev_ino_index.get(&key) {
            if let Some(node) = self.nodes.get_mut(&ino) {
                node.lookups = node.lookups.saturating_add(1);
                node.path = path;
            }
            return ino;
        }
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        self.dev_ino_index.insert(key, ino);
        self.nodes.insert(
            ino,
            PassthroughNode {
                path,
                dev_ino: key,
                lookups: 1,
            },
        );
        ino
    }

    fn preview_ino(&self, meta: &Metadata) -> u64 {
        let key = (meta.dev(), meta.ino());
        self.dev_ino_index
            .get(&key)
            .copied()
            .unwrap_or_else(|| meta.ino().max(FUSE_ROOT_ID + 1))
    }

    fn forget(&mut self, ino: u64, nlookup: u64) -> bool {
        if ino == FUSE_ROOT_ID {
            return false;
        }
        let should_remove = self.nodes.get_mut(&ino).is_some_and(|node| {
            node.lookups = node.lookups.saturating_sub(nlookup);
            node.lookups == 0
        });
        if should_remove
            && let Some(node) = self.nodes.remove(&ino)
            && self.dev_ino_index.get(&node.dev_ino) == Some(&ino)
        {
            self.dev_ino_index.remove(&node.dev_ino);
        }
        should_remove
    }

    fn rename_prefix(&mut self, old_path: &Path, new_path: &Path) {
        for node in self.nodes.values_mut() {
            if let Ok(rel) = node.path.strip_prefix(old_path) {
                node.path = if rel.as_os_str().is_empty() {
                    new_path.to_path_buf()
                } else {
                    new_path.join(rel)
                };
            }
        }
    }
}

struct PassthroughInner {
    read_only: bool,
    worker_threads: usize,
    writeback_cache: bool,
    parallel_dirops: bool,
    zero_message_open: AtomicBool,
    zero_message_opendir: AtomicBool,
    table: RwLock<PassthroughTable>,
    next_fh: AtomicU64,
    file_handles: RwLock<HashMap<u64, Arc<File>>>,
    /// Cached read-only file descriptors keyed by `fuse_ino` so zero-message
    /// `FUSE_NO_OPEN_SUPPORT` reads (`fh == 0`) avoid reopening on every `read`.
    ro_inode_fds: RwLock<HashMap<u64, Arc<File>>>,
    /// Cached read-write file descriptors keyed by `fuse_ino` so zero-message
    /// `FUSE_NO_OPEN_SUPPORT` writes/fsyncs (`fh == 0`) avoid reopening per op.
    rw_inode_fds: RwLock<HashMap<u64, Arc<File>>>,
}

/// Pure safe-Rust FUSE passthrough filesystem backed by a host directory.
#[derive(Clone)]
pub struct PassthroughFs {
    inner: Arc<PassthroughInner>,
}

impl PassthroughFs {
    /// Construct a `PassthroughFs` serving `backing_dir`.
    pub fn new(backing_dir: &Path, options: &MountOptions) -> Result<Self, FuseError> {
        let canonical = std::fs::canonicalize(backing_dir)?;
        let meta = std::fs::symlink_metadata(&canonical)?;
        if !meta.is_dir() {
            return Err(FuseError::InvalidMountpoint(format!(
                "passthrough backing path is not a directory: {}",
                canonical.display()
            )));
        }
        let worker_threads = options.resolved_thread_count();
        Ok(Self {
            inner: Arc::new(PassthroughInner {
                read_only: options.read_only,
                worker_threads,
                writeback_cache: options.writeback_cache.is_enabled(),
                parallel_dirops: worker_threads > 1,
                zero_message_open: AtomicBool::new(false),
                zero_message_opendir: AtomicBool::new(false),
                table: RwLock::new(PassthroughTable::new(canonical, &meta)),
                next_fh: AtomicU64::new(1),
                file_handles: RwLock::new(HashMap::new()),
                ro_inode_fds: RwLock::new(HashMap::new()),
                rw_inode_fds: RwLock::new(HashMap::new()),
            }),
        })
    }

    fn resolve_path(&self, ino: u64) -> Result<PathBuf, i32> {
        self.inner.table.read().path(ino).ok_or(libc::ENOENT)
    }

    fn child_path(&self, parent: u64, name: &OsStr) -> Result<PathBuf, i32> {
        if name.as_bytes().contains(&b'/') || name.as_bytes().contains(&0) {
            return Err(libc::EINVAL);
        }
        let base = self.resolve_path(parent)?;
        Ok(base.join(name))
    }

    fn open_handle(&self, file: File) -> u64 {
        let fh = self.inner.next_fh.fetch_add(1, Ordering::Relaxed);
        self.inner.file_handles.write().insert(fh, Arc::new(file));
        fh
    }

    fn get_or_open_read_file(&self, ino: u64, fh: u64) -> Result<Arc<File>, i32> {
        if fh != 0 {
            let handle = self.inner.file_handles.read().get(&fh).cloned();
            if let Some(file) = handle {
                return Ok(file);
            }
        }
        let cached = self.inner.ro_inode_fds.read().get(&ino).cloned();
        if let Some(file) = cached {
            return Ok(file);
        }
        let path = self.resolve_path(ino)?;
        let file = Arc::new(File::open(&path).map_err(|e| io_err_to_errno(&e))?);
        self.inner
            .ro_inode_fds
            .write()
            .insert(ino, Arc::clone(&file));
        Ok(file)
    }

    fn get_or_open_write_file(&self, ino: u64, fh: u64) -> Result<Arc<File>, i32> {
        if fh != 0 {
            let handle = self.inner.file_handles.read().get(&fh).cloned();
            if let Some(file) = handle {
                return Ok(file);
            }
        }
        let cached = self.inner.rw_inode_fds.read().get(&ino).cloned();
        if let Some(file) = cached {
            return Ok(file);
        }
        let path = self.resolve_path(ino)?;
        let file = Arc::new(
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .map_err(|e| io_err_to_errno(&e))?,
        );
        self.inner
            .rw_inode_fds
            .write()
            .insert(ino, Arc::clone(&file));
        Ok(file)
    }

    fn get_or_open_fsync_file(&self, ino: u64, fh: u64) -> Result<Arc<File>, i32> {
        if fh != 0 {
            let handle = self.inner.file_handles.read().get(&fh).cloned();
            if let Some(file) = handle {
                return Ok(file);
            }
        }
        let writable_fd = self.inner.rw_inode_fds.read().get(&ino).cloned();
        if let Some(file) = writable_fd {
            return Ok(file);
        }
        let readonly_fd = self.inner.ro_inode_fds.read().get(&ino).cloned();
        if let Some(file) = readonly_fd {
            return Ok(file);
        }
        self.get_or_open_write_file(ino, 0)
            .or_else(|_| self.get_or_open_read_file(ino, 0))
    }

    fn list_dir_entries(&self, ino: u64) -> Result<Vec<(OsString, PathBuf)>, i32> {
        let dir_path = self.resolve_path(ino)?;
        let mut entries = Vec::new();
        let read_dir = std::fs::read_dir(&dir_path).map_err(|e| io_err_to_errno(&e))?;
        for entry in read_dir {
            let entry = entry.map_err(|e| io_err_to_errno(&e))?;
            entries.push((entry.file_name(), entry.path()));
        }
        entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        Ok(entries)
    }
}

impl Filesystem for PassthroughFs {
    fn init(&mut self, _req: &Request<'_>, config: &mut KernelConfig) -> Result<(), libc::c_int> {
        negotiate_reference_init(
            config,
            self.inner.worker_threads,
            self.inner.writeback_cache,
            self.inner.parallel_dirops,
            &self.inner.zero_message_open,
            &self.inner.zero_message_opendir,
        )
    }

    fn destroy(&mut self) {
        self.inner.file_handles.write().clear();
        self.inner.ro_inode_fds.write().clear();
        self.inner.rw_inode_fds.write().clear();
    }

    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let path = if name == OsStr::new(".") {
            match self.resolve_path(parent) {
                Ok(p) => p,
                Err(errno) => {
                    reply.error(errno);
                    return;
                }
            }
        } else if name == OsStr::new("..") {
            match self.resolve_path(parent) {
                Ok(p) => {
                    if parent == FUSE_ROOT_ID {
                        p
                    } else {
                        p.parent().map_or_else(|| p.clone(), Path::to_path_buf)
                    }
                }
                Err(errno) => {
                    reply.error(errno);
                    return;
                }
            }
        } else {
            match self.child_path(parent, name) {
                Ok(p) => p,
                Err(errno) => {
                    reply.error(errno);
                    return;
                }
            }
        };
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                let ino = self.inner.table.write().register_lookup(path, &meta);
                let attr = metadata_to_file_attr(ino, &meta);
                reply.entry(&ATTR_TTL, &attr, 0);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                reply.entry(&NEGATIVE_ENTRY_TTL, &negative_entry_attr(), 0);
            }
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    fn forget(&mut self, _req: &Request<'_>, ino: u64, nlookup: u64) {
        if self.inner.table.write().forget(ino, nlookup) {
            self.inner.ro_inode_fds.write().remove(&ino);
            self.inner.rw_inode_fds.write().remove(&ino);
        }
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, fh: Option<u64>, reply: ReplyAttr) {
        if let Some(fh) = fh.filter(|&f| f != 0)
            && let Some(file) = self.inner.file_handles.read().get(&fh).cloned()
        {
            match file.metadata() {
                Ok(meta) => {
                    reply.attr(&ATTR_TTL, &metadata_to_file_attr(ino, &meta));
                    return;
                }
                Err(err) => {
                    reply.error(io_err_to_errno(&err));
                    return;
                }
            }
        }
        let path = match self.resolve_path(ino) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => reply.attr(&ATTR_TTL, &metadata_to_file_attr(ino, &meta)),
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn setattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let path = match self.resolve_path(ino) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        if let Some(new_size) = size {
            let open_file = fh
                .filter(|&f| f != 0)
                .and_then(|f| self.inner.file_handles.read().get(&f).cloned());
            let res = open_file.map_or_else(
                || {
                    OpenOptions::new()
                        .write(true)
                        .open(&path)
                        .and_then(|f| f.set_len(new_size))
                },
                |file| file.set_len(new_size),
            );
            if let Err(err) = res {
                reply.error(io_err_to_errno(&err));
                return;
            }
        }
        if let Some(new_mode) = mode {
            let perms = std::fs::Permissions::from_mode(new_mode & 0o7777);
            if let Err(err) = std::fs::set_permissions(&path, perms) {
                reply.error(io_err_to_errno(&err));
                return;
            }
        }
        if (uid.is_some() || gid.is_some())
            && let Err(err) = std::os::unix::fs::lchown(&path, uid, gid)
        {
            reply.error(io_err_to_errno(&err));
            return;
        }
        if atime.is_some() || mtime.is_some() {
            let atime_ts = time_or_now_to_timespec(atime);
            let mtime_ts = time_or_now_to_timespec(mtime);
            if let Err(errno) = nix::sys::stat::utimensat(
                None,
                &path,
                &atime_ts,
                &mtime_ts,
                nix::sys::stat::UtimensatFlags::NoFollowSymlink,
            ) {
                reply.error(errno as i32);
                return;
            }
        }
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => reply.attr(&ATTR_TTL, &metadata_to_file_attr(ino, &meta)),
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    fn readlink(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyData) {
        let path = match self.resolve_path(ino) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match std::fs::read_link(&path) {
            Ok(target) => reply.data(target.as_os_str().as_bytes()),
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    fn mkdir(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        reply: ReplyEntry,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let path = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        if let Err(err) = std::fs::create_dir(&path) {
            reply.error(io_err_to_errno(&err));
            return;
        }
        let _ = std::fs::set_permissions(
            &path,
            std::fs::Permissions::from_mode((mode & !umask) & 0o7777),
        );
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                let ino = self.inner.table.write().register_lookup(path, &meta);
                reply.entry(&ATTR_TTL, &metadata_to_file_attr(ino, &meta), 0);
            }
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let path = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let old_key = std::fs::symlink_metadata(&path)
            .ok()
            .map(|m| (m.dev(), m.ino()));
        match std::fs::remove_file(&path) {
            Ok(()) => {
                if let Some(key) = old_key {
                    let ino = self.inner.table.read().dev_ino_index.get(&key).copied();
                    if let Some(ino) = ino {
                        self.inner.ro_inode_fds.write().remove(&ino);
                        self.inner.rw_inode_fds.write().remove(&ino);
                    }
                }
                reply.ok();
            }
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    fn rmdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let path = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match std::fs::remove_dir(&path) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    fn symlink(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        link_name: &OsStr,
        target: &Path,
        reply: ReplyEntry,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let path = match self.child_path(parent, link_name) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        if let Err(err) = unix_symlink(target, &path) {
            reply.error(io_err_to_errno(&err));
            return;
        }
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                let ino = self.inner.table.write().register_lookup(path, &meta);
                reply.entry(&ATTR_TTL, &metadata_to_file_attr(ino, &meta), 0);
            }
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn rename(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        flags: u32,
        reply: ReplyEmpty,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        if flags != 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let old_path = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let new_path = match self.child_path(newparent, newname) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match std::fs::rename(&old_path, &new_path) {
            Ok(()) => {
                self.inner.table.write().rename_prefix(&old_path, &new_path);
                reply.ok();
            }
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    fn link(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        newparent: u64,
        newname: &OsStr,
        reply: ReplyEntry,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let src = match self.resolve_path(ino) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let dst = match self.child_path(newparent, newname) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        if let Err(err) = std::fs::hard_link(&src, &dst) {
            reply.error(io_err_to_errno(&err));
            return;
        }
        match std::fs::symlink_metadata(&dst) {
            Ok(meta) => {
                let registered = self.inner.table.write().register_lookup(dst, &meta);
                reply.entry(&ATTR_TTL, &metadata_to_file_attr(registered, &meta), 0);
            }
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    fn open(&mut self, _req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        if self.inner.zero_message_open.load(Ordering::Relaxed) {
            reply.error(libc::ENOSYS);
            return;
        }
        let acc = flags & libc::O_ACCMODE;
        let wants_write = acc == libc::O_WRONLY || acc == libc::O_RDWR;
        if self.inner.read_only && wants_write {
            reply.error(libc::EROFS);
            return;
        }
        let path = match self.resolve_path(ino) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let mut opts = OpenOptions::new();
        opts.read(acc != libc::O_WRONLY);
        opts.write(wants_write);
        if flags & libc::O_APPEND != 0 {
            opts.append(true);
        }
        if flags & libc::O_TRUNC != 0 && wants_write {
            opts.truncate(true);
        }
        match opts.open(&path) {
            Ok(file) => {
                let fh = self.open_handle(file);
                let open_flags = if !wants_write && (flags & libc::O_DIRECT == 0) {
                    fuse_consts::FOPEN_KEEP_CACHE
                } else {
                    0
                };
                reply.opened(fh, open_flags);
            }
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn create(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let path = match self.child_path(parent, name) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let desired_mode = (mode & !umask) & 0o7777;
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).mode(desired_mode);
        if flags & libc::O_EXCL != 0 {
            opts.create_new(true);
        } else {
            opts.create(true);
        }
        if flags & libc::O_TRUNC != 0 {
            opts.truncate(true);
        }
        let file = match opts.open(&path) {
            Ok(f) => f,
            Err(err) => {
                reply.error(io_err_to_errno(&err));
                return;
            }
        };
        let _ = file.set_permissions(std::fs::Permissions::from_mode(desired_mode));
        let meta = match file.metadata() {
            Ok(m) => m,
            Err(err) => {
                reply.error(io_err_to_errno(&err));
                return;
            }
        };
        let ino = self.inner.table.write().register_lookup(path, &meta);
        let fh = self.open_handle(file);
        reply.created(&ATTR_TTL, &metadata_to_file_attr(ino, &meta), 0, fh, 0);
    }

    #[allow(clippy::too_many_arguments)]
    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        let Ok(off) = u64::try_from(offset) else {
            reply.error(libc::EINVAL);
            return;
        };
        let file = match self.get_or_open_read_file(ino, fh) {
            Ok(f) => f,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let req_len = usize::try_from(size).unwrap_or(usize::MAX);
        PASSTHROUGH_READ_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            if buf.len() < req_len {
                buf.resize(req_len, 0);
            }
            match file.read_at(&mut buf[..req_len], off) {
                Ok(n) => reply.data(&buf[..n]),
                Err(err) => reply.error(io_err_to_errno(&err)),
            }
            // Keep thread-local scratch bounded if an unusually huge read occurred.
            if buf.capacity() > 2 * 1024 * 1024 {
                buf.clear();
                buf.shrink_to(256 * 1024);
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn write(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let Ok(off) = u64::try_from(offset) else {
            reply.error(libc::EINVAL);
            return;
        };
        let file = match self.get_or_open_write_file(ino, fh) {
            Ok(f) => f,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let mut total = 0_usize;
        while total < data.len() {
            let written_off = off.saturating_add(u64::try_from(total).unwrap_or(u64::MAX));
            match file.write_at(&data[total..], written_off) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) => {
                    reply.error(io_err_to_errno(&err));
                    return;
                }
            }
        }
        if flags & libc::O_SYNC != 0 {
            if let Err(err) = file.sync_all() {
                reply.error(io_err_to_errno(&err));
                return;
            }
        } else if flags & libc::O_DSYNC != 0
            && let Err(err) = file.sync_data()
        {
            reply.error(io_err_to_errno(&err));
            return;
        }
        reply.written(u32::try_from(total).unwrap_or(u32::MAX));
    }

    fn flush(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _lock_owner: u64,
        reply: ReplyEmpty,
    ) {
        if no_flush_enabled_for_mount(self.inner.writeback_cache, false) {
            reply.error(libc::ENOSYS);
            return;
        }
        reply.ok();
    }

    #[allow(clippy::too_many_arguments)]
    fn release(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        if fh != 0 {
            self.inner.file_handles.write().remove(&fh);
        }
        reply.ok();
    }

    fn fsync(&mut self, _req: &Request<'_>, ino: u64, fh: u64, datasync: bool, reply: ReplyEmpty) {
        if self.inner.read_only {
            reply.ok();
            return;
        }
        let file = match self.get_or_open_fsync_file(ino, fh) {
            Ok(f) => f,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let res = if datasync {
            file.sync_data()
        } else {
            file.sync_all()
        };
        match res {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    fn opendir(&mut self, _req: &Request<'_>, ino: u64, _flags: i32, reply: ReplyOpen) {
        if self.inner.zero_message_opendir.load(Ordering::Relaxed) {
            reply.error(libc::ENOSYS);
            return;
        }
        if self.resolve_path(ino).is_err() {
            reply.error(libc::ENOENT);
            return;
        }
        reply.opened(0, 0);
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let Ok(start) = usize::try_from(offset) else {
            reply.error(libc::EINVAL);
            return;
        };
        let entries = match self.list_dir_entries(ino) {
            Ok(e) => e,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let mut cursor = 0_usize;
        if start <= cursor && reply.add(ino, 1, FileType::Directory, ".") {
            reply.ok();
            return;
        }
        cursor += 1;
        if start <= cursor && reply.add(ino, 2, FileType::Directory, "..") {
            reply.ok();
            return;
        }
        cursor += 1;
        for (name, path) in entries {
            if cursor >= start {
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    cursor += 1;
                    continue;
                };
                // FUSE `readdir` (unlike `readdirplus`) does NOT bump `nlookup`.
                let child_ino = self.inner.table.read().preview_ino(&meta);
                let next_off = i64::try_from(cursor + 1).unwrap_or(i64::MAX);
                if reply.add(child_ino, next_off, metadata_to_file_type(&meta), &name) {
                    break;
                }
            }
            cursor += 1;
        }
        reply.ok();
    }

    fn readdirplus(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectoryPlus,
    ) {
        let Ok(start) = usize::try_from(offset) else {
            reply.error(libc::EINVAL);
            return;
        };
        let dir_path = match self.resolve_path(ino) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let dir_meta = match std::fs::symlink_metadata(&dir_path) {
            Ok(m) => m,
            Err(err) => {
                reply.error(io_err_to_errno(&err));
                return;
            }
        };
        let dir_attr = metadata_to_file_attr(ino, &dir_meta);
        let entries = match self.list_dir_entries(ino) {
            Ok(e) => e,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let mut cursor = 0_usize;
        if start <= cursor && reply.add(ino, 1, ".", &ATTR_TTL, &dir_attr, 0) {
            reply.ok();
            return;
        }
        cursor += 1;
        if start <= cursor && reply.add(ino, 2, "..", &ATTR_TTL, &dir_attr, 0) {
            reply.ok();
            return;
        }
        cursor += 1;
        for (name, path) in entries {
            if cursor >= start {
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    cursor += 1;
                    continue;
                };
                let child_ino = self.inner.table.write().register_lookup(path, &meta);
                let attr = metadata_to_file_attr(child_ino, &meta);
                let next_off = i64::try_from(cursor + 1).unwrap_or(i64::MAX);
                if reply.add(child_ino, next_off, &name, &ATTR_TTL, &attr, 0) {
                    // Undo lookup refcount increment for an entry that did not fit.
                    self.inner.table.write().forget(child_ino, 1);
                    break;
                }
            }
            cursor += 1;
        }
        reply.ok();
    }

    fn releasedir(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _flags: i32,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn fsyncdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        datasync: bool,
        reply: ReplyEmpty,
    ) {
        if self.inner.read_only {
            reply.ok();
            return;
        }
        let path = match self.resolve_path(ino) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(err) => {
                reply.error(io_err_to_errno(&err));
                return;
            }
        };
        let res = if datasync {
            file.sync_data()
        } else {
            file.sync_all()
        };
        match res {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    fn statfs(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyStatfs) {
        let path = match self.resolve_path(ino) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match nix::sys::statvfs::statvfs(&path) {
            Ok(st) => {
                reply.statfs(
                    st.blocks(),
                    st.blocks_free(),
                    st.blocks_available(),
                    st.files(),
                    st.files_free(),
                    u32::try_from(st.block_size()).unwrap_or(4096),
                    u32::try_from(st.name_max()).unwrap_or(255),
                    u32::try_from(st.fragment_size()).unwrap_or(4096),
                );
            }
            Err(errno) => reply.error(errno as i32),
        }
    }

    fn setxattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        name: &OsStr,
        value: &[u8],
        _flags: i32,
        _position: u32,
        reply: ReplyEmpty,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        if xattr_unsupported_from_env() {
            reply.error(xattr_switch_errno(XattrHandler::Write));
            return;
        }
        let path = match self.resolve_path(ino) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match xattr::set(&path, name, value) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    fn getxattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        name: &OsStr,
        size: u32,
        reply: ReplyXattr,
    ) {
        if xattr_unsupported_from_env() {
            reply.error(xattr_switch_errno(XattrHandler::Read));
            return;
        }
        let path = match self.resolve_path(ino) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match xattr::get(&path, name) {
            Ok(Some(bytes)) => reply_xattr_bytes(&bytes, size, reply),
            Ok(None) => reply.error(libc::ENODATA),
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    fn listxattr(&mut self, _req: &Request<'_>, ino: u64, size: u32, reply: ReplyXattr) {
        if xattr_unsupported_from_env() {
            reply.error(xattr_switch_errno(XattrHandler::Read));
            return;
        }
        let path = match self.resolve_path(ino) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match xattr::list(&path) {
            Ok(names) => {
                let mut out = Vec::new();
                for name in names {
                    out.extend_from_slice(name.as_bytes());
                    out.push(0);
                }
                reply_xattr_bytes(&out, size, reply);
            }
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }

    fn removexattr(&mut self, _req: &Request<'_>, ino: u64, name: &OsStr, reply: ReplyEmpty) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        if xattr_unsupported_from_env() {
            reply.error(xattr_switch_errno(XattrHandler::Write));
            return;
        }
        let path = match self.resolve_path(ino) {
            Ok(p) => p,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match xattr::remove(&path, name) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(io_err_to_errno(&err)),
        }
    }
}

// ── NullFuseFs (Pure In-Memory Reference FUSE Arm) ──────────────────────────

#[derive(Clone, Debug)]
struct MemNode {
    attr: FileAttr,
    parent: u64,
    children: BTreeMap<OsString, u64>,
    data: Vec<u8>,
    symlink_target: Vec<u8>,
    xattrs: BTreeMap<OsString, Vec<u8>>,
}

struct MemTree {
    next_ino: u64,
    nodes: HashMap<u64, MemNode>,
}

impl MemTree {
    fn from_backing_dir(backing_dir: &Path) -> Result<Self, FuseError> {
        let canonical = std::fs::canonicalize(backing_dir)?;
        let root_meta = std::fs::symlink_metadata(&canonical)?;
        if !root_meta.is_dir() {
            return Err(FuseError::InvalidMountpoint(format!(
                "null-fuse seed path is not a directory: {}",
                canonical.display()
            )));
        }
        let mut tree = Self {
            next_ino: FUSE_ROOT_ID + 1,
            nodes: HashMap::new(),
        };
        let mut seen: HashMap<(u64, u64), u64> = HashMap::new();
        let root_attr = metadata_to_file_attr(FUSE_ROOT_ID, &root_meta);
        let root_xattrs = read_path_xattrs(&canonical);
        seen.insert((root_meta.dev(), root_meta.ino()), FUSE_ROOT_ID);
        tree.nodes.insert(
            FUSE_ROOT_ID,
            MemNode {
                attr: root_attr,
                parent: FUSE_ROOT_ID,
                children: BTreeMap::new(),
                data: Vec::new(),
                symlink_target: Vec::new(),
                xattrs: root_xattrs,
            },
        );
        tree.seed_dir(FUSE_ROOT_ID, &canonical, &mut seen)?;
        Ok(tree)
    }

    fn seed_dir(
        &mut self,
        dir_ino: u64,
        dir_path: &Path,
        seen: &mut HashMap<(u64, u64), u64>,
    ) -> Result<(), FuseError> {
        let read_dir = match std::fs::read_dir(dir_path) {
            Ok(rd) => rd,
            Err(err)
                if err.kind() == ErrorKind::PermissionDenied
                    && dir_path.file_name() == Some(OsStr::new("lost+found")) =>
            {
                return Ok(());
            }
            Err(err) => return Err(err.into()),
        };
        let mut entries: Vec<(OsString, PathBuf)> = Vec::new();
        for entry in read_dir {
            let entry = entry?;
            entries.push((entry.file_name(), entry.path()));
        }
        entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        for (name, path) in entries {
            let meta = std::fs::symlink_metadata(&path)?;
            let key = (meta.dev(), meta.ino());
            if let Some(&existing_ino) = seen.get(&key) {
                if let Some(parent) = self.nodes.get_mut(&dir_ino) {
                    parent.children.insert(name, existing_ino);
                }
                continue;
            }
            let ino = self.next_ino;
            self.next_ino = self.next_ino.saturating_add(1);
            seen.insert(key, ino);
            let attr = metadata_to_file_attr(ino, &meta);
            let xattrs = read_path_xattrs(&path);
            let (data, symlink_target) = if meta.is_file() {
                (std::fs::read(&path)?, Vec::new())
            } else if meta.file_type().is_symlink() {
                (
                    Vec::new(),
                    std::fs::read_link(&path)?.as_os_str().as_bytes().to_vec(),
                )
            } else {
                (Vec::new(), Vec::new())
            };
            self.nodes.insert(
                ino,
                MemNode {
                    attr,
                    parent: dir_ino,
                    children: BTreeMap::new(),
                    data,
                    symlink_target,
                    xattrs,
                },
            );
            if let Some(parent) = self.nodes.get_mut(&dir_ino) {
                parent.children.insert(name, ino);
            }
            if meta.is_dir() {
                self.seed_dir(ino, &path, seen)?;
            }
        }
        Ok(())
    }

    fn unlink_child(&mut self, parent: u64, name: &OsStr) -> Result<(), i32> {
        let child_ino = {
            let p = self.nodes.get(&parent).ok_or(libc::ENOENT)?;
            if p.attr.kind != FileType::Directory {
                return Err(libc::ENOTDIR);
            }
            *p.children.get(name).ok_or(libc::ENOENT)?
        };
        if self
            .nodes
            .get(&child_ino)
            .is_some_and(|child| child.attr.kind == FileType::Directory)
        {
            return Err(libc::EISDIR);
        }
        let now = SystemTime::now();
        if let Some(p) = self.nodes.get_mut(&parent) {
            p.children.remove(name);
            p.attr.mtime = now;
            p.attr.ctime = now;
        }
        let remove_node = self.nodes.get_mut(&child_ino).is_some_and(|n| {
            n.attr.nlink = n.attr.nlink.saturating_sub(1);
            n.attr.ctime = now;
            n.attr.nlink == 0
        });
        if remove_node {
            self.nodes.remove(&child_ino);
        }
        Ok(())
    }

    fn rmdir_child(&mut self, parent: u64, name: &OsStr) -> Result<(), i32> {
        let child_ino = {
            let p = self.nodes.get(&parent).ok_or(libc::ENOENT)?;
            if p.attr.kind != FileType::Directory {
                return Err(libc::ENOTDIR);
            }
            *p.children.get(name).ok_or(libc::ENOENT)?
        };
        if let Some(child) = self.nodes.get(&child_ino) {
            if child.attr.kind != FileType::Directory {
                return Err(libc::ENOTDIR);
            }
            if !child.children.is_empty() {
                return Err(libc::ENOTEMPTY);
            }
        }
        let now = SystemTime::now();
        if let Some(p) = self.nodes.get_mut(&parent) {
            p.children.remove(name);
            p.attr.nlink = p.attr.nlink.saturating_sub(1);
            p.attr.mtime = now;
            p.attr.ctime = now;
        }
        self.nodes.remove(&child_ino);
        Ok(())
    }

    fn rename_child(
        &mut self,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
    ) -> Result<(), i32> {
        let src_ino = {
            let p = self.nodes.get(&parent).ok_or(libc::ENOENT)?;
            if p.attr.kind != FileType::Directory {
                return Err(libc::ENOTDIR);
            }
            *p.children.get(name).ok_or(libc::ENOENT)?
        };
        let dest_ino = {
            let np = self.nodes.get(&newparent).ok_or(libc::ENOENT)?;
            if np.attr.kind != FileType::Directory {
                return Err(libc::ENOTDIR);
            }
            np.children.get(newname).copied()
        };
        if (parent == newparent && name == newname) || dest_ino == Some(src_ino) {
            return Ok(());
        }
        let src_is_dir = self
            .nodes
            .get(&src_ino)
            .is_some_and(|n| n.attr.kind == FileType::Directory);
        if src_is_dir {
            let mut cursor = newparent;
            loop {
                if cursor == src_ino {
                    return Err(libc::EINVAL);
                }
                let Some(next) = self.nodes.get(&cursor).map(|n| n.parent) else {
                    break;
                };
                if next == cursor {
                    break;
                }
                cursor = next;
            }
        }
        let mut dest_is_dir = false;
        if let Some(old_ino) = dest_ino
            && old_ino != src_ino
            && let Some(dest) = self.nodes.get(&old_ino)
        {
            dest_is_dir = dest.attr.kind == FileType::Directory;
            if src_is_dir && !dest_is_dir {
                return Err(libc::ENOTDIR);
            }
            if !src_is_dir && dest_is_dir {
                return Err(libc::EISDIR);
            }
            if dest_is_dir && !dest.children.is_empty() {
                return Err(libc::ENOTEMPTY);
            }
        }
        let now = SystemTime::now();
        if let Some(p) = self.nodes.get_mut(&parent) {
            p.children.remove(name);
            if src_is_dir {
                p.attr.nlink = p.attr.nlink.saturating_sub(1);
            }
            p.attr.mtime = now;
            p.attr.ctime = now;
        }
        let replaced = self.nodes.get_mut(&newparent).and_then(|p| {
            if src_is_dir && !dest_is_dir {
                p.attr.nlink = p.attr.nlink.saturating_add(1);
            }
            p.attr.mtime = now;
            p.attr.ctime = now;
            p.children.insert(newname.to_os_string(), src_ino)
        });
        if let Some(node) = self.nodes.get_mut(&src_ino) {
            node.parent = newparent;
            node.attr.ctime = now;
        }
        if let Some(old_ino) = replaced.filter(|&r| r != src_ino) {
            if dest_is_dir {
                self.nodes.remove(&old_ino);
            } else {
                let drop_old = self.nodes.get_mut(&old_ino).is_some_and(|n| {
                    n.attr.nlink = n.attr.nlink.saturating_sub(1);
                    n.attr.ctime = now;
                    n.attr.nlink == 0
                });
                if drop_old {
                    self.nodes.remove(&old_ino);
                }
            }
        }
        Ok(())
    }
}

fn read_path_xattrs(path: &Path) -> BTreeMap<OsString, Vec<u8>> {
    let mut map = BTreeMap::new();
    let Ok(names) = xattr::list(path) else {
        return map;
    };
    for name in names {
        if let Ok(Some(val)) = xattr::get(path, &name) {
            map.insert(name, val);
        }
    }
    map
}

struct NullFuseInner {
    read_only: bool,
    worker_threads: usize,
    writeback_cache: bool,
    parallel_dirops: bool,
    zero_message_open: AtomicBool,
    zero_message_opendir: AtomicBool,
    tree: RwLock<MemTree>,
}

/// Pure in-memory FUSE reference filesystem seeded once from a backing tree.
///
/// Serves every FUSE operation strictly from RAM with zero backing filesystem
/// syscalls during timed execution, measuring the pure `/dev/fuse` + vendored
/// `fuser` transport floor.
#[derive(Clone)]
pub struct NullFuseFs {
    inner: Arc<NullFuseInner>,
}

impl NullFuseFs {
    /// Seed an in-memory `NullFuseFs` snapshot from `backing_dir`.
    pub fn from_backing_dir(backing_dir: &Path, options: &MountOptions) -> Result<Self, FuseError> {
        let tree = MemTree::from_backing_dir(backing_dir)?;
        let worker_threads = options.resolved_thread_count();
        Ok(Self {
            inner: Arc::new(NullFuseInner {
                read_only: options.read_only,
                worker_threads,
                writeback_cache: options.writeback_cache.is_enabled(),
                parallel_dirops: worker_threads > 1,
                zero_message_open: AtomicBool::new(false),
                zero_message_opendir: AtomicBool::new(false),
                tree: RwLock::new(tree),
            }),
        })
    }
}

impl Filesystem for NullFuseFs {
    fn init(&mut self, _req: &Request<'_>, config: &mut KernelConfig) -> Result<(), libc::c_int> {
        negotiate_reference_init(
            config,
            self.inner.worker_threads,
            self.inner.writeback_cache,
            self.inner.parallel_dirops,
            &self.inner.zero_message_open,
            &self.inner.zero_message_opendir,
        )
    }

    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let tree = self.inner.tree.read();
        let Some(dir) = tree.nodes.get(&parent) else {
            reply.error(libc::ENOENT);
            return;
        };
        if name == OsStr::new(".") {
            reply.entry(&ATTR_TTL, &dir.attr, 0);
            return;
        }
        if name == OsStr::new("..") {
            let parent_attr = tree.nodes.get(&dir.parent).map_or(dir.attr, |n| n.attr);
            reply.entry(&ATTR_TTL, &parent_attr, 0);
            return;
        }
        if let Some(&child_ino) = dir.children.get(name)
            && let Some(child) = tree.nodes.get(&child_ino)
        {
            reply.entry(&ATTR_TTL, &child.attr, 0);
            return;
        }
        reply.entry(&NEGATIVE_ENTRY_TTL, &negative_entry_attr(), 0);
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        let tree = self.inner.tree.read();
        if let Some(node) = tree.nodes.get(&ino) {
            reply.attr(&ATTR_TTL, &node.attr);
        } else {
            reply.error(libc::ENOENT);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn setattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let mut tree = self.inner.tree.write();
        let Some(node) = tree.nodes.get_mut(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        if let Some(m) = mode {
            node.attr.perm = u16::try_from(m & 0o7777).unwrap_or(node.attr.perm);
        }
        if let Some(u) = uid {
            node.attr.uid = u;
        }
        if let Some(g) = gid {
            node.attr.gid = g;
        }
        if let Some(new_size) = size {
            let sz = usize::try_from(new_size).unwrap_or(usize::MAX);
            node.data.resize(sz, 0);
            node.attr.size = new_size;
            node.attr.blocks = new_size.div_ceil(512);
        }
        if let Some(a) = atime {
            node.attr.atime = time_or_now_to_system_time(a);
        }
        if let Some(m) = mtime {
            node.attr.mtime = time_or_now_to_system_time(m);
        }
        node.attr.ctime = SystemTime::now();
        reply.attr(&ATTR_TTL, &node.attr);
    }

    fn readlink(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyData) {
        let tree = self.inner.tree.read();
        match tree.nodes.get(&ino) {
            Some(node) if node.attr.kind == FileType::Symlink => reply.data(&node.symlink_target),
            Some(_) => reply.error(libc::EINVAL),
            None => reply.error(libc::ENOENT),
        }
    }

    fn mkdir(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        reply: ReplyEntry,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let mut tree = self.inner.tree.write();
        let Some(dir) = tree.nodes.get(&parent) else {
            reply.error(libc::ENOENT);
            return;
        };
        if dir.children.contains_key(name) {
            reply.error(libc::EEXIST);
            return;
        }
        let ino = tree.next_ino;
        tree.next_ino = tree.next_ino.saturating_add(1);
        let now = SystemTime::now();
        let attr = FileAttr {
            ino,
            size: 4096,
            blocks: 8,
            atime: now,
            mtime: now,
            ctime: now,
            crtime: now,
            kind: FileType::Directory,
            perm: u16::try_from((mode & !umask) & 0o7777).unwrap_or(0o755),
            nlink: 2,
            uid: req.uid(),
            gid: req.gid(),
            rdev: 0,
            blksize: 4096,
            flags: 0,
        };
        tree.nodes.insert(
            ino,
            MemNode {
                attr,
                parent,
                children: BTreeMap::new(),
                data: Vec::new(),
                symlink_target: Vec::new(),
                xattrs: BTreeMap::new(),
            },
        );
        if let Some(p) = tree.nodes.get_mut(&parent) {
            p.children.insert(name.to_os_string(), ino);
            p.attr.nlink = p.attr.nlink.saturating_add(1);
        }
        reply.entry(&ATTR_TTL, &attr, 0);
    }

    fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let result = self.inner.tree.write().unlink_child(parent, name);
        match result {
            Ok(()) => reply.ok(),
            Err(errno) => reply.error(errno),
        }
    }

    fn rmdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let result = self.inner.tree.write().rmdir_child(parent, name);
        match result {
            Ok(()) => reply.ok(),
            Err(errno) => reply.error(errno),
        }
    }

    fn symlink(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        link_name: &OsStr,
        target: &Path,
        reply: ReplyEntry,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let mut tree = self.inner.tree.write();
        let Some(dir) = tree.nodes.get(&parent) else {
            reply.error(libc::ENOENT);
            return;
        };
        if dir.children.contains_key(link_name) {
            reply.error(libc::EEXIST);
            return;
        }
        let ino = tree.next_ino;
        tree.next_ino = tree.next_ino.saturating_add(1);
        let target_bytes = target.as_os_str().as_bytes().to_vec();
        let now = SystemTime::now();
        let attr = FileAttr {
            ino,
            size: u64::try_from(target_bytes.len()).unwrap_or(u64::MAX),
            blocks: 0,
            atime: now,
            mtime: now,
            ctime: now,
            crtime: now,
            kind: FileType::Symlink,
            perm: 0o777,
            nlink: 1,
            uid: req.uid(),
            gid: req.gid(),
            rdev: 0,
            blksize: 4096,
            flags: 0,
        };
        tree.nodes.insert(
            ino,
            MemNode {
                attr,
                parent,
                children: BTreeMap::new(),
                data: Vec::new(),
                symlink_target: target_bytes,
                xattrs: BTreeMap::new(),
            },
        );
        if let Some(p) = tree.nodes.get_mut(&parent) {
            p.children.insert(link_name.to_os_string(), ino);
        }
        reply.entry(&ATTR_TTL, &attr, 0);
    }

    fn link(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        newparent: u64,
        newname: &OsStr,
        reply: ReplyEntry,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let mut tree = self.inner.tree.write();
        if !tree.nodes.contains_key(&ino) {
            reply.error(libc::ENOENT);
            return;
        }
        let Some(dir) = tree.nodes.get(&newparent) else {
            reply.error(libc::ENOENT);
            return;
        };
        if dir.children.contains_key(newname) {
            reply.error(libc::EEXIST);
            return;
        }
        let Some(node) = tree.nodes.get_mut(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        node.attr.nlink = node.attr.nlink.saturating_add(1);
        node.attr.ctime = SystemTime::now();
        let attr = node.attr;
        if let Some(p) = tree.nodes.get_mut(&newparent) {
            p.children.insert(newname.to_os_string(), ino);
        }
        reply.entry(&ATTR_TTL, &attr, 0);
    }

    #[allow(clippy::too_many_arguments)]
    fn rename(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        flags: u32,
        reply: ReplyEmpty,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        if flags != 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let result = self
            .inner
            .tree
            .write()
            .rename_child(parent, name, newparent, newname);
        match result {
            Ok(()) => reply.ok(),
            Err(errno) => reply.error(errno),
        }
    }

    fn open(&mut self, _req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        if self.inner.zero_message_open.load(Ordering::Relaxed) {
            reply.error(libc::ENOSYS);
            return;
        }
        let acc = flags & libc::O_ACCMODE;
        let wants_write = acc == libc::O_WRONLY || acc == libc::O_RDWR;
        if self.inner.read_only && wants_write {
            reply.error(libc::EROFS);
            return;
        }
        if !self.inner.tree.read().nodes.contains_key(&ino) {
            reply.error(libc::ENOENT);
            return;
        }
        let open_flags = if !wants_write && (flags & libc::O_DIRECT == 0) {
            fuse_consts::FOPEN_KEEP_CACHE
        } else {
            0
        };
        reply.opened(ino, open_flags);
    }

    #[allow(clippy::too_many_arguments)]
    fn create(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let mut tree = self.inner.tree.write();
        let existing = tree
            .nodes
            .get(&parent)
            .and_then(|p| p.children.get(name))
            .copied();
        if let Some(ino) = existing {
            if flags & libc::O_EXCL != 0 {
                reply.error(libc::EEXIST);
                return;
            }
            if let Some(node) = tree.nodes.get_mut(&ino) {
                if flags & libc::O_TRUNC != 0 {
                    node.data.clear();
                    node.attr.size = 0;
                    node.attr.blocks = 0;
                }
                reply.created(&ATTR_TTL, &node.attr, 0, ino, 0);
                return;
            }
        }
        if !tree.nodes.contains_key(&parent) {
            reply.error(libc::ENOENT);
            return;
        }
        let ino = tree.next_ino;
        tree.next_ino = tree.next_ino.saturating_add(1);
        let now = SystemTime::now();
        let attr = FileAttr {
            ino,
            size: 0,
            blocks: 0,
            atime: now,
            mtime: now,
            ctime: now,
            crtime: now,
            kind: FileType::RegularFile,
            perm: u16::try_from((mode & !umask) & 0o7777).unwrap_or(0o644),
            nlink: 1,
            uid: req.uid(),
            gid: req.gid(),
            rdev: 0,
            blksize: 4096,
            flags: 0,
        };
        tree.nodes.insert(
            ino,
            MemNode {
                attr,
                parent,
                children: BTreeMap::new(),
                data: Vec::new(),
                symlink_target: Vec::new(),
                xattrs: BTreeMap::new(),
            },
        );
        if let Some(p) = tree.nodes.get_mut(&parent) {
            p.children.insert(name.to_os_string(), ino);
        }
        reply.created(&ATTR_TTL, &attr, 0, ino, 0);
    }

    #[allow(clippy::too_many_arguments)]
    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        let Ok(start) = usize::try_from(offset) else {
            reply.error(libc::EINVAL);
            return;
        };
        let tree = self.inner.tree.read();
        let Some(node) = tree.nodes.get(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        if start >= node.data.len() {
            reply.data(&[]);
            return;
        }
        let end = start
            .saturating_add(usize::try_from(size).unwrap_or(usize::MAX))
            .min(node.data.len());
        reply.data(&node.data[start..end]);
    }

    #[allow(clippy::too_many_arguments)]
    fn write(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        let Ok(start) = usize::try_from(offset) else {
            reply.error(libc::EINVAL);
            return;
        };
        let mut tree = self.inner.tree.write();
        let Some(node) = tree.nodes.get_mut(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        let end = start.saturating_add(data.len());
        if end > node.data.len() {
            node.data.resize(end, 0);
        }
        node.data[start..end].copy_from_slice(data);
        node.attr.size = u64::try_from(node.data.len()).unwrap_or(u64::MAX);
        node.attr.blocks = node.attr.size.div_ceil(512);
        node.attr.mtime = SystemTime::now();
        node.attr.ctime = node.attr.mtime;
        reply.written(u32::try_from(data.len()).unwrap_or(u32::MAX));
    }

    fn flush(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _lock_owner: u64,
        reply: ReplyEmpty,
    ) {
        if no_flush_enabled_for_mount(self.inner.writeback_cache, false) {
            reply.error(libc::ENOSYS);
            return;
        }
        reply.ok();
    }

    #[allow(clippy::too_many_arguments)]
    fn release(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn fsync(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn opendir(&mut self, _req: &Request<'_>, ino: u64, _flags: i32, reply: ReplyOpen) {
        if self.inner.zero_message_opendir.load(Ordering::Relaxed) {
            reply.error(libc::ENOSYS);
            return;
        }
        if !self.inner.tree.read().nodes.contains_key(&ino) {
            reply.error(libc::ENOENT);
            return;
        }
        reply.opened(0, 0);
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let Ok(start) = usize::try_from(offset) else {
            reply.error(libc::EINVAL);
            return;
        };
        let tree = self.inner.tree.read();
        let Some(dir) = tree.nodes.get(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        let mut cursor = 0_usize;
        if start <= cursor && reply.add(ino, 1, FileType::Directory, ".") {
            reply.ok();
            return;
        }
        cursor += 1;
        if start <= cursor && reply.add(dir.parent, 2, FileType::Directory, "..") {
            reply.ok();
            return;
        }
        cursor += 1;
        for (name, &child_ino) in &dir.children {
            if cursor >= start
                && let Some(child) = tree.nodes.get(&child_ino)
            {
                let next_off = i64::try_from(cursor + 1).unwrap_or(i64::MAX);
                if reply.add(child_ino, next_off, child.attr.kind, name) {
                    break;
                }
            }
            cursor += 1;
        }
        reply.ok();
    }

    fn readdirplus(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectoryPlus,
    ) {
        let Ok(start) = usize::try_from(offset) else {
            reply.error(libc::EINVAL);
            return;
        };
        let tree = self.inner.tree.read();
        let Some(dir) = tree.nodes.get(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        let parent_attr = tree
            .nodes
            .get(&dir.parent)
            .map_or(dir.attr, |parent| parent.attr);
        let mut cursor = 0_usize;
        if start <= cursor && reply.add(ino, 1, ".", &ATTR_TTL, &dir.attr, 0) {
            reply.ok();
            return;
        }
        cursor += 1;
        if start <= cursor && reply.add(dir.parent, 2, "..", &ATTR_TTL, &parent_attr, 0) {
            reply.ok();
            return;
        }
        cursor += 1;
        for (name, &child_ino) in &dir.children {
            if cursor >= start
                && let Some(child) = tree.nodes.get(&child_ino)
            {
                let next_off = i64::try_from(cursor + 1).unwrap_or(i64::MAX);
                if reply.add(child_ino, next_off, name, &ATTR_TTL, &child.attr, 0) {
                    break;
                }
            }
            cursor += 1;
        }
        reply.ok();
    }

    fn releasedir(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _flags: i32,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn fsyncdir(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        reply.statfs(
            1_048_576, 524_288, 524_288, 1_048_576, 524_288, 4096, 255, 4096,
        );
    }

    fn setxattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        name: &OsStr,
        value: &[u8],
        _flags: i32,
        _position: u32,
        reply: ReplyEmpty,
    ) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        if xattr_unsupported_from_env() {
            reply.error(xattr_switch_errno(XattrHandler::Write));
            return;
        }
        let mut tree = self.inner.tree.write();
        let Some(node) = tree.nodes.get_mut(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        node.xattrs.insert(name.to_os_string(), value.to_vec());
        reply.ok();
    }

    fn getxattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        name: &OsStr,
        size: u32,
        reply: ReplyXattr,
    ) {
        if xattr_unsupported_from_env() {
            reply.error(xattr_switch_errno(XattrHandler::Read));
            return;
        }
        let tree = self.inner.tree.read();
        let Some(node) = tree.nodes.get(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        if let Some(val) = node.xattrs.get(name) {
            reply_xattr_bytes(val, size, reply);
        } else {
            reply.error(libc::ENODATA);
        }
    }

    fn listxattr(&mut self, _req: &Request<'_>, ino: u64, size: u32, reply: ReplyXattr) {
        if xattr_unsupported_from_env() {
            reply.error(xattr_switch_errno(XattrHandler::Read));
            return;
        }
        let tree = self.inner.tree.read();
        let Some(node) = tree.nodes.get(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        let mut out = Vec::new();
        for name in node.xattrs.keys() {
            out.extend_from_slice(name.as_bytes());
            out.push(0);
        }
        reply_xattr_bytes(&out, size, reply);
    }

    fn removexattr(&mut self, _req: &Request<'_>, ino: u64, name: &OsStr, reply: ReplyEmpty) {
        if self.inner.read_only {
            reply.error(libc::EROFS);
            return;
        }
        if xattr_unsupported_from_env() {
            reply.error(xattr_switch_errno(XattrHandler::Write));
            return;
        }
        let mut tree = self.inner.tree.write();
        let Some(node) = tree.nodes.get_mut(&ino) else {
            reply.error(libc::ENOENT);
            return;
        };
        if node.xattrs.remove(name).is_some() {
            reply.ok();
        } else {
            reply.error(libc::ENODATA);
        }
    }
}

// ── Shared Reference Mount Runner ───────────────────────────────────────────

fn run_reference_session<FS: Filesystem + Clone + Send + 'static>(
    fs: FS,
    mountpoint: &Path,
    options: &MountOptions,
) -> Result<(), FuseError> {
    validate_mount_options(options)?;
    validate_mountpoint(mountpoint)?;
    resolve_reference_xattr_suppression(options.read_only);
    let fuse_opts = build_mount_options(options);
    let mut session = match fuser::Session::new(fs.clone(), mountpoint, &fuse_opts) {
        Ok(session) => session,
        Err(err) if should_retry_owner_only_without_auto_unmount(options, &err) => {
            warn!(
                mountpoint = %mountpoint.display(),
                "reference FUSE mount retrying owner-only without auto_unmount"
            );
            let fallback_opts = build_owner_only_fallback_options(options);
            fuser::Session::new(fs, mountpoint, &fallback_opts)?
        }
        Err(err) => return Err(err.into()),
    };

    #[cfg(target_os = "linux")]
    let run_result: std::io::Result<()> = if io_uring_enabled() {
        match io_uring_kernel_enabled() {
            Some(true) => {}
            Some(false) => {
                drop(session);
                return Err(FuseError::Io(std::io::Error::other(
                    "FFS_FUSE_IO_URING=1 but /sys/module/fuse/parameters/enable_uring=N",
                )));
            }
            None => {
                drop(session);
                return Err(FuseError::Io(std::io::Error::other(
                    "FFS_FUSE_IO_URING=1 but kernel exposes no enable_uring parameter",
                )));
            }
        }
        let depth = io_uring_queue_depth();
        let payload = io_uring_payload_bytes();
        info!(
            queue_depth = depth,
            payload_bytes = payload,
            "reference FUSE io_uring transport requested"
        );
        session.run_with_io_uring(depth, payload)
    } else if options.resolved_thread_count() > 1 {
        session.run_with_workers(options.resolved_thread_count())
    } else {
        pin_serial_dispatch_thread();
        session.run()
    };
    #[cfg(not(target_os = "linux"))]
    let run_result: std::io::Result<()> = if options.resolved_thread_count() > 1 {
        session.run_with_workers(options.resolved_thread_count())
    } else {
        session.run()
    };

    drop(session);
    run_result?;
    emit_crossing_evidence(&crossings::render_live_timed());
    Ok(())
}

/// Mount the pure safe-Rust FUSE passthrough reference arm over `backing_dir` (blocking).
pub fn mount_reference_passthrough(
    backing_dir: impl AsRef<Path>,
    mountpoint: impl AsRef<Path>,
    options: &MountOptions,
) -> Result<(), FuseError> {
    let fs = PassthroughFs::new(backing_dir.as_ref(), options)?;
    run_reference_session(fs, mountpoint.as_ref(), options)
}

/// Mount the pure in-memory FUSE null reference arm seeded from `backing_dir` (blocking).
pub fn mount_reference_null(
    backing_dir: impl AsRef<Path>,
    mountpoint: impl AsRef<Path>,
    options: &MountOptions,
) -> Result<(), FuseError> {
    let fs = NullFuseFs::from_backing_dir(backing_dir.as_ref(), options)?;
    run_reference_session(fs, mountpoint.as_ref(), options)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_fuse_seeds_files_directories_symlinks_and_xattrs_from_backing_dir() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let sub = tmp.path().join("nested");
        std::fs::create_dir(&sub).expect("create nested dir");
        let payload = b"bd-risyk null fuse seed payload";
        let file = sub.join("payload.bin");
        std::fs::write(&file, payload).expect("write payload");
        let link = tmp.path().join("sym");
        unix_symlink(Path::new("nested/payload.bin"), &link).expect("create symlink");
        let _ = xattr::set(&file, "user.risyk", b"measured-floor");

        let opts = MountOptions::default();
        let fs = NullFuseFs::from_backing_dir(tmp.path(), &opts).expect("seed null fuse");
        let tree = fs.inner.tree.read();
        let root = tree.nodes.get(&FUSE_ROOT_ID).expect("root node");
        assert!(root.children.contains_key(OsStr::new("nested")));
        assert!(root.children.contains_key(OsStr::new("sym")));

        let nested_ino = root.children[OsStr::new("nested")];
        let nested = tree.nodes.get(&nested_ino).expect("nested node");
        let file_ino = nested.children[OsStr::new("payload.bin")];
        let file_node = tree.nodes.get(&file_ino).expect("file node");
        assert_eq!(file_node.data, payload);
        assert_eq!(file_node.attr.size, payload.len() as u64);

        let sym_ino = root.children[OsStr::new("sym")];
        let sym_node = tree.nodes.get(&sym_ino).expect("symlink node");
        assert_eq!(sym_node.attr.kind, FileType::Symlink);
        assert_eq!(sym_node.symlink_target, b"nested/payload.bin");

        // Verify xattr survived if tmpfs/backing fs supported user.* xattrs.
        if xattr::get(&file, "user.risyk").ok().flatten().is_some() {
            assert_eq!(
                file_node
                    .xattrs
                    .get(OsStr::new("user.risyk"))
                    .map(Vec::as_slice),
                Some(b"measured-floor".as_slice())
            );
        }
    }

    #[test]
    fn passthrough_table_preserves_inode_identity_refcounts_and_renames() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let a = tmp.path().join("alpha.txt");
        let b = tmp.path().join("beta.txt");
        std::fs::write(&a, b"hello").expect("write alpha");
        let root_meta = std::fs::symlink_metadata(tmp.path()).expect("root meta");
        let a_meta = std::fs::symlink_metadata(&a).expect("alpha meta");

        let mut table = PassthroughTable::new(tmp.path().to_path_buf(), &root_meta);
        let ino1 = table.register_lookup(a.clone(), &a_meta);
        let ino2 = table.register_lookup(a.clone(), &a_meta);
        assert_eq!(ino1, ino2, "same (dev, ino) must reuse fuse inode");
        assert_eq!(table.path(ino1).as_deref(), Some(a.as_path()));

        table.rename_prefix(&a, &b);
        assert_eq!(table.path(ino1).as_deref(), Some(b.as_path()));

        assert!(!table.forget(ino1, 1), "refcount 2->1 keeps inode alive");
        assert!(table.forget(ino1, 1), "refcount 1->0 evicts inode");
        assert!(table.path(ino1).is_none());
        assert!(!table.forget(FUSE_ROOT_ID, 99), "root inode never evicted");
    }

    #[test]
    fn null_fuse_tree_enforces_posix_unlink_rmdir_and_rename_rules() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let dir_a = tmp.path().join("dir_a");
        let dir_b = tmp.path().join("dir_b");
        let dir_empty = tmp.path().join("dir_empty");
        std::fs::create_dir(&dir_a).expect("dir_a");
        std::fs::create_dir(&dir_b).expect("dir_b");
        std::fs::create_dir(&dir_empty).expect("dir_empty");
        std::fs::write(dir_a.join("inside.txt"), b"x").expect("inside.txt");
        std::fs::write(tmp.path().join("top.txt"), b"y").expect("top.txt");

        let mut tree = MemTree::from_backing_dir(tmp.path()).expect("seed tree");
        let root_nlink_initial = tree.nodes[&FUSE_ROOT_ID].attr.nlink;
        let source_dir_ino = tree.nodes[&FUSE_ROOT_ID].children[OsStr::new("dir_a")];
        let dest_dir_ino = tree.nodes[&FUSE_ROOT_ID].children[OsStr::new("dir_b")];
        let dir_empty_ino = tree.nodes[&FUSE_ROOT_ID].children[OsStr::new("dir_empty")];

        // unlink on a directory must fail with EISDIR and preserve the entry.
        assert_eq!(
            tree.unlink_child(FUSE_ROOT_ID, OsStr::new("dir_empty")),
            Err(libc::EISDIR)
        );
        assert!(tree.nodes.contains_key(&dir_empty_ino));

        // rmdir on a regular file must fail with ENOTDIR; rmdir on non-empty dir fails ENOTEMPTY.
        assert_eq!(
            tree.rmdir_child(FUSE_ROOT_ID, OsStr::new("top.txt")),
            Err(libc::ENOTDIR)
        );
        assert_eq!(
            tree.rmdir_child(FUSE_ROOT_ID, OsStr::new("dir_a")),
            Err(libc::ENOTEMPTY)
        );

        // rename type mismatches and replacing non-empty dir must return POSIX errors.
        assert_eq!(
            tree.rename_child(
                FUSE_ROOT_ID,
                OsStr::new("top.txt"),
                FUSE_ROOT_ID,
                OsStr::new("dir_empty")
            ),
            Err(libc::EISDIR)
        );
        assert_eq!(
            tree.rename_child(
                FUSE_ROOT_ID,
                OsStr::new("dir_empty"),
                FUSE_ROOT_ID,
                OsStr::new("top.txt")
            ),
            Err(libc::ENOTDIR)
        );
        assert_eq!(
            tree.rename_child(
                FUSE_ROOT_ID,
                OsStr::new("dir_empty"),
                FUSE_ROOT_ID,
                OsStr::new("dir_a")
            ),
            Err(libc::ENOTEMPTY)
        );

        // Moving dir_empty into dir_b updates parent/newparent nlinks.
        let dest_nlink_before = tree.nodes[&dest_dir_ino].attr.nlink;
        tree.rename_child(
            FUSE_ROOT_ID,
            OsStr::new("dir_empty"),
            dest_dir_ino,
            OsStr::new("moved"),
        )
        .expect("move dir_empty into dir_b");
        assert_eq!(tree.nodes[&FUSE_ROOT_ID].attr.nlink, root_nlink_initial - 1);
        assert_eq!(tree.nodes[&dest_dir_ino].attr.nlink, dest_nlink_before + 1);
        assert_eq!(tree.nodes[&dir_empty_ino].parent, dest_dir_ino);

        // Replacing an empty directory with another directory evicts the replaced dir node.
        let dest_nlink_before_replace = tree.nodes[&dest_dir_ino].attr.nlink;
        tree.rename_child(
            FUSE_ROOT_ID,
            OsStr::new("dir_a"),
            dest_dir_ino,
            OsStr::new("moved"),
        )
        .expect("replace empty dir with dir_a");
        assert!(!tree.nodes.contains_key(&dir_empty_ino));
        assert_eq!(tree.nodes[&source_dir_ino].parent, dest_dir_ino);
        // Replaced empty dir in dir_b -> dir_b nlink unchanged; root lost dir_a -> root nlink - 1.
        assert_eq!(
            tree.nodes[&dest_dir_ino].attr.nlink,
            dest_nlink_before_replace
        );
        assert_eq!(tree.nodes[&FUSE_ROOT_ID].attr.nlink, root_nlink_initial - 2);

        // Moving a directory inside itself or a descendant must fail with EINVAL.
        assert_eq!(
            tree.rename_child(
                FUSE_ROOT_ID,
                OsStr::new("dir_b"),
                source_dir_ino,
                OsStr::new("cycle")
            ),
            Err(libc::EINVAL)
        );
    }
}
