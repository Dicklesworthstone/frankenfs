//! Native TXG ownership, mount identity publication, and open-handle admission.

use super::{
    CTL_FLAG, Cx, FfsError, Identity, InodeAttr, InodeNumber, MAX_NODES, Metadata, ROOT, Result,
    State, SystemTime, Timestamp, UNIX_EPOCH, ViewState, ZfsFs, checkpoint, corrupt,
    decode_snap_idx, snap_root_ino, unsupported,
};
use crate::{ZfsDurableToken, ZfsTransactionEngine, ZfsTxOutcome, ZfsUnlinkedObject};
use ffs_core::vfs::{LookupPin, OpenHandleOracle, ReleaseRequest};
use ffs_ondisk::zfs_zpl::Kind;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::sync::{Arc, Mutex, Weak};

const MAX_OPEN_HANDLES: usize = 65_536;
const MAX_COOKIE_REVISION: u32 = (1 << 31) - 1;

pub(super) fn errno(code: i32) -> FfsError {
    FfsError::Io(std::io::Error::from_raw_os_error(code))
}

pub(super) fn native_timestamp(time: SystemTime) -> Result<Timestamp> {
    match time.duration_since(UNIX_EPOCH) {
        Ok(elapsed) => Ok(Timestamp {
            seconds: i64::try_from(elapsed.as_secs()).map_err(|_| errno(libc::EOVERFLOW))?,
            nanos: elapsed.subsec_nanos(),
        }),
        Err(before) => {
            let elapsed = before.duration();
            let seconds = i128::from(elapsed.as_secs());
            let nanos = elapsed.subsec_nanos();
            Ok(Timestamp {
                seconds: i64::try_from(-seconds - i128::from(nanos != 0))
                    .map_err(|_| errno(libc::EOVERFLOW))?,
                nanos: if nanos == 0 { 0 } else { 1_000_000_000 - nanos },
            })
        }
    }
}

/// Mount-level policy options for [`ZfsFs::with_writer_options`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ZfsMountWriteOptions {
    /// Authorize `FsOps::setattr` mode (`chmod`) and ownership (`chown`) updates,
    /// rebuilding trivial NFSv4 DACLs and updating per-owner quota accounting.
    pub allow_mode_and_owner_setattr: bool,
}

pub(super) struct MutableView {
    pub(super) objects: BTreeMap<u64, InodeNumber>,
    pub(super) next_ino: u64,
    revision: u32,
}

#[derive(Clone, Copy)]
struct RetainedObject {
    identity: ZfsUnlinkedObject,
    // Retain the original mount identity for a removed directory's `..`.
    // The native znode parent is unchanged, including if that parent moves.
    directory_parent: Option<InodeNumber>,
    linkable_tmpfile: bool,
    // The attribute-only FsOps API transfers an inode reference without a
    // backend handle. Its caller releases it through finalize_unlinked_inode;
    // periodic cleanup must not race that reference's initial publication.
    awaiting_tmpfile_finalizer: bool,
}

pub(super) struct WriterState {
    pub(super) engine: ZfsTransactionEngine,
    pub(super) dataset: Vec<Vec<u8>>,
    pub(super) allow_mode_and_owner_setattr: bool,
    last_token: Option<ZfsDurableToken>,
    refresh_needed: bool,
    snapshot_refresh_needed: bool,
    handles: BTreeMap<u64, InodeNumber>,
    counts: BTreeMap<InodeNumber, u64>,
    orphans: BTreeMap<InodeNumber, RetainedObject>,
    lifetime_oracle: Option<OpenHandleOracle>,
    // A transport reply validates and pins its immutable snapshot before it
    // publishes the kernel reference. Indices never change or get reused.
    pending_snapshot_replies: BTreeMap<u16, Weak<()>>,
    next_handle: u64,
}

impl ZfsFs {
    /// Consume an already admitted, exclusively owned pool writer and expose one
    /// head dataset through `FsOps`. Every successful mutation is a full native
    /// TXG commit. The existing immutable constructor never grants write authority.
    ///
    /// Native mode bits and numeric owner IDs are exposed; this does not implement
    /// native ACL evaluation. The mount frontend must retain its permission policy.
    /// Without caller credentials, data mutations conservatively clear SUID and
    /// group-executable SGID atomically with the data. Non-executable SGID remains;
    /// frontends may remove it through a clearing-only `setattr` for other callers.
    /// SA and directory-backed file capabilities are removed in that same TXG.
    /// Private values require validated, exclusive native ownership.
    /// Referenced regular files and empty directories survive removal in the
    /// native unlinked set. Removed directories keep their former parents alive
    /// for `..`. A fresh owner drains pending reclamation before exposing the
    /// mount. Snapshot and control-directory operations remain read-only.
    pub fn with_writer(
        cx: &Cx,
        engine: ZfsTransactionEngine,
        dataset_components: Vec<Vec<u8>>,
    ) -> Result<Self> {
        Self::with_writer_options(
            cx,
            engine,
            dataset_components,
            ZfsMountWriteOptions::default(),
        )
    }

    /// Consume an already admitted, exclusively owned pool writer with explicit
    /// mount-level write policy options (such as enabling `chmod`/`chown` via `FsOps::setattr`).
    pub fn with_writer_options(
        cx: &Cx,
        mut engine: ZfsTransactionEngine,
        dataset_components: Vec<Vec<u8>>,
        options: ZfsMountWriteOptions,
    ) -> Result<Self> {
        checkpoint(cx)?;
        if engine.requires_recovery() {
            return Err(errno(libc::EIO));
        }
        // Preflight the complete native queue and mount view before beginning
        // recovery writes. Unsupported host identities must refuse the mount
        // without modifying even an otherwise reclaimable orphan.
        let pending = engine.pending_unlinks(cx, &dataset_components)?;
        let mut objects = engine.open_read_objects(cx)?;
        let properties =
            objects.properties(cx, &dataset_components, None, &["readonly".to_owned()])?;
        match properties
            .values
            .first()
            .and_then(|property| property.value.as_ref())
        {
            Some(crate::reader::dmu::properties::PropertyValue::Number(0)) => {}
            Some(crate::reader::dmu::properties::PropertyValue::Number(1)) => {
                return Err(FfsError::ReadOnly);
            }
            _ => {
                return Err(corrupt(
                    "missing or invalid effective ZFS readonly property",
                ));
            }
        }
        let view = objects.zpl(cx, &dataset_components)?;
        if !(4..=5).contains(&view.version) {
            return Err(unsupported("native ZPL mount writes require ZPL v4/v5"));
        }
        let mut head = ViewState::new(cx, view, ROOT, ROOT, 0)?;
        let (root, _) = head.metadata(cx, ROOT)?;
        let uid = u32::try_from(root.uid).map_err(|_| errno(libc::EOVERFLOW))?;
        let gid = u32::try_from(root.gid).map_err(|_| errno(libc::EOVERFLOW))?;
        // The engine is moved into its only mount owner, so persisted orphans
        // have no live handles in this new mount lifetime. Reclamation changes
        // the native object-set root even though visible directory entries and
        // their already admitted identities stay unchanged.
        let mut last_token = None;
        for identity in pending {
            let (_, token) = engine
                .reap_unlinked_file(cx, &dataset_components, identity)
                .into_result()?;
            last_token = Some(token);
        }
        if last_token.is_some() {
            let mut objects = engine.open_read_objects(cx)?;
            let view = objects.zpl(cx, &dataset_components)?;
            if view.root != head.view.root || view.dataset_guid != head.view.dataset_guid {
                return Err(corrupt("reclaimed ZPL dataset identity changed"));
            }
            head.view = view;
        }
        let next_ino = head.nodes.last_key_value().map_or(2, |(ino, _)| ino.0 + 1);
        head.mutable = Some(MutableView {
            objects: head
                .nodes
                .iter()
                .map(|(&ino, id)| (id.object, ino))
                .collect(),
            next_ino,
            revision: 1,
        });
        // The initial directory was validated before mutable cookies existed.
        head.clear_directory_cache();
        Ok(Self {
            state: Mutex::new(State {
                head,
                snapshot_dir: None,
                snap_idx_by_guid: BTreeMap::new(),
                snap_name_by_idx: BTreeMap::new(),
                next_snap_idx: 1,
                snapshots: BTreeMap::new(),
                writer: Some(WriterState {
                    engine,
                    dataset: dataset_components,
                    allow_mode_and_owner_setattr: options.allow_mode_and_owner_setattr,
                    last_token,
                    refresh_needed: false,
                    snapshot_refresh_needed: false,
                    handles: BTreeMap::new(),
                    counts: BTreeMap::new(),
                    orphans: BTreeMap::new(),
                    lifetime_oracle: None,
                    pending_snapshot_replies: BTreeMap::new(),
                    next_handle: 1,
                }),
                recovery_required: false,
            }),
            uid,
            gid,
        })
    }

    pub(super) fn install_lifetime_oracle(&self, oracle: OpenHandleOracle) {
        // FUSE reports kernel LOOKUP/FORGET references, including inodes used
        // by transport-owned directory handles. Its count lock is released
        // before finalize_unlinked_inode enters this state mutex.
        if let Ok(mut state) = self.state.lock()
            && let Some(writer) = &mut state.writer
            && writer.lifetime_oracle.is_none()
        {
            writer.lifetime_oracle = Some(oracle);
        }
    }

    /// Revalidate an immutable snapshot entry and bridge the interval between
    /// reading its attributes and publishing the transport's lookup reference.
    pub(super) fn pin_snapshot_lookup(&self, cx: &Cx, attr: &InodeAttr) -> Result<LookupPin> {
        checkpoint(cx)?;
        let Some(index) = decode_snap_idx(attr.ino) else {
            return Ok(LookupPin::default());
        };
        let mut state = self.state(cx)?;
        let current = self
            .attributes(cx, &mut state, attr.ino)
            .map_err(|error| match error {
                FfsError::NotFound(_) => errno(libc::ESTALE),
                other => other,
            })?;
        if current.generation != attr.generation || current.kind != attr.kind {
            return Err(errno(libc::ESTALE));
        }
        let Some(writer) = &mut state.writer else {
            return Ok(LookupPin::default());
        };
        let token = writer
            .pending_snapshot_replies
            .get(&index)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| {
                let token = Arc::new(());
                writer
                    .pending_snapshot_replies
                    .insert(index, Arc::downgrade(&token));
                token
            });
        Ok(LookupPin::new(token))
    }

    /// Create an atomic snapshot of this mounted dataset and immediately refresh `.zfs/snapshot`.
    pub fn create_snapshot(&self, cx: &Cx, snap_name: &[u8]) -> Result<u64> {
        let mut state = self.state(cx)?;
        let timestamp = native_timestamp(SystemTime::now())?;
        let obj = state.mutate_snapshot(cx, |engine, dataset| {
            engine.create_snapshot(cx, dataset, snap_name, timestamp)
        })?;
        state.publish_committed(cx, |state| {
            state.refresh_head(cx)?;
            state.refresh_snapshots(cx)?;
            Ok(obj)
        })
    }

    /// Destroy (or defer-destroy) a snapshot on this mounted dataset and immediately prune `.zfs/snapshot`.
    ///
    /// Backend handles, pending entry replies and transport lookup references
    /// pin their snapshot until final release. Both destruction modes return
    /// `EBUSY` before publication while a pin exists. Native deferred destruction
    /// does not account for mount references or transport-owned directory handles.
    pub fn destroy_snapshot(&self, cx: &Cx, snap_name: &[u8], defer: bool) -> Result<u64> {
        let mut state = self.state(cx)?;
        state.reject_pinned_snapshot_reclamation(cx, snap_name)?;
        let obj = state.mutate_snapshot(cx, |engine, dataset| {
            engine.destroy_snapshot(cx, dataset, snap_name, defer)
        })?;
        state.publish_committed(cx, |state| {
            state.refresh_head(cx)?;
            state.refresh_snapshots(cx)?;
            Ok(obj)
        })
    }

    /// Rename a snapshot on this mounted dataset and immediately refresh `.zfs/snapshot`.
    pub fn rename_snapshot(
        &self,
        cx: &Cx,
        old_snap_name: &[u8],
        new_snap_name: &[u8],
    ) -> Result<u64> {
        let mut state = self.state(cx)?;
        let obj = state.mutate_snapshot(cx, |engine, dataset| {
            engine.rename_snapshot(cx, dataset, old_snap_name, new_snap_name)
        })?;
        state.publish_committed(cx, |state| {
            state.refresh_head(cx)?;
            state.refresh_snapshots(cx)?;
            Ok(obj)
        })
    }

    /// Explicitly invalidate and reload `.zfs/snapshot` entries from the committed dataset root.
    pub fn invalidate_snapshots(&self, cx: &Cx) -> Result<()> {
        let mut state = self.state(cx)?;
        state.invalidate_snapshots_locked(cx)
    }

    /// Whether this `ZfsFs` instance owns an admitted writable TXG engine.
    pub fn is_writable(&self) -> Result<bool> {
        let state = self.state.lock().map_err(|_| errno(libc::EIO))?;
        Ok(state.writer.is_some())
    }

    /// Return a handle to the writable engine's shared [`crate::ZfsKeyRing`], when writable.
    pub fn keyring(&self) -> Result<Option<crate::ZfsKeyRing>> {
        let state = self.state.lock().map_err(|_| errno(libc::EIO))?;
        Ok(state
            .writer
            .as_ref()
            .map(|writer| writer.engine.keyring().clone()))
    }

    /// Return the admitted [`crate::transaction::ZfsStorageIdentity`] when writable.
    pub fn writable_storage_identity(
        &self,
    ) -> Result<Option<crate::transaction::ZfsStorageIdentity>> {
        let state = self.state.lock().map_err(|_| errno(libc::EIO))?;
        Ok(state
            .writer
            .as_ref()
            .map(|writer| writer.engine.storage_identity().clone()))
    }

    /// The most recent known durable result, even when later request delivery or
    /// view refresh failed. Reading this token performs no I/O or recovery.
    pub fn last_durable_token(&self) -> Result<Option<ZfsDurableToken>> {
        let state = self.state.lock().map_err(|_| errno(libc::EIO))?;
        Ok(state
            .writer
            .as_ref()
            .and_then(|writer| writer.last_token.clone()))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn create_with_handle(
        &self,
        cx: &Cx,
        parent: InodeNumber,
        name: &OsStr,
        mode: u16,
        uid: u32,
        gid: u32,
        flags: Option<i32>,
    ) -> Result<(InodeAttr, u64, u32)> {
        let mut state = self.state(cx)?;
        let parent_object = state.writable_parent(cx, parent, name.as_bytes())?;
        let (mode, gid) = state.creation_mode_gid(cx, parent, mode & 0o7777, gid, false)?;
        state.reserve_identity()?;
        let handle = if let Some(flags) = flags {
            if flags & libc::O_ACCMODE == libc::O_ACCMODE {
                return Err(errno(libc::EINVAL));
            }
            if flags & libc::O_DIRECTORY != 0 {
                return Err(FfsError::NotDirectory);
            }
            // Reserve capacity before committing a namespace entry. The state
            // lock covers creation, identity publication, and the lifetime pin.
            Some(state.next_open_handle()?)
        } else {
            None
        };
        let timestamp = native_timestamp(SystemTime::now())?;
        let object = state.mutate(cx, |engine, dataset| {
            engine.create_file(
                cx,
                dataset,
                parent_object,
                name.as_bytes(),
                mode,
                u64::from(uid),
                u64::from(gid),
                timestamp,
                crate::ZfsDataChecksum::Inherit,
            )
        })?;
        let attr = state.publish_committed(cx, |state| {
            state.refresh_head(cx)?;
            let ino = state.head.remember_object(cx, object)?;
            self.attributes(cx, state, ino)
        })?;
        if let Some(handle) = handle {
            state.publish_open_handle(attr.ino, handle);
        }
        Ok((attr, handle.unwrap_or(0), 0))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn tmpfile_with_handle(
        &self,
        cx: &Cx,
        parent: InodeNumber,
        mode: u16,
        uid: u32,
        gid: u32,
        flags: Option<i32>,
    ) -> Result<(InodeAttr, u64, u32)> {
        let mut state = self.state(cx)?;
        let parent_object = state.writable_directory(cx, parent)?;
        let (mode, gid) = state.creation_mode_gid(cx, parent, mode & 0o7777, gid, false)?;
        state.reserve_identity()?;
        let handle = if let Some(flags) = flags {
            if !matches!(flags & libc::O_ACCMODE, libc::O_WRONLY | libc::O_RDWR)
                || flags & libc::O_PATH != 0
            {
                return Err(errno(libc::EINVAL));
            }
            // O_TMPFILE itself includes O_DIRECTORY. Reserve the real open
            // lifetime before birth; publish it before releasing this mutex.
            Some(state.next_open_handle()?)
        } else {
            None
        };
        let timestamp = native_timestamp(SystemTime::now())?;
        let object = state.mutate(cx, |engine, dataset| {
            engine.create_tmpfile(
                cx,
                dataset,
                parent_object,
                mode,
                u64::from(uid),
                u64::from(gid),
                timestamp,
                crate::ZfsDataChecksum::Inherit,
            )
        })?;
        state.publish_committed(cx, |state| {
            state.refresh_head(cx)?;
            let ino = state.head.remember_object(cx, object)?;
            let attr = self.attributes(cx, state, ino)?;
            let identity = ZfsUnlinkedObject {
                object,
                generation: attr.generation,
            };
            if let Some(writer) = &mut state.writer {
                writer.orphans.insert(
                    ino,
                    RetainedObject {
                        identity,
                        directory_parent: None,
                        linkable_tmpfile: flags.is_none_or(|flags| flags & libc::O_EXCL == 0),
                        awaiting_tmpfile_finalizer: handle.is_none(),
                    },
                );
            }
            if let Some(handle) = handle {
                state.publish_open_handle(ino, handle);
            }
            Ok((attr, handle.unwrap_or(0), 0))
        })
    }

    pub(super) fn remove_entry(
        &self,
        cx: &Cx,
        parent: InodeNumber,
        name: &OsStr,
        directory: bool,
    ) -> Result<()> {
        let mut state = self.state(cx)?;
        let parent_object = state.writable_parent(cx, parent, name.as_bytes())?;
        let ino = state.child(cx, parent, name.as_bytes())?;
        let metadata = state.head.metadata(cx, ino)?.0;
        if (metadata.kind == Kind::Directory) != directory {
            return Err(if directory {
                FfsError::NotDirectory
            } else {
                FfsError::IsDirectory
            });
        }
        let retained = ((directory || metadata.links <= 1) && state.has_lifetime_references(ino))
            .then(|| ZfsUnlinkedObject {
                object: state.head.nodes[&ino].object,
                generation: metadata.generation,
            });
        let timestamp = native_timestamp(SystemTime::now())?;
        state.mutate(cx, |engine, dataset| {
            if let Some(identity) = retained {
                if directory {
                    engine.unlink_open_directory(
                        cx,
                        dataset,
                        parent_object,
                        name.as_bytes(),
                        identity,
                        timestamp,
                    )
                } else {
                    engine.unlink_open_file(
                        cx,
                        dataset,
                        parent_object,
                        name.as_bytes(),
                        identity,
                        timestamp,
                    )
                }
            } else {
                engine.unlink_entry(
                    cx,
                    dataset,
                    parent_object,
                    name.as_bytes(),
                    directory,
                    timestamp,
                )
            }
        })?;
        if let Some(identity) = retained {
            state.remember_unlinked(ino, identity, directory.then_some(parent));
        }
        Ok(())
    }
}

impl ViewState {
    pub(super) fn cookie_base(&self) -> u64 {
        self.mutable
            .as_ref()
            .map_or(0, |view| u64::from(view.revision) << 32)
    }

    pub(super) fn validate_cookie(&self, cookie: u64) -> Result<()> {
        if self.mutable.is_some() && cookie != 0 && cookie >> 32 != self.cookie_base() >> 32 {
            return Err(errno(libc::ESTALE));
        }
        Ok(())
    }

    fn clear_directory_cache(&mut self) {
        self.directories.clear();
        self.directory_bytes = 0;
    }

    pub(super) fn stage_identity(
        &self,
        identity: Identity,
        pending: &mut BTreeMap<InodeNumber, Identity>,
        pending_objects: &mut BTreeMap<u64, InodeNumber>,
        next_ino: &mut u64,
    ) -> Result<InodeNumber> {
        let target = if let Some(mutable) = &self.mutable {
            if identity.object == 0 || identity.object >= (1 << 48) - 1 {
                return Err(corrupt("invalid ZPL mount object number"));
            }
            let mapped = pending_objects
                .get(&identity.object)
                .or_else(|| mutable.objects.get(&identity.object))
                .copied();
            let current = mapped.filter(|ino| {
                self.nodes
                    .get(ino)
                    .or_else(|| pending.get(ino))
                    .is_some_and(|old| old.generation == identity.generation)
            });
            if let Some(ino) = current {
                ino
            } else {
                if identity.object == self.view.root {
                    return Err(corrupt(
                        "ZPL root generation changed during native mutation",
                    ));
                }
                if *next_ino >= CTL_FLAG {
                    return Err(errno(libc::EOVERFLOW));
                }
                let ino = InodeNumber(*next_ino);
                *next_ino += 1;
                pending_objects.insert(identity.object, ino);
                ino
            }
        } else {
            self.inode(identity.object)?
        };
        if let Some(previous) = self.nodes.get(&target).or_else(|| pending.get(&target)) {
            if previous.object != identity.object
                || previous.generation != identity.generation
                || previous.kind != identity.kind
                || (self.mutable.is_none()
                    && previous.directory_parent != identity.directory_parent)
            {
                return Err(corrupt(
                    "ZPL mount object has conflicting native identities",
                ));
            }
        } else {
            pending.insert(target, identity);
            if self.nodes.len() + pending.len() > MAX_NODES {
                return Err(unsupported("ZPL mount exceeds 131072 object identities"));
            }
        }
        Ok(target)
    }

    pub(super) fn remember_object(&mut self, cx: &Cx, object: u64) -> Result<InodeNumber> {
        let (metadata, _) = self.view.stat(cx, object)?;
        let identity = Identity::from_metadata(object, &metadata);
        let mut pending = BTreeMap::new();
        let mut pending_objects = BTreeMap::new();
        let mut next_ino = self.mutable.as_ref().map_or(0, |view| view.next_ino);
        let ino =
            self.stage_identity(identity, &mut pending, &mut pending_objects, &mut next_ino)?;
        checkpoint(cx)?;
        self.nodes.extend(pending);
        if let Some(mutable) = &mut self.mutable {
            mutable.objects.extend(pending_objects);
            mutable.next_ino = next_ino;
        }
        Ok(ino)
    }
}

impl State {
    pub(super) fn refresh_head(&mut self, cx: &Cx) -> Result<()> {
        let Some(writer) = &mut self.writer else {
            return Ok(());
        };
        if !writer.refresh_needed {
            return Ok(());
        }
        let refreshed = writer
            .engine
            .open_read_objects(cx)
            .and_then(|mut objects| objects.zpl(cx, &writer.dataset));
        let view = match refreshed {
            Ok(view) => view,
            Err(error) => {
                // Cancellation cannot roll back a durable TXG. Leave refresh
                // pending so a fresh request can publish that exact new root.
                if !matches!(error, FfsError::Cancelled) {
                    self.recovery_required = true;
                }
                return Err(error);
            }
        };
        if view.root != self.head.view.root || view.dataset_guid != self.head.view.dataset_guid {
            self.recovery_required = true;
            return Err(corrupt("committed ZPL dataset identity changed"));
        }
        self.head.view = view;
        self.head.clear_directory_cache();
        writer.refresh_needed = false;
        Ok(())
    }

    pub(super) fn refresh_snapshots(&mut self, cx: &Cx) -> Result<()> {
        if !self
            .writer
            .as_ref()
            .is_some_and(|writer| writer.snapshot_refresh_needed)
        {
            return Ok(());
        }
        // Native destruction may have reclaimed blocks even when its caller
        // was cancelled before refreshing the catalog. Reconcile membership
        // before another request can open or read any cached snapshot inode.
        // Rebuilding retains each surviving GUID's ViewState and open pins.
        if let Err(error) = self.invalidate_snapshots_locked(cx) {
            if !matches!(error, FfsError::Cancelled) {
                self.recovery_required = true;
            }
            return Err(error);
        }
        if let Some(writer) = &mut self.writer {
            writer.snapshot_refresh_needed = false;
        }
        Ok(())
    }

    pub(super) fn writable_metadata(&mut self, cx: &Cx, ino: InodeNumber) -> Result<Metadata> {
        if self.writer.is_none() || ino.0 & CTL_FLAG != 0 {
            return Err(FfsError::ReadOnly);
        }
        self.head.metadata(cx, ino).map(|(metadata, _)| metadata)
    }

    pub(super) fn writable_directory(&mut self, cx: &Cx, parent: InodeNumber) -> Result<u64> {
        let metadata = self.writable_metadata(cx, parent)?;
        if metadata.kind != Kind::Directory {
            return Err(FfsError::NotDirectory);
        }
        if metadata.links == 0 {
            return Err(FfsError::NotFound("unlinked ZPL parent directory".into()));
        }
        Ok(self.head.nodes[&parent].object)
    }

    pub(super) fn writable_parent(
        &mut self,
        cx: &Cx,
        parent: InodeNumber,
        name: &[u8],
    ) -> Result<u64> {
        let object = self.writable_directory(cx, parent)?;
        if name.len() > 255 {
            return Err(FfsError::NameTooLong);
        }
        if name.is_empty()
            || name == b"."
            || name == b".."
            || name.contains(&0)
            || name.contains(&b'/')
        {
            return Err(FfsError::Format("invalid ZPL mount path component".into()));
        }
        if parent == ROOT && name == b".zfs" {
            return Err(FfsError::PermissionDenied);
        }
        Ok(object)
    }

    pub(super) fn creation_mode_gid(
        &mut self,
        cx: &Cx,
        parent: InodeNumber,
        mode: u16,
        gid: u32,
        directory: bool,
    ) -> Result<(u16, u32)> {
        let metadata = self.writable_metadata(cx, parent)?;
        if metadata.mode & 0o2000 == 0 {
            return Ok((mode, gid));
        }
        // A setgid directory passes its group to every new child and passes
        // the setgid bit to new subdirectories. Validate host representability
        // before a native TXG can commit an entry whose attributes cannot reply.
        let inherited_gid = u32::try_from(metadata.gid).map_err(|_| errno(libc::EOVERFLOW))?;
        let inherited_mode = if directory { mode | 0o2000 } else { mode };
        Ok((inherited_mode, inherited_gid))
    }

    pub(super) fn child(
        &mut self,
        cx: &Cx,
        parent: InodeNumber,
        name: &[u8],
    ) -> Result<InodeNumber> {
        let rows = self.head.directory(cx, parent)?;
        let position = rows[2..]
            .binary_search_by(|entry| entry.name.as_slice().cmp(name))
            .map_err(|_| FfsError::NotFound("ZPL mount path component".into()))?;
        Ok(rows[position + 2].ino)
    }

    pub(super) fn reserve_identity(&self) -> Result<()> {
        if self.head.nodes.len() >= MAX_NODES {
            return Err(unsupported("ZPL mount exceeds 131072 object identities"));
        }
        if self
            .head
            .mutable
            .as_ref()
            .is_some_and(|view| view.next_ino >= CTL_FLAG)
        {
            return Err(errno(libc::EOVERFLOW));
        }
        Ok(())
    }

    pub(super) fn mutate(
        &mut self,
        cx: &Cx,
        operation: impl FnOnce(&mut ZfsTransactionEngine, &[Vec<u8>]) -> ZfsTxOutcome<u64>,
    ) -> Result<u64> {
        let view = self.head.mutable.as_mut().ok_or(FfsError::ReadOnly)?;
        if view.revision == MAX_COOKIE_REVISION {
            return Err(errno(libc::EOVERFLOW));
        }
        let writer = self.writer.as_mut().ok_or(FfsError::ReadOnly)?;
        checkpoint(cx)?;
        match operation(&mut writer.engine, &writer.dataset) {
            ZfsTxOutcome::Committed { value, token } => {
                writer.last_token = Some(token);
                writer.refresh_needed = true;
                view.revision += 1;
                Ok(value)
            }
            ZfsTxOutcome::NotCommitted(error) => Err(error),
            ZfsTxOutcome::Uncertain { reason, .. } => {
                self.recovery_required = true;
                Err(reason)
            }
        }
    }

    fn mutate_snapshot(
        &mut self,
        cx: &Cx,
        operation: impl FnOnce(&mut ZfsTransactionEngine, &[Vec<u8>]) -> ZfsTxOutcome<u64>,
    ) -> Result<u64> {
        let value = self.mutate(cx, operation)?;
        // Record the obligation immediately after durable publication, before
        // any cancellable read of the new MOS or snapshot catalog can fail.
        if let Some(writer) = &mut self.writer {
            writer.snapshot_refresh_needed = true;
        }
        Ok(value)
    }

    fn reject_pinned_snapshot_reclamation(&mut self, cx: &Cx, name: &[u8]) -> Result<()> {
        self.writer.as_ref().ok_or(FfsError::ReadOnly)?;
        // Read the committed catalog, not snapshot_dir: a rename can be
        // durable even if cancellation interrupted its cache refresh. Resolve
        // its GUID to the stable mount index already used by open handles.
        let Some(index) = self
            .head
            .view
            .snapshots(cx)?
            .iter()
            .find(|snapshot| snapshot.name == name)
            .and_then(|snapshot| self.snap_idx_by_guid.get(&snapshot.guid))
            .copied()
        else {
            return Ok(());
        };
        if self.writer.as_ref().is_some_and(|writer| {
            writer
                .counts
                .keys()
                .any(|ino| decode_snap_idx(*ino) == Some(index))
                || writer
                    .pending_snapshot_replies
                    .get(&index)
                    .is_some_and(|token| token.strong_count() != 0)
                || writer.lifetime_oracle.as_ref().is_some_and(|oracle| {
                    // Catalog readdir can expose the synthetic root before
                    // snapshot_view materializes its node registry.
                    oracle(snap_root_ino(index)) != 0
                        || self
                            .snapshots
                            .get(&index)
                            .is_some_and(|view| view.nodes.keys().any(|ino| oracle(*ino) != 0))
                })
        }) {
            return Err(errno(libc::EBUSY));
        }
        // Pin admission and destruction share this state mutex. Once admitted,
        // a reply retains its token until the oracle can observe the published
        // kernel reference, including directories without a backend file handle.
        // FORGET drops its count-map lock before entering this backend.
        Ok(())
    }

    pub(super) fn has_open_handles(&self, ino: InodeNumber) -> bool {
        self.writer
            .as_ref()
            .is_some_and(|writer| writer.counts.contains_key(&ino))
    }

    pub(super) fn has_lifetime_references(&self, ino: InodeNumber) -> bool {
        self.has_open_handles(ino)
            || self.writer.as_ref().is_some_and(|writer| {
                writer
                    .orphans
                    .values()
                    .any(|orphan| orphan.directory_parent == Some(ino))
                    || writer
                        .lifetime_oracle
                        .as_ref()
                        .is_some_and(|oracle| oracle(ino) != 0)
            })
    }

    pub(super) fn remember_unlinked(
        &mut self,
        ino: InodeNumber,
        identity: ZfsUnlinkedObject,
        directory_parent: Option<InodeNumber>,
    ) {
        if let Some(writer) = &mut self.writer {
            writer.orphans.insert(
                ino,
                RetainedObject {
                    identity,
                    directory_parent,
                    linkable_tmpfile: false,
                    awaiting_tmpfile_finalizer: false,
                },
            );
        }
    }

    pub(super) fn linkable_tmpfile(
        &self,
        ino: InodeNumber,
        generation: u64,
    ) -> Result<ZfsUnlinkedObject> {
        let retained = self
            .writer
            .as_ref()
            .and_then(|writer| writer.orphans.get(&ino))
            .filter(|retained| retained.linkable_tmpfile)
            .ok_or_else(|| FfsError::NotFound("linkable ZPL temporary file".into()))?;
        if retained.identity.generation != generation
            || self.head.nodes.get(&ino).map(|node| node.object) != Some(retained.identity.object)
        {
            return Err(errno(libc::ESTALE));
        }
        Ok(retained.identity)
    }

    pub(super) fn forget_linked_tmpfile(&mut self, ino: InodeNumber) {
        if let Some(writer) = &mut self.writer {
            writer.orphans.remove(&ino);
        }
    }

    pub(super) fn reap_closed_orphan(&mut self, cx: &Cx, ino: InodeNumber) -> Result<bool> {
        let mut next = Some(ino);
        let mut reclaimed = false;
        // Every successful iteration removes an orphan before following its
        // former parent. No recursive stack or unbounded retry is needed.
        while let Some(current) = next {
            if self.has_lifetime_references(current) {
                break;
            }
            let Some(orphan) = self
                .writer
                .as_ref()
                .and_then(|writer| writer.orphans.get(&current))
                .copied()
            else {
                break;
            };
            // The last live reference has gone, even if native reclamation
            // needs a later retry. Consume temporary-file linkability now and
            // let periodic cleanup retry an attribute-only finalization.
            if let Some(retained) = self
                .writer
                .as_mut()
                .and_then(|writer| writer.orphans.get_mut(&current))
            {
                retained.linkable_tmpfile = false;
                retained.awaiting_tmpfile_finalizer = false;
            }
            self.mutate(cx, |engine, dataset| {
                engine.reap_unlinked_file(cx, dataset, orphan.identity)
            })?;
            if let Some(writer) = &mut self.writer {
                writer.orphans.remove(&current);
            }
            reclaimed = true;
            next = orphan.directory_parent;
        }
        Ok(reclaimed)
    }

    pub(super) fn reap_closed_orphans(&mut self, cx: &Cx) -> Result<()> {
        let pending: Vec<_> = self.writer.as_ref().map_or_else(Vec::new, |writer| {
            writer
                .orphans
                .iter()
                .filter(|(_, orphan)| !orphan.awaiting_tmpfile_finalizer)
                .map(|(&ino, _)| ino)
                .collect()
        });
        for ino in pending {
            self.reap_closed_orphan(cx, ino)?;
        }
        Ok(())
    }

    /// Finish only the cache and reply work after a known native commit.
    /// Cancellation remains pending outside this scope; it cannot turn a
    /// durable mutation into a retryable EINTR while its reply is formed.
    pub(super) fn publish_committed<T>(
        &mut self,
        cx: &Cx,
        publish: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let result = cx.masked(|| publish(self));
        if result.is_err() {
            // Native persistence already succeeded. An unreadable result must
            // not fall back to the predecessor view or continue mutating it.
            self.recovery_required = true;
        }
        result
    }

    pub(super) fn next_open_handle(&self) -> Result<u64> {
        let writer = self.writer.as_ref().ok_or(FfsError::ReadOnly)?;
        if writer.handles.len() >= MAX_OPEN_HANDLES || writer.next_handle == u64::MAX {
            return Err(errno(libc::EMFILE));
        }
        Ok(writer.next_handle)
    }

    pub(super) fn publish_open_handle(&mut self, ino: InodeNumber, handle: u64) {
        if let Some(writer) = &mut self.writer {
            writer.handles.insert(handle, ino);
            *writer.counts.entry(ino).or_default() += 1;
            writer.next_handle += 1;
        }
    }

    pub(super) fn release_open_handle(&mut self, request: ReleaseRequest) -> Result<()> {
        let Some(writer) = &mut self.writer else {
            return Ok(());
        };
        if writer.handles.get(&request.fh) != Some(&request.ino) {
            return Err(errno(libc::EBADF));
        }
        let count = writer
            .counts
            .get_mut(&request.ino)
            .ok_or_else(|| errno(libc::EIO))?;
        *count = count.checked_sub(1).ok_or_else(|| errno(libc::EIO))?;
        if *count == 0 {
            writer.counts.remove(&request.ino);
        }
        writer.handles.remove(&request.fh);
        Ok(())
    }

    pub(super) fn validate_handle(&self, ino: InodeNumber, fh: u64) -> Result<()> {
        if fh != 0
            && self
                .writer
                .as_ref()
                .is_some_and(|writer| writer.handles.get(&fh) != Some(&ino))
        {
            return Err(errno(libc::EBADF));
        }
        Ok(())
    }

    pub(super) fn sync(&self, cx: &Cx) -> Result<()> {
        if let Some(writer) = &self.writer {
            // The engine checks cancellation before each member. Once every
            // barrier succeeds, preserve that result without a reply checkpoint.
            return writer.engine.sync_devices(cx);
        }
        checkpoint(cx)
    }
}
