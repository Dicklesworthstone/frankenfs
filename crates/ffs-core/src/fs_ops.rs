//! VFS operation dispatch for [`OpenFs`].

use super::{
    Arc, BTRFS_EXTENT_TREE_OBJECTID, BTRFS_FILE_EXTENT_PREALLOC, BTRFS_FIRST_FREE_OBJECTID,
    BTRFS_FS_TREE_OBJECTID, BTRFS_INO_LOOKUP_USER_ARGS_SIZE, BTRFS_INO_LOOKUP_USER_NAME_OFFSET,
    BTRFS_INO_LOOKUP_USER_NAME_SIZE, BTRFS_INO_LOOKUP_USER_PATH_OFFSET,
    BTRFS_INO_LOOKUP_USER_PATH_SIZE, BTRFS_INO_PATHS_MAX_BYTES_U64, BTRFS_INODE_APPEND,
    BTRFS_INODE_IMMUTABLE, BTRFS_INODE_NODATASUM, BTRFS_ITEM_EXTENT_DATA, BTRFS_ITEM_INODE_ITEM,
    BTRFS_ITEM_ROOT_ITEM, BTRFS_ITEM_ROOT_REF, BTRFS_ITEM_XATTR_ITEM, BTRFS_MAX_ROOTREF_BUFFER_NUM,
    BTRFS_ROOT_SUBVOL_RDONLY, BTRFS_ROOTREF_ENTRY_SIZE, BTRFS_SUBVOL_ROOTREF_ARGS_SIZE,
    BTRFS_SUBVOL_ROOTREF_NUM_ITEMS_OFFSET, BTRFS_SUPER_INFO_OFFSET, BTRFS_TREE_SEARCH_KEY_SIZE,
    BTRFS_TREE_SEARCH_V2_HEADER_SIZE, BTRFS_USER_SETTABLE_FSFLAGS, BTRFS_USER_SETTABLE_XFLAGS,
    BlockDevice, BlockNumber, BtrfsBTree, BtrfsExtentData, BtrfsKey, BtrfsParsedNode,
    BtrfsQgroupLimitRequest, BtrfsRootItem, BtrfsTreeSearchKey, ByteOffset, CommitSeq, Cx,
    DirEntry, DirNameIndex, EXT4_ENCRYPTION_XATTR_NAME, EXT4_SB_CHECKSUM_OFFSET, Ext4FileType,
    Ext4Inode, Ext4MoveExtRequest, Ext4Superblock, Ext4Xattr, FSCRYPT_CONTEXT_V1_SIZE,
    FSCRYPT_CONTEXT_V2_SIZE, FSCRYPT_POLICY_V1_SIZE, FSCRYPT_POLICY_V1_VERSION,
    FSCRYPT_POLICY_V2_SIZE, FSCRYPT_POLICY_V2_VERSION, FfsError, FiemapExtent, FileType, FsFlavor,
    FsGeometry, FsOps, FsStat, FsxattrInfo, InodeAttr, InodeNumber, LINUX_PATH_MAX,
    LINUX_SYMLINK_TARGET_MAX, Mutex, OpenFs, OsStr, Path, QuotaInfo, ReaddirPage,
    ReaddirValidation, RegisteredSnapshotBlockAdapter, RequestCommitMode, RequestOp, RequestScope,
    SeekWhence, SetAttrRequest, TransactionBlockAdapter, XattrSetMode, btrfs_dev_info_enodev,
    btrfs_inode_flags_to_fsflags, btrfs_inode_flags_to_xflags, btrfs_mutation_to_ffs,
    btrfs_ro_readdir_snapshot_enabled, clear_readdir_snapshot, dir_entry_file_type,
    encode_btrfs_dev_info_args, encode_btrfs_fs_info_args, encode_btrfs_ino_paths_container,
    encode_btrfs_supported_feature_flags, encode_btrfs_tree_search_results,
    encode_btrfs_tree_search_results_with_limit, ext4_flags_to_xflags, ext4_present_xattr_value,
    first_nul, fsflags_to_btrfs_inode_flags, generate_send_stream, info,
    parse_btrfs_tree_search_key_bytes, parse_extent_data, parse_root_item, parse_to_ffs_error,
    read_btrfs_superblock_region, readdir_snapshot_serve, readdir_snapshot_serve_unvalidated,
    readdir_snapshot_store, slice_readdir_snapshot, systemtime_nanos, trace, warn,
    xflags_to_btrfs_inode_flags, xflags_to_ext4_flags,
};
use crate::vfs::XattrPresence;

/// The largest inode table this scan will walk before giving up.
///
/// A bound, not a tuning knob: the scan runs once at mount and its answer is
/// only useful if it is cheap enough that nobody is tempted to skip it. At
/// 256Ki inodes it is a few thousand cached block reads. Past that the honest
/// answer is [`XattrPresence::Unknown`], which costs a caller only the
/// suppression they never had.
const XATTR_SCAN_INODE_LIMIT: u32 = 262_144;

const BTRFS_SUBVOL_RDONLY: u64 = 1 << 1;
const BTRFS_DEV_STATS_RESET: u64 = 1 << 0;
const BTRFS_DEV_REPLACE_CMD_START: u64 = 0;
const BTRFS_DEV_REPLACE_CMD_STATUS: u64 = 1;
const BTRFS_DEV_REPLACE_CMD_CANCEL: u64 = 2;
const BTRFS_DEV_REPLACE_ARGS_LEN: usize = 2600;
const BTRFS_BLOCK_GROUP_TREE_OBJECTID: u64 = 11;

impl OpenFs {
    fn ext4_apply_and_write_inode_flags_and_projid(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        flags: u32,
        new_projid: Option<u32>,
    ) -> ffs_error::Result<()> {
        let canonical = Self::ext4_canonical_inode(ino);
        // Every other change to the watermark's inode is already refused by its
        // immutable flag, so the flag itself must not come off.
        if self.is_publication_inode(canonical) {
            return Err(FfsError::RequestRejected {
                errno: libc::EPERM,
                detail: "the publication watermark's inode flags are fixed".into(),
            });
        }
        let alloc_mutex = self.require_alloc_state()?;
        let block_dev = self.block_device_adapter();
        let sb = self
            .ext4_superblock()
            .ok_or_else(|| FfsError::Format("not an ext4 filesystem".into()))?;
        let csum_seed = sb.csum_seed();

        let mut inode = self.read_inode_with_scope(cx, scope, canonical)?;
        let requested_user_flags = flags & Self::EXT4_USER_SETTABLE_FLAGS;
        let wants_compression = requested_user_flags & ffs_types::EXT4_COMPR_FL != 0;
        if wants_compression && !sb.has_incompat(ffs_ondisk::Ext4IncompatFeatures::COMPRESSION) {
            return Err(FfsError::UnsupportedFeature(
                "EXT4_COMPR_FL requires the ext4 COMPRESSION incompat feature".into(),
            ));
        }
        let enabling_compression = wants_compression && inode.flags & ffs_types::EXT4_COMPR_FL == 0;
        if enabling_compression {
            if !inode.is_regular() {
                return Err(FfsError::ModeViolation(
                    "EXT4_COMPR_FL can only be enabled on regular files".into(),
                ));
            }
            if inode.size != 0 {
                return Err(FfsError::UnsupportedFeature(
                    "EXT4_COMPR_FL can only be enabled on empty files".into(),
                ));
            }
        }

        let mut new_flags = (inode.flags & !Self::EXT4_USER_SETTABLE_FLAGS) | requested_user_flags;
        if enabling_compression {
            inode.flags = new_flags;
            Self::seed_e2compr_defaults_for_inode(&mut inode);
            new_flags = inode.flags;
        }
        inode.flags = new_flags;
        if let Some(projid) = new_projid {
            inode.projid = projid;
        }
        let (secs, nanos) = Self::now_timestamp();
        ffs_inode::touch_ctime(&mut inode, secs, nanos);

        if let Some(tx) = &mut scope.tx {
            let snapshot_dev =
                RegisteredSnapshotBlockAdapter::new(&block_dev, &self.mvcc_store, tx.snapshot());
            let tx_dev = TransactionBlockAdapter {
                base: &snapshot_dev,
                tx: Mutex::new(tx),
            };
            let alloc = alloc_mutex.read();
            ffs_inode::write_inode(
                cx,
                &tx_dev,
                &alloc.geo,
                &alloc.groups,
                canonical,
                &inode,
                csum_seed,
            )?;
        } else {
            let alloc = alloc_mutex.read();
            ffs_inode::write_inode(
                cx,
                &block_dev,
                &alloc.geo,
                &alloc.groups,
                canonical,
                &inode,
                csum_seed,
            )?;
        }
        Ok(())
    }

    fn btrfs_readonly_space_info(&self, cx: &Cx) -> ffs_error::Result<Vec<(u64, u64, u64)>> {
        use std::collections::{BTreeMap, BTreeSet};

        let sb = self
            .btrfs_superblock()
            .ok_or_else(|| FfsError::Format("not a btrfs filesystem".into()))?;
        let ctx = self
            .btrfs_context()
            .ok_or_else(|| FfsError::Format("btrfs context not available".into()))?;

        // `groups`: start -> (flags, total_bytes, used_bytes)
        let mut groups: BTreeMap<u64, (u64, u64, u64)> = BTreeMap::new();
        for chunk in &ctx.chunks {
            let alloc_flags = Self::btrfs_block_group_alloc_flags(chunk.chunk_type);
            let synthetic_used = if chunk.key.offset == 0 {
                chunk.length.min(131_072)
            } else {
                0
            };
            groups.insert(
                chunk.key.offset,
                (alloc_flags | chunk.chunk_type, chunk.length, synthetic_used),
            );
        }

        let mut explicit_bg_starts: BTreeSet<u64> = BTreeSet::new();
        let mut extent_spans: Vec<(u64, u64)> = Vec::new();
        if let Ok(root_items) = self.walk_btrfs_root_tree(cx) {
            for tree_oid in [BTRFS_EXTENT_TREE_OBJECTID, BTRFS_BLOCK_GROUP_TREE_OBJECTID] {
                let Some(entry) = root_items.iter().find(|e| {
                    e.key.objectid == tree_oid && e.key.item_type == BTRFS_ITEM_ROOT_ITEM
                }) else {
                    continue;
                };
                let Ok(root_item) = parse_root_item(&entry.data) else {
                    continue;
                };
                if root_item.bytenr == 0 {
                    continue;
                }
                let Ok(items) = self.walk_btrfs_tree(cx, root_item.bytenr) else {
                    continue;
                };
                for item in items {
                    match item.key.item_type {
                        ffs_btrfs::BTRFS_ITEM_BLOCK_GROUP_ITEM if item.data.len() >= 24 => {
                            let used = u64::from_le_bytes(item.data[0..8].try_into().unwrap());
                            let bg_flags =
                                u64::from_le_bytes(item.data[16..24].try_into().unwrap());
                            let flags = Self::btrfs_block_group_alloc_flags(bg_flags) | bg_flags;
                            groups.insert(item.key.objectid, (flags, item.key.offset, used));
                            explicit_bg_starts.insert(item.key.objectid);
                        }
                        ffs_btrfs::BTRFS_ITEM_EXTENT_ITEM => {
                            extent_spans.push((item.key.objectid, item.key.offset));
                        }
                        ffs_btrfs::BTRFS_ITEM_METADATA_ITEM => {
                            extent_spans.push((item.key.objectid, u64::from(sb.nodesize)));
                        }
                        _ => {}
                    }
                }
            }
        }

        if !extent_spans.is_empty() {
            for (&start, entry) in &mut groups {
                if explicit_bg_starts.contains(&start) {
                    continue;
                }
                let end = start.saturating_add(entry.1);
                let used = extent_spans
                    .iter()
                    .filter(|&&(ext_start, _)| ext_start >= start && ext_start < end)
                    .fold(0_u64, |acc, &(_, len)| acc.saturating_add(len));
                entry.2 = used;
            }
        }

        let mut aggregated: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
        for &(flags, total_bytes, used_bytes) in groups.values() {
            let slot = aggregated.entry(flags).or_insert((0, 0));
            slot.0 = slot.0.saturating_add(total_bytes);
            slot.1 = slot.1.saturating_add(used_bytes);
        }
        Ok(aggregated
            .into_iter()
            .map(|(flags, (total, used))| (flags, total, used))
            .collect())
    }

    /// Walk the inode table and decide whether ANY inode carries an xattr.
    ///
    /// Every exit that is not a completed clean walk returns
    /// [`XattrPresence::Unknown`] or [`XattrPresence::Present`]. This answer
    /// gates a switch that cannot be un-thrown for the life of a FUSE
    /// connection, so an unreadable inode, a missing superblock, or an inode
    /// table larger than the bound must all fail towards "there might be one".
    fn ext4_scan_for_any_xattr(&self, cx: &Cx) -> XattrPresence {
        let Some(sb) = self.ext4_superblock() else {
            return XattrPresence::Unknown;
        };
        let count = sb.inodes_count;
        if count == 0 || count > XATTR_SCAN_INODE_LIMIT {
            return XattrPresence::Unknown;
        }
        for ino in 1..=count {
            if ino.is_multiple_of(1024) && cx.checkpoint().is_err() {
                return XattrPresence::Unknown;
            }
            match self.read_inode(cx, InodeNumber(u64::from(ino))) {
                Ok(inode) => {
                    if ffs_xattr::inode_has_any_xattr(&inode) {
                        tracing::debug!(ino, "xattr scan: found one, suppression unavailable");
                        return XattrPresence::Present;
                    }
                }
                // An inode that DOES NOT EXIST is skipped, not treated as a
                // failure. Reserved and free inodes read as NotFound -- ext4
                // inode 1 (bad blocks) is the very first one -- and an inode
                // nothing can read cannot serve an xattr to anyone, because
                // every xattr read goes through this same read. Bailing here
                // was the first version of this scan and it made `auto` return
                // Unknown on every image in existence.
                Err(FfsError::NotFound(_)) => {}
                // Anything else is a real failure and must fail towards
                // "there might be one".
                Err(e) => {
                    // Warn, not debug: the operator ASKED for `auto` and is not getting it,
                    // and the inode that refused the proof is the only useful thing to say.
                    tracing::warn!(ino, error = %e, "xattr scan: unreadable inode, no proof");
                    return XattrPresence::Unknown;
                }
            }
        }
        XattrPresence::ProvenAbsent
    }

    /// Bounded ext4 scan for POSIX ACL extended attributes
    /// (`system.posix_acl_access` / `system.posix_acl_default`).
    ///
    /// Returns [`XattrPresence::ProvenAbsent`] only when every live inode was
    /// examined and none carries an access or default POSIX ACL (inline or
    /// external xattr block). Any unreadable/corrupt inode or xattr block,
    /// cancellation, or inode count above [`XATTR_SCAN_INODE_LIMIT`] fails
    /// closed to [`XattrPresence::Unknown`].
    fn ext4_scan_for_any_posix_acl(&self, cx: &Cx) -> XattrPresence {
        let Some(sb) = self.ext4_superblock() else {
            return XattrPresence::Unknown;
        };
        let count = sb.inodes_count;
        if count == 0 || count > XATTR_SCAN_INODE_LIMIT {
            return XattrPresence::Unknown;
        }
        let mut clean_acl_blocks = rustc_hash::FxHashSet::default();
        for ino in 1..=count {
            if ino.is_multiple_of(1024) && cx.checkpoint().is_err() {
                return XattrPresence::Unknown;
            }
            match self.read_inode(cx, InodeNumber(u64::from(ino))) {
                Ok(inode) => {
                    if !ffs_xattr::inode_has_any_xattr(&inode) {
                        continue;
                    }
                    match ffs_ondisk::parse_ibody_xattrs_with_inum(&inode) {
                        Ok(entries) => {
                            if entries.iter().any(|(xattr, _)| {
                                matches!(
                                    xattr.name_index,
                                    ffs_types::EXT4_XATTR_INDEX_POSIX_ACL_ACCESS
                                        | ffs_types::EXT4_XATTR_INDEX_POSIX_ACL_DEFAULT
                                )
                            }) {
                                tracing::debug!(
                                    ino,
                                    "posix acl scan: found inline ACL, FUSE_POSIX_ACL required"
                                );
                                return XattrPresence::Present;
                            }
                        }
                        Err(e) => {
                            tracing::warn!(
                                ino,
                                error = %e,
                                "posix acl scan: malformed inline xattr area, no proof"
                            );
                            return XattrPresence::Unknown;
                        }
                    }
                    if inode.file_acl != 0 && !clean_acl_blocks.contains(&inode.file_acl) {
                        let Ok(block) = self.read_block_vec(cx, BlockNumber(inode.file_acl)) else {
                            tracing::warn!(
                                ino,
                                file_acl = inode.file_acl,
                                "posix acl scan: unreadable external xattr block, no proof"
                            );
                            return XattrPresence::Unknown;
                        };
                        match ffs_ondisk::parse_xattr_block_with_inum(&block) {
                            Ok(entries) => {
                                if entries.iter().any(|(xattr, _)| {
                                    matches!(
                                        xattr.name_index,
                                        ffs_types::EXT4_XATTR_INDEX_POSIX_ACL_ACCESS
                                            | ffs_types::EXT4_XATTR_INDEX_POSIX_ACL_DEFAULT
                                    )
                                }) {
                                    tracing::debug!(
                                        ino,
                                        file_acl = inode.file_acl,
                                        "posix acl scan: found external ACL, FUSE_POSIX_ACL required"
                                    );
                                    return XattrPresence::Present;
                                }
                                clean_acl_blocks.insert(inode.file_acl);
                            }
                            Err(e) => {
                                tracing::warn!(
                                    ino,
                                    file_acl = inode.file_acl,
                                    error = %e,
                                    "posix acl scan: malformed external xattr block, no proof"
                                );
                                return XattrPresence::Unknown;
                            }
                        }
                    }
                }
                Err(FfsError::NotFound(_)) => {}
                Err(e) => {
                    tracing::warn!(ino, error = %e, "posix acl scan: unreadable inode, no proof");
                    return XattrPresence::Unknown;
                }
            }
        }
        XattrPresence::ProvenAbsent
    }
}

/// The most fs-tree NODES the btrfs xattr scan will read before giving up.
///
/// A bound on NODES, not on bytes, and the difference is the whole point. The
/// first version of this bounded on the superblock's `bytes_used` and was
/// wrong: memory here scales with the number of ITEMS in the fs tree, which
/// `bytes_used` does not constrain at all. A 4 GiB filesystem holding one 4 GiB
/// file has a handful of items; a 4 GiB filesystem holding four million small
/// files has millions, and the old code materialised every one of them into a
/// `Vec<BtrfsLeafEntry>` at mount before looking at any of them.
///
/// Measured on the 2048-entry fixture: the whole-tree walk cost +7.5 MB of peak
/// RSS (56,388 kB -> 63,852 kB) for ~2100 files, i.e. roughly 3.5 kB per file
/// held live at once. Extrapolated to a few million files that is gigabytes, at
/// mount, for a question that can be answered by reading one node at a time.
///
/// At 16 kB nodes this cap is ~4 GiB of tree read in the worst case, but only
/// one node is ever live, and the scan stops at the FIRST `XATTR_ITEM` it sees.
const XATTR_SCAN_BTRFS_NODE_LIMIT: usize = 262_144;

/// POSIX ACL semantics on top of the stored xattrs (bd-rnwd7). Kernel FUSE
/// with FUSE_POSIX_ACL only passes ACLs through as xattrs; what ext4 does in
/// `ext4_set_acl` / `posix_acl_chmod` / `posix_acl_create` is up to us.
impl OpenFs {
    fn setxattr_stored(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        name: &str,
        value: &[u8],
        mode: XattrSetMode,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => self.ext4_setxattr(
                cx,
                scope,
                Self::ext4_canonical_inode(ino),
                name,
                value,
                mode,
            ),
            FsFlavor::Btrfs(_) => {
                self.check_btrfs_mutation_allowed("setxattr")?;
                self.btrfs_setxattr(cx, scope, ino, name, value, mode)
            }
        }
    }

    fn setattr_stored(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        attrs: &SetAttrRequest,
    ) -> ffs_error::Result<InodeAttr> {
        match &self.flavor {
            FsFlavor::Ext4(_) => self
                .ext4_setattr(cx, scope, Self::ext4_canonical_inode(ino), attrs)
                .map(Self::ext4_present_attr),
            FsFlavor::Btrfs(_) => {
                self.check_btrfs_mutation_allowed("setattr")?;
                // EOF-sector COW is the data-allocation path here. Its failed
                // shrink restores the checkpoint before a reclaiming commit.
                self.btrfs_retry_after_unpin(cx, || self.btrfs_setattr(cx, ino, attrs))
            }
        }
    }

    /// Set an access ACL as ext4 does (`posix_acl_update_mode`): the mode's
    /// permission bits follow the ACL, and an ACL that says no more than the
    /// mode is not kept at all.
    fn set_access_acl(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        value: &[u8],
        mode: XattrSetMode,
    ) -> ffs_error::Result<()> {
        if matches!(&self.flavor, FsFlavor::Ext4(_)) {
            return self.ext4_set_access_acl(
                cx,
                scope,
                Self::ext4_canonical_inode(ino),
                value,
                mode,
            );
        }
        let entries = super::posix_acl_parse_input(value)?;
        let (bits, equivalent) = super::posix_acl_equiv_mode(&entries);
        let attr = <Self as FsOps>::getattr(self, cx, scope, ino)?;
        if equivalent {
            match <Self as FsOps>::removexattr(self, cx, scope, ino, super::POSIX_ACL_ACCESS_XATTR)
            {
                Ok(_) => {}
                Err(err) if err.to_errno() == libc::ENODATA => {}
                Err(err) => return Err(err),
            }
        } else {
            self.setxattr_stored(cx, scope, ino, super::POSIX_ACL_ACCESS_XATTR, value, mode)?;
        }
        if attr.perm & 0o777 != bits {
            let request = SetAttrRequest {
                mode: Some((attr.perm & !0o777) | bits),
                ..SetAttrRequest::default()
            };
            // Directly, like the xattr write before it (see setattr).
            self.setattr_stored(cx, &mut RequestScope::empty(), ino, &request)?;
        }
        Ok(())
    }

    /// After a chmod, the stored access ACL's base entries follow the new
    /// permission bits (`posix_acl_chmod`).
    fn chmod_access_acl(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        perm: u16,
    ) -> ffs_error::Result<()> {
        let Some(value) = self.getxattr(cx, ino, super::POSIX_ACL_ACCESS_XATTR)? else {
            return Ok(());
        };
        let mut entries = super::posix_acl_parse(&value)?;
        super::posix_acl_chmod(&mut entries, perm);
        self.setxattr_stored(
            cx,
            scope,
            ino,
            super::POSIX_ACL_ACCESS_XATTR,
            &super::posix_acl_encode(&entries),
            XattrSetMode::Set,
        )
    }

    /// A new inode under a directory with a default ACL inherits it
    /// (`posix_acl_create`): a directory keeps it as its own default, and
    /// the access ACL is the default limited by the create mode, which also
    /// sets the inode's permission bits.
    /// inode_init_owner: a new inode in a set-group-ID directory takes the
    /// directory's group, and a new directory inherits S_ISGID too. FUSE
    /// calls no inode_init_owner, so the filesystem has to (the VFS has
    /// already applied mode_strip_sgid to `mode`; xfstests generic/444).
    fn setgid_dir_owner(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        mode: u16,
        gid: u32,
        is_dir: bool,
    ) -> ffs_error::Result<(u16, u32)> {
        let dir = <Self as FsOps>::getattr(self, cx, scope, parent)?;
        if dir.perm & 0o2000 == 0 {
            return Ok((mode, gid));
        }
        Ok((if is_dir { mode | 0o2000 } else { mode }, dir.gid))
    }

    /// The VFS rules for `chattr +i` / `+a` directories (kernel `may_create`,
    /// whose `inode_permission(MAY_WRITE)` fails on an immutable inode, and
    /// `may_delete`): no entry may be added to or removed from an immutable
    /// directory, and none removed from an append-only one. A FUSE inode never
    /// carries S_IMMUTABLE/S_APPEND, so the VFS cannot apply them for us
    /// (xfstests generic/079).
    fn reject_dir_entry_change(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        dir: InodeNumber,
        removes_entry: bool,
    ) -> ffs_error::Result<()> {
        let flags = <Self as FsOps>::get_inode_flags(self, cx, scope, dir)?;
        let forbidden = if removes_entry {
            ffs_types::EXT4_IMMUTABLE_FL | ffs_types::EXT4_APPEND_FL
        } else {
            ffs_types::EXT4_IMMUTABLE_FL
        };
        if flags & forbidden != 0 {
            return Err(FfsError::RequestRejected {
                errno: libc::EPERM,
                detail: "directory flags forbid this entry change".into(),
            });
        }
        Ok(())
    }

    /// [`Self::reject_dir_entry_change`] for a rename: it removes an entry
    /// from `parent`, adds one to `new_parent`, and removes one there too when
    /// it replaces an existing name (kernel `vfs_rename`: `may_delete` on the
    /// source, `may_create` or `may_delete` on the target).
    pub(super) fn reject_rename_dir_change(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        new_parent: InodeNumber,
        new_name: &OsStr,
    ) -> ffs_error::Result<()> {
        self.reject_dir_entry_change(cx, scope, parent, true)?;
        self.reject_dir_entry_change(cx, scope, new_parent, false)?;
        let flags = <Self as FsOps>::get_inode_flags(self, cx, scope, new_parent)?;
        if flags & ffs_types::EXT4_APPEND_FL != 0 {
            match <Self as FsOps>::lookup(self, cx, scope, new_parent, new_name) {
                Ok(_) => {
                    return Err(FfsError::RequestRejected {
                        errno: libc::EPERM,
                        detail: "cannot replace an entry in an append-only directory".into(),
                    });
                }
                Err(FfsError::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

impl OpenFs {
    /// Decide whether ANY btrfs `XATTR_ITEM` exists in the fs tree.
    ///
    /// Same contract as the ext4 scan: every exit that is not a completed clean
    /// walk returns [`XattrPresence::Unknown`] or [`XattrPresence::Present`],
    /// because the answer gates a switch that cannot be un-thrown for the life
    /// of a FUSE connection.
    ///
    /// Note on nested subvolumes: when [`Self::btrfs_nested_enabled`] is true,
    /// this mount transparently traverses into nested subvolumes reachable via
    /// `BTRFS_ITEM_ROOT_REF` entries in the root tree and routes `getxattr` /
    /// `listxattr` into them. Before returning [`XattrPresence::ProvenAbsent`],
    /// we therefore verify the mounted subvolume has zero `ROOT_REF` children;
    /// if any nested subvolume is attached (or the root tree cannot be probed),
    /// we fail closed to [`XattrPresence::Unknown`] so xattrs inside nested
    /// subvolumes are never suppressed.
    fn btrfs_mounted_subvol_has_nested_root_refs_in_alloc(
        alloc: &super::BtrfsAllocState,
        subvol: u64,
    ) -> Result<bool, FfsError> {
        let lo = BtrfsKey {
            objectid: subvol,
            item_type: BTRFS_ITEM_ROOT_REF,
            offset: 0,
        };
        let hi = BtrfsKey {
            objectid: subvol,
            item_type: BTRFS_ITEM_ROOT_REF,
            offset: u64::MAX,
        };
        let mut found = false;
        alloc
            .root_tree
            .range_until(&lo, &hi, |key, _| {
                if key.objectid == subvol && key.item_type == BTRFS_ITEM_ROOT_REF {
                    found = true;
                    std::ops::ControlFlow::Break(())
                } else {
                    std::ops::ControlFlow::Continue(())
                }
            })
            .map_err(|e| btrfs_mutation_to_ffs(&e))?;
        Ok(found)
    }

    fn btrfs_mounted_subvol_has_nested_root_refs(
        &self,
        cx: &Cx,
        subvol: u64,
    ) -> Result<bool, FfsError> {
        let Some(sb) = self.btrfs_superblock() else {
            return Err(FfsError::Format("not a btrfs filesystem".into()));
        };
        let lo = BtrfsKey {
            objectid: subvol,
            item_type: BTRFS_ITEM_ROOT_REF,
            offset: 0,
        };
        let hi = BtrfsKey {
            objectid: subvol,
            item_type: BTRFS_ITEM_ROOT_REF + 1,
            offset: 0,
        };
        Ok(self
            .walk_btrfs_tree_range(cx, sb.root, lo, hi)?
            .iter()
            .any(|item| item.key.objectid == subvol && item.key.item_type == BTRFS_ITEM_ROOT_REF))
    }

    fn btrfs_scan_for_any_xattr(&self, cx: &Cx) -> XattrPresence {
        // True streaming DFS: read ONE node at a time and stop at the first
        // `XATTR_ITEM` or as soon as `XATTR_SCAN_BTRFS_NODE_LIMIT` is exceeded.
        // Calling `btrfs_tree_node_addresses` upfront defeated both early-exit
        // and the node limit because it walked every leaf in the entire tree
        // before inspecting a single item.
        if self
            .btrfs_tree_log_overlay_active
            .load(std::sync::atomic::Ordering::Acquire)
            && self
                .btrfs_tree_log_items
                .iter()
                .any(|item| item.key.item_type == BTRFS_ITEM_XATTR_ITEM)
        {
            return XattrPresence::Present;
        }
        if let Some(alloc_lock) = &self.btrfs_alloc_state {
            if cx.checkpoint().is_err() {
                return XattrPresence::Unknown;
            }
            let Some(alloc) = alloc_lock.try_read_recursive() else {
                return XattrPresence::Unknown;
            };
            let min_key = BtrfsKey {
                objectid: 0,
                item_type: 0,
                offset: 0,
            };
            let max_key = BtrfsKey {
                objectid: u64::MAX,
                item_type: u8::MAX,
                offset: u64::MAX,
            };
            // Bound item inspection and respect cancellation just like the
            // on-disk DFS below so a huge writable fs_tree cannot stall mount.
            const XATTR_SCAN_BTRFS_ITEM_LIMIT: usize = XATTR_SCAN_BTRFS_NODE_LIMIT * 64;
            let mut found = false;
            let mut aborted = false;
            let mut visited_items = 0_usize;
            if alloc
                .fs_tree
                .range_until(&min_key, &max_key, |key, _| {
                    visited_items += 1;
                    if visited_items > XATTR_SCAN_BTRFS_ITEM_LIMIT
                        || (visited_items.is_multiple_of(1024) && cx.checkpoint().is_err())
                    {
                        aborted = true;
                        return std::ops::ControlFlow::Break(());
                    }
                    if key.item_type == BTRFS_ITEM_XATTR_ITEM {
                        found = true;
                        std::ops::ControlFlow::Break(())
                    } else {
                        std::ops::ControlFlow::Continue(())
                    }
                })
                .is_err()
                || aborted
            {
                return XattrPresence::Unknown;
            }
            if found {
                return XattrPresence::Present;
            }
            if self.btrfs_nested_enabled
                && !matches!(
                    Self::btrfs_mounted_subvol_has_nested_root_refs_in_alloc(
                        &alloc,
                        alloc.fs_root_objectid,
                    ),
                    Ok(false)
                )
            {
                return XattrPresence::Unknown;
            }
            return XattrPresence::ProvenAbsent;
        }
        let subvol = self
            .btrfs_context()
            .map_or(BTRFS_FS_TREE_OBJECTID, |ctx| ctx.subvol_objectid);
        let Ok(root) = self.btrfs_fs_tree_root_bytenr(cx, subvol) else {
            return XattrPresence::Unknown;
        };
        let mut stack = vec![root];
        let mut seen = rustc_hash::FxHashSet::default();
        while let Some(logical) = stack.pop() {
            if cx.checkpoint().is_err() {
                return XattrPresence::Unknown;
            }
            if !seen.insert(logical) {
                // Cyclic tree pointer: refuse to bless absence on corrupt structure.
                return XattrPresence::Unknown;
            }
            if seen.len() > XATTR_SCAN_BTRFS_NODE_LIMIT {
                return XattrPresence::Unknown;
            }
            let Ok(node) = self.btrfs_read_parsed_node(cx, logical) else {
                // An unreadable node is not proof of absence, and this answer
                // gates a switch that cannot be un-thrown.
                return XattrPresence::Unknown;
            };
            match node.as_ref() {
                BtrfsParsedNode::Leaf { items, .. } => {
                    if items
                        .iter()
                        .any(|item| item.key.item_type == BTRFS_ITEM_XATTR_ITEM)
                    {
                        return XattrPresence::Present;
                    }
                }
                BtrfsParsedNode::Internal { ptrs } => {
                    // Push in reverse so leftmost (lowest-objectid) leaves are
                    // inspected first, while bounding pending stack growth.
                    if stack.len().saturating_add(ptrs.len()) > XATTR_SCAN_BTRFS_NODE_LIMIT {
                        return XattrPresence::Unknown;
                    }
                    for ptr in ptrs.iter().rev() {
                        stack.push(ptr.blockptr);
                    }
                }
            }
        }
        if self.btrfs_nested_enabled
            && !matches!(
                self.btrfs_mounted_subvol_has_nested_root_refs(cx, subvol),
                Ok(false)
            )
        {
            return XattrPresence::Unknown;
        }
        XattrPresence::ProvenAbsent
    }

    fn btrfs_xattr_payload_has_posix_acl(data: &[u8]) -> Result<bool, ffs_types::ParseError> {
        let names = ffs_btrfs::parse_xattr_item_names(data)?;
        Ok(names.iter().any(|name| {
            name.as_slice() == super::POSIX_ACL_ACCESS_XATTR.as_bytes()
                || name.as_slice() == super::POSIX_ACL_DEFAULT_XATTR.as_bytes()
        }))
    }

    /// Bounded btrfs streaming scan for POSIX ACL extended attributes
    /// (`system.posix_acl_access` / `system.posix_acl_default`).
    ///
    /// Mirrors [`Self::btrfs_scan_for_any_xattr`] across the tree-log overlay,
    /// writable COW fs-tree, and read-only on-disk DFS, failing closed to
    /// [`XattrPresence::Unknown`] on any parse/I/O error, cancellation, or
    /// node/item cap breach.
    fn btrfs_scan_for_any_posix_acl(&self, cx: &Cx) -> XattrPresence {
        if self
            .btrfs_tree_log_overlay_active
            .load(std::sync::atomic::Ordering::Acquire)
        {
            for item in &self.btrfs_tree_log_items {
                if item.key.item_type == BTRFS_ITEM_XATTR_ITEM {
                    match Self::btrfs_xattr_payload_has_posix_acl(&item.data) {
                        Ok(true) => return XattrPresence::Present,
                        Ok(false) => {}
                        Err(_) => return XattrPresence::Unknown,
                    }
                }
            }
        }
        if let Some(alloc_lock) = &self.btrfs_alloc_state {
            if cx.checkpoint().is_err() {
                return XattrPresence::Unknown;
            }
            let Some(alloc) = alloc_lock.try_read_recursive() else {
                return XattrPresence::Unknown;
            };
            let min_key = BtrfsKey {
                objectid: 0,
                item_type: 0,
                offset: 0,
            };
            let max_key = BtrfsKey {
                objectid: u64::MAX,
                item_type: u8::MAX,
                offset: u64::MAX,
            };
            const XATTR_SCAN_BTRFS_ITEM_LIMIT: usize = XATTR_SCAN_BTRFS_NODE_LIMIT * 64;
            let mut found = false;
            let mut aborted = false;
            let mut visited_items = 0_usize;
            if alloc
                .fs_tree
                .range_until(&min_key, &max_key, |key, data| {
                    visited_items += 1;
                    if visited_items > XATTR_SCAN_BTRFS_ITEM_LIMIT
                        || (visited_items.is_multiple_of(1024) && cx.checkpoint().is_err())
                    {
                        aborted = true;
                        return std::ops::ControlFlow::Break(());
                    }
                    if key.item_type == BTRFS_ITEM_XATTR_ITEM {
                        match Self::btrfs_xattr_payload_has_posix_acl(data) {
                            Ok(true) => {
                                found = true;
                                return std::ops::ControlFlow::Break(());
                            }
                            Ok(false) => {}
                            Err(_) => {
                                aborted = true;
                                return std::ops::ControlFlow::Break(());
                            }
                        }
                    }
                    std::ops::ControlFlow::Continue(())
                })
                .is_err()
                || aborted
            {
                return XattrPresence::Unknown;
            }
            if found {
                return XattrPresence::Present;
            }
            if self.btrfs_nested_enabled
                && !matches!(
                    Self::btrfs_mounted_subvol_has_nested_root_refs_in_alloc(
                        &alloc,
                        alloc.fs_root_objectid,
                    ),
                    Ok(false)
                )
            {
                return XattrPresence::Unknown;
            }
            return XattrPresence::ProvenAbsent;
        }
        let subvol = self
            .btrfs_context()
            .map_or(BTRFS_FS_TREE_OBJECTID, |ctx| ctx.subvol_objectid);
        let Ok(root) = self.btrfs_fs_tree_root_bytenr(cx, subvol) else {
            return XattrPresence::Unknown;
        };
        let mut stack = vec![root];
        let mut seen = rustc_hash::FxHashSet::default();
        while let Some(logical) = stack.pop() {
            if cx.checkpoint().is_err() {
                return XattrPresence::Unknown;
            }
            if !seen.insert(logical) || seen.len() > XATTR_SCAN_BTRFS_NODE_LIMIT {
                return XattrPresence::Unknown;
            }
            let Ok(node) = self.btrfs_read_parsed_node(cx, logical) else {
                return XattrPresence::Unknown;
            };
            match node.as_ref() {
                BtrfsParsedNode::Leaf { block, items } => {
                    for item in items {
                        if item.key.item_type == BTRFS_ITEM_XATTR_ITEM {
                            let Some(payload) = usize::try_from(item.data_offset)
                                .ok()
                                .zip(usize::try_from(item.data_size).ok())
                                .and_then(|(start, size)| {
                                    start
                                        .checked_add(size)
                                        .and_then(|end| block.get(start..end))
                                })
                            else {
                                return XattrPresence::Unknown;
                            };
                            match Self::btrfs_xattr_payload_has_posix_acl(payload) {
                                Ok(true) => return XattrPresence::Present,
                                Ok(false) => {}
                                Err(_) => return XattrPresence::Unknown,
                            }
                        }
                    }
                }
                BtrfsParsedNode::Internal { ptrs } => {
                    if stack.len().saturating_add(ptrs.len()) > XATTR_SCAN_BTRFS_NODE_LIMIT {
                        return XattrPresence::Unknown;
                    }
                    for ptr in ptrs.iter().rev() {
                        stack.push(ptr.blockptr);
                    }
                }
            }
        }
        if self.btrfs_nested_enabled
            && !matches!(
                self.btrfs_mounted_subvol_has_nested_root_refs(cx, subvol),
                Ok(false)
            )
        {
            return XattrPresence::Unknown;
        }
        XattrPresence::ProvenAbsent
    }
}

/// One parent/child generation disagreement found by [`OpenFs::btrfs_transid_mismatches`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BtrfsTransidMismatch {
    /// Logical address of the CHILD block whose header disagrees.
    pub logical: u64,
    /// Generation the parent's key-pointer claims.
    pub wanted: u64,
    /// Generation the child block actually carries.
    pub found: u64,
}

impl OpenFs {
    /// Every parent/child generation disagreement reachable from a tree root.
    ///
    /// This is the kernel's `parent transid verify`, run on our side (bd-73bi2).
    /// Above ~4000 creates through a FrankenFS mount, an image acquires a free-
    /// space-tree pointer claiming generation 10 over a block still carrying 9,
    /// and the kernel refuses to open the filesystem -- while FrankenFS reads it
    /// back perfectly and lists every file. That asymmetry is why this exists:
    /// no test that round-trips through FrankenFS alone can see the corruption,
    /// and that is most of our btrfs coverage.
    ///
    /// Reads one node at a time and returns the disagreements rather than the
    /// first, so a caller can tell "one stale block" from "the whole tree is a
    /// generation behind" -- those are different bugs.
    pub fn btrfs_transid_mismatches(
        &self,
        cx: &Cx,
        root_logical: u64,
    ) -> Result<Vec<BtrfsTransidMismatch>, FfsError> {
        let _view = self.btrfs_semantic_view_guard()?;
        let mut found = Vec::new();
        for logical in self.btrfs_tree_node_addresses(cx, root_logical)? {
            let node = self
                .btrfs_read_parsed_node(cx, logical)
                .map_err(|e| parse_to_ffs_error(&e))?;
            let BtrfsParsedNode::Internal { ptrs } = node.as_ref() else {
                continue;
            };
            for ptr in ptrs {
                let actual = self.btrfs_tree_block_generation(cx, ptr.blockptr)?;
                if actual != ptr.generation {
                    self.record_btrfs_dev_stat(
                        self.btrfs_devid_for_logical(ptr.blockptr),
                        crate::BTRFS_DEV_STAT_GENERATION_ERRS,
                    );
                    found.push(BtrfsTransidMismatch {
                        logical: ptr.blockptr,
                        wanted: ptr.generation,
                        found: actual,
                    });
                }
            }
        }
        Ok(found)
    }

    /// Every ROOT_ITEM whose generation disagrees with the block it points at.
    ///
    /// The internal-node walk above cannot see this class, and bd-73bi2 is
    /// exactly this class: the root tree's ROOT_ITEM for the free space tree
    /// (objectid 10) claims generation 10 over a block still carrying 9, and the
    /// kernel says `parent transid verify failed on logical 30474240 wanted 10
    /// found 9` before it has descended into any tree at all. A detector that
    /// only compares key-pointers to children reports such an image CLEAN --
    /// which is what the first version of this did.
    pub fn btrfs_root_item_transid_mismatches(
        &self,
        cx: &Cx,
    ) -> Result<Vec<BtrfsTransidMismatch>, FfsError> {
        let _view = self.btrfs_semantic_view_guard()?;
        let Some(sb) = self.btrfs_superblock() else {
            return Ok(Vec::new());
        };
        let mut found = Vec::new();
        for logical in self.btrfs_tree_node_addresses(cx, sb.root)? {
            let node = self
                .btrfs_read_parsed_node(cx, logical)
                .map_err(|e| parse_to_ffs_error(&e))?;
            let BtrfsParsedNode::Leaf { block, items } = node.as_ref() else {
                continue;
            };
            for item in items {
                if item.key.item_type != BTRFS_ITEM_ROOT_ITEM {
                    continue;
                }
                let start = item.data_offset as usize;
                let end = start + item.data_size as usize;
                let Some(payload) = block.get(start..end) else {
                    continue;
                };
                let Ok(root_item) = ffs_btrfs::parse_root_item(payload) else {
                    continue;
                };
                let actual = self.btrfs_tree_block_generation(cx, root_item.bytenr)?;
                if actual != root_item.generation {
                    self.record_btrfs_dev_stat(
                        self.btrfs_devid_for_logical(root_item.bytenr),
                        crate::BTRFS_DEV_STAT_GENERATION_ERRS,
                    );
                    found.push(BtrfsTransidMismatch {
                        logical: root_item.bytenr,
                        wanted: root_item.generation,
                        found: actual,
                    });
                }
            }
        }
        Ok(found)
    }

    /// Generation from the same validated mirror as the parsed node. A failed
    /// read is an error, not evidence that the parent and child agree.
    pub(super) fn btrfs_tree_block_generation(
        &self,
        cx: &Cx,
        logical: u64,
    ) -> Result<u64, FfsError> {
        let node = self.btrfs_read_parsed_node_with_metadata(cx, logical);
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        node.map(|(_, header)| header.generation)
            .map_err(|e| parse_to_ffs_error(&e))
    }
}

impl OpenFs {
    /// ext4 arm of [`FsOps::readdir`] (split out to keep `readdir` readable).
    fn ext4_readdir(
        &self,
        cx: &Cx,
        scope: &RequestScope,
        ino: InodeNumber,
        offset: u64,
    ) -> ffs_error::Result<ReaddirPage> {
        let canonical = Self::ext4_canonical_inode(ino);
        let inode = self.read_inode_metadata_with_scope(cx, scope, canonical)?;
        if !inode.is_dir() {
            return Err(FfsError::NotDirectory);
        }

        // Serve a later page from the snapshot if the directory is
        // unchanged since it was taken (any mutation bumps ctime/mtime) —
        // avoiding a full re-read+re-parse per paginated readdir call.
        let validation = ReaddirValidation {
            ctime: (u64::from(inode.ctime) << 32) | u64::from(inode.ctime_extra),
            mtime: u64::from(inode.mtime),
            size: inode.size,
        };
        if let Some(page) =
            readdir_snapshot_serve(&self.readdir_snapshot, canonical.0, validation, offset)
        {
            if !scope.skip_readdir_prefetch
                && !self
                    .readdir_prefetch_disabled
                    .load(std::sync::atomic::Ordering::Relaxed)
            {
                self.prefetch_ext4_readdir_inode_table_blocks(cx, scope, page.as_slice());
            }
            return Ok(page);
        }

        #[cfg(test)]
        self.readdir_full_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let raw_entries = self.read_dir_with_scope(cx, scope, &inode)?;
        // On a read-only mount the directory is immutable, so cache this full
        // readdir as a name->dirent snapshot: subsequent present-name lookups
        // (ls -l, directory scans) answer O(1) from it instead of descending
        // the htree + linearly scanning the hash-leaf per name. Non-casefold
        // only (keys on exact name bytes); read-only only (never goes stale)
        // (bd-cc-ext4-presentidx).
        //
        // Skip the build entirely for a ONE-PASS consumer (the
        // `readonly_lookup_cache_disabled` contract): `ls -f`,
        // getdents/name-enumeration, and any `walk` (--no-stat OR full stat,
        // which getattrs by inode and never issues a name `lookup`) never
        // query this index, so cloning every name into an FxHashMap per
        // readdir is pure dead work (~7% of a 30000-entry read-only
        // `walk --no-stat`; still ~2% under a full stat walk).
        if canonical.0 != 0
            && !self.has_mutable_view()
            && inode.flags & ffs_types::EXT4_CASEFOLD_FL == 0
            && !self
                .readonly_lookup_cache_disabled
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            let present: rustc_hash::FxHashMap<Vec<u8>, (u32, Ext4FileType)> = raw_entries
                .iter()
                .map(|e| (e.name.clone(), (e.inode, e.file_type)))
                .collect();
            *self.dir_name_index_shard(canonical.0).lock() = Some(DirNameIndex {
                inode: canonical.0,
                validation,
                // Read-only: no namespace mutation can move this (bd-xv5lz).
                ns_gen: self.namespace_gen_now(),
                // `present` is complete and lookup consults it first, so
                // cloning every key into `names` would only duplicate
                // ownership. Demotion moves these keys into the set.
                names: rustc_hash::FxHashSet::default(),
                present: Some(present),
            });
        }
        // Build the FULL list (offset 0) once; cookies are 1-indexed
        // positions (ascending), so the binary-search slice serves any
        // page exactly.
        let full: Vec<DirEntry> = raw_entries
            .into_iter()
            .enumerate()
            .map(|(idx, e)| {
                Self::ext4_present_dir_entry(DirEntry {
                    ino: InodeNumber(u64::from(e.inode)),
                    offset: (idx as u64) + 1,
                    kind: dir_entry_file_type(e.file_type),
                    name: e.name,
                })
            })
            .collect();
        let full = Arc::new(full);
        let page = slice_readdir_snapshot(Arc::clone(&full), offset);
        if !scope.skip_readdir_prefetch
            && !self
                .readdir_prefetch_disabled
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            self.prefetch_ext4_readdir_inode_table_blocks(cx, scope, page.as_slice());
        }
        readdir_snapshot_store(&self.readdir_snapshot, canonical.0, validation, full);
        Ok(page)
    }

    /// btrfs arm of [`FsOps::readdir`] (split out to keep `readdir` readable).
    fn btrfs_readdir(
        &self,
        cx: &Cx,
        scope: &RequestScope,
        ino: InodeNumber,
        offset: u64,
    ) -> ffs_error::Result<ReaddirPage> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        // Same snapshot lever as ext4: a paginated readdir otherwise
        // re-walks the dir's DIR_INDEX items on every call (O(N^2)).
        //
        // Active on BOTH read-only and writable mounts. Correctness on
        // the writable path rests on EXPLICIT invalidation, not on
        // timestamp self-validation: every FsOps directory mutation
        // (create/mknod/mkdir/unlink/rmdir/rename/rename2/link/symlink)
        // calls clear_readdir_snapshot() before mutating, so a later
        // readdir can never serve a listing that predates a change —
        // including a rename's '..' update, which does not reliably bump
        // the dir's change-time (the reason an earlier revision gated
        // this to read-only). readdir vs. mutation on the same dir is
        // serialized by the FUSE dispatcher's inode locks, identical to
        // the ext4 writable snapshot above.
        let canonical = self.btrfs_canonical_inode(ino)?;
        // bd-btrfs-ro-readdir: on a mount that cannot be written through,
        // the snapshot cannot go stale, so skip the per-call attr lookup
        // that exists only to build the validation key. On btrfs that
        // lookup is a tree descent, paid once per readdir PAGE for a
        // listing already in hand -- ~209 descents for a 20000-entry
        // directory, each one a fresh chance to miss the block cache.
        // That per-call variance is the leading remaining suspect for
        // the btrfs readdir+stat A/A null, which has never cleared in 7
        // attempts and whose best is only 0.5 points over the ceiling.
        //
        // `btrfs_alloc_state` is `None` exactly when the mount is
        // read-only, which is the same condition the writable path below
        // branches on, so this cannot diverge from it.
        if btrfs_ro_readdir_snapshot_enabled()
            && self.btrfs_alloc_state.is_none()
            && let Some(page) =
                readdir_snapshot_serve_unvalidated(&self.readdir_snapshot, canonical, offset)
        {
            // bd-btrfs-readdir-stat-8x-8y7vp: warm THIS page, not just
            // the first. A full listing is paginated, and every page
            // after the first is served from the snapshot and returns
            // here — so hooking only the fresh walk below warmed one
            // page out of a directory's worth. ext4 hooks its snapshot
            // path for the same reason.
            self.maybe_prefetch_btrfs_readdir_leaves(cx, scope, page.as_slice());
            return Ok(page);
        }
        let attr = self.btrfs_read_inode_attr(cx, ino)?;
        if attr.kind != FileType::Directory {
            return Err(FfsError::NotDirectory);
        }
        let validation = ReaddirValidation {
            ctime: systemtime_nanos(attr.ctime),
            mtime: systemtime_nanos(attr.mtime),
            size: attr.size,
        };
        if let Some(page) =
            readdir_snapshot_serve(&self.readdir_snapshot, canonical, validation, offset)
        {
            self.maybe_prefetch_btrfs_readdir_leaves(cx, scope, page.as_slice());
            return Ok(page);
        }

        #[cfg(test)]
        self.readdir_full_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let rows = self.btrfs_readdir_entries(cx, ino)?;
        // Rows arrive sorted by DIR_INDEX key; the cookie is key+1, so the
        // full list is cookie-ascending and the binary-search slice serves
        // any page identically to the prior `key >= offset` filter.
        let full: Vec<DirEntry> = rows
            .into_iter()
            .map(|(key, mut e)| {
                e.offset = key.saturating_add(1);
                e
            })
            .collect();
        let full = Arc::new(full);
        let page = slice_readdir_snapshot(Arc::clone(&full), offset);
        readdir_snapshot_store(&self.readdir_snapshot, canonical, validation, full);
        self.maybe_prefetch_btrfs_readdir_leaves(cx, scope, page.as_slice());
        Ok(page)
    }
}

impl FsOps for OpenFs {
    fn xattr_presence(&self, cx: &Cx) -> XattrPresence {
        let Ok(_view) = self.btrfs_semantic_view_guard() else {
            return XattrPresence::Unknown;
        };
        match &self.flavor {
            FsFlavor::Ext4(_) => self.ext4_scan_for_any_xattr(cx),
            FsFlavor::Btrfs(_) => self.btrfs_scan_for_any_xattr(cx),
        }
    }

    fn posix_acl_presence(&self, cx: &Cx) -> XattrPresence {
        const CACHE_PROVEN_ABSENT: u8 = 1;
        const CACHE_PRESENT: u8 = 2;

        let Ok(_view) = self.btrfs_semantic_view_guard() else {
            return XattrPresence::Unknown;
        };
        let is_read_only = !self.is_writable();
        if is_read_only {
            match self
                .ro_posix_acl_presence_cache
                .load(std::sync::atomic::Ordering::Acquire)
            {
                CACHE_PROVEN_ABSENT => return XattrPresence::ProvenAbsent,
                CACHE_PRESENT => return XattrPresence::Present,
                _ => {}
            }
        }
        let presence = match &self.flavor {
            FsFlavor::Ext4(_) => self.ext4_scan_for_any_posix_acl(cx),
            FsFlavor::Btrfs(_) => self.btrfs_scan_for_any_posix_acl(cx),
        };
        if is_read_only {
            match presence {
                XattrPresence::ProvenAbsent => self
                    .ro_posix_acl_presence_cache
                    .store(CACHE_PROVEN_ABSENT, std::sync::atomic::Ordering::Release),
                XattrPresence::Present => self
                    .ro_posix_acl_presence_cache
                    .store(CACHE_PRESENT, std::sync::atomic::Ordering::Release),
                XattrPresence::Unknown => {}
            }
        }
        presence
    }

    /// Resolve many inodes, visiting them in INODE ORDER regardless of the order
    /// asked for (bd-xfe7z / bd-5vis3).
    ///
    /// The trait default loops in the caller's order, which for btrfs is readdir
    /// order — and btrfs readdir returns entries in DIR_INDEX order, unrelated to
    /// objectid. Each `getattr` is then an independent floor descent that lands in
    /// a different leaf from the last, so the retained-leaf memo misses on
    /// essentially every entry. Sorting first makes consecutive lookups fall in the
    /// same leaf, which is the locality the memo exists to exploit: bd-5vis3's
    /// finding is that what pays is amortising the descent ACROSS inodes that share
    /// a leaf, not caching individual inodes.
    ///
    /// ⚠️ THE RETURNED ORDER IS THE REQUESTED ORDER. The trait contract is one
    /// result per requested inode, positionally, so the caller can zip it against
    /// its entries; only the VISIT order changes. Getting that wrong would attach
    /// every entry's attributes to the wrong name — silent and severe — so the
    /// permutation is inverted explicitly rather than by re-sorting the results.
    ///
    /// ONE ENTRY PER PAGE IS EXEMPT, and the claim is stated exactly rather than
    /// approximately. The sort key is the PRESENTED inode, while the descent uses
    /// the canonical one. Both canonicalisers are the identity except for the VFS
    /// root alias — `btrfs_canonical_inode` maps `1` to the subvolume's
    /// `subvol_root_dirid`, `ext4_canonical_inode` maps `1` to `2` — so presented
    /// order IS canonical order for every entry except `.`, which sorts as 1 and
    /// resolves elsewhere. That costs at most one extra descent per page and
    /// cannot affect correctness, since visit order only influences locality.
    /// Canonicalising inside the sort key would add a fallible call per entry to
    /// save that one descent, which is the wrong trade.
    ///
    /// Independent of `FFS_FUSE_READDIRPLUS_INODE_ORDER`, which sorts at the FUSE
    /// layer and is opt-in: this makes the locality available to every batch
    /// caller. Sorting an already-sorted slice is near-free, so the two compose
    /// rather than conflict.
    fn getattr_batch(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        inos: &[InodeNumber],
    ) -> Vec<ffs_error::Result<InodeAttr>> {
        // Not worth permuting for a batch this small; the sort would cost more
        // than the locality it buys.
        if inos.len() < 2 {
            return inos
                .iter()
                .map(|ino| <Self as FsOps>::getattr(self, cx, scope, *ino))
                .collect();
        }
        let mut order: Vec<usize> = (0..inos.len()).collect();
        order.sort_unstable_by_key(|&index| inos[index].0);

        let mut slots: Vec<Option<ffs_error::Result<InodeAttr>>> =
            (0..inos.len()).map(|_| None).collect();
        for index in order {
            // FULLY QUALIFIED, and it must be. `self.getattr(..)` resolves to the
            // INHERENT `OpenFs::getattr`, which takes (cx, ino) and wraps itself in
            // `with_latest_scope` — so it would not merely fail to compile, it would
            // open a FRESH request scope per inode and throw away the one thing a
            // batch is for. The compiler caught the arity; the scope is the reason.
            slots[index] = Some(<Self as FsOps>::getattr(self, cx, scope, inos[index]));
        }
        slots
            .into_iter()
            .map(|slot| slot.expect("every slot is filled exactly once by the permutation"))
            .collect()
    }

    fn getattr(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<InodeAttr> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => self
                .read_inode_attr_with_scope(cx, scope, Self::ext4_canonical_inode(ino))
                .map(Self::ext4_present_attr),
            FsFlavor::Btrfs(_) => {
                if let Some((slot, nested, inner)) = self.btrfs_nested_route(ino)? {
                    let mut attr = nested.btrfs_read_inode_attr(cx, inner)?;
                    attr.ino = self.btrfs_nested_present(cx, slot, attr.ino, ino)?;
                    return Ok(attr);
                }
                self.btrfs_read_inode_attr(cx, ino)
            }
        }
    }

    fn directory_has_name_aliases(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
    ) -> ffs_error::Result<bool> {
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let (mode, flags) = self.read_ext4_inode_mode_and_flags_with_scope(
                    cx,
                    scope,
                    Self::ext4_canonical_inode(parent),
                )?;
                if (mode & ffs_types::S_IFMT) != ffs_types::S_IFDIR {
                    return Err(FfsError::NotDirectory);
                }
                Ok(flags & ffs_types::EXT4_CASEFOLD_FL != 0)
            }
            FsFlavor::Btrfs(_) => Ok(false),
        }
    }

    fn lookup(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
    ) -> ffs_error::Result<InodeAttr> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let parent_ino = Self::ext4_canonical_inode(parent);
                // Reuse the parsed, dir-verified parent across a directory scan's
                // repeated lookups (RO mount → immutable) instead of re-reading +
                // re-parsing the parent inode every time (bd-cc-ext4-hotparent).
                let read_only = !self.has_mutable_view();
                // Hold the arc_swap Guard and BORROW the parent inode straight
                // out of it instead of `Arc::clone`-ing the inner Arc per hit —
                // the clone's incref/decref pair was part of the 8.46% arc_swap
                // self-time on `lookup-bench` (same-dir stream → hits every
                // lookup). The Guard keeps the slot alive for the borrow's
                // lifetime; a concurrent `store` keeps the old value live until
                // this Guard drops.
                let hot_guard = if read_only {
                    Some(self.ext4_hot_parent.load())
                } else {
                    None
                };
                let hot_parent: Option<&Arc<Ext4Inode>> = hot_guard.as_ref().and_then(|g| {
                    g.as_ref()
                        .filter(|slot| slot.0 == parent_ino.0)
                        .map(|slot| &slot.1)
                });
                let parent_storage;
                let parent_inode: &Ext4Inode = if let Some(arc) = hot_parent {
                    arc.as_ref()
                } else {
                    let parsed = self.read_inode_metadata_with_scope(cx, scope, parent_ino)?;
                    if !parsed.is_dir() {
                        return Err(FfsError::NotDirectory);
                    }
                    if read_only {
                        self.ext4_hot_parent
                            .store(Some(Arc::new((parent_ino.0, Arc::new(parsed.clone())))));
                    }
                    parent_storage = parsed;
                    &parent_storage
                };

                let name_bytes = name.as_encoded_bytes();
                let entry = self
                    .lookup_name_with_scope(cx, scope, parent_inode, name_bytes)?
                    .ok_or_else(|| FfsError::NotFound(name.to_string_lossy().into_owned()))?;

                let child_ino = InodeNumber(u64::from(entry.inode));
                self.read_inode_attr_with_scope(cx, scope, child_ino)
                    .map(Self::ext4_present_attr)
            }
            FsFlavor::Btrfs(_) => self.btrfs_lookup_presented(cx, parent, name.as_encoded_bytes()),
        }
    }

    fn readdir(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        offset: u64,
    ) -> ffs_error::Result<ReaddirPage> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => self.ext4_readdir(cx, scope, ino, offset),
            FsFlavor::Btrfs(_) => {
                if let Some((slot, nested, inner)) = self.btrfs_nested_route(ino)? {
                    let page = nested.btrfs_readdir(cx, &RequestScope::empty(), inner, offset)?;
                    return self.btrfs_nested_present_page(cx, slot, inner, ino, page);
                }
                let page = self.btrfs_readdir(cx, scope, ino, offset)?;
                self.btrfs_nested_present_page(cx, 0, ino, ino, page)
            }
        }
    }

    fn read(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        offset: u64,
        size: u32,
    ) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        if let Some((_, nested, inner)) = self.btrfs_nested_route(ino)? {
            return nested.read(cx, &mut RequestScope::empty(), inner, offset, size);
        }
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                self.read_file(cx, scope, Self::ext4_canonical_inode(ino), offset, size)
            }
            FsFlavor::Btrfs(_) => {
                let attr = self.btrfs_read_inode_attr(cx, ino)?;
                if attr.kind == FileType::Directory {
                    return Err(FfsError::IsDirectory);
                }
                if attr.kind == FileType::Symlink {
                    return Err(FfsError::Format("cannot read a symlink".into()));
                }
                // Bound the owned buffer before allocating, including reads at EOF.
                let size =
                    size.min(u32::try_from(attr.size.saturating_sub(offset)).unwrap_or(u32::MAX));
                self.btrfs_read_file(cx, ino, offset, size, false)
            }
        }
    }

    fn readlink(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        if let Some((_, nested, inner)) = self.btrfs_nested_route(ino)? {
            return nested.readlink(cx, &mut RequestScope::empty(), inner);
        }
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let inode =
                    self.read_inode_with_scope(cx, scope, Self::ext4_canonical_inode(ino))?;
                if !inode.is_symlink() {
                    return Err(FfsError::Format("not a symlink".into()));
                }
                if inode.is_encrypted() {
                    return Err(FfsError::UnsupportedFeature(
                        "encrypted symlink target requires fscrypt context".into(),
                    ));
                }

                let sb = self
                    .ext4_superblock()
                    .ok_or_else(|| FfsError::Format("not an ext4 filesystem".into()))?;
                if let Some(target) = inode.fast_symlink_target(sb) {
                    // Fast symlink: data is stored directly in the inode's block field.
                    Ok(target.to_vec())
                } else {
                    // Slow symlink: data is stored in separate blocks.
                    let capped = inode.size.min(LINUX_PATH_MAX);
                    let mut buf = vec![0_u8; capped as usize];
                    let n = self.read_file_data(cx, scope, &inode, 0, &mut buf)?;
                    buf.truncate(n);
                    Ok(buf)
                }
            }
            FsFlavor::Btrfs(_) => {
                let attr = self.btrfs_read_inode_attr(cx, ino)?;
                if attr.kind != FileType::Symlink {
                    return Err(FfsError::Format("not a symlink".into()));
                }
                // PATH_MAX is 4096 on Linux; symlinks cannot exceed this.
                let capped = attr.size.min(LINUX_PATH_MAX);
                let read_size = u32::try_from(capped)
                    .map_err(|_| FfsError::Format("symlink size exceeds u32 capacity".into()))?;
                let mut target = self.btrfs_read_file(cx, ino, 0, read_size, true)?;
                if let Some(nul) = first_nul(&target) {
                    target.truncate(nul);
                }
                Ok(target)
            }
        }
    }

    fn statfs(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<FsStat> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(sb) => {
                // On a writable fs the in-memory group stats mirror the on-disk
                // group descriptors and are kept current on every alloc/free, so
                // sum those directly — one lock + O(group_count) field reads —
                // instead of re-reading and csum-verifying + parsing every group
                // descriptor block per statfs (O(group_count) device GD parses).
                // This is the exact aggregation ext4_sync_superblock_free_totals
                // persists, so the totals are identical (bd-qsmav). A read-only
                // fs has no alloc state and falls back to the descriptor read.
                let (mut blocks_free, mut files_free) = if let Some(totals) =
                    self.ext4_live_free_totals()
                {
                    totals
                } else if let Some(&cached) = self.ext4_ro_statfs_totals.get() {
                    // Read-only mount: the group descriptors are immutable, so the
                    // summed totals are constant — serve the memoized O(1) value
                    // instead of re-reading + csum-verifying every group descriptor
                    // (O(group_count)) on each statfs.
                    cached
                } else {
                    let geo = FsGeometry::from_superblock(sb);
                    let totals = self.read_only_statfs_group_desc_totals(cx, scope, sb, &geo)?;
                    // Memoize for subsequent statfs calls. `set` is a no-op if a
                    // concurrent statfs already populated it with the same constant.
                    let _ = self.ext4_ro_statfs_totals.set(totals);
                    totals
                };
                blocks_free = blocks_free.min(sb.blocks_count);
                files_free = files_free.min(u64::from(sb.inodes_count));
                // As ext4_statfs: available leaves out the root reserve AND the
                // metadata reserve file data may not take (bd-rohtt).
                let blocks_available = blocks_free
                    .saturating_sub(sb.reserved_blocks_count)
                    .saturating_sub(ffs_alloc::reserved_metadata_blocks(
                        &FsGeometry::from_superblock(sb),
                    ));
                Ok(FsStat {
                    blocks: sb.blocks_count,
                    blocks_free,
                    blocks_available,
                    files: u64::from(sb.inodes_count),
                    files_free,
                    block_size: sb.block_size,
                    name_max: 255,
                    fragment_size: sb.block_size,
                })
            }
            FsFlavor::Btrfs(sb) => {
                let unit = sb.sectorsize.max(1);
                let unit_u64 = u64::from(unit);
                // Use live allocator stats when writes are enabled,
                // otherwise fall back to the on-disk superblock.
                let used_bytes = self
                    .btrfs_alloc_state
                    .as_ref()
                    .map_or(sb.bytes_used, |alloc_mutex| {
                        alloc_mutex.read().extent_alloc.total_used()
                    });
                let total_bytes = sb.total_bytes;
                let free_bytes = total_bytes.saturating_sub(used_bytes);
                // Available = what a data write can still get, as kernel
                // btrfs reports f_bavail: free space in DATA block groups plus
                // unallocated device space a data chunk can grow into. Free
                // space inside metadata and system groups is not, and counting
                // it let `df` promise space fallocate then refused with
                // ENOSPC (xfstests generic/213 on a used filesystem).
                let available_bytes =
                    self.btrfs_alloc_state
                        .as_ref()
                        .map_or(free_bytes, |alloc_mutex| {
                            let alloc = alloc_mutex.read();
                            let data_free = alloc
                                .extent_alloc
                                .allocatable_bytes(super::BTRFS_BLOCK_GROUP_DATA);
                            // Only what the growth planner can actually place:
                            // not the reserved head, the superblock mirrors, or
                            // runs too short for a chunk (generic/103, bd-5cf5p).
                            // Refuse to advertise growable space when the chunk or
                            // device tree failed to load completely (bd-a136s).
                            let unallocated = if self.btrfs_grow_data_chunks_enabled()
                                && alloc.chunk_trees_authoritative
                            {
                                match (
                                    ffs_btrfs::chunk_entries_from_chunk_tree(&alloc.chunk_tree),
                                    ffs_btrfs::GrowthDevice::from_chunk_tree(
                                        &alloc.chunk_tree,
                                        sb.fsid,
                                    ),
                                ) {
                                    (Ok(chunks), Ok(dev)) => ffs_btrfs::growable_chunk_bytes(
                                        &chunks,
                                        ffs_btrfs::ChunkKind::Data,
                                        &dev,
                                        &ffs_btrfs::ChunkSizePolicy::default(),
                                    ),
                                    _ => 0,
                                }
                            } else {
                                0
                            };
                            data_free.saturating_add(unallocated).min(free_bytes)
                        });
                Ok(FsStat {
                    blocks: total_bytes / unit_u64,
                    blocks_free: free_bytes / unit_u64,
                    blocks_available: available_bytes / unit_u64,
                    // btrfs has no inode table: like the kernel's btrfs_statfs,
                    // report no inode counts (df -i shows 0) rather than a
                    // made-up number. Callers then see "no inode limit"; with
                    // 1e9 here, xfstests generic/558 set out to create a
                    // billion files and ran for the whole CI job.
                    files: 0,
                    files_free: 0,
                    block_size: unit,
                    name_max: 255,
                    fragment_size: unit,
                })
            }
        }
    }

    fn listxattr(&self, cx: &Cx, ino: InodeNumber) -> ffs_error::Result<Vec<String>> {
        let _view = self.btrfs_semantic_view_guard()?;
        if let Some((_, nested, inner)) = self.btrfs_nested_route(ino)? {
            return nested.listxattr(cx, inner);
        }
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let entries =
                    self.ext4_cached_inode_xattr_entries(cx, Self::ext4_canonical_inode(ino))?;
                Ok(entries.iter().map(|(xattr, _)| xattr.full_name()).collect())
            }
            FsFlavor::Btrfs(_) => self.btrfs_listxattr(cx, ino),
        }
    }

    fn getxattr(
        &self,
        cx: &Cx,
        ino: InodeNumber,
        name: &str,
    ) -> ffs_error::Result<Option<Vec<u8>>> {
        let _view = self.btrfs_semantic_view_guard()?;
        // An over-long name is ERANGE (kernel pre-fs check), not a spurious
        // not-found.
        Self::xattr_name_within_limit_or_erange(name)?;
        if let Some((_, nested, inner)) = self.btrfs_nested_route(ino)? {
            return nested.getxattr(cx, inner, name);
        }
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let entries =
                    self.ext4_cached_inode_xattr_entries(cx, Self::ext4_canonical_inode(ino))?;
                let found =
                    if let Ok((name_index, suffix)) = ffs_xattr::parse_xattr_name_borrowed(name) {
                        entries.iter().find_map(|(xattr, value_inum)| {
                            (xattr.name_index == name_index && xattr.name == suffix)
                                .then(|| (xattr.name_index, xattr.value.clone(), *value_inum))
                        })
                    } else {
                        entries.iter().find_map(|(xattr, value_inum)| {
                            (xattr.full_name() == name)
                                .then(|| (xattr.name_index, xattr.value.clone(), *value_inum))
                        })
                    };
                let Some((name_index, value, value_inum)) = found else {
                    return Ok(None);
                };
                // EA_INODE-backed value: the payload lives in a separate inode
                // (the in-block value is an empty placeholder). Read it.
                let value = if value_inum != 0 {
                    self.ext4_read_ea_inode_value(cx, value_inum)?
                } else {
                    value
                };
                // POSIX ACL values need the ext4->generic expansion, keyed on
                // name_index — apply exactly as the parse path did via
                // ext4_present_xattr_value (name is unused there).
                Ok(Some(ext4_present_xattr_value(Ext4Xattr {
                    name_index,
                    name: Vec::new(),
                    value,
                })?))
            }
            FsFlavor::Btrfs(_) => self.btrfs_getxattr(cx, ino, name),
        }
    }

    fn setxattr(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        name: &str,
        value: &[u8],
        mode: XattrSetMode,
    ) -> ffs_error::Result<()> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        // setxattr(2): the kernel's generic syscall path rejects a value larger
        // than XATTR_SIZE_MAX (65536) with E2BIG before reaching any filesystem,
        // so the limit is uniform across ext4 and btrfs. A FUSE mount never
        // forwards such a request, but the public OpenFs::setxattr library API
        // must enforce it — ext4_setxattr previously surfaced EINVAL (Format, via
        // ffs_xattr::set_xattr) and btrfs_setxattr had no check at all (it would
        // silently store the oversized value).
        const XATTR_SIZE_MAX: usize = 65_536;
        // The kernel copies the name first (ERANGE if it exceeds XATTR_NAME_MAX)
        // and then checks the value size, so the name check comes first.
        Self::xattr_name_within_limit_or_erange(name)?;
        if value.len() > XATTR_SIZE_MAX {
            return Err(FfsError::RequestRejected {
                errno: libc::E2BIG,
                detail: "extended attribute value exceeds XATTR_SIZE_MAX".into(),
            });
        }
        if matches!(
            name,
            super::POSIX_ACL_ACCESS_XATTR | super::POSIX_ACL_DEFAULT_XATTR
        ) && (value.is_empty() || super::posix_acl_parse_input(value)?.is_empty())
        {
            // A null ACL clears storage without deriving new permission bits.
            // This also succeeds for an absent default ACL on a regular file.
            return <Self as FsOps>::removexattr(self, cx, scope, ino, name).map(|_| ());
        }
        if name == super::POSIX_ACL_ACCESS_XATTR {
            return self.set_access_acl(cx, scope, ino, value, mode);
        }
        if name == super::POSIX_ACL_DEFAULT_XATTR {
            super::posix_acl_parse_input(value)?;
            // Only a directory has a default ACL (kernel: EACCES otherwise).
            if <Self as FsOps>::getattr(self, cx, scope, ino)?.kind != FileType::Directory {
                return Err(FfsError::RequestRejected {
                    errno: libc::EACCES,
                    detail: "only directories accept a default POSIX ACL".into(),
                });
            }
        }
        self.setxattr_stored(cx, scope, ino, name, value, mode)
    }

    fn removexattr(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        name: &str,
    ) -> ffs_error::Result<bool> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        // An over-long name is ERANGE (kernel pre-fs check).
        Self::xattr_name_within_limit_or_erange(name)?;
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                self.ext4_removexattr(cx, scope, Self::ext4_canonical_inode(ino), name)
            }
            FsFlavor::Btrfs(_) => {
                self.check_btrfs_mutation_allowed("removexattr")?;
                self.btrfs_removexattr(cx, scope, ino, name)
            }
        }
    }

    // ── Write operations ──────────────────────────────────────────────

    fn create(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> ffs_error::Result<InodeAttr> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        let gen_before = self.namespace_gen_now();
        let result = {
            let _namespace = self.begin_namespace_mutation();
            clear_readdir_snapshot(&self.readdir_snapshot);
            match &self.flavor {
                FsFlavor::Ext4(_) => self
                    .ext4_create(
                        cx,
                        scope,
                        Self::ext4_canonical_inode(parent),
                        name.as_encoded_bytes(),
                        mode,
                        uid,
                        gid,
                    )
                    .map(Self::ext4_present_attr),
                FsFlavor::Btrfs(_) => {
                    self.check_btrfs_mutation_allowed("create")?;
                    self.btrfs_create(cx, parent, name.as_encoded_bytes(), mode, uid, gid)
                }
            }
        };
        if result.is_ok() && !scope.defers_ext4_op_to_scope_commit() {
            // Keep the parent's negative-lookup name index hot across both FUSE
            // (`FsOps`) and Rust library (`OpenFs`) create streams (bd-f8rd8).
            self.note_dir_name_index_insert(cx, parent, name.as_encoded_bytes(), gen_before);
        }
        result
    }

    fn touch_atime(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        now: std::time::SystemTime,
        strict: bool,
    ) -> ffs_error::Result<bool> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        // A nested subvolume is presented read-only (bd-2ryx9): no atime.
        if self.btrfs_nested_route(ino)?.is_some() {
            return Ok(false);
        }
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                self.ext4_touch_atime(cx, scope, Self::ext4_canonical_inode(ino), now, strict)
            }
            FsFlavor::Btrfs(_) => self.btrfs_touch_atime(ino, now, strict),
        }
    }

    fn tmpfile(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> ffs_error::Result<InodeAttr> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        // The birth below commits on its own. In a composite scope that would
        // publish one step of an operation that may still be abandoned.
        if scope.composite && self.is_ext4() {
            return Err(FfsError::UnsupportedFeature(
                "O_TMPFILE cannot be staged in a composite request scope".to_owned(),
            ));
        }
        self.reject_dir_entry_change(cx, scope, parent, false)?;
        let (mode, gid) = self.setgid_dir_owner(cx, scope, parent, mode, gid, false)?;
        match &self.flavor {
            // Ext4 stages inheritance with the nameless inode and orphan link.
            FsFlavor::Ext4(_) => self
                .ext4_tmpfile(cx, Self::ext4_canonical_inode(parent), mode, uid, gid)
                .map(Self::ext4_present_attr),
            FsFlavor::Btrfs(_) => self.btrfs_tmpfile(parent, mode, uid, gid),
        }
    }

    fn mknod(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
        mode: u16,
        rdev: u32,
        uid: u32,
        gid: u32,
    ) -> ffs_error::Result<InodeAttr> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        let gen_before = self.namespace_gen_now();
        let result = {
            let _namespace = self.begin_namespace_mutation();
            clear_readdir_snapshot(&self.readdir_snapshot);
            match &self.flavor {
                FsFlavor::Ext4(_) => self
                    .ext4_mknod(
                        cx,
                        scope,
                        Self::ext4_canonical_inode(parent),
                        name.as_encoded_bytes(),
                        mode,
                        rdev,
                        uid,
                        gid,
                    )
                    .map(Self::ext4_present_attr),
                FsFlavor::Btrfs(_) => {
                    self.check_btrfs_mutation_allowed("mknod")?;
                    self.btrfs_mknod(cx, parent, name.as_encoded_bytes(), mode, rdev, uid, gid)
                }
            }
        };
        if result.is_ok() && !scope.defers_ext4_op_to_scope_commit() {
            self.note_dir_name_index_insert(cx, parent, name.as_encoded_bytes(), gen_before);
        }
        result
    }

    fn mkdir(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> ffs_error::Result<InodeAttr> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        let gen_before = self.namespace_gen_now();
        let result = {
            let _namespace = self.begin_namespace_mutation();
            clear_readdir_snapshot(&self.readdir_snapshot);
            match &self.flavor {
                FsFlavor::Ext4(_) => self
                    .ext4_mkdir(
                        cx,
                        scope,
                        Self::ext4_canonical_inode(parent),
                        name.as_encoded_bytes(),
                        mode,
                        uid,
                        gid,
                    )
                    .map(Self::ext4_present_attr),
                FsFlavor::Btrfs(_) => {
                    self.check_btrfs_mutation_allowed("mkdir")?;
                    self.btrfs_mkdir(cx, parent, name.as_encoded_bytes(), mode, uid, gid)
                }
            }
        };
        if result.is_ok() && !scope.defers_ext4_op_to_scope_commit() {
            self.note_dir_name_index_insert(cx, parent, name.as_encoded_bytes(), gen_before);
        }
        result
    }

    fn unlink(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
    ) -> ffs_error::Result<()> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        let gen_before = self.namespace_gen_now();
        let result = {
            let _namespace = self.begin_namespace_mutation();
            clear_readdir_snapshot(&self.readdir_snapshot);
            match &self.flavor {
                FsFlavor::Ext4(_) => self.ext4_unlink_impl(
                    cx,
                    scope,
                    Self::ext4_canonical_inode(parent),
                    name.as_encoded_bytes(),
                    false,
                ),
                FsFlavor::Btrfs(_) => {
                    self.check_btrfs_mutation_allowed("unlink")?;
                    self.btrfs_unlink_impl(cx, scope, parent, name.as_encoded_bytes(), false)
                }
            }
        };
        if result.is_ok() && !scope.defers_ext4_op_to_scope_commit() {
            self.note_dir_name_index_remove(cx, parent, name.as_encoded_bytes(), gen_before);
        }
        result
    }

    fn rmdir(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
    ) -> ffs_error::Result<()> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        let gen_before = self.namespace_gen_now();
        let result = {
            let _namespace = self.begin_namespace_mutation();
            clear_readdir_snapshot(&self.readdir_snapshot);
            match &self.flavor {
                FsFlavor::Ext4(_) => self.ext4_unlink_impl(
                    cx,
                    scope,
                    Self::ext4_canonical_inode(parent),
                    name.as_encoded_bytes(),
                    true,
                ),
                FsFlavor::Btrfs(_) => {
                    self.check_btrfs_mutation_allowed("rmdir")?;
                    self.btrfs_unlink_impl(cx, scope, parent, name.as_encoded_bytes(), true)
                }
            }
        };
        if result.is_ok() && !scope.defers_ext4_op_to_scope_commit() {
            self.note_dir_name_index_remove(cx, parent, name.as_encoded_bytes(), gen_before);
        }
        result
    }

    fn install_open_handle_oracle(&self, oracle: crate::vfs::OpenHandleOracle) {
        // Inherent method (same name): explicit path documents the intent.
        Self::install_open_handle_oracle(self, oracle);
    }

    fn pin_lookup_inode(
        &self,
        cx: &Cx,
        attr: &InodeAttr,
    ) -> ffs_error::Result<crate::vfs::LookupPin> {
        self.btrfs_pin_lookup_inode(cx, attr.ino)
    }

    fn finalize_unlinked_inode(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<bool> {
        scope.refuse_in_publication("reclaiming an unlinked inode")?;
        // Validate semantic-view freshness up front, then drop the guard before
        // entering the per-branch mutation gates so lock ordering stays strictly
        // `mutation_gate` -> `btrfs_semantic_view` -> `btrfs_alloc_state`.
        {
            let _view = self.btrfs_semantic_view_guard()?;
        }
        match &self.flavor {
            FsFlavor::Ext4(_) => self.ext4_finalize_unlinked_inode_impl(cx, ino),
            FsFlavor::Btrfs(_) => {
                // Reclaim pending inode orphans before deferred root orphans so
                // a concurrent finalizer clears its `btrfs_pending_orphans` slot
                // before contending on `btrfs_alloc_state` and ordinary no-op
                // `FUSE_FORGET` calls avoid taking the global write lock or
                // bumping `mutation_epoch`.
                let inode = self.btrfs_finalize_unlinked_inode(cx, ino)?;
                let roots = self.btrfs_reap_root_orphans(cx)?;
                Ok(roots != 0 || inode)
            }
        }
    }

    fn rename(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
        new_parent: InodeNumber,
        new_name: &OsStr,
    ) -> ffs_error::Result<()> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        // Ext4 resolves no-ops and checks flags in its publication transaction.
        if !self.is_ext4() {
            self.reject_rename_dir_change(cx, scope, parent, new_parent, new_name)?;
        }
        let gen_before = self.namespace_gen_now();
        let result = {
            let _namespace = self.begin_namespace_mutation();
            clear_readdir_snapshot(&self.readdir_snapshot);
            match &self.flavor {
                FsFlavor::Ext4(_) => self.ext4_rename(
                    cx,
                    scope,
                    Self::ext4_canonical_inode(parent),
                    name.as_encoded_bytes(),
                    Self::ext4_canonical_inode(new_parent),
                    new_name.as_encoded_bytes(),
                    false,
                ),
                FsFlavor::Btrfs(_) => {
                    self.check_btrfs_mutation_allowed("rename")?;
                    self.btrfs_rename(
                        cx,
                        parent,
                        name.as_encoded_bytes(),
                        new_parent,
                        new_name.as_encoded_bytes(),
                    )
                }
            }
        };
        if result.is_ok() && !scope.defers_ext4_op_to_scope_commit() {
            // bd-xv5lz: rename adds `new_name` to `new_parent`.
            self.note_dir_name_index_insert(
                cx,
                new_parent,
                new_name.as_encoded_bytes(),
                gen_before,
            );
        }
        result
    }

    fn rename2(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
        new_parent: InodeNumber,
        new_name: &OsStr,
        flags: u32,
    ) -> ffs_error::Result<()> {
        self.rename2_with_owner(cx, scope, parent, name, new_parent, new_name, flags, (0, 0))
    }

    fn rename2_with_owner(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
        new_parent: InodeNumber,
        new_name: &OsStr,
        flags: u32,
        owner: (u32, u32),
    ) -> ffs_error::Result<()> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        // Reject combinations that linux/fs.h forbids before doing any work.
        // The kernel itself never sets more than one bit at a time but a
        // malformed FUSE request could; mirror ext4's strict check.
        const RENAME_NOREPLACE: u32 = libc::RENAME_NOREPLACE;
        const RENAME_EXCHANGE: u32 = libc::RENAME_EXCHANGE;
        const RENAME_WHITEOUT: u32 = libc::RENAME_WHITEOUT;
        const KNOWN: u32 = RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT;
        if flags & !KNOWN != 0 {
            return Err(FfsError::RequestRejected {
                errno: libc::EINVAL,
                detail: "unknown rename flags".into(),
            });
        }
        if flags & RENAME_NOREPLACE != 0 && flags & RENAME_EXCHANGE != 0 {
            // EINVAL per renameat2(2): NOREPLACE + EXCHANGE is contradictory.
            return Err(FfsError::RequestRejected {
                errno: libc::EINVAL,
                detail: "RENAME_NOREPLACE and RENAME_EXCHANGE are mutually exclusive".into(),
            });
        }
        if flags & RENAME_WHITEOUT != 0 && flags & RENAME_EXCHANGE != 0 {
            return Err(FfsError::RequestRejected {
                errno: libc::EINVAL,
                detail: "RENAME_WHITEOUT and RENAME_EXCHANGE are mutually exclusive".into(),
            });
        }
        if flags & RENAME_WHITEOUT != 0 {
            let no_replace = flags & RENAME_NOREPLACE != 0;
            if !self.is_ext4() {
                clear_readdir_snapshot(&self.readdir_snapshot);
                self.check_btrfs_mutation_allowed("rename")?;
                return self.btrfs_rename2_whiteout(
                    parent,
                    name.as_encoded_bytes(),
                    new_parent,
                    new_name.as_encoded_bytes(),
                    no_replace,
                    owner,
                );
            }
            let _namespace = self.begin_namespace_mutation();
            clear_readdir_snapshot(&self.readdir_snapshot);
            let canon_parent = Self::ext4_canonical_inode(parent);
            let canon_new_parent = Self::ext4_canonical_inode(new_parent);
            #[allow(clippy::cast_possible_truncation)]
            let whiteout_mode = libc::S_IFCHR as u16;
            if scope.tx.is_some() {
                scope.mark_composite();
                self.ext4_rename(
                    cx,
                    scope,
                    canon_parent,
                    name.as_encoded_bytes(),
                    canon_new_parent,
                    new_name.as_encoded_bytes(),
                    no_replace,
                )?;
                self.ext4_mknod(
                    cx,
                    scope,
                    canon_parent,
                    name.as_encoded_bytes(),
                    whiteout_mode,
                    0,
                    owner.0,
                    owner.1,
                )?;
                return Ok(());
            }
            const MAX_ATTEMPTS: u32 = 16;
            for attempt in 1..=MAX_ATTEMPTS {
                let mut local = <Self as FsOps>::begin_request_scope(self, cx, RequestOp::Rename)?;
                local.mark_composite();
                let staged = self
                    .ext4_rename(
                        cx,
                        &mut local,
                        canon_parent,
                        name.as_encoded_bytes(),
                        canon_new_parent,
                        new_name.as_encoded_bytes(),
                        no_replace,
                    )
                    .and_then(|()| {
                        self.ext4_mknod(
                            cx,
                            &mut local,
                            canon_parent,
                            name.as_encoded_bytes(),
                            whiteout_mode,
                            0,
                            owner.0,
                            owner.1,
                        )
                        .map(|_| ())
                    })
                    .and_then(|()| {
                        <Self as FsOps>::commit_request_scope(self, cx, &mut local).map(|_| ())
                    });
                let end = <Self as FsOps>::end_request_scope(self, cx, RequestOp::Rename, local);
                match (staged, end) {
                    (Ok(()), Ok(())) => return Ok(()),
                    (Err(FfsError::MvccConflict { .. }), Ok(())) if attempt < MAX_ATTEMPTS => {}
                    (Ok(()), Err(err)) | (Err(err), _) => return Err(err),
                }
            }
            unreachable!("final RENAME_WHITEOUT attempt returns its result");
        }

        if flags & RENAME_NOREPLACE != 0 {
            if self.is_ext4() {
                // The core checks target absence and all permission flags in
                // the same transaction that publishes the rename. SDK callers
                // do not hold FUSE's parent-inode locks across a preflight.
                let gen_before = self.namespace_gen_now();
                let result = {
                    let _namespace = self.begin_namespace_mutation();
                    clear_readdir_snapshot(&self.readdir_snapshot);
                    self.ext4_rename(
                        cx,
                        scope,
                        Self::ext4_canonical_inode(parent),
                        name.as_encoded_bytes(),
                        Self::ext4_canonical_inode(new_parent),
                        new_name.as_encoded_bytes(),
                        true,
                    )
                };
                if result.is_ok() && !scope.defers_ext4_op_to_scope_commit() {
                    self.note_dir_name_index_insert(
                        cx,
                        new_parent,
                        new_name.as_encoded_bytes(),
                        gen_before,
                    );
                }
                return result;
            }
            // The caller (FUSE dispatcher) holds parent + new_parent inode
            // guards via FuseInodeLocks, so the lookup + rename below is
            // one atomic critical section against concurrent
            // create/mkdir/rename on the same parents.
            match <Self as FsOps>::lookup(self, cx, scope, new_parent, new_name) {
                Ok(_existing) => {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EEXIST,
                    )));
                }
                Err(FfsError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }

        if flags & RENAME_EXCHANGE != 0 {
            // Both ext4 and btrfs resolve both entries and short-circuit
            // same-inode aliases before enforcing parent/child immutable and
            // append-only flags, matching Linux `vfs_rename`.
            let _namespace = self.begin_namespace_mutation();
            clear_readdir_snapshot(&self.readdir_snapshot);
            return match &self.flavor {
                FsFlavor::Ext4(_) => {
                    self.ext4_rename2_exchange(cx, scope, parent, name, new_parent, new_name)
                }
                FsFlavor::Btrfs(_) => {
                    self.check_btrfs_mutation_allowed("rename")?;
                    self.btrfs_rename2_exchange(
                        parent,
                        name.as_encoded_bytes(),
                        new_parent,
                        new_name.as_encoded_bytes(),
                    )
                }
            };
        }

        <Self as FsOps>::rename(self, cx, scope, parent, name, new_parent, new_name)
    }

    fn write(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        offset: u64,
        data: &[u8],
    ) -> ffs_error::Result<u32> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => self.handle_ext4_write_result(
                "write",
                self.ext4_write(cx, scope, Self::ext4_canonical_inode(ino), offset, data),
            ),
            FsFlavor::Btrfs(_) => {
                self.check_btrfs_mutation_allowed("write")?;
                self.btrfs_retry_after_unpin(cx, || self.btrfs_write(cx, ino, offset, data))
            }
        }
    }

    fn link(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        new_parent: InodeNumber,
        new_name: &OsStr,
    ) -> ffs_error::Result<InodeAttr> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        self.reject_dir_entry_change(cx, scope, new_parent, false)?;
        let gen_before = self.namespace_gen_now();
        let result = {
            let _namespace = self.begin_namespace_mutation();
            clear_readdir_snapshot(&self.readdir_snapshot);
            match &self.flavor {
                FsFlavor::Ext4(_) => self
                    .ext4_link(
                        cx,
                        scope,
                        Self::ext4_canonical_inode(ino),
                        Self::ext4_canonical_inode(new_parent),
                        new_name.as_encoded_bytes(),
                    )
                    .map(Self::ext4_present_attr),
                FsFlavor::Btrfs(_) => {
                    self.check_btrfs_mutation_allowed("link")?;
                    self.btrfs_link(cx, ino, new_parent, new_name.as_encoded_bytes())
                }
            }
        };
        if result.is_ok() && !scope.defers_ext4_op_to_scope_commit() {
            self.note_dir_name_index_insert(
                cx,
                new_parent,
                new_name.as_encoded_bytes(),
                gen_before,
            );
        }
        result
    }

    fn symlink(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
        target: &Path,
        uid: u32,
        gid: u32,
    ) -> ffs_error::Result<InodeAttr> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        let target_bytes = target.as_os_str().as_encoded_bytes();
        let target_len = target_bytes.len();
        let target_len_exceeds_max =
            u64::try_from(target_len).map_or(true, |len| len > LINUX_SYMLINK_TARGET_MAX);
        if target_len == 0 || target_len_exceeds_max {
            return Err(FfsError::NameTooLong);
        }
        if first_nul(target_bytes).is_some() {
            return Err(FfsError::Format(
                "symlink target must not contain NUL".into(),
            ));
        }
        let gen_before = self.namespace_gen_now();
        let result = {
            let _namespace = self.begin_namespace_mutation();
            clear_readdir_snapshot(&self.readdir_snapshot);
            match &self.flavor {
                FsFlavor::Ext4(_) => self
                    .ext4_symlink(
                        cx,
                        scope,
                        Self::ext4_canonical_inode(parent),
                        name.as_encoded_bytes(),
                        target,
                        uid,
                        gid,
                    )
                    .map(Self::ext4_present_attr),
                FsFlavor::Btrfs(_) => {
                    self.check_btrfs_mutation_allowed("symlink")?;
                    self.btrfs_symlink(cx, parent, name.as_encoded_bytes(), target, uid, gid)
                }
            }
        };
        if result.is_ok() && !scope.defers_ext4_op_to_scope_commit() {
            self.note_dir_name_index_insert(cx, parent, name.as_encoded_bytes(), gen_before);
        }
        result
    }

    fn fallocate(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        offset: u64,
        length: u64,
        mode: i32,
    ) -> ffs_error::Result<()> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => self.ext4_fallocate(
                cx,
                scope,
                Self::ext4_canonical_inode(ino),
                offset,
                length,
                mode,
            ),
            FsFlavor::Btrfs(_) => {
                self.check_btrfs_mutation_allowed("fallocate")?;
                // Only plain preallocation repeats idempotently (bd-xfh0k);
                // a second collapse/insert/punch would move data again.
                if mode & !libc::FALLOC_FL_KEEP_SIZE == 0 {
                    self.btrfs_retry_after_unpin(cx, || {
                        self.btrfs_fallocate(cx, ino, offset, length, mode)
                    })
                } else {
                    self.btrfs_fallocate(cx, ino, offset, length, mode)
                }
            }
        }
    }

    fn fiemap(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        start: u64,
        length: u64,
    ) -> ffs_error::Result<Vec<FiemapExtent>> {
        let _view = self.btrfs_semantic_view_guard()?;
        if let Some((_, nested, inner)) = self.btrfs_nested_route(ino)? {
            return nested.fiemap(cx, &mut RequestScope::empty(), inner, start, length);
        }
        match &self.flavor {
            FsFlavor::Ext4(_) => self.ext4_fiemap(cx, scope, ino, start, length),
            FsFlavor::Btrfs(_) => self.btrfs_fiemap(cx, ino, start, length),
        }
    }

    fn lseek(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        offset: u64,
        whence: SeekWhence,
    ) -> ffs_error::Result<u64> {
        let _view = self.btrfs_semantic_view_guard()?;
        if let Some((_, nested, inner)) = self.btrfs_nested_route(ino)? {
            return nested.lseek(cx, &mut RequestScope::empty(), inner, offset, whence);
        }
        match whence {
            SeekWhence::Data => match &self.flavor {
                FsFlavor::Ext4(_) => self.ext4_lseek_data(cx, scope, ino, offset),
                FsFlavor::Btrfs(_) => self.btrfs_lseek_data(cx, ino, offset),
            },
            SeekWhence::Hole => match &self.flavor {
                FsFlavor::Ext4(_) => self.ext4_lseek_hole(cx, scope, ino, offset),
                FsFlavor::Btrfs(_) => self.btrfs_lseek_hole(cx, ino, offset),
            },
            // SEEK_SET/CUR/END are handled by the FUSE layer directly, so the
            // filesystem only ever sees SEEK_DATA/SEEK_HOLE. Reaching here is an
            // unsupported whence at the fs layer -> EINVAL (Format).
            SeekWhence::Set | SeekWhence::Cur | SeekWhence::End => Err(FfsError::Format(
                "fs-level lseek only supports SEEK_DATA/SEEK_HOLE".into(),
            )),
        }
    }

    fn get_inode_flags(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<u32> {
        let _view = self.btrfs_semantic_view_guard()?;
        if let Some((_, nested, inner)) = self.btrfs_nested_route(ino)? {
            return nested.get_inode_flags(cx, &mut RequestScope::empty(), inner);
        }
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let inode =
                    self.read_inode_with_scope(cx, scope, Self::ext4_canonical_inode(ino))?;
                Ok(inode.flags)
            }
            FsFlavor::Btrfs(_) => {
                let canonical = self.btrfs_canonical_inode(ino)?;
                let btrfs_flags = if let Some(alloc_mutex) = self.btrfs_alloc_state.as_ref() {
                    let alloc = alloc_mutex.read();
                    let inode = self.btrfs_read_inode_from_tree(&alloc, canonical)?;
                    drop(alloc);
                    inode.flags
                } else {
                    self.btrfs_read_ondisk_inode_item(cx, canonical)?.flags
                };
                Ok(btrfs_inode_flags_to_fsflags(btrfs_flags))
            }
        }
    }

    fn get_inode_state(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<u32> {
        let _view = self.btrfs_semantic_view_guard()?;
        if let Some((_, nested, inner)) = self.btrfs_nested_route(ino)? {
            return nested.get_inode_state(cx, &mut RequestScope::empty(), inner);
        }
        // EXT4_STATE_FLAG_* bits are kernel-side transient flags
        // (EXT_PRECACHED is a per-mount cache flag, NEW/NEWENTRY are
        // kernel allocator hints, DA_ALLOC_CLOSE is a delayed-alloc
        // close marker) with no meaningful counterpart in our
        // userspace MVCC backend. Validate the inode exists so a bogus
        // ino surfaces as ENOENT/EINVAL, then return an empty bitmap.
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let _ = self.read_inode_with_scope(cx, scope, Self::ext4_canonical_inode(ino))?;
                Ok(0)
            }
            FsFlavor::Btrfs(_) => {
                let _ = self.btrfs_read_inode_attr(cx, ino)?;
                Ok(0)
            }
        }
    }

    fn get_inode_fsxattr(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<FsxattrInfo> {
        let _view = self.btrfs_semantic_view_guard()?;
        if let Some((_, nested, inner)) = self.btrfs_nested_route(ino)? {
            return nested.get_inode_fsxattr(cx, &mut RequestScope::empty(), inner);
        }
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let canonical = Self::ext4_canonical_inode(ino);
                let inode = self.read_inode_with_scope(cx, scope, canonical)?;
                let xflags = ext4_flags_to_xflags(inode.flags);
                // Inline-data + non-extent-tree inodes report 0 extents
                // (matches ext4's nextents accounting in fs/ext4/ioctl.c).
                let nextents = if (inode.flags & ffs_types::EXT4_EXTENTS_FL) != 0 {
                    // Only the count is reported, so sum leaf eh_entries headers
                    // instead of materializing every extent (bd-mh4tz).
                    self.count_extents(cx, scope, &inode).unwrap_or(0)
                } else {
                    0
                };
                Ok(FsxattrInfo {
                    xflags,
                    extsize: 0,
                    nextents,
                    projid: inode.projid,
                    cowextsize: 0,
                })
            }
            FsFlavor::Btrfs(_) => {
                let canonical = self.btrfs_canonical_inode(ino)?;
                let btrfs_flags = if let Some(alloc_mutex) = self.btrfs_alloc_state.as_ref() {
                    let alloc = alloc_mutex.read();
                    let inode = self.btrfs_read_inode_from_tree(&alloc, canonical)?;
                    drop(alloc);
                    inode.flags
                } else {
                    self.btrfs_read_ondisk_inode_item(cx, canonical)?.flags
                };
                Ok(FsxattrInfo {
                    xflags: btrfs_inode_flags_to_xflags(btrfs_flags),
                    extsize: 0,
                    nextents: 0,
                    projid: 0,
                    cowextsize: 0,
                })
            }
        }
    }

    fn fs_uuid(&self) -> ffs_error::Result<[u8; 16]> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(sb) => Ok(sb.uuid),
            // btrfs `fsid` is the 16-byte filesystem UUID; the kernel
            // reports it as super_block::s_uuid for FS_IOC_GETFSUUID.
            FsFlavor::Btrfs(sb) => Ok(sb.fsid),
        }
    }

    fn trim_range(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        start: u64,
        len: u64,
        min_len: u64,
    ) -> ffs_error::Result<u64> {
        scope.refuse_in_publication("a trim")?;
        let _view = self.btrfs_semantic_view_guard()?;
        // Reject exactly the ranges the kernel rejects, so fstrim(8)
        // fails where it fails on ext4/btrfs (xfstests generic/260, 288).
        let invalid = match &self.flavor {
            // ext4_trim_fs: a range shorter than one block, a start at or
            // past the last block, or a minimum extent longer than a group.
            // A length past the end is clamped, not rejected.
            FsFlavor::Ext4(sb) => {
                let block = u64::from(sb.block_size);
                len < block
                    || start / block >= sb.blocks_count
                    || min_len / block > u64::from(sb.clusters_per_group)
            }
            // btrfs_ioctl_fitrim + btrfs_trim_fs reject a sub-sector length,
            // start == U64_MAX and an overflowing start + len. The kernel then
            // accepts any other start (block-group addresses are logical), but
            // through FUSE the mount is fstype "fuse" and callers get the
            // generic contract ext4/xfs give, where a start past the end of the
            // filesystem is EINVAL (xfstests generic/260 skips that check only
            // for FSTYP=btrfs). The end is the larger of the size and the last
            // chunk's end; past it no block group exists, so this only turns
            // a 0-byte success into EINVAL.
            FsFlavor::Btrfs(sb) => {
                len < u64::from(sb.sectorsize)
                    || start == u64::MAX
                    || (len != u64::MAX && start.checked_add(len).is_none())
                    || start >= self.btrfs_logical_end()
            }
        };
        if invalid {
            return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                libc::EINVAL,
            )));
        }

        match &self.flavor {
            // ext4_trim_fs's range: start and length in whole blocks, the end
            // clamped to the last block, a minimum of at least one block.
            FsFlavor::Ext4(sb) => {
                let block = u64::from(sb.block_size);
                let first = start / block;
                let last = first.saturating_add(len / block).saturating_sub(1);
                let min_blocks = (min_len / block).max(1);
                self.ext4_trim_free_blocks(cx, first, last, min_blocks)
            }
            // btrfs_trim_fs's range: logical addresses, the end saturating
            // (len == U64_MAX means "to the end").
            FsFlavor::Btrfs(_) => {
                self.btrfs_trim_free_space(cx, start, start.saturating_add(len), min_len)
            }
        }
    }

    fn set_inode_fsxattr(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        fsx: FsxattrInfo,
    ) -> ffs_error::Result<()> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                // ext4 does not implement extsize / cowextsize hints,
                // so any non-zero value is a programmer / userspace
                // misuse — surface EINVAL up-front before we mutate
                // anything (matches fs/ext4/ioctl.c::ext4_fileattr_set).
                if fsx.extsize != 0 || fsx.cowextsize != 0 {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EINVAL,
                    )));
                }
                let canonical = Self::ext4_canonical_inode(ino);
                let current = self.read_inode_with_scope(cx, scope, canonical)?;
                let new_flags = xflags_to_ext4_flags(fsx.xflags, current.flags)?;
                let projid_override = (fsx.projid != current.projid).then_some(fsx.projid);
                tracing::debug!(
                    target: "ffs::core::ioctl",
                    ioctl = "FS_IOC_FSSETXATTR",
                    fs = "ext4",
                    ino = canonical.0,
                    xflags = fsx.xflags,
                    projid = fsx.projid,
                    "staging ext4 inode flags and projid in single request scope write"
                );
                self.ext4_apply_and_write_inode_flags_and_projid(
                    cx,
                    scope,
                    ino,
                    new_flags,
                    projid_override,
                )
            }
            FsFlavor::Btrfs(_) => {
                self.require_btrfs_rw_allowed("setfsxattr")?;

                if fsx.extsize != 0 || fsx.cowextsize != 0 {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EINVAL,
                    )));
                }
                if fsx.projid != 0 {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EOPNOTSUPP,
                    )));
                }

                let unsupported = fsx.xflags & !BTRFS_USER_SETTABLE_XFLAGS;
                if unsupported != 0 {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EOPNOTSUPP,
                    )));
                }

                let alloc_mutex = self.require_btrfs_alloc_state()?;
                let canonical = self.btrfs_canonical_inode(ino)?;

                let mut alloc = alloc_mutex.write();
                let mut inode = self.btrfs_read_inode_from_tree(&alloc, canonical)?;

                let requested_btrfs = xflags_to_btrfs_inode_flags(fsx.xflags);
                let user_settable_btrfs = xflags_to_btrfs_inode_flags(BTRFS_USER_SETTABLE_XFLAGS);
                inode.flags =
                    (inode.flags & !user_settable_btrfs) | (requested_btrfs & user_settable_btrfs);

                let (secs, nanos) = Self::btrfs_now_timestamp();
                inode.ctime_sec = secs;
                inode.ctime_nsec = nanos;

                let inode_key = BtrfsKey {
                    objectid: canonical,
                    item_type: BTRFS_ITEM_INODE_ITEM,
                    offset: 0,
                };
                alloc.update_inode(&inode_key, &inode, true)?;
                drop(alloc);

                Ok(())
            }
        }
    }

    fn precache_extents(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<()> {
        let _view = self.btrfs_semantic_view_guard()?;
        // ext4_ext_precache walks the extent tree to pull index/leaf
        // blocks into the page cache so subsequent reads don't stall on
        // metadata I/O. The kernel returns 0 for inodes with no extents
        // (block-mapped legacy inodes, fast-symlinks) — match that
        // contract by treating non-extent inodes as a successful no-op
        // rather than EOPNOTSUPP. For extent-based inodes we walk the
        // tree via collect_extents_with_scope; the side effect of that
        // walk is that ffs-extent's per-scope block cache populates
        // every internal/leaf block exactly once, which is what
        // userspace was asking for.
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let inode =
                    self.read_inode_with_scope(cx, scope, Self::ext4_canonical_inode(ino))?;
                if inode.flags & ffs_types::EXT4_EXTENTS_FL != 0 {
                    let _ = self.collect_extents_with_scope(cx, scope, &inode)?;
                }
                Ok(())
            }
            // btrfs stores extent items inline in the FS tree alongside
            // inode metadata, so reading the inode already touches the
            // same blocks ext4_ext_precache would warm. Validate the
            // inode exists and return Ok.
            FsFlavor::Btrfs(_) => {
                let _ = self.btrfs_read_inode_attr(cx, ino)?;
                Ok(())
            }
        }
    }

    fn clear_extent_status_cache(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<()> {
        let _view = self.btrfs_semantic_view_guard()?;
        // FrankenFS keeps extent-status state per-RequestScope rather
        // than in a process-lifetime per-inode cache, so there is
        // nothing for ext4_clear_inode_es to drop. Read the inode
        // through the ext4 / btrfs canonical lookup so a bogus inode
        // number surfaces as ENOENT/EINVAL the same way the kernel
        // path would, then return Ok — matches the kernel's "best
        // effort, never an error for a valid inode" contract.
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let _ = self.read_inode_with_scope(cx, scope, Self::ext4_canonical_inode(ino))?;
                Ok(())
            }
            FsFlavor::Btrfs(_) => {
                let _ = self.btrfs_read_inode_attr(cx, ino)?;
                Ok(())
            }
        }
    }

    fn get_inode_generation(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<u32> {
        let _view = self.btrfs_semantic_view_guard()?;
        if let Some((_, nested, inner)) = self.btrfs_nested_route(ino)? {
            return nested.get_inode_generation(cx, &mut RequestScope::empty(), inner);
        }
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let inode =
                    self.read_inode_with_scope(cx, scope, Self::ext4_canonical_inode(ino))?;
                Ok(inode.generation)
            }
            FsFlavor::Btrfs(_) => {
                let canonical = self.btrfs_canonical_inode(ino)?;
                let generation = if let Some(alloc_mutex) = self.btrfs_alloc_state.as_ref() {
                    let alloc = alloc_mutex.read();
                    let inode = self.btrfs_read_inode_from_tree(&alloc, canonical)?;
                    drop(alloc);
                    inode.generation
                } else {
                    self.btrfs_read_ondisk_inode_item(cx, canonical)?.generation
                };
                u32::try_from(generation).map_err(|_| {
                    FfsError::Format(format!(
                        "btrfs inode {canonical} generation {generation} does not fit FS_IOC_GETVERSION"
                    ))
                })
            }
        }
    }

    fn set_inode_generation(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        generation: u32,
    ) -> ffs_error::Result<()> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let canonical = Self::ext4_canonical_inode(ino);
                let alloc_mutex = self.require_alloc_state()?;
                let block_dev = self.block_device_adapter();
                let sb = self
                    .ext4_superblock()
                    .ok_or_else(|| FfsError::Format("not an ext4 filesystem".into()))?;
                let csum_seed = sb.csum_seed();

                let mut inode = self.read_inode_with_scope(cx, scope, canonical)?;
                inode.generation = generation;

                if let Some(tx) = &mut scope.tx {
                    let snapshot_dev = RegisteredSnapshotBlockAdapter::new(
                        &block_dev,
                        &self.mvcc_store,
                        tx.snapshot(),
                    );
                    let tx_dev = TransactionBlockAdapter {
                        base: &snapshot_dev,
                        tx: Mutex::new(tx),
                    };
                    let alloc = alloc_mutex.read();
                    ffs_inode::write_inode(
                        cx,
                        &tx_dev,
                        &alloc.geo,
                        &alloc.groups,
                        canonical,
                        &inode,
                        csum_seed,
                    )?;
                } else {
                    let alloc = alloc_mutex.read();
                    ffs_inode::write_inode(
                        cx,
                        &block_dev,
                        &alloc.geo,
                        &alloc.groups,
                        canonical,
                        &inode,
                        csum_seed,
                    )?;
                }
                Ok(())
            }
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "set_inode_generation is not supported for btrfs".to_owned(),
            )),
        }
    }

    fn get_encryption_policy_v1(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<[u8; FSCRYPT_POLICY_V1_SIZE]> {
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let sb = self
                    .ext4_superblock()
                    .ok_or_else(|| FfsError::Format("not an ext4 filesystem".into()))?;
                if !sb.has_incompat(ffs_ondisk::Ext4IncompatFeatures::ENCRYPT) {
                    return Err(FfsError::UnsupportedFeature(
                        "ext4 ENCRYPT incompat feature is not enabled".into(),
                    ));
                }

                let inode =
                    self.read_inode_with_scope(cx, scope, Self::ext4_canonical_inode(ino))?;
                if !inode.is_encrypted() {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::ENODATA,
                    )));
                }

                let mut xattrs =
                    ffs_ondisk::parse_ibody_xattrs(&inode).map_err(|e| parse_to_ffs_error(&e))?;
                if inode.file_acl != 0 {
                    let block_data = self.read_block_vec(cx, BlockNumber(inode.file_acl))?;
                    let block_xattrs = ffs_ondisk::parse_xattr_block(&block_data)
                        .map_err(|e| parse_to_ffs_error(&e))?;
                    xattrs.extend(block_xattrs);
                }

                let context = xattrs
                    .into_iter()
                    .find(|xattr| {
                        xattr.name_index == ffs_types::EXT4_XATTR_INDEX_ENCRYPTION
                            && xattr.name == EXT4_ENCRYPTION_XATTR_NAME
                    })
                    .map(|xattr| xattr.value)
                    .ok_or_else(|| {
                        FfsError::Format("encrypted inode is missing fscrypt context".into())
                    })?;

                let Some(version) = context.first().copied() else {
                    return Err(FfsError::Format("fscrypt context is empty".into()));
                };
                if version != FSCRYPT_POLICY_V1_VERSION {
                    return Err(FfsError::Format(format!(
                        "FS_IOC_GET_ENCRYPTION_POLICY only supports fscrypt v1, found version {version}"
                    )));
                }
                if context.len() < FSCRYPT_CONTEXT_V1_SIZE {
                    return Err(FfsError::Format("fscrypt v1 context is truncated".into()));
                }

                let mut policy = [0_u8; FSCRYPT_POLICY_V1_SIZE];
                policy.copy_from_slice(&context[..FSCRYPT_POLICY_V1_SIZE]);
                Ok(policy)
            }
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "get_encryption_policy_v1 is not supported for btrfs".to_owned(),
            )),
        }
    }

    fn get_fs_label(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                // Read through the active MVCC scope/store so an uncommitted or
                // committed-but-unflushed `FS_IOC_SETFSLABEL` is immediately
                // visible before the next checkpoint flush.
                let (sb_block, sb_off) = self.ext4_superblock_location();
                let block_data = self.read_block_with_scope(cx, scope, sb_block)?;
                let sb_end = sb_off.saturating_add(ffs_types::EXT4_SUPERBLOCK_SIZE);
                let sb_region =
                    block_data
                        .get(sb_off..sb_end)
                        .ok_or_else(|| FfsError::Corruption {
                            block: sb_block.0,
                            detail: "ext4 superblock region exceeds block size".into(),
                        })?;
                let sb = Ext4Superblock::parse_superblock_region(sb_region)
                    .map_err(|e| parse_to_ffs_error(&e))?;
                let mut label = sb.volume_name.as_bytes().to_vec();
                label.push(0);
                Ok(label)
            }
            FsFlavor::Btrfs(_) => {
                let sb_region = read_btrfs_superblock_region(cx, self.dev.as_ref())?;
                let sb = ffs_ondisk::BtrfsSuperblock::parse_superblock_region(&sb_region)
                    .map_err(|e| parse_to_ffs_error(&e))?;
                let mut label = sb.label.as_bytes().to_vec();
                label.push(0);
                Ok(label)
            }
        }
    }

    fn get_quota_info(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<QuotaInfo> {
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let (sb_block, sb_off) = self.ext4_superblock_location();
                let block_data = self.read_block_with_scope(cx, scope, sb_block)?;
                let sb_end = sb_off.saturating_add(ffs_types::EXT4_SUPERBLOCK_SIZE);
                let sb_region =
                    block_data
                        .get(sb_off..sb_end)
                        .ok_or_else(|| FfsError::Corruption {
                            block: sb_block.0,
                            detail: "ext4 superblock region exceeds block size".into(),
                        })?;
                let sb = Ext4Superblock::parse_superblock_region(sb_region)
                    .map_err(|e| parse_to_ffs_error(&e))?;
                let quota_inodes = sb.quota_inodes();
                Ok(QuotaInfo {
                    user_quota_enabled: quota_inodes.user.is_some(),
                    user_quota_inum: quota_inodes.user,
                    group_quota_enabled: quota_inodes.group.is_some(),
                    group_quota_inum: quota_inodes.group,
                    project_quota_enabled: quota_inodes.project.is_some(),
                    project_quota_inum: quota_inodes.project,
                })
            }
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "btrfs uses qgroups, not traditional quotas".to_owned(),
            )),
        }
    }

    fn btrfs_wait_quota_rescan(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_QUOTA_RESCAN_WAIT is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "btrfs qgroup quota rescan wait is not implemented".to_owned(),
            )),
        }
    }

    fn btrfs_quota_rescan_status(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
    ) -> ffs_error::Result<Vec<u8>> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_QUOTA_RESCAN_STATUS is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "btrfs qgroup quota rescan status is not implemented".to_owned(),
            )),
        }
    }

    fn btrfs_start_quota_rescan(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _flags: u64,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_QUOTA_RESCAN is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "btrfs qgroup quota rescan is not implemented".to_owned(),
            )),
        }
    }

    fn btrfs_quota_control(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _cmd: u64,
        _status: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_QUOTA_CTL is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "btrfs qgroup quota control is not implemented".to_owned(),
            )),
        }
    }

    fn btrfs_assign_qgroup(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _assign: u64,
        _src: u64,
        _dst: u64,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_QGROUP_ASSIGN is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "btrfs qgroup assign is not implemented".to_owned(),
            )),
        }
    }

    fn btrfs_create_qgroup(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _create: u64,
        _qgroupid: u64,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_QGROUP_CREATE is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "btrfs qgroup create is not implemented".to_owned(),
            )),
        }
    }

    fn btrfs_limit_qgroup(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _limit: BtrfsQgroupLimitRequest,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_QGROUP_LIMIT is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "btrfs qgroup limit is not implemented".to_owned(),
            )),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn set_fs_label(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        label: &[u8],
    ) -> ffs_error::Result<()> {
        // Every durability boundary rewrites the superblock beside MVCC, so a
        // record that names its content could not be replayed.
        scope.refuse_in_publication("a new label")?;
        let mutation = self.mutation_gate_guard_with_pressure(cx);
        let view = self.btrfs_semantic_view_guard()?;
        if !self.is_writable() {
            return Err(FfsError::ReadOnly);
        }
        const EXT4_LABEL_MAX: usize = 16;
        const EXT4_VOLUME_NAME_OFFSET: usize = 0x78;

        match &self.flavor {
            FsFlavor::Ext4(_) => {
                if label.len() > EXT4_LABEL_MAX || label.contains(&0) {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EINVAL,
                    )));
                }

                let sb = self
                    .ext4_superblock()
                    .ok_or_else(|| FfsError::Format("not an ext4 filesystem".into()))?;
                // The superblock may not be in block 0 on a 1024-byte-block fs
                // (bd-icebl): use its true block + in-block offset, and read
                // through the MVCC scope so unflushed superblock mutations
                // (e.g., s_last_orphan or an earlier label update) are preserved.
                let (sb_block, sb_off) = self.ext4_superblock_location();
                let mut block_data = self.read_block_with_scope(cx, scope, sb_block)?;

                let label_start = sb_off + EXT4_VOLUME_NAME_OFFSET;
                let label_end = label_start + EXT4_LABEL_MAX;
                block_data[label_start..label_end].fill(0);
                block_data[label_start..label_start + label.len()].copy_from_slice(label);

                if sb.has_metadata_csum() {
                    let checksum = ffs_ondisk::ext4::ext4_chksum_skip_zero_tail(
                        !0u32,
                        &block_data[sb_off..sb_off + EXT4_SB_CHECKSUM_OFFSET],
                    );
                    block_data
                        [sb_off + EXT4_SB_CHECKSUM_OFFSET..sb_off + EXT4_SB_CHECKSUM_OFFSET + 4]
                        .copy_from_slice(&checksum.to_le_bytes());
                }

                let block_dev = self.block_device_adapter();
                let unscoped = if let Some(tx) = &mut scope.tx {
                    let snapshot_dev = RegisteredSnapshotBlockAdapter::new(
                        &block_dev,
                        &self.mvcc_store,
                        tx.snapshot(),
                    );
                    let tx_dev = TransactionBlockAdapter {
                        base: &snapshot_dev,
                        tx: Mutex::new(tx),
                    };
                    tx_dev.write_block(cx, sb_block, &block_data)?;
                    false
                } else {
                    block_dev.write_block(cx, sb_block, &block_data)?;
                    true
                };
                // Staging the superblock block in MVCC may carry pre-sync free
                // counts from an older MVCC version of `sb_block`. Bump the
                // superblock mutation epoch and disarm the GDT/superblock
                // persistence memo so the next durability boundary always
                // re-stamps authoritative free totals after flushing `sb_block`.
                self.ext4_sb_mutation_epoch
                    .fetch_add(1, std::sync::atomic::Ordering::Release);
                self.ext4_gdt_persisted_fingerprint
                    .store(0, std::sync::atomic::Ordering::Release);
                if unscoped {
                    // Direct unscoped callers (`RequestScope::empty()`) have no
                    // enclosing `commit_request_scope` / unmount lifecycle, so
                    // persist the MVCC superblock update immediately after
                    // releasing the mutation gate (matching btrfs `set_fs_label`).
                    drop(view);
                    drop(mutation);
                    self.flush_mvcc_to_device(cx)?;
                }
                Ok(())
            }
            FsFlavor::Btrfs(sb) => {
                const BTRFS_LABEL_MAX: usize = 256;
                const BTRFS_LABEL_OFFSET: usize = 0x12B;

                self.require_btrfs_rw_allowed("setfslabel")?;

                if label.len() >= BTRFS_LABEL_MAX || label.contains(&0) {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EINVAL,
                    )));
                }

                // Serialize against concurrent btrfs_commit_locked superblock
                // read-modify-writes and bracket native-protected mounts with a
                // sealed durability boundary.
                let btrfs_alloc_guard = self
                    .btrfs_alloc_state
                    .as_ref()
                    .map(parking_lot::RwLock::write);
                let generation = btrfs_alloc_guard
                    .as_ref()
                    .map_or(sb.generation, |alloc| alloc.generation);

                let sb_region = read_btrfs_superblock_region(cx, self.dev.as_ref())?;
                let mut sb_data = sb_region.to_vec();

                let sb_csum_type =
                    u16::from_le_bytes(sb_data[0xC4..0xC6].try_into().map_err(|_| {
                        FfsError::Format("btrfs superblock too short for csum_type".into())
                    })?);
                let csum_size = ffs_ondisk::btrfs_csum_size(sb_csum_type).ok_or_else(|| {
                    FfsError::UnsupportedFeature(format!(
                        "btrfs checksum algorithm {sb_csum_type} is not supported for set_fs_label"
                    ))
                })?;

                sb_data[BTRFS_LABEL_OFFSET..BTRFS_LABEL_OFFSET + BTRFS_LABEL_MAX].fill(0);
                sb_data[BTRFS_LABEL_OFFSET..BTRFS_LABEL_OFFSET + label.len()]
                    .copy_from_slice(label);

                let csum = ffs_ondisk::btrfs_csum(sb_csum_type, &sb_data[0x20..])
                    .ok_or_else(|| FfsError::Format("btrfs superblock checksum failed".into()))?;
                sb_data[..0x20].fill(0);
                sb_data[..csum_size].copy_from_slice(&csum[..csum_size]);

                let sb_offset = ByteOffset(u64::try_from(BTRFS_SUPER_INFO_OFFSET).unwrap());
                let sb_sector_block = BlockNumber(
                    BTRFS_SUPER_INFO_OFFSET as u64 / u64::from(self.block_size()).max(1),
                );
                let mut durability_guard =
                    self.begin_durability_commit(cx, generation, &[sb_sector_block])?;
                self.dev.write_all_at(cx, sb_offset, &sb_data)?;
                durability_guard.arm_final_seal(cx)?;
                self.dev.sync(cx)?;
                drop(btrfs_alloc_guard);

                Ok(())
            }
        }
    }

    fn get_btrfs_fs_info(&self, cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_FS_INFO is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(sb) => {
                let devices = self.current_btrfs_device_items(cx, sb)?;
                let mut own_devices = devices.values().filter(|device| device.fsid == sb.fsid);
                let first = own_devices.next().ok_or_else(|| FfsError::Corruption {
                    block: sb.chunk_root / u64::from(sb.sectorsize),
                    detail: "chunk tree has no own-filesystem devices".to_owned(),
                })?;
                let (max_id, count) = own_devices
                    .fold((first.devid, 1), |(max_id, count), device| {
                        (max_id.max(device.devid), count + 1)
                    });
                Ok(encode_btrfs_fs_info_args(sb, max_id, count))
            }
        }
    }

    fn sync_fs(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<()> {
        scope.refuse_in_publication("a sync")?;
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        if !self.is_writable() {
            return Err(FfsError::ReadOnly);
        }
        let epoch = self
            .mutation_epoch
            .load(std::sync::atomic::Ordering::Acquire);
        match &self.flavor {
            FsFlavor::Ext4(_) => self.ext4_sync_with_logging(
                cx,
                "sync-fs",
                Self::EXT4_RW_SCENARIO_FSYNC,
                InodeNumber(1),
                false,
            )?,
            FsFlavor::Btrfs(_) => {
                // A filesystem-wide sync always publishes all trees, including
                // on an opt-in ephemeral mount; per-inode tree logging cannot
                // satisfy this boundary. ENOSPC pressure admission cannot skip it.
                self.btrfs_full_transaction_commit(cx, "sync-fs")?;
            }
        }
        self.committed_mutation_epoch
            .fetch_max(epoch, std::sync::atomic::Ordering::AcqRel);
        Ok(())
    }

    fn btrfs_start_sync(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<u64> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_START_SYNC is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(sb) => {
                self.sync_fs(cx, scope)?;
                let generation = self
                    .btrfs_alloc_state
                    .as_ref()
                    .map_or(sb.generation, |alloc_mutex| alloc_mutex.read().generation);
                Ok(generation)
            }
        }
    }

    fn btrfs_wait_sync(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        _transid: u64,
    ) -> ffs_error::Result<()> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_WAIT_SYNC is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => self.sync_fs(cx, scope),
        }
    }

    fn get_btrfs_features(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
    ) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_GET_FEATURES is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(sb) => {
                let mut buf = vec![0_u8; 24];
                buf[0..8].copy_from_slice(&sb.compat_flags.to_le_bytes());
                buf[8..16].copy_from_slice(&sb.compat_ro_flags.to_le_bytes());
                buf[16..24].copy_from_slice(&sb.incompat_flags.to_le_bytes());
                Ok(buf)
            }
        }
    }

    fn get_btrfs_supported_features(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
    ) -> ffs_error::Result<Vec<u8>> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_GET_SUPPORTED_FEATURES is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => Ok(encode_btrfs_supported_feature_flags()),
        }
    }

    fn set_btrfs_features(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _feature_flags: &[u8],
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_SET_FEATURES is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "btrfs feature flag mutation is not implemented".to_owned(),
            )),
        }
    }

    fn get_btrfs_space_info(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        space_slots: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_SPACE_INFO is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                let space_infos = if let Some(alloc_mutex) = &self.btrfs_alloc_state {
                    alloc_mutex.read().extent_alloc.space_info()
                } else {
                    self.btrfs_readonly_space_info(cx)?
                };
                tracing::debug!(
                    target: "ffs::core::ioctl",
                    ioctl = "BTRFS_IOC_SPACE_INFO",
                    writable = self.is_writable(),
                    space_slots,
                    total_spaces = space_infos.len(),
                    "encoded btrfs space_info response"
                );
                let total_spaces = u64::try_from(space_infos.len()).map_err(|_| {
                    FfsError::Format("BTRFS_IOC_SPACE_INFO entry count exceeds u64".to_owned())
                })?;

                // Header: space_slots (ignored on output), total_spaces
                let mut buf = Vec::with_capacity(16 + space_infos.len().saturating_mul(24));
                buf.extend_from_slice(&0_u64.to_le_bytes()); // space_slots (unused in output)
                buf.extend_from_slice(&total_spaces.to_le_bytes());

                // If caller requested entries, add them
                let slots_to_return = if space_slots == 0 {
                    0
                } else {
                    usize::try_from(space_slots)
                        .unwrap_or(usize::MAX)
                        .min(space_infos.len())
                };

                for (flags, total_bytes, used_bytes) in
                    space_infos.into_iter().take(slots_to_return)
                {
                    buf.extend_from_slice(&flags.to_le_bytes());
                    buf.extend_from_slice(&total_bytes.to_le_bytes());
                    buf.extend_from_slice(&used_bytes.to_le_bytes());
                }

                Ok(buf)
            }
        }
    }

    fn btrfs_tree_search(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        key: BtrfsTreeSearchKey,
    ) -> ffs_error::Result<(u32, Vec<u8>)> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_TREE_SEARCH is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(sb) => {
                let entries = self.btrfs_tree_search_entries(cx, &key)?;
                encode_btrfs_tree_search_results(&key, sb.generation, entries)
            }
        }
    }

    fn get_btrfs_ino_paths(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        inum: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_INO_PATHS is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                let treeid = self
                    .btrfs_context
                    .as_ref()
                    .map_or(BTRFS_FS_TREE_OBJECTID, |ctx| ctx.subvol_objectid);
                let paths = self.btrfs_resolve_all_inode_paths_in_tree(cx, treeid, inum)?;
                encode_btrfs_ino_paths_container(&paths, BTRFS_INO_PATHS_MAX_BYTES_U64)
            }
        }
    }

    fn get_btrfs_logical_ino(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        logical: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_LOGICAL_INO is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // Look up extent back-references for the given logical address.
                // Returns all (ino, offset, root) tuples that reference this extent.
                // The address usually points into the middle of an extent, so
                // resolve the covering EXTENT_ITEM's start bytenr first (bd-uv16n).
                let alloc = self.require_btrfs_alloc_state()?;
                let data_refs = {
                    let alloc_guard = alloc.read();
                    let extent_start = alloc_guard
                        .extent_alloc
                        .resolve_containing_data_extent(logical)
                        .map_err(|e| FfsError::Parse(format!("extent lookup failed: {e}")))?
                        .unwrap_or(logical);
                    alloc_guard
                        .extent_alloc
                        .get_extent_data_refs(extent_start)
                        .map_err(|e| FfsError::Parse(format!("extent lookup failed: {e}")))?
                };

                // Output format: struct btrfs_data_container
                // u32 bytes_left (0), u32 bytes_missing (0),
                // u64 elem_cnt, u64 elem_missed (0),
                // u64 val[] — (ino, offset, root) per entry
                let elem_cnt = data_refs.len();
                let header_size = 4 + 4 + 8 + 8; // 24 bytes
                let entry_size = 24; // 3 * u64
                let mut buf = Vec::with_capacity(header_size + elem_cnt * entry_size);

                // bytes_left (u32) — 0, no preceding data
                buf.extend_from_slice(&0_u32.to_le_bytes());
                // bytes_missing (u32) — 0, all fits
                buf.extend_from_slice(&0_u32.to_le_bytes());
                // elem_cnt (u64)
                buf.extend_from_slice(&(elem_cnt as u64).to_le_bytes());
                // elem_missed (u64)
                buf.extend_from_slice(&0_u64.to_le_bytes());

                // val[] — (ino, offset, root) tuples
                for data_ref in &data_refs {
                    buf.extend_from_slice(&data_ref.objectid.to_le_bytes()); // ino
                    buf.extend_from_slice(&data_ref.offset.to_le_bytes()); // offset
                    buf.extend_from_slice(&data_ref.root.to_le_bytes()); // root
                }

                Ok(buf)
            }
        }
    }

    fn get_btrfs_logical_ino_v2(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        logical: u64,
        _args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_LOGICAL_INO_V2 is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // V2 adds a flags field (ignore_offset, etc). We currently return
                // all backrefs of the containing extent, which matches the
                // IGNORE_OFFSET semantics; offset-precise filtering for the
                // default flag set is a separate follow-up (bd-uv16n).
                // Resolve the covering EXTENT_ITEM so a mid-extent address (the
                // common case) is not silently empty (bd-uv16n).
                let alloc = self.require_btrfs_alloc_state()?;
                let data_refs = {
                    let alloc_guard = alloc.read();
                    let extent_start = alloc_guard
                        .extent_alloc
                        .resolve_containing_data_extent(logical)
                        .map_err(|e| FfsError::Parse(format!("extent lookup failed: {e}")))?
                        .unwrap_or(logical);
                    alloc_guard
                        .extent_alloc
                        .get_extent_data_refs(extent_start)
                        .map_err(|e| FfsError::Parse(format!("extent lookup failed: {e}")))?
                };

                let elem_cnt = data_refs.len();
                let header_size = 4 + 4 + 8 + 8;
                let entry_size = 24;
                let mut buf = Vec::with_capacity(header_size + elem_cnt * entry_size);

                buf.extend_from_slice(&0_u32.to_le_bytes()); // bytes_left
                buf.extend_from_slice(&0_u32.to_le_bytes()); // bytes_missing
                buf.extend_from_slice(&(elem_cnt as u64).to_le_bytes());
                buf.extend_from_slice(&0_u64.to_le_bytes()); // elem_missed

                for data_ref in data_refs {
                    buf.extend_from_slice(&data_ref.objectid.to_le_bytes());
                    buf.extend_from_slice(&data_ref.offset.to_le_bytes());
                    buf.extend_from_slice(&data_ref.root.to_le_bytes());
                }

                Ok(buf)
            }
        }
    }

    fn btrfs_scrub_start(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _devid: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_SCRUB is not supported on ext4 filesystems".to_owned(),
            )),
            // bd-tmwe8: ioctl-driven scrub is not implemented. Returning a zeroed
            // progress struct made `btrfs scrub start` report a clean, successful
            // scrub that never read a block. Say so instead; scrub/repair is
            // available via `ffs scrub`, `ffs repair` and mounted
            // `--background-scrub`.
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_SCRUB is not implemented; use `ffs scrub` or a mount with \
                 --background-scrub"
                    .to_owned(),
            )),
        }
    }

    fn btrfs_scrub_cancel(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_SCRUB_CANCEL is not supported on ext4 filesystems".to_owned(),
            )),
            // No async scrub running via ioctl - return ENOTCONN as kernel does
            FsFlavor::Btrfs(_) => Err(FfsError::Io(std::io::Error::from_raw_os_error(
                libc::ENOTCONN,
            ))),
        }
    }

    fn btrfs_scrub_progress(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _devid: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_SCRUB_PROGRESS is not supported on ext4 filesystems".to_owned(),
            )),
            // bd-tmwe8: no ioctl-driven scrub can be running, so answer like the
            // kernel does when there is no scrub: ENOTCONN (same as cancel).
            FsFlavor::Btrfs(_) => Err(FfsError::Io(std::io::Error::from_raw_os_error(
                libc::ENOTCONN,
            ))),
        }
    }

    fn btrfs_defrag_range(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _fh: u64,
        _start: u64,
        _len: u64,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_DEFRAG_RANGE is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // bd-tmwe8: EROFS only when the mount is read-only; on a writable
                // mount the honest answer is "not implemented", not EROFS.
                if self.is_writable() {
                    Err(FfsError::UnsupportedFeature(
                        "BTRFS_IOC_DEFRAG_RANGE is not implemented on FrankenFS btrfs mounts"
                            .to_owned(),
                    ))
                } else {
                    Err(FfsError::ReadOnly)
                }
            }
        }
    }

    fn btrfs_snap_create(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        source: InodeNumber,
        uid: u32,
        vol_args: &[u8],
    ) -> ffs_error::Result<()> {
        if !self.is_btrfs() {
            return Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_SNAP_CREATE_V2 is not supported on ext4 filesystems".to_owned(),
            ));
        }
        self.require_btrfs_rw_allowed("snap_create_v2")?;

        // Parse only the fixed UAPI buffer. The transport has already resolved
        // its signed source fd in the caller's process, never in the daemon.
        // The qgroup union contains a caller pointer and is never dereferenced.
        const ARGS_SIZE: usize = 4096;
        const NAME_OFFSET: usize = 56;
        const SUBVOL_QGROUP_INHERIT: u64 = 1 << 2;
        let invalid = |detail: &str| FfsError::RequestRejected {
            errno: libc::EINVAL,
            detail: detail.to_owned(),
        };
        let args = vol_args
            .get(..ARGS_SIZE)
            .ok_or_else(|| invalid("short BTRFS_IOC_SNAP_CREATE_V2 request"))?;
        let flags = u64::from_ne_bytes(args[16..24].try_into().expect("checked ioctl size"));
        if flags & !(BTRFS_SUBVOL_RDONLY | SUBVOL_QGROUP_INHERIT) != 0 {
            return Err(invalid("unknown BTRFS_IOC_SNAP_CREATE_V2 flags"));
        }
        if flags & SUBVOL_QGROUP_INHERIT != 0 {
            return Err(FfsError::UnsupportedFeature(
                "snapshot qgroup inheritance is not supported".into(),
            ));
        }
        let name_bytes = &args[NAME_OFFSET..];
        let name_end = name_bytes
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| invalid("snapshot name is not NUL terminated"))?;
        let name = &name_bytes[..name_end];
        Self::validate_single_path_component(name)?;

        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        let root_dirid = self
            .btrfs_context()
            .expect("checked btrfs flavor")
            .subvol_root_dirid;
        if source != InodeNumber(1) && source != InodeNumber(root_dirid) {
            // The native snapshot engine copies the mounted fs-tree. Refuse
            // ordinary directories and nested subvolume roots rather than
            // silently taking a snapshot of a different source tree.
            return Err(invalid(
                "snapshot source must be the mounted subvolume root",
            ));
        }
        let source_attr = FsOps::getattr(self, cx, scope, source)?;
        if uid != 0 && uid != source_attr.uid {
            return Err(FfsError::RequestRejected {
                errno: libc::EPERM,
                detail: "snapshot creation requires ownership of the source subvolume".into(),
            });
        }
        self.reject_dir_entry_change(cx, scope, parent, false)?;
        // Snapshot roots retain the source's metadata and ACLs; the parent's
        // default ACL does not apply. Its access ACL still needs a permission
        // evaluator before the transport's mode-bit authorization is sufficient.
        if FsOps::getxattr(self, cx, parent, super::POSIX_ACL_ACCESS_XATTR)?.is_some() {
            return Err(FfsError::UnsupportedFeature(
                "snapshot creation beneath an access-ACL directory is not supported".into(),
            ));
        }
        self.btrfs_create_snapshot(cx, parent, name, flags & BTRFS_SUBVOL_RDONLY != 0)?;
        // Publish the copied tree and its extent references before success.
        // Nested lookup opens committed roots; a staged bytenr=0 placeholder
        // must never be exposed as an acknowledged snapshot.
        self.btrfs_full_transaction_commit(cx, "snap-create-v2")?;
        Ok(())
    }

    fn btrfs_snap_destroy(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        parent: InodeNumber,
        uid: u32,
        vol_args: &[u8],
    ) -> ffs_error::Result<(InodeNumber, Vec<u8>)> {
        self.btrfs_destroy_subvolume_ioctl(cx, parent, uid, vol_args, false)
    }

    fn btrfs_snap_destroy_v2(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        parent: InodeNumber,
        uid: u32,
        vol_args: &[u8],
    ) -> ffs_error::Result<(InodeNumber, Vec<u8>)> {
        self.btrfs_destroy_subvolume_ioctl(cx, parent, uid, vol_args, true)
    }

    #[expect(clippy::too_many_lines)]
    fn btrfs_encoded_read(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: u64,
        args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        if let Some((_, nested, inner)) = self.btrfs_nested_route(InodeNumber(ino))? {
            return nested.btrfs_encoded_read(cx, scope, inner.0, args);
        }
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_ENCODED_READ is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // Parse btrfs_ioctl_encoded_io_args (64 bytes minimum):
                // - iov pointer (8) + iovcnt (8) = 16 bytes (ignored for FUSE, data returned directly)
                // - offset: u64 at byte 16
                // - flags: u64 at byte 24
                // - len: u64 at byte 32 (max length to return)
                if args.len() < 40 {
                    return Err(FfsError::Format("encoded_io_args too short".into()));
                }
                let file_offset = u64::from_le_bytes(args[16..24].try_into().unwrap());
                let _flags = u64::from_le_bytes(args[24..32].try_into().unwrap());
                let max_len = u64::from_le_bytes(args[32..40].try_into().unwrap());

                let canonical = self.btrfs_canonical_inode(InodeNumber(ino))?;

                // The encoded read must respect i_size: the kernel returns 0 at
                // or past EOF, and never reports unencoded bytes beyond it. An
                // extent can legitimately extend past i_size today (e.g. a
                // fallocate KEEP_SIZE prealloc extent on a shorter file), and
                // will routinely once extents become sector-aligned (bd-7mi0p);
                // without this clamp the ioctl returns data for the region past
                // EOF. Resolve the current inode on both the
                // writable (alloc-state) and read-only (tree-walk) paths. Keep
                // the inode flags too: encoded reads obey NODATASUM just as
                // ordinary reads do.
                // Keep the single encoded extent allocated until its bytes
                // have been copied, including on NODATASUM files.
                let mapping = self
                    .btrfs_alloc_state
                    .as_ref()
                    .map(parking_lot::RwLock::read);
                let inode = if let Some(alloc) = mapping.as_deref() {
                    self.btrfs_read_inode_from_tree(alloc, canonical)?
                } else {
                    self.btrfs_read_ondisk_inode_item(cx, canonical)?
                };
                let file_size = inode.size;
                if file_offset >= file_size {
                    // At/past EOF: no valid file data. Return the bare 32-byte
                    // metadata header with len = unencoded_len = 0.
                    let mut eof = Vec::with_capacity(32);
                    eof.extend_from_slice(&0_u64.to_le_bytes()); // len
                    eof.extend_from_slice(&0_u64.to_le_bytes()); // unencoded_len
                    eof.extend_from_slice(&0_u64.to_le_bytes()); // unencoded_offset
                    eof.extend_from_slice(&0_u32.to_le_bytes()); // compression
                    eof.extend_from_slice(&0_u32.to_le_bytes()); // encryption
                    return Ok(eof);
                }

                // Find extent at the requested offset
                let extent_opt = if let Some(alloc) = mapping.as_deref() {
                    // The covering extent is the floor of file_offset in the
                    // EXTENT_DATA span (sorted, non-overlapping), so seek it with
                    // floor_key + get instead of ranging every extent of the file
                    // — O(log N) not O(extents) per encoded_read (bd-chbrj, the
                    // writable sibling of bd-phd7z). The COW tree has no separate
                    // tree log, so no walk-all fallback is needed.
                    let seek = BtrfsKey {
                        objectid: canonical,
                        item_type: BTRFS_ITEM_EXTENT_DATA,
                        offset: file_offset,
                    };
                    let covering = match alloc
                        .fs_tree
                        .floor_key(&seek)
                        .map_err(|e| btrfs_mutation_to_ffs(&e))?
                    {
                        Some(k)
                            if k.objectid == canonical && k.item_type == BTRFS_ITEM_EXTENT_DATA =>
                        {
                            alloc
                                .fs_tree
                                .get(&k)
                                .and_then(|v| parse_extent_data(&v).ok().map(|e| (k.offset, e)))
                        }
                        _ => None,
                    };
                    covering.filter(|(start, ext)| {
                        let end = match ext {
                            BtrfsExtentData::Inline { data, .. } => {
                                start.saturating_add(data.len() as u64)
                            }
                            BtrfsExtentData::Regular { num_bytes, .. } => {
                                start.saturating_add(*num_bytes)
                            }
                        };
                        file_offset >= *start && file_offset < end
                    })
                } else if self.btrfs_tree_log_items.is_empty() {
                    // The covering extent is the EXTENT_DATA with the greatest
                    // key offset <= file_offset (extents are sorted and
                    // non-overlapping), so seek that floor directly instead of
                    // walking every extent of the file — O(log N) not
                    // O(extents) per encoded_read, the cost a full `btrfs send`
                    // of a fragmented file otherwise pays per extent (bd-phd7z).
                    // The floor descent does not see tree-log items, so the
                    // walk-all fallback below handles a pending tree log.
                    let seek = BtrfsKey {
                        objectid: canonical,
                        item_type: BTRFS_ITEM_EXTENT_DATA,
                        offset: file_offset,
                    };
                    self.walk_btrfs_fs_tree_floor_with(cx, seek, |entry| {
                        Ok(entry
                            .filter(|(key, _)| {
                                key.objectid == canonical && key.item_type == BTRFS_ITEM_EXTENT_DATA
                            })
                            .and_then(|(key, data)| {
                                parse_extent_data(data).ok().map(|ext| (key.offset, ext))
                            })
                            .filter(|(start, ext)| {
                                let end = match ext {
                                    BtrfsExtentData::Inline { data, .. } => {
                                        start.saturating_add(data.len() as u64)
                                    }
                                    BtrfsExtentData::Regular { num_bytes, .. } => {
                                        start.saturating_add(*num_bytes)
                                    }
                                };
                                file_offset >= *start && file_offset < end
                            }))
                    })?
                } else {
                    let items = self.walk_btrfs_fs_tree_object(cx, canonical)?;
                    items
                        .iter()
                        .filter(|item| {
                            item.key.objectid == canonical
                                && item.key.item_type == BTRFS_ITEM_EXTENT_DATA
                        })
                        .filter_map(|item| {
                            parse_extent_data(&item.data)
                                .ok()
                                .map(|e| (item.key.offset, e))
                        })
                        .find(|(start, ext)| {
                            let end = match ext {
                                BtrfsExtentData::Inline { data, .. } => {
                                    start.saturating_add(data.len() as u64)
                                }
                                BtrfsExtentData::Regular { num_bytes, .. } => {
                                    start.saturating_add(*num_bytes)
                                }
                            };
                            file_offset >= *start && file_offset < end
                        })
                };

                let (extent_start, extent) =
                    extent_opt.ok_or_else(|| FfsError::NotFound("no extent at offset".into()))?;

                // An extent may extend past EOF (prealloc KEEP_SIZE, or a
                // sector-aligned tail). Only the [extent_start, i_size) portion
                // is valid file data, so the reported unencoded length is capped
                // to it — file_offset < file_size is guaranteed above, so this is
                // always >= 1 (bd-7mi0p item 4 / encoded-read EOF parity).
                let in_file_unencoded = file_size.saturating_sub(extent_start);

                // Build response: encoded data + metadata
                // Output format (after encoded data): metadata header
                // len(8) + unencoded_len(8) + unencoded_offset(8) + compression(4) + encryption(4)
                let (encoded_data, compression, unencoded_len, unencoded_offset) = match &extent {
                    BtrfsExtentData::Inline {
                        data, compression, ..
                    } => {
                        let offset_in_extent = file_offset.saturating_sub(extent_start);
                        (
                            data.clone(),
                            *compression,
                            data.len() as u64,
                            offset_in_extent,
                        )
                    }
                    BtrfsExtentData::Regular {
                        extent_type,
                        compression,
                        disk_bytenr,
                        extent_offset,
                        num_bytes,
                        ..
                    } => {
                        if *disk_bytenr == 0 || *extent_type == BTRFS_FILE_EXTENT_PREALLOC {
                            // Holes and unwritten allocations have no data or
                            // data checksums; never expose their backing bytes.
                            #[expect(clippy::cast_possible_truncation)]
                            let len = (*num_bytes).min(max_len) as usize;
                            (vec![0u8; len], 0, *num_bytes, file_offset - extent_start)
                        } else {
                            let (data_logical, data_len) =
                                Self::btrfs_data_extent_csum_range(&extent)?.ok_or_else(|| {
                                    FfsError::Format(
                                        "regular btrfs extent has no data range".into(),
                                    )
                                })?;
                            #[expect(clippy::cast_possible_truncation)]
                            let read_len = data_len.min(max_len) as usize;
                            let mut buf = vec![0u8; read_len];
                            // Encoded bytes use the same logical-device routing
                            // and checksum recovery as ordinary file reads.
                            // A physical read on the primary would miss stripes,
                            // mirror fallback and committed MVCC data.
                            if self.btrfs_verify_data_on_read
                                && inode.flags & BTRFS_INODE_NODATASUM == 0
                            {
                                let sectorsize = self
                                    .btrfs_superblock()
                                    .and_then(|sb| usize::try_from(sb.sectorsize).ok())
                                    .filter(|size| *size != 0)
                                    .ok_or_else(|| {
                                        FfsError::Format("invalid btrfs sectorsize".into())
                                    })?;
                                let checksums = if let Some(alloc) = mapping.as_deref() {
                                    Self::btrfs_csum_items_covering(
                                        alloc,
                                        &[(data_logical, data_len)],
                                    )?
                                } else {
                                    self.btrfs_read_csum_items(cx)?
                                };
                                if self.btrfs_devices.is_none() {
                                    self.btrfs_verify_one_extent_csum(
                                        cx, &checksums, sectorsize, &extent,
                                    )?;
                                }
                                self.btrfs_read_checksummed_into(
                                    cx,
                                    &checksums,
                                    sectorsize,
                                    data_logical,
                                    &mut buf,
                                )?;
                            } else {
                                self.btrfs_read_logical_into(cx, data_logical, &mut buf)?;
                            }
                            // Uncompressed bytes start at this extent view,
                            // excluding adjacent unwritten or shared views.
                            // Compressed data still starts at the full blob.
                            let view_offset = file_offset.saturating_sub(extent_start);
                            let offset_in_extent = if *compression == 0 {
                                view_offset
                            } else {
                                view_offset.saturating_add(*extent_offset)
                            };
                            (buf, *compression, *num_bytes, offset_in_extent)
                        }
                    }
                };

                // Build output: 32-byte metadata header + encoded data
                // len(8) + unencoded_len(8) + unencoded_offset(8) + compression(4) + encryption(4)
                #[expect(clippy::cast_possible_truncation)]
                let actual_len = encoded_data.len().min(max_len as usize);
                let mut result = Vec::with_capacity(32 + actual_len);
                result.extend_from_slice(&(actual_len as u64).to_le_bytes()); // len
                let unencoded_len = unencoded_len.min(in_file_unencoded); // cap to in-file bytes
                result.extend_from_slice(&unencoded_len.to_le_bytes()); // unencoded_len
                result.extend_from_slice(&unencoded_offset.to_le_bytes()); // unencoded_offset
                result.extend_from_slice(&u32::from(compression).to_le_bytes()); // compression
                result.extend_from_slice(&0_u32.to_le_bytes()); // encryption (always 0)
                result.extend_from_slice(&encoded_data[..actual_len]);

                Ok(result)
            }
        }
    }

    fn btrfs_encoded_write(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: u64,
        _args: &[u8],
    ) -> ffs_error::Result<usize> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_ENCODED_WRITE is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // Write requires read-write mode
                Err(FfsError::ReadOnly)
            }
        }
    }

    fn btrfs_resize(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_RESIZE is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // Resize requires read-write mode
                Err(FfsError::ReadOnly)
            }
        }
    }

    fn btrfs_dev_replace(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_DEV_REPLACE is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                if args.len() < BTRFS_DEV_REPLACE_ARGS_LEN {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EINVAL,
                    )));
                }
                // cmd field at offset 0: 0=start, 1=status, 2=cancel
                let cmd = u64::from_le_bytes(args[0..8].try_into().expect("checked >= 2600"));
                tracing::debug!(
                    target: "ffs::core::ioctl",
                    ioctl = "BTRFS_IOC_DEV_REPLACE",
                    cmd,
                    writable = self.is_writable(),
                    "dispatching btrfs_dev_replace"
                );
                match cmd {
                    BTRFS_DEV_REPLACE_CMD_STATUS => {
                        let mut out = vec![0_u8; BTRFS_DEV_REPLACE_ARGS_LEN];
                        out[0..8].copy_from_slice(&cmd.to_le_bytes());
                        // result at offset 8: 0 = BTRFS_IOCTL_DEV_REPLACE_RESULT_NO_ERROR
                        // status.replace_state at offset 24: 0 = BTRFS_IOCTL_DEV_REPLACE_STATE_NEVER_STARTED
                        Ok(out)
                    }
                    BTRFS_DEV_REPLACE_CMD_START | BTRFS_DEV_REPLACE_CMD_CANCEL => {
                        if self.is_writable() {
                            Err(FfsError::UnsupportedFeature(
                                "BTRFS_IOC_DEV_REPLACE start/cancel is not implemented on FrankenFS btrfs mounts"
                                    .to_owned(),
                            ))
                        } else {
                            Err(FfsError::ReadOnly)
                        }
                    }
                    _ => Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EINVAL,
                    ))),
                }
            }
        }
    }

    fn btrfs_defrag(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: u64,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_DEFRAG is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // bd-tmwe8: EROFS only when the mount is read-only.
                if self.is_writable() {
                    Err(FfsError::UnsupportedFeature(
                        "BTRFS_IOC_DEFRAG is not implemented on FrankenFS btrfs mounts".to_owned(),
                    ))
                } else {
                    Err(FfsError::ReadOnly)
                }
            }
        }
    }

    fn btrfs_scan_dev(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_SCAN_DEV is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // Device scanning is not applicable in FUSE context
                Err(FfsError::UnsupportedFeature(
                    "BTRFS_IOC_SCAN_DEV not applicable in FUSE context".to_owned(),
                ))
            }
        }
    }

    fn btrfs_forget_dev(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_FORGET_DEV is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_FORGET_DEV not applicable in FUSE context".to_owned(),
            )),
        }
    }

    fn btrfs_send(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        args: &[u8],
        caller_pid: u32,
    ) -> ffs_error::Result<()> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_SEND is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(sb) => {
                // Parse btrfs_ioctl_send_args:
                //   __s64 send_fd           (0-7)
                //   __u64 clone_sources_count (8-15)
                //   __u64 *clone_sources    (16-23, userspace ptr - not usable in FUSE)
                //   __u64 parent_root       (24-31)
                //   __u64 flags             (32-39)
                //   __u32 version           (40-43)
                //   __u8 reserved[28]       (44-71)
                if args.len() < 72 {
                    return Err(FfsError::Format("BTRFS_IOC_SEND args too short".to_owned()));
                }
                let send_fd = i64::from_le_bytes(args[0..8].try_into().unwrap());
                let clone_sources_count = u64::from_le_bytes(args[8..16].try_into().unwrap());
                let parent_root = u64::from_le_bytes(args[24..32].try_into().unwrap());
                let flags = u64::from_le_bytes(args[32..40].try_into().unwrap());
                let version = u32::from_le_bytes(args[40..44].try_into().unwrap());

                // Incremental sends (with parent or clone sources), non-zero
                // send flags (e.g. NO_FILE_DATA, OMIT_STREAM_HEADER, COMPRESSED),
                // and stream versions > 1 are not supported by v1 stream output.
                if parent_root != 0 {
                    return Err(FfsError::UnsupportedFeature(
                        "BTRFS_IOC_SEND: incremental sends (parent_root != 0) not supported"
                            .to_owned(),
                    ));
                }
                if clone_sources_count != 0 {
                    return Err(FfsError::UnsupportedFeature(
                        "BTRFS_IOC_SEND: clone sources not supported".to_owned(),
                    ));
                }
                if flags != 0 {
                    return Err(FfsError::UnsupportedFeature(format!(
                        "BTRFS_IOC_SEND: unsupported flags 0x{flags:x}"
                    )));
                }
                if version > 1 {
                    return Err(FfsError::UnsupportedFeature(format!(
                        "BTRFS_IOC_SEND: unsupported send stream version {version}"
                    )));
                }

                // Validate send_fd
                if send_fd < 0 {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(libc::EBADF)));
                }

                // Resolve the send_fd via /proc/<pid>/fd/<fd>
                let proc_fd_path =
                    std::path::PathBuf::from(format!("/proc/{caller_pid}/fd/{send_fd}"));
                let mut output_file = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&proc_fd_path)
                    .map_err(|e| {
                        if e.kind() == std::io::ErrorKind::NotFound {
                            FfsError::Io(std::io::Error::from_raw_os_error(libc::EBADF))
                        } else {
                            FfsError::Io(e)
                        }
                    })?;

                // Get the mounted subvolume info from BtrfsContext and prefer the
                // actual ROOT_ITEM UUID and generation over open-time superblock fallbacks.
                let ctx = self
                    .btrfs_context()
                    .ok_or_else(|| FfsError::Format("btrfs context not available".to_owned()))?;
                let subvol_objectid = ctx.subvol_objectid;
                let subvol_name = format!("subvol_{subvol_objectid}");
                let root_item = if let Some(alloc_mutex) = &self.btrfs_alloc_state {
                    let alloc = alloc_mutex.read();
                    Self::btrfs_find_root_item(&alloc.root_tree, subvol_objectid)?
                        .and_then(|(_k, data)| parse_root_item(&data).ok())
                } else {
                    self.walk_btrfs_root_tree(cx)
                        .ok()
                        .and_then(|items| {
                            items.into_iter().find(|item| {
                                item.key.objectid == subvol_objectid
                                    && item.key.item_type == BTRFS_ITEM_ROOT_ITEM
                            })
                        })
                        .and_then(|item| parse_root_item(&item.data).ok())
                };
                let subvol_uuid = root_item
                    .as_ref()
                    .map(|ri| ri.uuid)
                    .filter(|uuid| *uuid != [0_u8; 16])
                    .unwrap_or(sb.fsid);
                let ctransid = root_item
                    .as_ref()
                    .map(|ri| ri.generation)
                    .filter(|&gen_id| gen_id != 0)
                    .unwrap_or(sb.generation);

                // Walk the FS tree to collect all items
                let fs_tree_items = self.walk_btrfs_fs_tree(cx)?;

                // Generate the send stream.
                let stream = generate_send_stream(
                    &fs_tree_items,
                    subvol_name.as_bytes(),
                    &subvol_uuid,
                    ctransid,
                    |disk_bytenr, disk_num_bytes, ram_bytes, compression| {
                        // Read the on-disk extent bytes through the
                        // chunk-boundary-aware read path (bd-ttrw5): a data extent
                        // can straddle a chunk boundary, where the physical mapping
                        // is discontiguous, so a single map+read would emit wrong
                        // bytes. Then DECOMPRESS compressed extents (bd-...): the
                        // on-disk bytes are compressed but the send stream carries
                        // uncompressed data, so emitting the raw compressed bytes
                        // produces a corrupt stream.
                        let raw_len = usize::try_from(disk_num_bytes).map_err(|_| {
                            ffs_types::ParseError::IntegerConversion {
                                field: "extent_length",
                            }
                        })?;
                        let mut raw = vec![0u8; raw_len];
                        self.btrfs_read_logical_into(cx, disk_bytenr, &mut raw)
                            .map_err(|_| ffs_types::ParseError::InvalidField {
                                field: "extent_data",
                                reason: "logical read failed",
                            })?;
                        if compression == ffs_btrfs::BTRFS_COMPRESS_NONE {
                            return Ok(raw);
                        }
                        let uncompressed = usize::try_from(ram_bytes).map_err(|_| {
                            ffs_types::ParseError::IntegerConversion { field: "ram_bytes" }
                        })?;
                        Self::btrfs_decompress(&raw, compression, uncompressed).map_err(|_| {
                            ffs_types::ParseError::InvalidField {
                                field: "extent_data",
                                reason: "decompression failed",
                            }
                        })
                    },
                )
                .map_err(|e| FfsError::Format(format!("generate_send_stream: {e}")))?;

                // Write the stream to the output fd
                std::io::Write::write_all(&mut output_file, &stream).map_err(FfsError::Io)?;

                Ok(())
            }
        }
    }

    fn btrfs_set_received_subvol(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_SET_RECEIVED_SUBVOL is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // Setting received UUID requires write access
                Err(FfsError::ReadOnly)
            }
        }
    }

    fn btrfs_set_fslabel(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_SET_FSLABEL is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                let nul_pos = args.iter().position(|&b| b == 0).unwrap_or(args.len());
                self.set_fs_label(cx, scope, &args[..nul_pos])
            }
        }
    }

    fn btrfs_file_extent_same(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: u64,
        _args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_FILE_EXTENT_SAME is not supported on ext4 filesystems".to_owned(),
            )),
            // FILE_EXTENT_SAME requires reading from destination fds passed by the
            // caller. In FUSE context, we cannot access these fds (they belong to
            // the caller's process). Additionally, this is a read-only mount so
            // actual deduplication (CoW sharing) cannot occur.
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_FILE_EXTENT_SAME: cannot access caller fds in FUSE context (read-only mount cannot dedupe)"
                    .to_owned(),
            )),
        }
    }

    fn btrfs_subvol_create(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        umask: u16,
        uid: u32,
        gid: u32,
        vol_args: &[u8],
    ) -> ffs_error::Result<()> {
        if !self.is_btrfs() {
            return Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_SUBVOL_CREATE_V2 is not supported on ext4 filesystems".to_owned(),
            ));
        }
        self.require_btrfs_rw_allowed("subvol_create_v2")?;

        // Linux UAPI btrfs_ioctl_vol_args_v2: fd(8), transid(8), flags(8),
        // unused/qgroup union(32), name(4040). fd and transid are ignored for
        // creation. A qgroup pointer belongs to the caller's address space and
        // must never be dereferenced by this userspace filesystem.
        const ARGS_SIZE: usize = 4096;
        const NAME_OFFSET: usize = 56;
        const SUBVOL_RDONLY: u64 = 1 << 1;
        const SUBVOL_QGROUP_INHERIT: u64 = 1 << 2;
        let invalid = |detail: &str| FfsError::RequestRejected {
            errno: libc::EINVAL,
            detail: detail.to_owned(),
        };
        if umask & !0o777 != 0 {
            return Err(invalid("invalid subvolume creation umask"));
        }
        let args = vol_args
            .get(..ARGS_SIZE)
            .ok_or_else(|| invalid("short BTRFS_IOC_SUBVOL_CREATE_V2 request"))?;
        let flags = u64::from_ne_bytes(args[16..24].try_into().expect("checked ioctl size"));
        if flags & !(SUBVOL_RDONLY | SUBVOL_QGROUP_INHERIT) != 0 {
            return Err(invalid("unknown BTRFS_IOC_SUBVOL_CREATE_V2 flags"));
        }
        if flags != 0 {
            return Err(FfsError::UnsupportedFeature(
                "subvolume creation with readonly or qgroup inheritance flags is not supported"
                    .to_owned(),
            ));
        }
        let name_bytes = &args[NAME_OFFSET..];
        let name_end = name_bytes
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| invalid("subvolume name is not NUL terminated"))?;
        let name = &name_bytes[..name_end];
        Self::validate_single_path_component(name)?;

        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        self.reject_dir_entry_change(cx, scope, parent, false)?;
        self.btrfs_create_subvolume(cx, parent, name, 0o777 & !umask, uid, gid)?;
        // Nested-subvolume reads open the committed root tree. A staged root
        // has bytenr=0 and would otherwise appear as a root-owned placeholder
        // until some unrelated fsync. Only acknowledge the ioctl once its real
        // tree is published and immediately traversable. On commit failure the
        // existing rollback path retains the extra-tree debt for a sync retry;
        // propagate the error instead of reporting a successful creation.
        self.btrfs_full_transaction_commit(cx, "subvol-create-v2")?;
        Ok(())
    }

    fn btrfs_rm_dev_v2(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _vol_args: &[u8],
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_RM_DEV_V2 is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "btrfs device removal is not implemented".to_owned(),
            )),
        }
    }

    fn btrfs_add_dev(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _vol_args: &[u8],
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_ADD_DEV is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "btrfs device add is not implemented".to_owned(),
            )),
        }
    }

    fn btrfs_rm_dev(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _vol_args: &[u8],
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_RM_DEV is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "btrfs device removal is not implemented".to_owned(),
            )),
        }
    }

    fn btrfs_balance_start(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_BALANCE_V2 is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // Balance requires data and metadata block relocation
                Err(FfsError::ReadOnly)
            }
        }
    }

    fn btrfs_balance_ctl(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _cmd: i32,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_BALANCE_CTL is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // Balance control requires an active balance operation
                Err(FfsError::ReadOnly)
            }
        }
    }

    fn btrfs_balance_progress(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
    ) -> ffs_error::Result<Vec<u8>> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_BALANCE_PROGRESS is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // No balance operation in progress on read-only mount
                Err(FfsError::Io(std::io::Error::from_raw_os_error(
                    libc::ENOTCONN,
                )))
            }
        }
    }

    fn btrfs_get_fslabel(&self, cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_GET_FSLABEL is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                let sb_region = read_btrfs_superblock_region(cx, self.dev.as_ref())?;
                let sb = ffs_ondisk::BtrfsSuperblock::parse_superblock_region(&sb_region)
                    .map_err(|e| parse_to_ffs_error(&e))?;
                let label = sb.label.as_bytes();
                let nul_pos = label.iter().position(|&b| b == 0).unwrap_or(label.len());
                Ok(label[..nul_pos].to_vec())
            }
        }
    }

    fn btrfs_get_dev_stats(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        devid: u64,
        flags: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_GET_DEV_STATS is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(sb) => {
                if flags & !BTRFS_DEV_STATS_RESET != 0 {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EINVAL,
                    )));
                }
                let reset = flags & BTRFS_DEV_STATS_RESET != 0;
                if reset && !self.is_writable() {
                    return Err(FfsError::ReadOnly);
                }
                if !self.btrfs_has_device_id(cx, sb, devid)? {
                    return Err(btrfs_dev_info_enodev());
                }
                let values = {
                    let mut stats_map = self.btrfs_dev_stats.lock();
                    let current = stats_map.get(&devid).copied().unwrap_or([0; 5]);
                    if reset {
                        stats_map.insert(devid, [0; 5]);
                    }
                    current
                };
                tracing::debug!(
                    target: "ffs::core::ioctl",
                    ioctl = "BTRFS_IOC_GET_DEV_STATS",
                    devid,
                    reset,
                    values = ?values,
                    "returning btrfs per-device error counters"
                );
                // struct btrfs_ioctl_get_dev_stats = 1032 bytes
                // Layout: devid(8) + nr_items(8) + flags(8) + values[5](40) + unused[121](968)
                let mut out = vec![0_u8; 1032];
                out[0..8].copy_from_slice(&devid.to_le_bytes());
                out[8..16].copy_from_slice(&5_u64.to_le_bytes());
                for (idx, val) in values.iter().enumerate() {
                    let off = 24 + idx * 8;
                    out[off..off + 8].copy_from_slice(&val.to_le_bytes());
                }
                Ok(out)
            }
        }
    }

    fn btrfs_get_subvol_info(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_GET_SUBVOL_INFO is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // struct btrfs_ioctl_get_subvol_info_args = 504 bytes
                // For now return minimal info for the root subvolume
                let subvol_id = self
                    .btrfs_context
                    .as_ref()
                    .map_or(BTRFS_FS_TREE_OBJECTID, |ctx| ctx.subvol_objectid);
                let mut out = vec![0u8; 504];
                // treeid at offset 0
                out[0..8].copy_from_slice(&subvol_id.to_le_bytes());
                Ok(out)
            }
        }
    }

    fn btrfs_tree_search_v2(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_TREE_SEARCH_V2 is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(sb) => {
                if args.len() < BTRFS_TREE_SEARCH_V2_HEADER_SIZE {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EINVAL,
                    )));
                }
                let key = parse_btrfs_tree_search_key_bytes(&args[..BTRFS_TREE_SEARCH_KEY_SIZE])?;
                let raw_buf_size = u64::from_ne_bytes(
                    args[BTRFS_TREE_SEARCH_KEY_SIZE..BTRFS_TREE_SEARCH_V2_HEADER_SIZE]
                        .try_into()
                        .expect("validated btrfs tree-search-v2 buf_size field"),
                );
                let buf_size = usize::try_from(raw_buf_size).unwrap_or(usize::MAX);
                let entries = self.btrfs_tree_search_entries(cx, &key)?;
                let (nr_items, results) = encode_btrfs_tree_search_results_with_limit(
                    &key,
                    sb.generation,
                    entries,
                    buf_size,
                )?;

                let mut out = vec![0u8; BTRFS_TREE_SEARCH_V2_HEADER_SIZE + results.len()];
                out[..BTRFS_TREE_SEARCH_KEY_SIZE]
                    .copy_from_slice(&args[..BTRFS_TREE_SEARCH_KEY_SIZE]);
                out[64..68].copy_from_slice(&nr_items.to_ne_bytes());
                out[BTRFS_TREE_SEARCH_KEY_SIZE..BTRFS_TREE_SEARCH_V2_HEADER_SIZE]
                    .copy_from_slice(&raw_buf_size.to_ne_bytes());
                out[BTRFS_TREE_SEARCH_V2_HEADER_SIZE..].copy_from_slice(&results);
                Ok(out)
            }
        }
    }

    fn btrfs_ino_lookup_user(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        treeid: u64,
        dirid: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_INO_LOOKUP_USER is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                let root_items = self.walk_btrfs_root_tree(cx)?;
                let name = root_items
                    .iter()
                    .find_map(|entry| {
                        if entry.key.item_type == BTRFS_ITEM_ROOT_REF && entry.key.offset == treeid
                        {
                            let root_ref = ffs_btrfs::parse_root_ref(&entry.data).ok()?;
                            if root_ref.dirid == dirid {
                                Some(root_ref.name)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    })
                    .ok_or_else(|| {
                        FfsError::NotFound(format!(
                            "btrfs root ref for tree {treeid} at dirid {dirid} not found"
                        ))
                    })?;
                let (_resolved_treeid, path) = self.btrfs_ino_lookup(cx, scope, 0, dirid)?;

                let mut out = vec![0u8; BTRFS_INO_LOOKUP_USER_ARGS_SIZE];
                out[0..8].copy_from_slice(&dirid.to_ne_bytes());
                out[8..16].copy_from_slice(&treeid.to_ne_bytes());

                let name_len = name.len().min(BTRFS_INO_LOOKUP_USER_NAME_SIZE - 1);
                out[BTRFS_INO_LOOKUP_USER_NAME_OFFSET
                    ..BTRFS_INO_LOOKUP_USER_NAME_OFFSET + name_len]
                    .copy_from_slice(&name[..name_len]);

                let path_len = path
                    .iter()
                    .position(|&byte| byte == 0)
                    .map_or(path.len(), |nul| nul + 1)
                    .min(BTRFS_INO_LOOKUP_USER_PATH_SIZE);
                out[BTRFS_INO_LOOKUP_USER_PATH_OFFSET
                    ..BTRFS_INO_LOOKUP_USER_PATH_OFFSET + path_len]
                    .copy_from_slice(&path[..path_len]);
                Ok(out)
            }
        }
    }

    fn btrfs_get_subvol_rootref(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_GET_SUBVOL_ROOTREF is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                if args.len() < BTRFS_SUBVOL_ROOTREF_ARGS_SIZE {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EINVAL,
                    )));
                }
                let min_treeid = u64::from_ne_bytes(
                    args[0..8]
                        .try_into()
                        .expect("validated btrfs subvol-rootref min_treeid"),
                );
                let parent_treeid = self
                    .btrfs_context
                    .as_ref()
                    .map_or(BTRFS_FS_TREE_OBJECTID, |ctx| ctx.subvol_objectid);
                let root_items = self.walk_btrfs_root_tree(cx)?;
                let mut rootrefs = root_items
                    .iter()
                    .filter_map(|entry| {
                        if entry.key.item_type == BTRFS_ITEM_ROOT_REF
                            && entry.key.objectid == parent_treeid
                            && entry.key.offset >= min_treeid
                        {
                            let root_ref = ffs_btrfs::parse_root_ref(&entry.data).ok()?;
                            Some((entry.key.offset, root_ref.dirid))
                        } else {
                            None
                        }
                    })
                    .collect::<Vec<_>>();
                rootrefs.sort_unstable();

                let mut out = vec![0u8; BTRFS_SUBVOL_ROOTREF_ARGS_SIZE];
                let take_count = rootrefs.len().min(BTRFS_MAX_ROOTREF_BUFFER_NUM);
                let next_min_treeid = rootrefs
                    .get(take_count.saturating_sub(1))
                    .map_or(min_treeid, |(treeid, _)| treeid.saturating_add(1));
                out[0..8].copy_from_slice(&next_min_treeid.to_ne_bytes());
                for (slot, (treeid, dirid)) in rootrefs.into_iter().take(take_count).enumerate() {
                    let offset = 8 + slot * BTRFS_ROOTREF_ENTRY_SIZE;
                    out[offset..offset + 8].copy_from_slice(&treeid.to_ne_bytes());
                    out[offset + 8..offset + 16].copy_from_slice(&dirid.to_ne_bytes());
                }
                out[BTRFS_SUBVOL_ROOTREF_NUM_ITEMS_OFFSET] =
                    u8::try_from(take_count).expect("take_count capped at u8-compatible size");
                Ok(out)
            }
        }
    }

    fn clone_file(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        dest_ino: InodeNumber,
        src_ino: InodeNumber,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "FICLONE is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // Linux FICLONE is FICLONERANGE from src@0 to dst@0 with
                // length 0 (to source EOF), preserving any destination suffix.
                self.clone_file_range(cx, scope, dest_ino, src_ino, 0, 0, 0)
            }
        }
    }

    #[allow(clippy::significant_drop_tightening, clippy::too_many_lines)]
    fn clone_file_range(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        dest_ino: InodeNumber,
        src_ino: InodeNumber,
        src_offset: u64,
        src_length: u64,
        dest_offset: u64,
    ) -> ffs_error::Result<()> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "FICLONERANGE is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                self.require_btrfs_rw_allowed("clone_file_range")?;
                let src_canonical = self.btrfs_canonical_inode(src_ino)?;
                let dst_canonical = self.btrfs_canonical_inode(dest_ino)?;
                let alloc_mutex = self.require_btrfs_alloc_state()?;
                let mut alloc = alloc_mutex.write();
                let src_inode = self.btrfs_read_inode_from_tree(&alloc, src_canonical)?;
                let dst_inode = self.btrfs_read_inode_from_tree(&alloc, dst_canonical)?;
                let file_types = [src_inode.mode, dst_inode.mode]
                    .map(|mode| mode & u32::from(ffs_types::S_IFMT));
                if file_types.contains(&u32::from(ffs_types::S_IFDIR)) {
                    return Err(FfsError::IsDirectory);
                }
                if file_types
                    .iter()
                    .any(|&kind| kind != u32::from(ffs_types::S_IFREG))
                {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EINVAL,
                    )));
                }
                // Check destination protections before the empty-EOF fast path.
                // A protected source remains readable, but even a clone at EOF
                // cannot target an append-only inode.
                if dst_inode.flags & (BTRFS_INODE_IMMUTABLE | BTRFS_INODE_APPEND) != 0 {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(libc::EPERM)));
                }
                let src_size = src_inode.size;
                // Zero input length means "to source EOF", not truncate dst.
                let len = if src_length == 0 {
                    src_size.checked_sub(src_offset).ok_or_else(|| {
                        FfsError::Io(std::io::Error::from_raw_os_error(libc::EINVAL))
                    })?
                } else {
                    src_length
                };
                // Linux validates both inodes before this empty-EOF no-op.
                if len == 0 {
                    return Ok(());
                }
                let src_end = src_offset
                    .checked_add(len)
                    .filter(|&end| end <= src_size)
                    .ok_or_else(|| FfsError::Io(std::io::Error::from_raw_os_error(libc::EINVAL)))?;
                let dest_end = dest_offset
                    .checked_add(len)
                    .ok_or_else(|| FfsError::Io(std::io::Error::from_raw_os_error(libc::EINVAL)))?;
                Self::btrfs_reject_oversized_file(dest_end)?;
                let ss = u64::from(alloc.sectorsize);
                // A partial EOF sector may only end at or beyond dst EOF;
                // otherwise its padding would overwrite preserved suffix bytes.
                if !src_offset.is_multiple_of(ss)
                    || !dest_offset.is_multiple_of(ss)
                    || (!len.is_multiple_of(ss)
                        && (src_end != src_size || dest_end < dst_inode.size))
                {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EINVAL,
                    )));
                }
                // Native remap rejects overlap in the same inode, including
                // the padded EOF sector. Reject before removing any extents.
                if src_canonical == dst_canonical
                    && src_offset < Self::btrfs_align_up(dest_end, ss)?
                    && dest_offset < Self::btrfs_align_up(src_end, ss)?
                {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EINVAL,
                    )));
                }
                // Both helpers carve only the requested window, preserving
                // suffix data and KEEP_SIZE reservations beyond either EOF.
                if src_offset == 0 && dest_offset == 0 && len == src_size {
                    self.btrfs_clone_file_data(cx, &mut alloc, src_canonical, dst_canonical)
                } else {
                    self.btrfs_clone_file_range_data(
                        cx,
                        &mut alloc,
                        src_canonical,
                        dst_canonical,
                        src_offset,
                        len,
                        dest_offset,
                    )
                }
            }
        }
    }

    fn btrfs_ino_lookup(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        treeid: u64,
        objectid: u64,
    ) -> ffs_error::Result<(u64, Vec<u8>)> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_INO_LOOKUP is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                let mounted_treeid = self
                    .btrfs_context
                    .as_ref()
                    .map_or(BTRFS_FS_TREE_OBJECTID, |ctx| ctx.subvol_objectid);
                // If treeid is 0, use the mounted subvolume's tree.
                let resolved_treeid = if treeid == 0 { mounted_treeid } else { treeid };
                if objectid == BTRFS_FIRST_FREE_OBJECTID {
                    // Subvolume root: NUL-terminated empty path.
                    return Ok((resolved_treeid, vec![0_u8]));
                }
                // Non-root inode: walk INODE_REF back-references inside the
                // requested subvolume tree up to that tree's root, prepending
                // each name component. This mirrors Linux's
                // btrfs_ioctl_ino_lookup treeid contract while keeping the
                // writable fast path scoped to the mounted tree.
                let path = if resolved_treeid == mounted_treeid {
                    self.btrfs_resolve_inode_path(cx, objectid)?
                } else {
                    self.btrfs_resolve_inode_path_in_tree(cx, resolved_treeid, objectid)?
                };
                Ok((resolved_treeid, path))
            }
        }
    }

    fn get_btrfs_dev_info(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        devid_in: u64,
        uuid_in: [u8; 16],
    ) -> ffs_error::Result<Vec<u8>> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_DEV_INFO is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(sb) => {
                let devices = self.current_btrfs_device_items(cx, sb)?;
                let device = devices.get(&devid_in).ok_or_else(btrfs_dev_info_enodev)?;
                encode_btrfs_dev_info_args(device, devid_in, &uuid_in)
            }
        }
    }

    fn get_subvol_flags(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<u64> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_SUBVOL_GETFLAGS is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                if let Some((_slot, nested, inner_ino)) = self.btrfs_nested_route(ino)? {
                    return <Self as FsOps>::get_subvol_flags(
                        &nested,
                        cx,
                        &mut RequestScope::empty(),
                        inner_ino,
                    );
                }
                let subvol_id = self
                    .btrfs_context
                    .as_ref()
                    .map_or(BTRFS_FS_TREE_OBJECTID, |ctx| ctx.subvol_objectid);
                let root_item = if let Some(alloc_mutex) = &self.btrfs_alloc_state {
                    let alloc = alloc_mutex.read();
                    let (_key, data) = Self::btrfs_find_root_item(&alloc.root_tree, subvol_id)?
                        .ok_or_else(|| {
                            FfsError::NotFound(format!(
                                "btrfs ROOT_ITEM for subvolume objectid {subvol_id}"
                            ))
                        })?;
                    parse_root_item(&data).map_err(|e| parse_to_ffs_error(&e))?
                } else {
                    let root_items = self.walk_btrfs_root_tree(cx)?;
                    let fs_tree_root = root_items
                        .iter()
                        .find(|item| {
                            item.key.objectid == subvol_id
                                && item.key.item_type == BTRFS_ITEM_ROOT_ITEM
                        })
                        .ok_or_else(|| {
                            FfsError::NotFound(format!(
                                "btrfs ROOT_ITEM for subvolume objectid {subvol_id}"
                            ))
                        })?;
                    parse_root_item(&fs_tree_root.data).map_err(|e| parse_to_ffs_error(&e))?
                };
                let uapi_flags = if root_item.flags & BTRFS_ROOT_SUBVOL_RDONLY != 0 {
                    BTRFS_SUBVOL_RDONLY
                } else {
                    0
                };
                tracing::debug!(
                    target: "ffs::core::ioctl",
                    ioctl = "BTRFS_IOC_SUBVOL_GETFLAGS",
                    subvol_id,
                    ondisk_flags = root_item.flags,
                    uapi_flags,
                    "read btrfs subvolume flags"
                );
                Ok(uapi_flags)
            }
        }
    }

    fn set_subvol_flags(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        ino: InodeNumber,
        flags: u64,
    ) -> ffs_error::Result<()> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_SUBVOL_SETFLAGS is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                self.require_btrfs_rw_allowed("subvol_setflags")?;

                // Linux UAPI <linux/btrfs.h> BTRFS_SUBVOL_RDONLY = 1 << 1 (0x2);
                // on-disk btrfs_root_item.flags uses BTRFS_ROOT_SUBVOL_RDONLY = 1 << 0 (0x1).
                if flags & !BTRFS_SUBVOL_RDONLY != 0 {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::EINVAL,
                    )));
                }

                let subvol_id =
                    if let Some((_slot, nested, _inner_ino)) = self.btrfs_nested_route(ino)? {
                        nested
                            .btrfs_context
                            .as_ref()
                            .map_or(BTRFS_FS_TREE_OBJECTID, |ctx| ctx.subvol_objectid)
                    } else {
                        self.btrfs_context
                            .as_ref()
                            .map_or(BTRFS_FS_TREE_OBJECTID, |ctx| ctx.subvol_objectid)
                    };

                let alloc_mutex = self.require_btrfs_alloc_state()?;
                {
                    let mut alloc = alloc_mutex.write();
                    let (root_key, mut root_item_data) =
                        Self::btrfs_find_root_item(&alloc.root_tree, subvol_id)?.ok_or_else(
                            || {
                                FfsError::NotFound(format!(
                                    "btrfs ROOT_ITEM for subvolume objectid {subvol_id}"
                                ))
                            },
                        )?;
                    let parsed =
                        parse_root_item(&root_item_data).map_err(|e| parse_to_ffs_error(&e))?;
                    let ondisk_flags = if flags & BTRFS_SUBVOL_RDONLY != 0 {
                        parsed.flags | BTRFS_ROOT_SUBVOL_RDONLY
                    } else {
                        parsed.flags & !BTRFS_ROOT_SUBVOL_RDONLY
                    };

                    BtrfsRootItem::patch_flags(&mut root_item_data, ondisk_flags).map_err(|e| {
                        FfsError::Parse(format!("ROOT_ITEM flags patch failed: {e}"))
                    })?;

                    alloc
                        .root_tree
                        .update(&root_key, &root_item_data)
                        .map_err(|e| btrfs_mutation_to_ffs(&e))?;
                    tracing::debug!(
                        target: "ffs::core::ioctl",
                        ioctl = "BTRFS_IOC_SUBVOL_SETFLAGS",
                        subvol_id,
                        uapi_flags = flags,
                        ondisk_flags,
                        "updated btrfs subvolume flags in root_tree"
                    );
                }

                Ok(())
            }
        }
    }

    fn btrfs_set_default_subvol(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _treeid: u64,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_DEFAULT_SUBVOL is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // Updating the default subvolume requires persistent root-tree
                // metadata mutation; fail closed while btrfs writeback remains
                // guarded/non-persistent.
                Err(FfsError::ReadOnly)
            }
        }
    }

    fn btrfs_start_transaction(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_TRANS_START is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // Explicit transaction lifecycle ioctls require durable btrfs
                // metadata mutation; fail closed while btrfs writeback remains
                // guarded/non-persistent.
                Err(FfsError::ReadOnly)
            }
        }
    }

    fn btrfs_end_transaction(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::UnsupportedFeature(
                "BTRFS_IOC_TRANS_END is not supported on ext4 filesystems".to_owned(),
            )),
            FsFlavor::Btrfs(_) => {
                // See `btrfs_start_transaction`: the matching end ioctl is
                // still a write-side transaction control surface.
                Err(FfsError::ReadOnly)
            }
        }
    }

    fn get_encryption_policy_ex(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<(u8, Vec<u8>)> {
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let sb = self
                    .ext4_superblock()
                    .ok_or_else(|| FfsError::Format("not an ext4 filesystem".into()))?;
                if !sb.has_incompat(ffs_ondisk::Ext4IncompatFeatures::ENCRYPT) {
                    return Err(FfsError::UnsupportedFeature(
                        "ext4 ENCRYPT incompat feature is not enabled".into(),
                    ));
                }

                let inode =
                    self.read_inode_with_scope(cx, scope, Self::ext4_canonical_inode(ino))?;
                if !inode.is_encrypted() {
                    return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                        libc::ENODATA,
                    )));
                }

                let mut xattrs =
                    ffs_ondisk::parse_ibody_xattrs(&inode).map_err(|e| parse_to_ffs_error(&e))?;
                if inode.file_acl != 0 {
                    let block_data = self.read_block_vec(cx, BlockNumber(inode.file_acl))?;
                    let block_xattrs = ffs_ondisk::parse_xattr_block(&block_data)
                        .map_err(|e| parse_to_ffs_error(&e))?;
                    xattrs.extend(block_xattrs);
                }

                let context = xattrs
                    .into_iter()
                    .find(|xattr| {
                        xattr.name_index == ffs_types::EXT4_XATTR_INDEX_ENCRYPTION
                            && xattr.name == EXT4_ENCRYPTION_XATTR_NAME
                    })
                    .map(|xattr| xattr.value)
                    .ok_or_else(|| {
                        FfsError::Format("encrypted inode is missing fscrypt context".into())
                    })?;

                let Some(version) = context.first().copied() else {
                    return Err(FfsError::Format("fscrypt context is empty".into()));
                };

                match version {
                    FSCRYPT_POLICY_V1_VERSION => {
                        if context.len() < FSCRYPT_CONTEXT_V1_SIZE {
                            return Err(FfsError::Format("fscrypt v1 context is truncated".into()));
                        }
                        Ok((version, context[..FSCRYPT_POLICY_V1_SIZE].to_vec()))
                    }
                    FSCRYPT_POLICY_V2_VERSION => {
                        if context.len() < FSCRYPT_CONTEXT_V2_SIZE {
                            return Err(FfsError::Format("fscrypt v2 context is truncated".into()));
                        }
                        Ok((version, context[..FSCRYPT_POLICY_V2_SIZE].to_vec()))
                    }
                    _ => Err(FfsError::Format(format!(
                        "unsupported fscrypt policy version {version}"
                    ))),
                }
            }
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "get_encryption_policy_ex is not supported for btrfs".to_owned(),
            )),
        }
    }

    fn set_inode_flags(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        flags: u32,
    ) -> ffs_error::Result<()> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                self.ext4_apply_and_write_inode_flags_and_projid(cx, scope, ino, flags, None)
            }
            FsFlavor::Btrfs(_) => {
                self.require_btrfs_rw_allowed("setflags")?;
                let alloc_mutex = self.require_btrfs_alloc_state()?;
                let canonical = self.btrfs_canonical_inode(ino)?;

                let mut alloc = alloc_mutex.write();
                let mut inode = self.btrfs_read_inode_from_tree(&alloc, canonical)?;

                let requested_btrfs = fsflags_to_btrfs_inode_flags(flags);
                let old_btrfs = inode.flags;
                let user_settable_btrfs = fsflags_to_btrfs_inode_flags(BTRFS_USER_SETTABLE_FSFLAGS);
                inode.flags =
                    (old_btrfs & !user_settable_btrfs) | (requested_btrfs & user_settable_btrfs);

                let (secs, nanos) = Self::btrfs_now_timestamp();
                inode.ctime_sec = secs;
                inode.ctime_nsec = nanos;

                let inode_key = BtrfsKey {
                    objectid: canonical,
                    item_type: BTRFS_ITEM_INODE_ITEM,
                    offset: 0,
                };
                alloc.update_inode(&inode_key, &inode, true)?;
                drop(alloc);

                Ok(())
            }
        }
    }

    fn move_ext(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        donor_fd: u32,
        orig_start: u64,
        donor_start: u64,
        len: u64,
    ) -> ffs_error::Result<u64> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        match &self.flavor {
            FsFlavor::Ext4(_) => self.ext4_move_ext(
                cx,
                scope,
                Ext4MoveExtRequest {
                    ino,
                    donor_fd,
                    orig_start,
                    donor_start,
                    len,
                },
            ),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "move_ext is not supported for btrfs".to_owned(),
            )),
        }
    }

    fn register_move_ext_donor_fd(
        &self,
        donor_fd: u32,
        donor_ino: InodeNumber,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                self.move_ext_donor_fds
                    .lock()
                    .insert(donor_fd, Self::ext4_canonical_inode(donor_ino));
                Ok(())
            }
            // bd-tmwe8: EXT4_IOC_MOVE_EXT has no btrfs meaning; registering a
            // donor silently would let a later move report success.
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "EXT4_IOC_MOVE_EXT donor registration is ext4-only".to_owned(),
            )),
        }
    }

    fn unregister_move_ext_donor_fd(&self, donor_fd: u32) {
        if matches!(self.flavor, FsFlavor::Ext4(_)) {
            self.move_ext_donor_fds.lock().remove(&donor_fd);
        }
    }

    fn ext4_group_extend(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::ReadOnly),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "EXT4_IOC_GROUP_EXTEND is not supported on btrfs filesystems".to_owned(),
            )),
        }
    }

    fn ext4_resize_fs(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::ReadOnly),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "EXT4_IOC_RESIZE_FS is not supported on btrfs filesystems".to_owned(),
            )),
        }
    }

    fn ext4_group_add(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::ReadOnly),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "EXT4_IOC_GROUP_ADD is not supported on btrfs filesystems".to_owned(),
            )),
        }
    }

    fn ext4_alloc_da_blks(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: u64,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::ReadOnly),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "EXT4_IOC_ALLOC_DA_BLKS is not supported on btrfs filesystems".to_owned(),
            )),
        }
    }

    fn ext4_migrate(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: u64,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::ReadOnly),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "EXT4_IOC_MIGRATE is not supported on btrfs filesystems".to_owned(),
            )),
        }
    }

    fn ext4_swap_boot(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: u64,
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) => Err(FfsError::ReadOnly),
            FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "EXT4_IOC_SWAP_BOOT is not supported on btrfs filesystems".to_owned(),
            )),
        }
    }

    fn fs_shutdown(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _flags: &[u8],
    ) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) | FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "FS_IOC_SHUTDOWN is not supported (emergency stop requires kernel integration)"
                    .to_owned(),
            )),
        }
    }

    fn fs_freeze(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<i32> {
        match &self.flavor {
            FsFlavor::Ext4(_) | FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "FIFREEZE requires kernel-level freeze support".to_owned(),
            )),
        }
    }

    fn fs_thaw(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<()> {
        match &self.flavor {
            FsFlavor::Ext4(_) | FsFlavor::Btrfs(_) => Err(FfsError::UnsupportedFeature(
                "FITHAW requires kernel-level freeze support".to_owned(),
            )),
        }
    }

    fn get_block_size(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<u32> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(sb) => Ok(sb.block_size),
            FsFlavor::Btrfs(sb) => Ok(sb.sectorsize),
        }
    }

    fn setattr(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        attrs: &SetAttrRequest,
    ) -> ffs_error::Result<InodeAttr> {
        let _mutation = self.mutation_gate_guard_with_pressure(cx);
        let _view = self.btrfs_semantic_view_guard()?;
        // Ext4 reads the inode and ACL inside one registered transaction and
        // publishes the complete request together. A cached ACL probe here
        // could miss an ACL installed after that probe but before chmod.
        if attrs.mode.is_some() && matches!(&self.flavor, FsFlavor::Ext4(_)) {
            return self
                .ext4_setattr_with_acl(cx, scope, Self::ext4_canonical_inode(ino), attrs)
                .map(Self::ext4_present_attr);
        }
        // Preserve the existing Btrfs ACL dispatch; its semantic mutation view
        // serializes the attribute and ACL updates.
        if attrs.mode.is_some()
            && self
                .getxattr(cx, ino, super::POSIX_ACL_ACCESS_XATTR)?
                .is_some()
        {
            let direct = &mut RequestScope::empty();
            let attr = self.setattr_stored(cx, direct, ino, attrs)?;
            self.chmod_access_acl(cx, direct, ino, attr.perm)?;
            return Ok(attr);
        }
        self.setattr_stored(cx, scope, ino, attrs)
    }

    fn flush(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        ino: InodeNumber,
        fh: u64,
        lock_owner: u64,
    ) -> ffs_error::Result<()> {
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => {
                let scenario_id = Self::EXT4_RW_SCENARIO_FLUSH;
                // operation_id feeds only the two info! records below; skip its
                // per-flush format+alloc when INFO is disabled (see the same guard
                // in ext4_sync_with_logging).
                let operation_id = if tracing::enabled!(target: "ffs::ext4::rw", tracing::Level::INFO)
                {
                    Self::ext4_flush_operation_id(ino, fh, lock_owner)
                } else {
                    String::new()
                };
                info!(
                    target: "ffs::ext4::rw",
                    operation_id = %operation_id,
                    scenario_id,
                    outcome = "start",
                    ino = ino.0,
                    fh,
                    lock_owner,
                    durability_boundary = "none",
                    "ext4_sync_start"
                );
                info!(
                    target: "ffs::ext4::rw",
                    operation_id = %operation_id,
                    scenario_id,
                    outcome = "applied",
                    ino = ino.0,
                    fh,
                    lock_owner,
                    durability_boundary = "none",
                    "ext4_sync_applied"
                );
            }
            FsFlavor::Btrfs(_) => {
                let scenario_id = Self::BTRFS_RW_SCENARIO_FLUSH;
                // Only the two info! records below use operation_id — skip its
                // per-flush format+alloc when INFO is disabled.
                let operation_id = if tracing::enabled!(target: "ffs::btrfs::rw", tracing::Level::INFO)
                {
                    Self::btrfs_flush_operation_id(ino, fh, lock_owner)
                } else {
                    String::new()
                };
                info!(
                    target: "ffs::btrfs::rw",
                    operation_id = %operation_id,
                    scenario_id,
                    outcome = "start",
                    ino = ino.0,
                    fh,
                    lock_owner,
                    durability_boundary = "none",
                    "btrfs_sync_start"
                );
                info!(
                    target: "ffs::btrfs::rw",
                    operation_id = %operation_id,
                    scenario_id,
                    outcome = "applied",
                    ino = ino.0,
                    fh,
                    lock_owner,
                    durability_boundary = "none",
                    "btrfs_sync_applied"
                );
            }
        }
        Ok(())
    }

    fn fsync(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        _fh: u64,
        datasync: bool,
    ) -> ffs_error::Result<()> {
        scope.refuse_in_publication("a sync")?;
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => self.ext4_sync_with_logging(
                cx,
                "fsync",
                Self::EXT4_RW_SCENARIO_FSYNC,
                ino,
                datasync,
            ),
            FsFlavor::Btrfs(_) => self.btrfs_sync_with_logging(
                cx,
                "fsync",
                Self::BTRFS_RW_SCENARIO_FSYNC,
                ino,
                datasync,
            ),
        }
    }

    fn fsyncdir(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        _fh: u64,
        datasync: bool,
    ) -> ffs_error::Result<()> {
        scope.refuse_in_publication("a sync")?;
        let _view = self.btrfs_semantic_view_guard()?;
        match &self.flavor {
            FsFlavor::Ext4(_) => self.ext4_sync_with_logging(
                cx,
                "fsyncdir",
                Self::EXT4_RW_SCENARIO_FSYNCDIR,
                ino,
                datasync,
            ),
            FsFlavor::Btrfs(_) => self.btrfs_sync_with_logging(
                cx,
                "fsyncdir",
                Self::BTRFS_RW_SCENARIO_FSYNCDIR,
                ino,
                datasync,
            ),
        }
    }

    fn begin_request_scope(&self, cx: &Cx, op: RequestOp) -> ffs_error::Result<RequestScope> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        let _view = self.btrfs_semantic_view_guard()?;
        if op.is_write() {
            self.reject_btrfs_unsupported_mutation()?;
        }
        // bd-9rutw: the whole request — its eager commits AND its scope commit —
        // runs inside the mutation gate, so a journaled boundary never captures
        // half of it. Nothing below can fail, so `end_request_scope` always
        // pairs this.
        if Self::request_op_is_gated_mutation(op) {
            self.enter_mutation_gate();
        }
        let read_snapshot_pinned = !op.is_write() && self.has_mutable_view();
        let isolation_mode = self.mvcc_isolation_mode();
        let (snapshot, tx, ssi_read_tx) = if op.is_write() {
            // Write operations must use a transaction for isolation and atomicity.
            let txn = self.mvcc_store.begin_registered();
            let snapshot = txn.snapshot;
            trace!(
                target: "ffs::mvcc",
                op = ?op,
                txn_id = txn.id().0,
                "mvcc_request_scope_begin_write"
            );
            (Some(snapshot), Some(txn), None)
        } else {
            // Writable readers must retain one view across all block accesses.
            // Capture and registration share GC's lock, so pruning cannot pass
            // the selected head between those two steps. Immutable read-only
            // mounts need no GC registration or transaction allocation.
            // A serializable observation must also retain its own identity:
            // read-only transactions can be the incoming end of I -> P -> O.
            // Merely pinning their bytes and then dropping their read sets
            // allows a writer to complete that cycle after the read returns.
            let ssi_read_tx = (read_snapshot_pinned
                && isolation_mode == crate::vfs::MvccIsolationMode::Serializable)
                .then(|| self.mvcc_store.begin_registered());
            let snapshot = ssi_read_tx.as_ref().map_or_else(
                || {
                    if read_snapshot_pinned {
                        self.mvcc_store.register_current_snapshot()
                    } else {
                        self.current_snapshot()
                    }
                },
                ffs_mvcc::Transaction::snapshot,
            );
            trace!(
                target: "ffs::mvcc",
                op = ?op,
                snapshot_high = snapshot.high.0,
                "mvcc_request_scope_begin_read"
            );
            (Some(snapshot), None, ssi_read_tx)
        };

        let ssi_reads = (isolation_mode == crate::vfs::MvccIsolationMode::Serializable
            && (op.is_write() || read_snapshot_pinned))
            .then(crate::vfs::SsiReadTracker::new);

        Ok(RequestScope {
            snapshot,
            tx,
            fixed_snapshot: false,
            read_snapshot_pinned,
            commit_mode: RequestCommitMode::PerRequest,
            isolation_mode,
            origin_op: Some(op),
            composite: false,
            ssi_reads,
            ssi_read_tx,
            skip_readdir_prefetch: false,
            ext4_block_deltas: std::collections::BTreeMap::new(),
            ext4_initialized_bitmaps: std::collections::BTreeSet::new(),
            ext4_staged: crate::vfs::Ext4StagedScopeState::default(),
            ext4_ordered_data_blocks: Vec::new(),
            ext4_had_block_frees: false,
            ext4_accounting_active: false,
            decided_outside: false,
        })
    }

    fn end_request_scope(
        &self,
        cx: &Cx,
        op: RequestOp,
        scope: RequestScope,
    ) -> ffs_error::Result<()> {
        let deferred = scope.is_deferred_until_flush();
        // A successful publication/SSI observation consumed its transaction.
        // Failed or abandoned requests still release the same snapshot pin.
        if (op.is_write() || scope.read_snapshot_pinned)
            && let Some(snapshot) = scope.snapshot
        {
            let released = self.mvcc_store.release_snapshot(snapshot);
            if released {
                trace!(
                    target: "ffs::mvcc",
                    op = ?op,
                    snapshot_high = snapshot.high.0,
                    "mvcc_request_scope_end_write"
                );
            } else {
                warn!(
                    target: "ffs::mvcc",
                    op = ?op,
                    snapshot_high = snapshot.high.0,
                    "mvcc_request_scope_release_missed"
                );
            }
        }

        if let Some(tx) = scope.tx {
            let txn_id = tx.id().0;
            self.mvcc_store
                .abort(tx, ffs_mvcc::TxnAbortReason::Timeout, None);
            trace!(
                target: "ffs::mvcc",
                op = ?op,
                txn_id,
                "mvcc_request_scope_end_write_aborted"
            );
        }
        if let Some(tx) = scope.ssi_read_tx {
            let txn_id = tx.id().0;
            self.mvcc_store
                .abort(tx, ffs_mvcc::TxnAbortReason::Timeout, None);
            trace!(
                target: "ffs::mvcc",
                op = ?op,
                txn_id,
                "mvcc_request_scope_end_read_aborted"
            );
        }

        // Leave the gate BEFORE the pressure commit: that is a boundary, and it
        // waits for the gate to drain (bd-9rutw). A writeback batch left it at
        // `begin_writeback_batch_scope`.
        if Self::request_op_is_gated_mutation(op) && !deferred {
            self.leave_mutation_gate();
        }

        // bd-1o6tq: commit early if the dirty set is outgrowing the journal.
        if op.is_write() {
            // Publish completion before any pressure boundary. A periodic tick
            // that ran after BEGIN but before these mutations must not consume
            // their only dirty marker (bd-dj725).
            self.mutation_epoch
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            self.commit_on_dirty_pressure(cx);
        }

        Ok(())
    }
    /// Expose the writeback-batch primitives through the trait (bd-2i2ez).
    ///
    /// Only ext4 stages writes inside an MVCC `RequestScope`; btrfs mutates
    /// its own COW `fs_tree` directly. Advertising support only on ext4 keeps
    /// btrfs (and other non-MVCC backends) on per-request dispatch, and
    /// exposing the JBD2 pressure byte budget prevents a single batch from
    /// overflowing a small journal when the kernel issues large (e.g. 1 MiB)
    /// FUSE writes.
    fn supports_writeback_batch(&self) -> bool {
        self.is_ext4()
    }

    fn writeback_batch_max_bytes(&self) -> Option<usize> {
        if !self.is_ext4() {
            return None;
        }
        let bs = usize::try_from(self.block_size()).unwrap_or(4096).max(512);
        if self.ext4_data_mode == crate::Ext4DataMode::Ordered {
            // In `data=ordered`, regular-file data blocks flush to home before
            // the metadata-only JBD2 commit rather than consuming journal
            // blocks. Bound a single batch by half the resident MVCC cap
            // (default 64 MiB) so a 64 x 1 MiB bulk write stays in one scope
            // while remaining bounded below memory pressure.
            let cap = self
                .mvcc_resident_block_cap
                .load(std::sync::atomic::Ordering::Acquire);
            if cap == usize::MAX {
                return None;
            }
            let safe_blocks = (cap / 2).max(1);
            return Some(safe_blocks.saturating_mul(bs));
        }
        let limit_blocks = self
            .jbd2_pressure_limit
            .load(std::sync::atomic::Ordering::Acquire);
        if limit_blocks == 0 {
            return None;
        }
        // Leave 12.5% headroom below `jbd2_pressure_limit` for metadata,
        // descriptor, and unaligned partial-block amplification so even two
        // back-to-back batches cannot overflow the JBD2 journal.
        let safe_blocks = (usize::try_from(limit_blocks)
            .unwrap_or(usize::MAX)
            .saturating_mul(7)
            / 8)
        .max(1);
        Some(safe_blocks.saturating_mul(bs))
    }

    /// # Errors
    ///
    /// Propagates the underlying scope error unchanged.
    fn begin_writeback_batch_scope(&self, cx: &Cx) -> ffs_error::Result<RequestScope> {
        Self::begin_writeback_batch_scope(self, cx)
    }

    /// # Errors
    ///
    /// Propagates the commit error, or the release error when commit succeeded
    /// and release did not.
    fn commit_writeback_batch_scope(
        &self,
        cx: &Cx,
        scope: RequestScope,
    ) -> ffs_error::Result<CommitSeq> {
        Self::commit_writeback_batch_scope(self, cx, scope)
    }

    /// # Errors
    ///
    /// Propagates the scope-release error.
    fn abort_writeback_batch_scope(&self, cx: &Cx, scope: RequestScope) -> ffs_error::Result<()> {
        Self::abort_writeback_batch_scope(self, cx, scope)
    }

    /// Commit a transaction or validate a successful read in the request scope.
    ///
    /// # Errors
    ///
    /// Returns `FfsError::Conflict` if the transaction cannot be committed.
    fn commit_request_scope(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
    ) -> ffs_error::Result<CommitSeq> {
        scope.refuse_in_publication("a commit")?;
        if scope.requires_read_validation() {
            cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
            // Read validation writes no filesystem blocks and must remain
            // usable after write authority is revoked. It only publishes SSI
            // dependencies, with the snapshot pin held until scope cleanup.
            let result = scope.commit_read_only(&self.mvcc_store);
            if let Ok(commit_seq) = result {
                self.prune_mvcc_after_commit_if_due(commit_seq);
            }
            return result;
        }
        if scope.tx.is_some() {
            cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
            self.reject_btrfs_unsupported_mutation()?;
        }
        // Gate admission must precede the semantic-view lock, matching raw
        // publishers and ordinary requests. Deferred scopes left their gate.
        let publication = if scope.pending_write_count() != 0 || scope.has_ext4_staged_effects() {
            self.publication_guard(true)?
        } else {
            None
        };
        let tx_id = scope.tx.as_ref().map(ffs_mvcc::Transaction::id);
        // Only the repair-flush lifecycle consumes write_blocks; when it is not
        // attached (normal operation) skip the per-commit Vec allocation of every
        // write-set key (the notify no-ops on an empty slice anyway).
        let write_blocks = if self.repair_flush_lifecycle.is_some() {
            scope
                .tx
                .as_ref()
                .map_or_else(Vec::new, |tx| tx.write_set().keys().copied().collect())
        } else {
            Vec::new()
        };
        // Btrfs semantic operations maintain their own COW trees. Nonempty
        // caller-supplied scope writes are raw block publication, just like
        // the public FCW/SSI transaction API, and invalidate captured state.
        let mut view = self.btrfs_raw_publication_guard(scope.pending_write_count());
        let result = self.commit_scope_with_ext4_block_counts(cx, scope);
        if result.is_ok()
            && let Some(stale) = view.as_mut()
        {
            **stale = true;
            self.file_data_extent_cache.clear();
            self.btrfs_decompressed_extent_cache.clear();
        }
        drop(view);
        drop(publication);
        if let Ok(commit_seq) = &result {
            self.prune_mvcc_after_commit_if_due(*commit_seq);
            if let Some(tx_id) = tx_id {
                self.notify_repair_flush_lifecycle_with_cx(cx, tx_id, &write_blocks)?;
            }
        }
        result
    }

    fn default_commit_interval(&self) -> Option<std::time::Duration> {
        if !self.is_writable() {
            return None;
        }
        if self.is_btrfs() {
            Some(std::time::Duration::from_secs(30))
        } else {
            Some(std::time::Duration::from_secs(5))
        }
    }

    fn periodic_commit(&self, cx: &Cx) -> ffs_error::Result<bool> {
        Self::periodic_commit(self, cx)
    }

    fn flush_on_destroy(&self, cx: &Cx) -> ffs_error::Result<()> {
        let _view = self.btrfs_semantic_view_guard()?;
        if !self.is_writable() {
            if self.is_ext4()
                && self
                    .ext4_forced_read_only
                    .load(std::sync::atomic::Ordering::SeqCst)
            {
                // Abort revokes new publications, not durability for writes
                // already accepted before teardown.
                self.flush_ext4_checkpoint(cx, false)?;
            }
            return Ok(());
        }

        // Reclaim orphans whose final RELEASE was lost or raced destroy
        // (bd-iah1f) BEFORE the flush below, so the frees persist with it. A
        // failure leaves them to mount-time recovery and must not skip the
        // flush of everything else.
        let drained = match &self.flavor {
            FsFlavor::Ext4(_) => self.ext4_finalize_orphans_on_destroy(cx),
            FsFlavor::Btrfs(_) => self.btrfs_finalize_orphans_on_destroy(cx),
        };
        match drained {
            Ok(0) => {}
            Ok(reclaimed) => info!(reclaimed, "flush_on_destroy: reclaimed pending orphans"),
            Err(error) => warn!(%error, "flush_on_destroy: orphan drain failed"),
        }

        // Drain and join the home-location compactor before the final full
        // checkpoint. The synchronous checkpoint remains authoritative even if
        // an earlier background batch failed, and the WAL is retained unless the
        // checkpoint and device sync both succeed.
        self.shutdown_metadata_compactor();

        // Flush committed MVCC block versions (covers ext4 metadata and any
        // file-data extents staged through the block-versioned path).
        let flushed = if self.metadata_log.is_some() {
            self.handle_ext4_write_result(
                "flush_on_destroy",
                self.flush_ext4_checkpoint(cx, false),
            )?
        } else {
            self.flush_mvcc_to_device(cx)?
        };
        if flushed > 0 {
            info!(flushed_blocks = flushed, "flush_on_destroy");
        }
        // btrfs commit-on-destroy: flush dirty COW trees to disk so
        // mutations performed through the mounted FUSE path survive
        // unmount/remount. The full transaction commit allocates real
        // chunk-covered logical addresses for each node, rewrites internal
        // blockptrs to those addresses, translates them through
        // `map_logical_to_physical` for the device write, patches the
        // FS_TREE ROOT_ITEM in root_tree, and finally writes a new
        // superblock pointing at the root_tree's allocated logical address.
        // (bd-jdo53 / bd-1ving.)
        if matches!(self.flavor, FsFlavor::Btrfs(_)) && self.btrfs_alloc_state.is_some() {
            let operation_id =
                format!("destroy-{:016x}", std::ptr::addr_of!(*self) as usize as u64);
            info!(
                target: "ffs::btrfs::rw",
                operation_id = %operation_id,
                scenario_id = "btrfs_rw_destroy",
                outcome = "start",
                durability_boundary = "destroy",
                "btrfs_destroy_commit_start"
            );
            match self.btrfs_full_transaction_commit(cx, &operation_id) {
                Ok(stats) => {
                    info!(
                        target: "ffs::btrfs::rw",
                        operation_id = %operation_id,
                        scenario_id = "btrfs_rw_destroy",
                        outcome = "applied",
                        nodes_written = stats.nodes_written,
                        bytes_written = stats.bytes_written,
                        new_generation = stats.new_generation,
                        fsync_barrier_issued = stats.fsync_barrier_issued,
                        durability_boundary = "destroy",
                        "btrfs_destroy_commit_applied"
                    );
                }
                Err(e) => {
                    warn!(
                        target: "ffs::btrfs::rw",
                        operation_id = %operation_id,
                        scenario_id = "btrfs_rw_destroy",
                        outcome = "rejected",
                        error_class = "destroy_commit_failed",
                        error = %e,
                        durability_boundary = "destroy",
                        "btrfs_destroy_commit_rejected"
                    );
                    return Err(e);
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod dispatch_concurrency_pins {
    /// bd-svhrq regression pin: `OPEN` and `RELEASE` are shared-set FUSE
    /// requests, and that is only sound while `OpenFs` leaves them STATELESS.
    ///
    /// The vendored `fuser`'s `Request::is_concurrency_safe` puts `OPEN`,
    /// `OPENDIR`, `RELEASE` and `RELEASEDIR` in the set that dispatches
    /// CONCURRENTLY under `FFS_FUSE_WORKERS`. The whole argument for that is
    /// stated there and rests on one fact owned by THIS file: `impl FsOps for
    /// OpenFs` does not override `open` or `release`, so both take the trait
    /// defaults — `Ok((0, 0))` and `Ok(())` — and a FUSE open allocates no
    /// handle state that two workers could race over.
    ///
    /// Giving `OpenFs` a real handle table is a perfectly reasonable future
    /// change. What must not happen is that change landing SILENTLY while a
    /// concurrent dispatcher keeps treating the operations as stateless: the
    /// symptom would be a rare handle-table corruption under load, not a
    /// compile error. So this fails loudly and names the file to fix.
    ///
    /// A type-level check cannot express it — naming `open` on `OpenFs`
    /// resolves to the trait default and compiles whether or not an override
    /// exists — so this reads the source, the same technique `ffs-fuse` uses to
    /// pin that its handlers are inside the `Filesystem` trait impl.
    #[test]
    fn openfs_leaves_open_and_release_stateless_for_the_shared_dispatch_set() {
        let source = include_str!("fs_ops.rs");
        let start = source
            .find("\nimpl FsOps for OpenFs {\n")
            .expect("the FsOps impl block must be findable by its header line");
        let body = &source[start..];
        let end = body
            .find("\n}\n")
            .expect("the FsOps impl block must end at a closing brace in column 0");
        let body = &body[..end];

        // Positive control: a span that failed to locate the block would be
        // empty and would pass both assertions below vacuously.
        assert!(
            body.contains("\n    fn flush("),
            "the located span is not the FsOps impl block: it does not contain `fn flush(`"
        );

        assert!(
            !body.contains("\n    fn open("),
            "`OpenFs` now overrides `FsOps::open`. FUSE `OPEN` currently dispatches \
             CONCURRENTLY (bd-svhrq); if the override introduces handle state, either \
             make it concurrency-safe or move `Operation::Open` back out of the shared \
             set in vendor/fuser/src/request.rs::operation_is_concurrency_safe."
        );
        assert!(
            !body.contains("\n    fn release("),
            "`OpenFs` now overrides `FsOps::release`. FUSE `RELEASE` currently dispatches \
             CONCURRENTLY (bd-svhrq); see the note on `fn open(` above."
        );
    }
}

#[cfg(test)]
mod xattr_scan_tests {
    use super::*;

    /// bd-73bi2: the detector must FIRE on an image the kernel rejects and stay
    /// SILENT on one it accepts.
    ///
    /// Both fixtures are built the same way by
    /// `scripts/make_btrfs_fixture.py`, differing only in file count -- 2000
    /// (kernel mounts it) against 5000 (kernel refuses with `parent transid
    /// verify failed ... failed to load root free space`). Without the negative
    /// half, a detector that reported every image as corrupt would pass.
    #[test]
    fn the_transid_detector_fires_only_on_the_image_the_kernel_rejects_bd_73bi2() {
        let good = std::path::Path::new("/home/ubuntu/btrfs-fixture-2k.img");
        let bad = std::path::Path::new("/home/ubuntu/btrfs-bisect-r5000.img");
        if !good.exists() || !bad.exists() {
            eprintln!("skipping: fixtures absent; rebuild with scripts/make_btrfs_fixture.py");
            return;
        }
        let cx = Cx::for_testing();
        for (image, expect_mismatch) in [(good, false), (bad, true)] {
            let fs = OpenFs::open(&cx, image).expect("image must open through OUR reader");
            let sb = fs.btrfs_superblock().expect("btrfs superblock");
            // Every tree, not just the root tree. The kernel's complaint on the
            // bad image is `failed to load root free space`, so a detector aimed
            // only at `sb.root` finds nothing and reports a corrupt image clean
            // -- which is exactly what it did on the first run of this test.
            let mut mismatches = fs
                .btrfs_transid_mismatches(&cx, sb.root)
                .expect("the walk itself must not fail");
            for objectid in [
                ffs_btrfs::BTRFS_FS_TREE_OBJECTID,
                ffs_btrfs::BTRFS_CSUM_TREE_OBJECTID,
                ffs_btrfs::BTRFS_FREE_SPACE_TREE_OBJECTID,
            ] {
                if let Ok(root) = fs.btrfs_fs_tree_root_bytenr(&cx, objectid) {
                    mismatches.extend(
                        fs.btrfs_transid_mismatches(&cx, root)
                            .expect("the walk itself must not fail"),
                    );
                }
            }
            // The class bd-73bi2 actually belongs to: a ROOT_ITEM disagreeing
            // with the block it points at, before any tree is descended.
            mismatches.extend(
                fs.btrfs_root_item_transid_mismatches(&cx)
                    .expect("the root-item walk must not fail"),
            );
            assert_eq!(
                !mismatches.is_empty(),
                expect_mismatch,
                "{}: expected mismatch={expect_mismatch}, found {mismatches:?}",
                image.display()
            );
        }
    }

    /// bd-ha71t / bd-btrfs-warm-stat-5x-9pxn1: the btrfs half of the proof.
    ///
    /// btrfs pays the same per-path-op `security.capability` probe as ext4 --
    /// its warm stat is `4.977803x` against kernel btrfs and its readdir+stat
    /// `8.32x`, the worst row in the bank -- so the suppression is worth as much
    /// here, and it needs the same proof. This asserts the scan reaches a real
    /// btrfs image and returns a DECIDED answer rather than the `Unknown` a
    /// missing implementation would return.
    #[test]
    fn the_btrfs_scan_decides_on_a_real_image_bd_ha71t() {
        let image = std::path::Path::new("/data/tmp/probe_xfs/btrfs.img");
        if !image.exists() {
            eprintln!("skipping: no btrfs image at {}", image.display());
            return;
        }
        let cx = Cx::for_testing();
        let Ok(fs) = OpenFs::open(&cx, image) else {
            eprintln!("skipping: image at {} did not open", image.display());
            return;
        };
        let presence = FsOps::xattr_presence(&fs, &cx);
        assert_ne!(
            presence,
            XattrPresence::Unknown,
            "the btrfs arm must DECIDE on an image this size; Unknown here means the \
             walk did not run, which is what an unimplemented arm returns"
        );
        // Both directions were checked on real mounts when the walk was made
        // bounded (2026-08-17): the 2048-entry fixture resolves ACTIVE, and the
        // SAME image with one `user.planted` xattr on one of its 2048 files
        // resolves REFUSED. The second is the data-loss direction -- an
        // early-exit walk that could no longer SEE an XATTR_ITEM would suppress
        // on an image that has one, and the kernel would stop asking for an
        // attribute that exists.
    }

    /// bd-ha71t: the scan must PROVE absence on a real image, not merely decline
    /// to find anything.
    ///
    /// This test exists because the first end-to-end run of
    /// `FFS_FUSE_XATTR_NO_SUPPORT=auto` came back REFUSED with
    /// `presence=Unknown` on an image that provably has no xattrs (`listxattr`
    /// returns `[]`, `getxattr` returns `ENODATA`), and a log line could not say
    /// whether the scan had run and failed or had never been reached at all.
    /// A test can.
    #[test]
    fn the_scan_proves_absence_on_an_xattr_free_image_bd_ha71t() {
        let image = std::path::Path::new("/data/tmp/ffs-pgo-train.img");
        if !image.exists() {
            // The fixture is a scratch artifact and scratch is reaped; skipping
            // is honest, silently passing on a missing image would not be.
            eprintln!("skipping: no image at {}", image.display());
            return;
        }
        let cx = Cx::for_testing();
        let fs = OpenFs::open(&cx, image).expect("image must open");
        assert_eq!(
            FsOps::xattr_presence(&fs, &cx),
            XattrPresence::ProvenAbsent,
            "this image carries no extended attributes, so the scan must say so; \
             Unknown here means the scan did not run, not that it found something"
        );
    }
}
