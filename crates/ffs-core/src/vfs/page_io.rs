//! Permission-aware ext4 page I/O for transports that do not use FUSE.
//!
//! Pages are 4096 bytes regardless of the filesystem's block size. Each call
//! owns one request scope: identity, permissions, ACLs and data share its view.
//! The caller supplies trusted credentials and an inode generation obtained
//! during lookup. Path traversal, open-reference lifetime and privilege removal
//! at the transport's write-admission boundary remain the caller's responsibility.
//!
//! This interface publishes ordinary ext4 MVCC writes. It does not acknowledge
//! stable storage: use the existing fsync boundary when durability is required.

use super::{FsOps, RequestOp, RequestScope};
use crate::{
    OpenFs, POSIX_ACL_ACCESS_XATTR, POSIX_ACL_TAG_GROUP, POSIX_ACL_TAG_GROUP_OBJ,
    POSIX_ACL_TAG_MASK, POSIX_ACL_TAG_OTHER, POSIX_ACL_TAG_USER, PosixAclEntry,
    ext4_expand_posix_acl_xattr_value, parse_to_ffs_error, posix_acl_parse,
};
use asupersync::Cx;
use ffs_error::{FfsError, Result};
use ffs_ondisk::Ext4Inode;
use ffs_types::{BlockNumber, CommitSeq, InodeNumber};

/// Transport page size, independent of the ext4 block size.
pub const PAGE_BYTES: usize = 4096;
const PAGE_BYTES_U32: u32 = 4096;
const PAGE_BYTES_U64: u64 = 4096;

/// Credentials authenticated by the embedding transport.
///
/// IDs are filesystem IDs, not host-process IDs. No host credential lookup is
/// performed. UID zero has no implicit privilege: the transport must explicitly
/// supply the capabilities it intends to grant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PageCredentials<'a> {
    /// Filesystem user ID used for owner and named-user checks.
    pub uid: u32,
    /// Primary filesystem group ID.
    pub gid: u32,
    /// Additional filesystem groups authenticated by the transport.
    pub supplementary_groups: &'a [u32],
    /// Bypass discretionary read/write permission checks.
    pub dac_override: bool,
    /// Bypass discretionary read checks only.
    pub dac_read_search: bool,
}

impl PageCredentials<'_> {
    fn in_group(&self, group: u32) -> bool {
        self.gid == group || self.supplementary_groups.contains(&group)
    }
}

/// Receipt for an accepted page write.
///
/// A nonempty `commit_seq` proves MVCC publication, not fsync durability.
/// Notification or cleanup errors after that point do not undo publication
/// and must not be used to retry the write as an unpublished operation.
#[derive(Debug)]
#[must_use]
pub struct PageWriteOutcome {
    /// Number of input bytes within the scoped EOF that were accepted.
    pub bytes_written: usize,
    /// None for a zero-byte write at or beyond EOF.
    pub commit_seq: Option<CommitSeq>,
    /// Failures occurring after the write became visible.
    pub post_commit_errors: Vec<FfsError>,
}

/// One inode identity bound to the lifetime of one ext4 mount.
///
/// This borrow cannot be retargeted to a different mount. Every operation
/// rechecks the generation in its own scope; inode reuse returns ESTALE.
/// This is not an open-reference pin: the transport must retain any lookup or
/// open reference required to keep an unlinked file alive.
pub struct Ext4PageFile<'fs> {
    fs: &'fs OpenFs,
    ino: InodeNumber,
    generation: u64,
}

impl std::fmt::Debug for Ext4PageFile<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ext4PageFile")
            .field("ino", &self.ino)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// Own backend cleanup even if a device or notification hook unwinds.
struct PageRequestScope<'a> {
    fs: &'a OpenFs,
    cx: &'a Cx,
    op: RequestOp,
    scope: Option<RequestScope>,
}

impl<'a> PageRequestScope<'a> {
    fn begin(fs: &'a OpenFs, cx: &'a Cx, op: RequestOp) -> Result<Self> {
        let scope = FsOps::begin_request_scope(fs, cx, op)?;
        Ok(Self {
            fs,
            cx,
            op,
            scope: Some(scope),
        })
    }

    fn scope_mut(&mut self) -> &mut RequestScope {
        self.scope.as_mut().expect("page request remains active")
    }

    fn finish(mut self) -> Result<()> {
        let scope = self.scope.take().expect("page request remains active");
        FsOps::end_request_scope(self.fs, self.cx, self.op, scope)
    }
}

impl Drop for PageRequestScope<'_> {
    fn drop(&mut self) {
        if let Some(scope) = self.scope.take() {
            // Drop cannot report cleanup errors. Normal completion calls
            // finish explicitly so post-publication errors retain their receipt.
            let _ = FsOps::end_request_scope(self.fs, self.cx, self.op, scope);
        }
    }
}

impl<'fs> Ext4PageFile<'fs> {
    /// Bind the identity returned by this mount's lookup/getattr operation.
    ///
    /// # Errors
    ///
    /// Non-ext4 backends are refused because their mutations do not share the
    /// ext4 request-scope publication contract. Identity and access checks run
    /// when a page is read or written, including for EOF requests.
    pub fn new(fs: &'fs OpenFs, ino: InodeNumber, generation: u64) -> Result<Self> {
        if !fs.is_ext4() {
            return Err(FfsError::UnsupportedFeature(
                "permission-aware page I/O requires ext4 request scopes".to_owned(),
            ));
        }
        Ok(Self {
            fs,
            ino: OpenFs::ext4_canonical_inode(ino),
            generation,
        })
    }

    /// Read one page, returning the number of bytes preceding EOF.
    ///
    /// A successful read zeroes the remaining tail, including a whole page at
    /// EOF. Any error leaves every byte of `output` unchanged. Permission,
    /// identity, native read checks and SSI validation precede exposing bytes.
    ///
    /// # Errors
    ///
    /// Returns access denial, ESTALE, invalid page offset, cancellation,
    /// unsupported inode type, read failure or snapshot-validation failure.
    pub fn read_page(
        &self,
        cx: &Cx,
        credentials: &PageCredentials<'_>,
        page_index: u64,
        output: &mut [u8; PAGE_BYTES],
    ) -> Result<usize> {
        let offset = page_offset(page_index)?;
        let (page, valid) = self.with_read_scope(cx, |scope| {
            let inode = self.authorize(cx, scope, credentials, false)?;
            let valid = page_valid_bytes(inode.size, offset);
            // Read even at EOF: encryption and other native read refusals must
            // not disappear merely because the requested data length is zero.
            let bytes = self
                .fs
                .read_file(cx, scope, self.ino, offset, PAGE_BYTES_U32)?;
            if bytes.len() != valid {
                return Err(FfsError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "ext4 page read does not match its scoped inode size",
                )));
            }
            let mut page = [0; PAGE_BYTES];
            page[..valid].copy_from_slice(&bytes);
            Ok((page, valid))
        })?;
        *output = page;
        Ok(valid)
    }

    /// Write a page within the file's current size.
    ///
    /// Bytes beyond the scoped EOF are ignored; a page at or beyond EOF is a
    /// checked zero-byte operation. Extending a file is an explicit size change,
    /// never a side effect of writing a zero-padded page-cache tail.
    ///
    /// The permission check and write use one transaction. A failed or cancelled
    /// preparation is aborted before publication. Once publication succeeds,
    /// later repair-notification/cleanup errors are returned in the receipt.
    ///
    /// # Errors
    ///
    /// Returns access denial, ESTALE, invalid page offset, cancellation before
    /// publication, native write refusal, I/O failure or a transaction conflict.
    pub fn write_page(
        &self,
        cx: &Cx,
        credentials: &PageCredentials<'_>,
        page_index: u64,
        page: &[u8; PAGE_BYTES],
    ) -> Result<PageWriteOutcome> {
        let offset = page_offset(page_index)?;
        let mut request = PageRequestScope::begin(self.fs, cx, RequestOp::Write)?;
        let result = self
            .stage_page_write(cx, request.scope_mut(), credentials, offset, page)
            .and_then(|written| {
                if written == 0 {
                    cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
                    Ok(PageWriteOutcome {
                        bytes_written: 0,
                        commit_seq: None,
                        post_commit_errors: Vec::new(),
                    })
                } else {
                    self.publish_page_write(cx, request.scope_mut(), written)
                }
            });
        let ended = request.finish();
        match result {
            Ok(mut outcome) => {
                if let Err(error) = ended {
                    if outcome.commit_seq.is_none() {
                        return Err(error);
                    }
                    outcome.post_commit_errors.push(error);
                }
                Ok(outcome)
            }
            Err(error) => Err(error),
        }
    }

    fn with_read_scope<T>(
        &self,
        cx: &Cx,
        read: impl FnOnce(&mut RequestScope) -> Result<T>,
    ) -> Result<T> {
        let mut request = PageRequestScope::begin(self.fs, cx, RequestOp::Read)?;
        let result = read(request.scope_mut()).and_then(|value| {
            cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
            FsOps::commit_request_scope(self.fs, cx, request.scope_mut())?;
            Ok(value)
        });
        let ended = request.finish();
        result.and_then(|value| ended.map(|()| value))
    }

    fn authorize(
        &self,
        cx: &Cx,
        scope: &RequestScope,
        credentials: &PageCredentials<'_>,
        write: bool,
    ) -> Result<Ext4Inode> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        let inode =
            self.fs
                .read_inode_with_scope(cx, scope, self.ino)
                .map_err(|error| match error {
                    FfsError::NotFound(_) => stale_inode(),
                    other => other,
                })?;
        if u64::from(inode.generation) != self.generation {
            return Err(stale_inode());
        }
        if inode.is_dir() {
            return Err(FfsError::IsDirectory);
        }
        if !inode.is_regular() {
            return Err(FfsError::RequestRejected {
                errno: libc::EINVAL,
                detail: "page I/O requires a regular file".to_owned(),
            });
        }
        let requested = if write { 0o2 } else { 0o4 };
        let allowed = if credentials.dac_override || (!write && credentials.dac_read_search) {
            true
        } else if credentials.uid == inode.uid {
            // POSIX owner precedence: a denied owner cannot fall through to
            // a named user, a group or the more permissive OTHER class.
            (inode.mode >> 6) & requested == requested
        } else {
            let acl = self.access_acl(cx, scope, &inode)?;
            if acl.is_empty() {
                let shift = if credentials.in_group(inode.gid) {
                    3
                } else {
                    0
                };
                (inode.mode >> shift) & requested == requested
            } else {
                acl_allows(&acl, inode.gid, credentials, requested)
            }
        };
        if !allowed {
            return Err(FfsError::RequestRejected {
                errno: libc::EACCES,
                detail: "page I/O denied by inode permissions or POSIX access ACL".to_owned(),
            });
        }
        Ok(inode)
    }

    fn access_acl(
        &self,
        cx: &Cx,
        scope: &RequestScope,
        inode: &Ext4Inode,
    ) -> Result<Vec<PosixAclEntry>> {
        // Public getxattr uses an unversioned current-view cache. Read native
        // ACL storage through the same snapshot as ownership and file data.
        let inline = ffs_ondisk::find_ibody_xattr_by_name(inode, POSIX_ACL_ACCESS_XATTR)
            .map_err(|error| parse_to_ffs_error(&error))?;
        let found = if inline.is_some() || inode.file_acl == 0 {
            inline
        } else {
            let external = self
                .fs
                .read_block_with_scope(cx, scope, BlockNumber(inode.file_acl))?;
            ffs_ondisk::find_xattr_block_value_by_name(&external, POSIX_ACL_ACCESS_XATTR)
                .map_err(|error| parse_to_ffs_error(&error))?
        };
        let Some((_, mut value, value_inum)) = found else {
            return Ok(Vec::new());
        };
        if value_inum != 0 {
            let ea_ino = InodeNumber(u64::from(value_inum));
            let ea_inode = self.fs.read_inode_with_scope(cx, scope, ea_ino)?;
            if ea_inode.size > 65_536 {
                return Err(FfsError::Corruption {
                    block: 0,
                    detail: "ext4 page ACL exceeds XATTR_SIZE_MAX".to_owned(),
                });
            }
            value = self.fs.read_file(cx, scope, ea_ino, 0, 65_536)?;
            if u64::try_from(value.len()).ok() != Some(ea_inode.size) {
                return Err(FfsError::Corruption {
                    block: 0,
                    detail: "truncated ext4 page ACL value".to_owned(),
                });
            }
        }
        posix_acl_parse(&ext4_expand_posix_acl_xattr_value(&value)?)
    }

    fn stage_page_write(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        credentials: &PageCredentials<'_>,
        offset: u64,
        page: &[u8; PAGE_BYTES],
    ) -> Result<usize> {
        let inode = self.authorize(cx, scope, credentials, true)?;
        self.fs.require_alloc_state()?;
        OpenFs::ext4_reject_encrypted(&inode)?;
        OpenFs::ext4_reject_verity(&inode)?;
        OpenFs::ext4_reject_immutable(&inode)?;
        if inode.flags & ffs_types::EXT4_APPEND_FL != 0 && offset != inode.size {
            return Err(FfsError::RequestRejected {
                errno: libc::EPERM,
                detail: "page write cannot overwrite an append-only file".to_owned(),
            });
        }
        let valid = page_valid_bytes(inode.size, offset);
        if valid == 0 {
            return Ok(0);
        }
        let written = FsOps::write(self.fs, cx, scope, self.ino, offset, &page[..valid])?;
        if usize::try_from(written).ok() != Some(valid) {
            return Err(FfsError::Io(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "short ext4 page write before publication",
            )));
        }
        Ok(valid)
    }

    fn publish_page_write(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        written: usize,
    ) -> Result<PageWriteOutcome> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        self.fs.reject_btrfs_unsupported_mutation()?;
        let publication = self.fs.publication_guard(true)?;
        let tx = scope.tx.as_ref().ok_or_else(|| {
            FfsError::Format("ext4 page write lost its private transaction".to_owned())
        })?;
        let tx_id = tx.id();
        let write_blocks: Vec<BlockNumber> = if self.fs.repair_flush_lifecycle.is_some() {
            tx.write_set().keys().copied().collect()
        } else {
            Vec::new()
        };
        // This is the ext4 publication/accounting path used by
        // FsOps::commit_request_scope, including its ordered-data tracking and
        // allocator/cache guards. Only post-publication error reporting differs.
        let result = self.fs.commit_scope_with_ext4_block_counts(cx, scope);
        drop(publication);
        let seq = result?;
        self.fs.prune_mvcc_after_commit_if_due(seq);
        let mut outcome = PageWriteOutcome {
            bytes_written: written,
            commit_seq: Some(seq),
            post_commit_errors: Vec::new(),
        };
        if let Err(error) = self
            .fs
            .notify_repair_flush_lifecycle_with_cx(cx, tx_id, &write_blocks)
        {
            outcome.post_commit_errors.push(error);
        }
        Ok(outcome)
    }
}

fn page_offset(page_index: u64) -> Result<u64> {
    page_index
        .checked_mul(PAGE_BYTES_U64)
        .ok_or_else(|| FfsError::RequestRejected {
            errno: libc::EINVAL,
            detail: "page index overflows the file byte offset".to_owned(),
        })
}

fn page_valid_bytes(size: u64, offset: u64) -> usize {
    // The minimum is at most 4096, which fits every supported usize.
    usize::try_from(size.saturating_sub(offset).min(PAGE_BYTES_U64)).expect("one page fits usize")
}

fn stale_inode() -> FfsError {
    FfsError::Io(std::io::Error::from_raw_os_error(libc::ESTALE))
}

fn acl_allows(
    entries: &[PosixAclEntry],
    owning_group: u32,
    credentials: &PageCredentials<'_>,
    requested: u16,
) -> bool {
    let mask = entries
        .iter()
        .find(|entry| entry.tag == POSIX_ACL_TAG_MASK)
        .map_or(0o7, |entry| entry.perm);
    if let Some(entry) = entries
        .iter()
        .find(|entry| entry.tag == POSIX_ACL_TAG_USER && entry.id == credentials.uid)
    {
        return entry.perm & mask & requested == requested;
    }
    let mut matched_group = false;
    let mut group_permissions = 0;
    for entry in entries {
        let matches = match entry.tag {
            POSIX_ACL_TAG_GROUP_OBJ => credentials.in_group(owning_group),
            POSIX_ACL_TAG_GROUP => credentials.in_group(entry.id),
            _ => false,
        };
        if matches {
            matched_group = true;
            group_permissions |= entry.perm;
        }
    }
    if matched_group {
        return group_permissions & mask & requested == requested;
    }
    entries
        .iter()
        .find(|entry| entry.tag == POSIX_ACL_TAG_OTHER)
        .is_some_and(|entry| entry.perm & requested == requested)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        OpenOptions, POSIX_ACL_TAG_USER_OBJ, POSIX_ACL_UNDEFINED_ID, SetAttrRequest, XattrSetMode,
        posix_acl_encode,
    };
    use ffs_block::{ByteDevice, RepairFlushLifecycle};
    use ffs_types::ByteOffset;
    use parking_lot::Mutex;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    const FILE: InodeNumber = InodeNumber(11);
    const GENERATION: u64 = 7;
    const DATA_BLOCK: usize = 16;
    const FILE_SIZE: usize = PAGE_BYTES + 137;
    const OWNER: PageCredentials<'static> = PageCredentials {
        uid: 1000,
        gid: 2000,
        supplementary_groups: &[],
        dac_override: false,
        dac_read_search: false,
    };

    #[derive(Clone, Debug)]
    struct PageDevice {
        bytes: Arc<Mutex<Vec<u8>>>,
        writes: Arc<AtomicUsize>,
        cancel_read: Arc<AtomicU64>,
        fail_read: Arc<AtomicU64>,
        panic_read: Arc<AtomicU64>,
    }

    impl PageDevice {
        fn new(bytes: Vec<u8>) -> Self {
            Self {
                bytes: Arc::new(Mutex::new(bytes)),
                writes: Arc::new(AtomicUsize::new(0)),
                cancel_read: Arc::new(AtomicU64::new(u64::MAX)),
                fail_read: Arc::new(AtomicU64::new(u64::MAX)),
                panic_read: Arc::new(AtomicU64::new(u64::MAX)),
            }
        }

        fn snapshot(&self) -> Vec<u8> {
            self.bytes.lock().clone()
        }
    }

    impl ByteDevice for PageDevice {
        fn len_bytes(&self) -> u64 {
            u64::try_from(self.bytes.lock().len()).unwrap()
        }

        fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
            cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
            let start = usize::try_from(offset.0).unwrap();
            {
                let bytes = self.bytes.lock();
                let source = bytes.get(start..start + buf.len()).ok_or_else(|| {
                    FfsError::Io(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
                })?;
                buf.copy_from_slice(source);
            }
            assert!(
                self.panic_read
                    .compare_exchange(offset.0, u64::MAX, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err(),
                "injected page device panic"
            );
            if self
                .cancel_read
                .compare_exchange(offset.0, u64::MAX, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                cx.set_cancel_requested(true);
            }
            if self
                .fail_read
                .compare_exchange(offset.0, u64::MAX, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                // Deliberately dirty a failed read's private destination.
                buf.fill(0xDE);
                return Err(FfsError::Io(std::io::Error::other(
                    "injected page read failure",
                )));
            }
            Ok(())
        }

        fn write_all_at(&self, cx: &Cx, offset: ByteOffset, buf: &[u8]) -> Result<()> {
            cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
            let start = usize::try_from(offset.0).unwrap();
            self.bytes.lock()[start..start + buf.len()].copy_from_slice(buf);
            self.writes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn sync(&self, cx: &Cx) -> Result<()> {
            cx.checkpoint().map_err(|_| FfsError::Cancelled)
        }
    }

    fn put16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn payload() -> Vec<u8> {
        (0..FILE_SIZE)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect()
    }

    /// Construct native ext4 bytes, with a real group, inode table, bitmaps and
    /// an extent-backed file. This is constructed-image evidence, not a native
    /// formatter/checker or mounted-kernel qualification.
    fn image(block_log: u32, permissions: u16) -> Vec<u8> {
        let block_size = 1024_usize << block_log;
        let blocks = 128_usize;
        let first = usize::from(block_log == 0);
        let descriptor = first + 1;
        let block_bitmap = descriptor + 1;
        let inode_bitmap = descriptor + 2;
        let inode_table = descriptor + 3;
        let table_blocks = 4096_usize.div_ceil(block_size);
        let data_blocks = FILE_SIZE.div_ceil(block_size);
        let mut bytes = vec![0; blocks * block_size];

        let mut used: BTreeSet<usize> = (first..inode_table + table_blocks).collect();
        used.insert(15); // root directory
        used.extend(DATA_BLOCK..DATA_BLOCK + data_blocks);
        let free_blocks = u32::try_from(blocks - first - used.len()).unwrap();
        let superblock = 1024;
        put32(&mut bytes, superblock, 16);
        put32(
            &mut bytes,
            superblock + 0x04,
            u32::try_from(blocks).unwrap(),
        );
        put32(&mut bytes, superblock + 0x0C, free_blocks);
        put32(&mut bytes, superblock + 0x10, 5);
        put32(&mut bytes, superblock + 0x14, u32::try_from(first).unwrap());
        put32(&mut bytes, superblock + 0x18, block_log);
        put32(
            &mut bytes,
            superblock + 0x20,
            u32::try_from(blocks).unwrap(),
        );
        put32(&mut bytes, superblock + 0x28, 16);
        put16(&mut bytes, superblock + 0x38, 0xEF53);
        put16(&mut bytes, superblock + 0x3A, 1);
        put32(&mut bytes, superblock + 0x4C, 1);
        put32(&mut bytes, superblock + 0x54, 11);
        put16(&mut bytes, superblock + 0x58, 256);
        put32(&mut bytes, superblock + 0x60, 0x0002 | 0x0040);
        put16(&mut bytes, superblock + 0xFE, 32);

        let group = descriptor * block_size;
        put32(&mut bytes, group, u32::try_from(block_bitmap).unwrap());
        put32(&mut bytes, group + 4, u32::try_from(inode_bitmap).unwrap());
        put32(&mut bytes, group + 8, u32::try_from(inode_table).unwrap());
        put16(&mut bytes, group + 12, u16::try_from(free_blocks).unwrap());
        put16(&mut bytes, group + 14, 5);
        put16(&mut bytes, group + 16, 1);
        for block in used {
            let bit = block - first;
            bytes[block_bitmap * block_size + bit / 8] |= 1 << (bit % 8);
        }
        for bit in 0..11 {
            bytes[inode_bitmap * block_size + bit / 8] |= 1 << (bit % 8);
        }
        for (number, mode, size, physical, length) in [
            (2, 0o040_755, block_size, 15, 1),
            (
                11,
                0o100_000 | permissions,
                FILE_SIZE,
                DATA_BLOCK,
                data_blocks,
            ),
        ] {
            let at = inode_table * block_size + (number - 1) * 256;
            put16(&mut bytes, at, mode);
            put16(&mut bytes, at + 2, 1000);
            put32(&mut bytes, at + 4, u32::try_from(size).unwrap());
            put16(&mut bytes, at + 0x18, 2000);
            put16(&mut bytes, at + 0x1A, if number == 2 { 2 } else { 1 });
            put32(
                &mut bytes,
                at + 0x1C,
                u32::try_from(length * block_size / 512).unwrap(),
            );
            put32(&mut bytes, at + 0x20, ffs_types::EXT4_EXTENTS_FL);
            put32(&mut bytes, at + 0x64, u32::try_from(GENERATION).unwrap());
            put16(&mut bytes, at + 0x80, 32);
            let extent = at + 0x28;
            put16(&mut bytes, extent, 0xF30A);
            put16(&mut bytes, extent + 2, 1);
            put16(&mut bytes, extent + 4, 4);
            put16(&mut bytes, extent + 16, u16::try_from(length).unwrap());
            put32(&mut bytes, extent + 20, u32::try_from(physical).unwrap());
        }
        let root = 15 * block_size;
        put32(&mut bytes, root, 2);
        put16(&mut bytes, root + 4, 12);
        bytes[root + 6] = 1;
        bytes[root + 7] = 2;
        bytes[root + 8] = b'.';
        put32(&mut bytes, root + 12, 2);
        put16(&mut bytes, root + 16, 12);
        bytes[root + 18] = 2;
        bytes[root + 19] = 2;
        bytes[root + 20..root + 22].copy_from_slice(b"..");
        put32(&mut bytes, root + 24, u32::try_from(FILE.0).unwrap());
        put16(
            &mut bytes,
            root + 28,
            u16::try_from(block_size - 24).unwrap(),
        );
        bytes[root + 30] = 4;
        bytes[root + 31] = 1;
        bytes[root + 32..root + 36].copy_from_slice(b"page");

        let data = DATA_BLOCK * block_size;
        bytes[data..data + data_blocks * block_size].fill(0xCC);
        bytes[data..data + FILE_SIZE].copy_from_slice(&payload());
        bytes
    }

    fn writable(block_log: u32, permissions: u16) -> (OpenFs, PageDevice) {
        let cx = Cx::for_testing();
        let device = PageDevice::new(image(block_log, permissions));
        let mut fs = OpenFs::from_device(&cx, Box::new(device.clone()), &OpenOptions::default())
            .expect("open constructed ext4");
        fs.enable_writes(&cx)
            .expect("enable constructed ext4 writes");
        (fs, device)
    }

    fn bound(fs: &OpenFs) -> Ext4PageFile<'_> {
        Ext4PageFile::new(fs, FILE, GENERATION).unwrap()
    }

    fn credentials(uid: u32, gid: u32, groups: &[u32]) -> PageCredentials<'_> {
        PageCredentials {
            uid,
            gid,
            supplementary_groups: groups,
            dac_override: false,
            dac_read_search: false,
        }
    }

    fn acl_value(named_permissions: u16, mask: u16, external: bool) -> Vec<u8> {
        let entry = |tag, perm, id| PosixAclEntry { tag, perm, id };
        let mut entries = vec![
            entry(POSIX_ACL_TAG_USER_OBJ, 6, POSIX_ACL_UNDEFINED_ID),
            entry(POSIX_ACL_TAG_USER, named_permissions, 3000),
        ];
        if external {
            for uid in 3100..3120 {
                entries.push(entry(POSIX_ACL_TAG_USER, 0, uid));
            }
        }
        entries.extend([
            entry(POSIX_ACL_TAG_GROUP_OBJ, 0, POSIX_ACL_UNDEFINED_ID),
            entry(POSIX_ACL_TAG_GROUP, 6, 4000),
            entry(POSIX_ACL_TAG_MASK, mask, POSIX_ACL_UNDEFINED_ID),
            entry(POSIX_ACL_TAG_OTHER, 6, POSIX_ACL_UNDEFINED_ID),
        ]);
        posix_acl_encode(&entries)
    }

    #[test]
    fn page_tail_is_zeroed_and_writeback_never_extends_the_file() {
        for block_log in [0, 2] {
            let (fs, device) = writable(block_log, 0o600);
            let cx = Cx::for_testing();
            let file = bound(&fs);
            let mut output = [0xA7; PAGE_BYTES];
            assert_eq!(
                file.read_page(&cx, &OWNER, 0, &mut output).unwrap(),
                PAGE_BYTES
            );
            assert_eq!(&output, &payload()[..PAGE_BYTES]);
            assert_eq!(file.read_page(&cx, &OWNER, 1, &mut output).unwrap(), 137);
            assert_eq!(&output[..137], &payload()[PAGE_BYTES..]);
            assert_eq!(&output[137..], &[0; PAGE_BYTES - 137]);
            assert_eq!(file.read_page(&cx, &OWNER, 2, &mut output).unwrap(), 0);
            assert_eq!(output, [0; PAGE_BYTES]);

            let outcome = file
                .write_page(&cx, &OWNER, 1, &[0x5B; PAGE_BYTES])
                .unwrap();
            assert_eq!(outcome.bytes_written, 137);
            assert!(outcome.commit_seq.is_some());
            assert!(outcome.post_commit_errors.is_empty());
            let before_noop = fs.current_snapshot();
            let noop = file
                .write_page(&cx, &OWNER, 2, &[0xA5; PAGE_BYTES])
                .unwrap();
            assert_eq!(noop.bytes_written, 0);
            assert!(noop.commit_seq.is_none());
            assert_eq!(fs.current_snapshot(), before_noop);
            fs.flush_mvcc_to_device(&cx).unwrap();
            let bytes = device.snapshot();
            let block_size = 1024_usize << block_log;
            let end = DATA_BLOCK * block_size + FILE_SIZE;
            let allocated_end = (DATA_BLOCK + FILE_SIZE.div_ceil(block_size)) * block_size;
            assert!(bytes[end..allocated_end].iter().all(|byte| *byte == 0xCC));
            let reopened = OpenFs::from_device(
                &cx,
                Box::new(PageDevice::new(bytes)),
                &OpenOptions::default(),
            )
            .unwrap();
            assert_eq!(reopened.getattr(&cx, FILE).unwrap().size, FILE_SIZE as u64);
            let mut expected = payload();
            expected[PAGE_BYTES..].fill(0x5B);
            assert_eq!(
                reopened
                    .read(&cx, FILE, 0, u32::try_from(FILE_SIZE).unwrap())
                    .unwrap(),
                expected
            );
            assert_eq!(fs.mvcc_active_snapshot_count(), 0);
        }
    }

    #[test]
    fn denied_page_io_preserves_output_cached_bytes_and_backing_storage() {
        let (fs, device) = writable(2, 0o600);
        let cx = Cx::for_testing();
        let file = bound(&fs);
        let mut output = [0; PAGE_BYTES];
        file.read_page(&cx, &OWNER, 0, &mut output).unwrap();
        let bytes = device.snapshot();
        let head = fs.current_snapshot();
        let writes = device.writes.load(Ordering::SeqCst);
        let stranger = credentials(3000, 3000, &[]);
        for page in [0, 1, 2] {
            output.fill(0xAA);
            assert_eq!(
                file.read_page(&cx, &stranger, page, &mut output)
                    .unwrap_err()
                    .to_errno(),
                libc::EACCES
            );
            assert_eq!(output, [0xAA; PAGE_BYTES]);
            assert_eq!(
                file.write_page(&cx, &stranger, page, &[0xDD; PAGE_BYTES])
                    .unwrap_err()
                    .to_errno(),
                libc::EACCES
            );
        }
        assert_eq!(fs.current_snapshot(), head);
        assert_eq!(device.snapshot(), bytes);
        assert_eq!(device.writes.load(Ordering::SeqCst), writes);
        assert_eq!(
            fs.read(&cx, FILE, 0, u32::try_from(FILE_SIZE).unwrap())
                .unwrap(),
            payload()
        );
        assert_eq!(fs.mvcc_active_snapshot_count(), 0);
    }

    #[test]
    fn owner_group_and_explicit_capability_precedence() {
        let (fs, _) = writable(2, 0o060);
        let cx = Cx::for_testing();
        let file = bound(&fs);
        let mut output = [0; PAGE_BYTES];
        assert_eq!(
            file.read_page(&cx, &OWNER, 0, &mut output)
                .unwrap_err()
                .to_errno(),
            libc::EACCES,
            "owner must not inherit the group class"
        );
        let supplementary = credentials(3000, 3000, &[2000]);
        file.read_page(&cx, &supplementary, 0, &mut output).unwrap();
        let outcome = file
            .write_page(&cx, &supplementary, 1, &[0x44; PAGE_BYTES])
            .unwrap();
        assert_eq!(outcome.bytes_written, 137);
        let mut root = credentials(0, 0, &[]);
        assert_eq!(
            file.read_page(&cx, &root, 0, &mut output)
                .unwrap_err()
                .to_errno(),
            libc::EACCES
        );
        root.dac_read_search = true;
        file.read_page(&cx, &root, 0, &mut output).unwrap();
        assert_eq!(
            file.write_page(&cx, &root, 0, &[0; PAGE_BYTES])
                .unwrap_err()
                .to_errno(),
            libc::EACCES
        );
        root.dac_override = true;
        assert_eq!(
            file.write_page(&cx, &root, 0, &[0; PAGE_BYTES])
                .unwrap()
                .bytes_written,
            PAGE_BYTES
        );
    }

    #[test]
    fn native_inline_and_external_acls_enforce_named_precedence_and_masks() {
        for external in [false, true] {
            let (fs, device) = writable(2, 0o600);
            let cx = Cx::for_testing();
            fs.setxattr(
                &cx,
                FILE,
                POSIX_ACL_ACCESS_XATTR,
                &acl_value(4, 6, external),
                XattrSetMode::Set,
            )
            .unwrap();
            assert_eq!(fs.read_inode(&cx, FILE).unwrap().file_acl != 0, external);
            fs.flush_mvcc_to_device(&cx).unwrap();
            let file = bound(&fs);
            let mut output = [0; PAGE_BYTES];
            let named = credentials(3000, 4000, &[]);
            file.read_page(&cx, &named, 0, &mut output).unwrap();
            let before = device.snapshot();
            let head = fs.current_snapshot();
            assert_eq!(
                file.write_page(&cx, &named, 0, &[0; PAGE_BYTES])
                    .unwrap_err()
                    .to_errno(),
                libc::EACCES,
                "named user denial must not fall through to group or OTHER"
            );
            let owning_group = credentials(3001, 2000, &[]);
            assert_eq!(
                file.read_page(&cx, &owning_group, 0, &mut output)
                    .unwrap_err()
                    .to_errno(),
                libc::EACCES,
                "matching group denial must not fall through to OTHER"
            );
            assert_eq!(device.snapshot(), before);
            assert_eq!(fs.current_snapshot(), head);
            let named_group = credentials(3001, 5000, &[4000]);
            let outcome = file
                .write_page(&cx, &named_group, 1, &[0x38; PAGE_BYTES])
                .unwrap();
            assert_eq!(outcome.bytes_written, 137);
            fs.setxattr(
                &cx,
                FILE,
                POSIX_ACL_ACCESS_XATTR,
                &acl_value(6, 4, external),
                XattrSetMode::Replace,
            )
            .unwrap();
            file.read_page(&cx, &named_group, 0, &mut output).unwrap();
            assert_eq!(
                file.write_page(&cx, &named_group, 0, &[0; PAGE_BYTES])
                    .unwrap_err()
                    .to_errno(),
                libc::EACCES
            );
        }
    }

    #[test]
    fn identity_type_and_offset_failures_never_expose_or_publish_bytes() {
        let (fs, device) = writable(2, 0o600);
        let cx = Cx::for_testing();
        let file = bound(&fs);
        let stale = Ext4PageFile::new(&fs, FILE, GENERATION + 1).unwrap();
        let directory = Ext4PageFile::new(&fs, InodeNumber(2), GENERATION).unwrap();
        let before = device.snapshot();
        let head = fs.current_snapshot();
        let mut output = [0xA7; PAGE_BYTES];
        for (handle, expected) in [(&stale, libc::ESTALE), (&directory, libc::EISDIR)] {
            for page in [0, 2] {
                assert_eq!(
                    handle
                        .read_page(&cx, &OWNER, page, &mut output)
                        .unwrap_err()
                        .to_errno(),
                    expected
                );
                assert_eq!(
                    handle
                        .write_page(&cx, &OWNER, page, &[0; PAGE_BYTES])
                        .unwrap_err()
                        .to_errno(),
                    expected
                );
                assert_eq!(output, [0xA7; PAGE_BYTES]);
            }
        }
        assert_eq!(
            file.read_page(&cx, &OWNER, u64::MAX, &mut output)
                .unwrap_err()
                .to_errno(),
            libc::EINVAL
        );
        assert_eq!(
            file.write_page(&cx, &OWNER, u64::MAX, &[0; PAGE_BYTES])
                .unwrap_err()
                .to_errno(),
            libc::EINVAL
        );
        assert_eq!(output, [0xA7; PAGE_BYTES]);
        assert_eq!(fs.current_snapshot(), head);
        assert_eq!(device.snapshot(), before);

        let mut inode = fs.read_inode(&cx, FILE).unwrap();
        inode.generation += 1;
        fs.persist_ext4_inode_for_testing(&cx, FILE, &inode)
            .unwrap();
        assert_eq!(
            file.read_page(&cx, &OWNER, 0, &mut output)
                .unwrap_err()
                .to_errno(),
            libc::ESTALE
        );
        let reused = Ext4PageFile::new(&fs, FILE, GENERATION + 1).unwrap();
        reused.read_page(&cx, &OWNER, 0, &mut output).unwrap();
        inode.mode = 0o120_600;
        fs.persist_ext4_inode_for_testing(&cx, FILE, &inode)
            .unwrap();
        output.fill(0xA7);
        assert_eq!(
            reused
                .read_page(&cx, &OWNER, 2, &mut output)
                .unwrap_err()
                .to_errno(),
            libc::EINVAL
        );
        assert_eq!(
            reused
                .write_page(&cx, &OWNER, 2, &[0; PAGE_BYTES])
                .unwrap_err()
                .to_errno(),
            libc::EINVAL
        );
        assert_eq!(output, [0xA7; PAGE_BYTES]);
        assert_eq!(fs.mvcc_active_snapshot_count(), 0);
    }

    #[test]
    fn read_only_and_native_write_flags_apply_even_to_eof_noops() {
        let cx = Cx::for_testing();
        let read_only = OpenFs::from_device(
            &cx,
            Box::new(PageDevice::new(image(2, 0o600))),
            &OpenOptions::default(),
        )
        .unwrap();
        let file = bound(&read_only);
        let mut output = [0; PAGE_BYTES];
        file.read_page(&cx, &OWNER, 0, &mut output).unwrap();
        for page in [0, 2] {
            assert!(matches!(
                file.write_page(&cx, &OWNER, page, &[0; PAGE_BYTES]),
                Err(FfsError::ReadOnly)
            ));
        }
        for flag in [
            ffs_types::EXT4_IMMUTABLE_FL,
            ffs_types::EXT4_APPEND_FL,
            ffs_types::EXT4_VERITY_FL,
        ] {
            let (fs, device) = writable(2, 0o600);
            let mut inode = fs.read_inode(&cx, FILE).unwrap();
            inode.flags |= flag;
            fs.persist_ext4_inode_for_testing(&cx, FILE, &inode)
                .unwrap();
            let before = device.snapshot();
            let head = fs.current_snapshot();
            let file = bound(&fs);
            for page in [0, 2] {
                assert_eq!(
                    file.write_page(&cx, &OWNER, page, &[0x99; PAGE_BYTES])
                        .unwrap_err()
                        .to_errno(),
                    libc::EPERM
                );
            }
            assert_eq!(device.snapshot(), before);
            assert_eq!(fs.current_snapshot(), head);
            assert_eq!(fs.mvcc_active_snapshot_count(), 0);
        }
    }

    #[test]
    fn failed_or_cancelled_reads_preserve_the_callers_entire_buffer() {
        for cancel in [false, true] {
            let (fs, device) = writable(2, 0o600);
            let cx = Cx::for_testing();
            let offset = u64::try_from(DATA_BLOCK * PAGE_BYTES).unwrap();
            if cancel {
                device.cancel_read.store(offset, Ordering::SeqCst);
            } else {
                device.fail_read.store(offset, Ordering::SeqCst);
            }
            let mut output = [0xA7; PAGE_BYTES];
            let error = bound(&fs)
                .read_page(&cx, &OWNER, 0, &mut output)
                .unwrap_err();
            if cancel {
                assert!(matches!(error, FfsError::Cancelled));
            } else {
                assert!(matches!(error, FfsError::Io(_)));
            }
            assert_eq!(output, [0xA7; PAGE_BYTES]);
            assert_eq!(fs.mvcc_active_snapshot_count(), 0);
            let fresh = Cx::for_testing();
            bound(&fs)
                .read_page(&fresh, &OWNER, 0, &mut output)
                .unwrap();
            assert_eq!(&output, &payload()[..PAGE_BYTES]);
        }
    }

    #[test]
    fn cancellation_during_private_page_preparation_publishes_nothing() {
        let (fs, device) = writable(2, 0o600);
        let cx = Cx::for_testing();
        let before = device.snapshot();
        let head = fs.current_snapshot();
        // The partial final block must be read before its private replacement
        // can be staged. Cancel after the device has delivered those bytes.
        device.cancel_read.store(
            u64::try_from((DATA_BLOCK + 1) * PAGE_BYTES).unwrap(),
            Ordering::SeqCst,
        );
        assert!(matches!(
            bound(&fs).write_page(&cx, &OWNER, 1, &[0x99; PAGE_BYTES]),
            Err(FfsError::Cancelled)
        ));
        assert_eq!(fs.current_snapshot(), head);
        assert_eq!(device.snapshot(), before);
        let fresh = Cx::for_testing();
        assert_eq!(
            fs.read(&fresh, FILE, 0, u32::try_from(FILE_SIZE).unwrap())
                .unwrap(),
            payload()
        );
        assert_eq!(fs.mvcc_active_snapshot_count(), 0);
    }

    #[test]
    fn post_publication_cancellation_returns_a_committed_receipt() {
        #[derive(Debug)]
        struct CancellingNotification;
        impl RepairFlushLifecycle for CancellingNotification {
            fn on_flush_committed(&self, cx: &Cx, blocks: &[BlockNumber]) -> Result<()> {
                assert!(!blocks.is_empty());
                cx.set_cancel_requested(true);
                Err(FfsError::Cancelled)
            }
        }

        let (mut fs, _) = writable(2, 0o600);
        fs.attach_repair_flush_lifecycle(Arc::new(CancellingNotification));
        let cx = Cx::for_testing();
        let outcome = bound(&fs)
            .write_page(&cx, &OWNER, 0, &[0x99; PAGE_BYTES])
            .unwrap();
        assert_eq!(outcome.bytes_written, PAGE_BYTES);
        assert!(outcome.commit_seq.is_some());
        assert!(matches!(
            outcome.post_commit_errors.as_slice(),
            [FfsError::RepairFailed(_)]
        ));
        let fresh = Cx::for_testing();
        assert_eq!(
            fs.read(&fresh, FILE, 0, PAGE_BYTES_U32).unwrap(),
            vec![0x99; PAGE_BYTES]
        );
        assert_eq!(fs.mvcc_active_snapshot_count(), 0);
    }

    #[test]
    fn permission_revocation_conflicts_with_an_already_prepared_page_write() {
        let (fs, device) = writable(2, 0o600);
        let cx = Cx::for_testing();
        let file = bound(&fs);
        let mut scope = FsOps::begin_request_scope(&fs, &cx, RequestOp::Write).unwrap();
        let written = file
            .stage_page_write(&cx, &mut scope, &OWNER, 0, &[0x99; PAGE_BYTES])
            .unwrap();
        fs.setattr(
            &cx,
            FILE,
            &SetAttrRequest {
                mode: Some(0),
                ..SetAttrRequest::default()
            },
        )
        .unwrap();
        let before = device.snapshot();
        let head = fs.current_snapshot();
        let result = file.publish_page_write(&cx, &mut scope, written);
        FsOps::end_request_scope(&fs, &cx, RequestOp::Write, scope).unwrap();
        assert!(matches!(result, Err(FfsError::MvccConflict { .. })));
        assert_eq!(fs.current_snapshot(), head);
        assert_eq!(device.snapshot(), before);
        assert_eq!(
            fs.read(&cx, FILE, 0, u32::try_from(FILE_SIZE).unwrap())
                .unwrap(),
            payload()
        );
        let mut output = [0xA7; PAGE_BYTES];
        assert_eq!(
            file.read_page(&cx, &OWNER, 0, &mut output)
                .unwrap_err()
                .to_errno(),
            libc::EACCES
        );
        assert_eq!(output, [0xA7; PAGE_BYTES]);
        assert_eq!(fs.mvcc_active_snapshot_count(), 0);
    }

    #[test]
    fn acl_authorization_uses_its_retained_snapshot_after_current_cache_changes() {
        for external in [false, true] {
            let (fs, _) = writable(2, 0o600);
            let cx = Cx::for_testing();
            fs.setxattr(
                &cx,
                FILE,
                POSIX_ACL_ACCESS_XATTR,
                &acl_value(4, 6, external),
                XattrSetMode::Create,
            )
            .unwrap();
            let scope = FsOps::begin_request_scope(&fs, &cx, RequestOp::Read).unwrap();
            fs.setxattr(
                &cx,
                FILE,
                POSIX_ACL_ACCESS_XATTR,
                &acl_value(0, 6, external),
                XattrSetMode::Replace,
            )
            .unwrap();
            // Prime the public current-view cache with the revocation.
            assert!(
                FsOps::getxattr(&fs, &cx, FILE, POSIX_ACL_ACCESS_XATTR)
                    .unwrap()
                    .is_some()
            );
            let named = credentials(3000, 3000, &[]);
            let result = bound(&fs).authorize(&cx, &scope, &named, false);
            FsOps::end_request_scope(&fs, &cx, RequestOp::Read, scope).unwrap();
            assert!(result.is_ok(), "retained ACL view must remain coherent");

            let mut output = [0xA7; PAGE_BYTES];
            assert_eq!(
                bound(&fs)
                    .read_page(&cx, &named, 0, &mut output)
                    .unwrap_err()
                    .to_errno(),
                libc::EACCES
            );
            assert_eq!(output, [0xA7; PAGE_BYTES]);
            assert_eq!(fs.mvcc_active_snapshot_count(), 0);
        }
    }

    #[test]
    fn unwinding_page_io_releases_backend_scope_and_preserves_unpublished_bytes() {
        for write in [false, true] {
            let (fs, device) = writable(2, 0o600);
            let cx = Cx::for_testing();
            let before = device.snapshot();
            let head = fs.current_snapshot();
            device.panic_read.store(
                u64::try_from((DATA_BLOCK + 1) * PAGE_BYTES).unwrap(),
                Ordering::SeqCst,
            );
            let file = bound(&fs);
            let mut output = [0xA7; PAGE_BYTES];
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if write {
                    let _outcome = file
                        .write_page(&cx, &OWNER, 1, &[0x99; PAGE_BYTES])
                        .unwrap();
                } else {
                    file.read_page(&cx, &OWNER, 1, &mut output).unwrap();
                }
            }));
            assert!(unwound.is_err());
            assert_eq!(output, [0xA7; PAGE_BYTES]);
            assert_eq!(fs.current_snapshot(), head);
            assert_eq!(device.snapshot(), before);
            assert_eq!(fs.mvcc_active_snapshot_count(), 0);
            assert!(fs.try_close_mutation_gate().is_some());
            let fresh = Cx::for_testing();
            assert_eq!(
                fs.read(&fresh, FILE, 0, u32::try_from(FILE_SIZE).unwrap())
                    .unwrap(),
                payload()
            );
        }
    }
}
