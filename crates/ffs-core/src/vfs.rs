//! VFS semantics layer: filesystem-agnostic types and operations trait.
//!
//! This module defines the core VFS abstractions that higher layers (FUSE,
//! test harness) consume. Format-specific implementations (ext4, btrfs) live
//! behind the [`FsOps`] trait so that callers are filesystem-agnostic.

/// Permission-aware ext4 page I/O for non-FUSE transports.
pub mod page_io;

use crate::fs_mvcc_store::FsMvccStore;
use asupersync::Cx;
use ffs_error::FfsError;
use ffs_types::{CommitSeq, InodeNumber, Snapshot};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

/// Oracle reporting how many live open handles pin an inode
/// (bd-90aey orphan-on-unlink).
///
/// Transports that own handle lifetimes (the FUSE adapter, which counts
/// `OPEN`/`CREATE` against `RELEASE`) install one at mount time via
/// [`FsOps::install_open_handle_oracle`]. Library-mode callers install
/// nothing; [`FsOps::unlink`] then keeps its immediate-reclaim behavior.
pub type OpenHandleOracle = Arc<dyn Fn(InodeNumber) -> u64 + Send + Sync>;

/// Keeps a backend object alive while a transport publishes its lookup reference.
///
/// The backend acquires the token under the same serialization boundary as
/// administrative reclamation. The transport holds this pin until its own
/// reference count is visible to the backend's lifetime oracle. Dropping an
/// unpublished reply releases the pin without creating a kernel reference.
#[derive(Debug, Default)]
#[must_use = "hold the pin until the lookup reference has been published"]
pub struct LookupPin {
    token: Option<Arc<()>>,
}

impl LookupPin {
    /// Hold a token whose live strong references prevent backend reclamation.
    pub fn new(token: Arc<()>) -> Self {
        Self { token: Some(token) }
    }

    /// Whether this pin carries an active backend reclamation token.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.token.is_some()
    }
}

// ── VFS semantics layer ─────────────────────────────────────────────────────

const COPY_FILE_RANGE_CHUNK_BYTES: u32 = 1024 * 1024;

fn ranges_overlap(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let Some(a_end) = a_start.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b_start.checked_add(b_len) else {
        return true;
    };
    a_start < b_end && b_start < a_end
}

/// Byte range parameters for Linux `FICLONERANGE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileCloneRange {
    pub src_fd: i64,
    pub src_offset: u64,
    pub src_length: u64,
    pub dest_offset: u64,
}

/// Limit payload supplied by `BTRFS_IOC_QGROUP_LIMIT`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsQgroupLimitRequest {
    pub qgroupid: u64,
    pub flags: u64,
    pub max_rfer: u64,
    pub max_excl: u64,
    pub rsv_rfer: u64,
    pub rsv_excl: u64,
}

/// Filesystem-agnostic file type for VFS operations.
///
/// This is the semantics-level file type used by [`FsOps`] methods. It unifies
/// ext4's `Ext4FileType` and btrfs's inode type into a single enum that
/// higher layers (FUSE, harness) consume without filesystem-specific knowledge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileType {
    RegularFile,
    Directory,
    Symlink,
    BlockDevice,
    CharDevice,
    Fifo,
    Socket,
}

/// Inode attributes returned by [`FsOps::getattr`] and [`FsOps::lookup`].
///
/// This is the semantics-level stat structure, analogous to POSIX `struct stat`.
/// Format-specific crates (ffs-ext4, ffs-btrfs) convert their on-disk inode
/// representations into `InodeAttr` at the crate boundary.
///
/// # Generation Number Lifecycle
///
/// The `generation` field implements NFS-style stale-handle detection:
///
/// - **ext4:** Per-inode counter stored at on-disk offset `0x64`. Bumped by
///   `wrapping_add(1)` each time an inode number is reused after deletion.
///   This lets FUSE/NFS clients detect that a previously-held file handle now
///   refers to a different file occupying the same inode slot.
///
/// - **btrfs:** Uses the inode-item's `generation` field (transaction generation
///   at inode creation time). Since btrfs inode numbers (objectids) are never
///   reused within a filesystem, the creation-time transaction generation
///   suffices as a unique discriminator. For in-memory-only mutations (COW
///   write path), `BtrfsAllocState.generation` is used.
///
/// The FUSE layer passes this value as the `generation` parameter in
/// `reply.entry()` and `reply.created()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InodeAttr {
    /// Inode number.
    pub ino: InodeNumber,
    /// File size in bytes.
    pub size: u64,
    /// Number of 512-byte blocks allocated.
    pub blocks: u64,
    /// Last access time.
    pub atime: SystemTime,
    /// Last modification time.
    pub mtime: SystemTime,
    /// Last status change time.
    pub ctime: SystemTime,
    /// Creation time (if available).
    pub crtime: SystemTime,
    /// File type.
    pub kind: FileType,
    /// POSIX permission bits (lower 12 bits of mode).
    pub perm: u16,
    /// Number of hard links.
    pub nlink: u32,
    /// Owner user ID.
    pub uid: u32,
    /// Owner group ID.
    pub gid: u32,
    /// Device ID (for block/char devices).
    pub rdev: u32,
    /// Preferred I/O block size.
    pub blksize: u32,
    /// NFS-style generation number for stale-handle detection.
    ///
    /// See struct-level docs for the per-filesystem lifecycle contract.
    pub generation: u64,
}

/// A directory entry returned by [`FsOps::readdir`].
///
/// Each entry represents one name in a directory listing. The `offset` field
/// is an opaque cookie for resuming iteration — FUSE passes it back on
/// subsequent `readdir` calls so the implementation can skip already-returned
/// entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirEntry {
    /// Inode number of the target.
    pub ino: InodeNumber,
    /// Opaque offset cookie for readdir continuation.
    pub offset: u64,
    /// File type of the target.
    pub kind: FileType,
    /// Entry name (filename component, not a full path).
    pub name: Vec<u8>,
}

impl DirEntry {
    /// Return the name as a UTF-8 string (lossy).
    #[must_use]
    pub fn name_str(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }
}

/// Shared page returned by [`FsOps::readdir`].
///
/// The page holds an `Arc` to the full directory snapshot plus a visible range.
/// Hot FUSE callers can iterate the slice without cloning each `DirEntry` name,
/// while tests and convenience wrappers can still materialize an owned `Vec`
/// when they need one.
#[derive(Debug, Clone)]
pub struct ReaddirPage {
    entries: Arc<Vec<DirEntry>>,
    start: usize,
    end: usize,
    /// Cookie of the last entry in the whole listing this page was cut from,
    /// when the page knows it (see [`Self::end_cookie`]).
    end_cookie: Option<u64>,
}

impl ReaddirPage {
    /// Construct a page covering an owned vector.
    #[must_use]
    pub fn new(entries: Vec<DirEntry>) -> Self {
        let end = entries.len();
        Self {
            entries: Arc::new(entries),
            start: 0,
            end,
            end_cookie: None,
        }
    }

    /// Construct a page over a shared full listing.
    #[must_use]
    pub(crate) fn from_shared(entries: Arc<Vec<DirEntry>>, start: usize, end: usize) -> Self {
        debug_assert!(start <= end);
        debug_assert!(end <= entries.len());
        let end_cookie = Some(entries.last().map_or(0, |e| e.offset));
        Self {
            entries,
            start,
            end,
            end_cookie,
        }
    }

    /// Cookie of the last entry of the whole directory listing, past this
    /// page's end (`Some(0)` for an empty directory), or `None` when the page
    /// was built without the full listing.
    ///
    /// A directory handle caps later reads at the value its first page
    /// reported, as the kernel's btrfs readdir caps at the last index present
    /// at opendir: an entry renamed during the listing gets a new, higher
    /// cookie, and without the cap a reader that renames each entry it sees
    /// never reaches the end (xfstests generic/736).
    #[must_use]
    pub const fn end_cookie(&self) -> Option<u64> {
        self.end_cookie
    }

    /// The same page with `end_cookie` set, for a caller that rebuilds a page
    /// from a full-listing one.
    #[must_use]
    pub const fn with_end_cookie(mut self, end_cookie: Option<u64>) -> Self {
        self.end_cookie = end_cookie;
        self
    }

    /// Return the visible page slice.
    #[must_use]
    pub fn as_slice(&self) -> &[DirEntry] {
        &self.entries[self.start..self.end]
    }

    /// Iterate over the visible entries without cloning.
    pub fn iter(&self) -> std::slice::Iter<'_, DirEntry> {
        self.as_slice().iter()
    }

    /// Number of visible entries in this page.
    #[must_use]
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    /// Whether this page contains no visible entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Materialize the visible entries as an owned vector.
    #[must_use]
    pub fn to_vec(&self) -> Vec<DirEntry> {
        self.as_slice().to_vec()
    }

    #[cfg(test)]
    pub(crate) fn shares_entries_with(&self, entries: &Arc<Vec<DirEntry>>) -> bool {
        Arc::ptr_eq(&self.entries, entries)
    }
}

impl From<Vec<DirEntry>> for ReaddirPage {
    fn from(entries: Vec<DirEntry>) -> Self {
        Self::new(entries)
    }
}

impl std::ops::Deref for ReaddirPage {
    type Target = [DirEntry];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl<'a> IntoIterator for &'a ReaddirPage {
    type Item = &'a DirEntry;
    type IntoIter = std::slice::Iter<'a, DirEntry>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// A single extent returned by [`FsOps::fiemap`].
///
/// Mirrors `struct fiemap_extent` from `<linux/fiemap.h>`. All offsets and
/// lengths are in **bytes** (not blocks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiemapExtent {
    /// Logical offset in the file (bytes).
    pub logical: u64,
    /// Physical offset on the device (bytes).
    pub physical: u64,
    /// Length in bytes.
    pub length: u64,
    /// Flags bitmap (FIEMAP_EXTENT_* constants).
    pub flags: u32,
}

/// FIEMAP extent flag: this extent is the last in the file.
pub const FIEMAP_EXTENT_LAST: u32 = 0x0001;
/// FIEMAP extent flag: data cannot be read while the fs is unmounted (e.g. it
/// is compressed/encoded on disk).
pub const FIEMAP_EXTENT_ENCODED: u32 = 0x0008;
/// FIEMAP extent flag: extent offsets may not be block aligned.
pub const FIEMAP_EXTENT_NOT_ALIGNED: u32 = 0x0100;
/// FIEMAP extent flag: data is mixed with metadata (inline). Implies
/// `FIEMAP_EXTENT_NOT_ALIGNED`.
pub const FIEMAP_EXTENT_DATA_INLINE: u32 = 0x0200;
/// FIEMAP extent flag: this extent is unwritten / preallocated.
pub const FIEMAP_EXTENT_UNWRITTEN: u32 = 0x0800;
/// FIEMAP extent flag: the disk extent is shared with other files (reflink /
/// snapshot — the extent's refcount is greater than one).
pub const FIEMAP_EXTENT_SHARED: u32 = 0x2000;

/// Seek whence for [`FsOps::lseek`].
///
/// Standard POSIX whence values plus `SEEK_DATA`/`SEEK_HOLE` for sparse file
/// support (FUSE 7.24+). Required for efficient sparse file handling in
/// `cp --sparse`, `rsync`, and `tar`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SeekWhence {
    /// Seek relative to start of file.
    Set,
    /// Seek relative to current position (not used by FUSE lseek, but included
    /// for completeness).
    Cur,
    /// Seek relative to end of file.
    End,
    /// Find the next data (non-hole) region at or after the offset.
    Data,
    /// Find the next hole (unallocated) region at or after the offset.
    Hole,
}

impl SeekWhence {
    // POSIX whence constants (from <unistd.h> / libc)
    const SEEK_SET: i32 = 0;
    const SEEK_CUR: i32 = 1;
    const SEEK_END: i32 = 2;
    const SEEK_DATA: i32 = 3;
    const SEEK_HOLE: i32 = 4;

    /// Convert from raw POSIX whence value.
    ///
    /// Returns `None` for unrecognized values.
    #[must_use]
    pub fn from_raw(whence: i32) -> Option<Self> {
        match whence {
            Self::SEEK_SET => Some(Self::Set),
            Self::SEEK_CUR => Some(Self::Cur),
            Self::SEEK_END => Some(Self::End),
            Self::SEEK_DATA => Some(Self::Data),
            Self::SEEK_HOLE => Some(Self::Hole),
            _ => None,
        }
    }
}

/// FUSE/VFS operation kind used for MVCC request-scope hooks.
///
/// These operation tags let `FsOps` implementations choose an MVCC policy per
/// request (for example: read-snapshot only vs. begin write transaction).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum RequestOp {
    Getattr,
    Statfs,
    Getxattr,
    Lookup,
    Listxattr,
    Flush,
    Fsync,
    Fsyncdir,
    Open,
    Release,
    Opendir,
    Read,
    Readdir,
    Readlink,
    Lseek,
    // Write operations
    Create,
    Mkdir,
    Unlink,
    Rmdir,
    Rename,
    Link,
    Symlink,
    Fallocate,
    Setattr,
    Setxattr,
    Removexattr,
    Write,
    RepairWriteback,
    IoctlRead,
    IoctlWrite,
}

const fn request_op_bit(op: RequestOp) -> u32 {
    1_u32 << op.as_index()
}

impl RequestOp {
    /// Number of request operation variants.
    pub const COUNT: usize = Self::IoctlWrite as usize + 1;
    const METADATA_WRITE_MASK: u32 = request_op_bit(Self::Create)
        | request_op_bit(Self::Mkdir)
        | request_op_bit(Self::Unlink)
        | request_op_bit(Self::Rmdir)
        | request_op_bit(Self::Rename)
        | request_op_bit(Self::Link)
        | request_op_bit(Self::Symlink)
        | request_op_bit(Self::Setattr)
        | request_op_bit(Self::Setxattr)
        | request_op_bit(Self::Removexattr)
        | request_op_bit(Self::IoctlWrite);
    const WRITE_MASK: u32 = Self::METADATA_WRITE_MASK
        | request_op_bit(Self::Fsync)
        | request_op_bit(Self::Fsyncdir)
        | request_op_bit(Self::Fallocate)
        | request_op_bit(Self::Write)
        | request_op_bit(Self::RepairWriteback);

    /// Every variant, in declaration order.
    ///
    /// Exists so a consumer can iterate the opcode space instead of
    /// hand-listing it. The length is tied to `COUNT`, so **adding a variant
    /// without adding it here is a compile error** — which is the entire
    /// point. bd-i353e was opened because `record_dispatch_duration` dropped
    /// unlisted opcodes on a bare `_ => {}`; a hand-written test list would
    /// have reproduced that same defect one level up, going stale the moment
    /// someone adds an opcode and silently passing anyway.
    pub const ALL: [Self; Self::COUNT] = [
        Self::Getattr,
        Self::Statfs,
        Self::Getxattr,
        Self::Lookup,
        Self::Listxattr,
        Self::Flush,
        Self::Fsync,
        Self::Fsyncdir,
        Self::Open,
        Self::Release,
        Self::Opendir,
        Self::Read,
        Self::Readdir,
        Self::Readlink,
        Self::Lseek,
        Self::Create,
        Self::Mkdir,
        Self::Unlink,
        Self::Rmdir,
        Self::Rename,
        Self::Link,
        Self::Symlink,
        Self::Fallocate,
        Self::Setattr,
        Self::Setxattr,
        Self::Removexattr,
        Self::Write,
        Self::RepairWriteback,
        Self::IoctlRead,
        Self::IoctlWrite,
    ];

    /// Dense operation index for hot-path policy tables.
    #[must_use]
    pub const fn as_index(self) -> usize {
        self as usize
    }

    /// Whether this operation mutates the filesystem.
    #[must_use]
    pub const fn is_write(self) -> bool {
        (Self::WRITE_MASK & request_op_bit(self)) != 0
    }

    /// Whether this operation is a metadata-only write.
    #[must_use]
    pub const fn is_metadata_write(self) -> bool {
        (Self::METADATA_WRITE_MASK & request_op_bit(self)) != 0
    }
}

/// Isolation level used when committing an MVCC request scope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MvccIsolationMode {
    /// Snapshot Isolation with First-Committer-Wins / proof-carrying merge (default).
    #[default]
    Snapshot,
    /// Cahill Serializable Snapshot Isolation (`rw`-antidependency pivot abort).
    Serializable,
}

/// Shared read-set accumulator for an SSI-enabled [`RequestScope`], allowing
/// `&RequestScope` read paths to record `(block, observed_seq)` without `&mut`.
#[derive(Debug, Clone, Default)]
pub(crate) struct SsiReadTracker(
    Arc<parking_lot::Mutex<BTreeMap<ffs_types::BlockNumber, CommitSeq>>>,
);

impl PartialEq for SsiReadTracker {
    fn eq(&self, other: &Self) -> bool {
        *self.0.lock() == *other.0.lock()
    }
}

impl Eq for SsiReadTracker {}

impl SsiReadTracker {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn record(&self, block: ffs_types::BlockNumber, seq: CommitSeq) {
        self.0
            .lock()
            .entry(block)
            .and_modify(|prev| {
                if seq > *prev {
                    *prev = seq;
                }
            })
            .or_insert(seq);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.lock().is_empty()
    }

    pub(crate) fn fold_into(&self, tx: &mut ffs_mvcc::Transaction) {
        for (&block, &seq) in &*self.0.lock() {
            tx.record_read(block, seq);
        }
    }
}

/// Staged per-group ext4 allocator/inode/checksum deltas owned by a [`RequestScope`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Ext4StagedGroupDelta {
    pub(crate) free_inodes_delta: i64,
    pub(crate) used_dirs_delta: i64,
    pub(crate) retired_inodes: u32,
    pub(crate) retired_dirs: u32,
    pub(crate) inode_bitmap_initialized: bool,
    pub(crate) block_bitmap_csum_xor: u32,
    pub(crate) inode_bitmap_csum_xor: u32,
    pub(crate) inode_search_start: Option<u32>,
}

impl Ext4StagedGroupDelta {
    pub(crate) const fn is_empty(&self) -> bool {
        self.free_inodes_delta == 0
            && self.used_dirs_delta == 0
            && self.retired_inodes == 0
            && self.retired_dirs == 0
            && !self.inode_bitmap_initialized
            && self.block_bitmap_csum_xor == 0
            && self.inode_bitmap_csum_xor == 0
            && self.inode_search_start.is_none()
    }
}

/// RAII token keeping `OpenFs::ext4_orphan_activity` elevated while an ext4
/// orphan push is being staged, so concurrent `FUSE_FORGET` finalizers cannot
/// observe `0` and skip synchronizing against an in-flight orphan publication.
#[derive(Debug)]
pub(crate) struct Ext4OrphanActivityToken {
    counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Ext4OrphanActivityToken {
    pub(crate) fn acquire(counter: &std::sync::Arc<std::sync::atomic::AtomicUsize>) -> Self {
        counter.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        Self {
            counter: std::sync::Arc::clone(counter),
        }
    }
}

impl Clone for Ext4OrphanActivityToken {
    fn clone(&self) -> Self {
        Self::acquire(&self.counter)
    }
}

impl PartialEq for Ext4OrphanActivityToken {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.counter, &other.counter)
    }
}

impl Eq for Ext4OrphanActivityToken {}

impl Drop for Ext4OrphanActivityToken {
    fn drop(&mut self) {
        self.counter
            .fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

/// Staged ext4 runtime metadata effects deferred until [`RequestScope`] commit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Ext4StagedScopeState {
    pub(crate) group_deltas: BTreeMap<usize, Ext4StagedGroupDelta>,
    pub(crate) orphan_head: Option<u32>,
    /// The live list head that `orphan_head` was staged over. The head is not
    /// part of any staged block, so publication compares it explicitly: a head
    /// that moved in between would otherwise drop the inodes pushed since.
    pub(crate) orphan_base: Option<u32>,
    pub(crate) pending_orphans_add: std::collections::BTreeSet<u64>,
    pub(crate) pending_orphans_remove: std::collections::BTreeSet<u64>,
    pub(crate) orphan_activity_tokens: Vec<Ext4OrphanActivityToken>,
    /// Inodes whose storage the scope frees, because nobody had them open when
    /// their last name went. A subset of `forget_inodes`.
    pub(crate) reclaimed_inodes: std::collections::BTreeSet<u64>,
    pub(crate) forget_inodes: Vec<InodeNumber>,
    pub(crate) extent_invalidate_inodes: Vec<ffs_ondisk::Ext4Inode>,
    pub(crate) xattr_invalidate_inodes: Vec<InodeNumber>,
    pub(crate) xattr_refresh_inodes: Vec<(InodeNumber, ffs_ondisk::Ext4Inode)>,
}

impl Ext4StagedScopeState {
    pub(crate) fn is_empty(&self) -> bool {
        self.group_deltas.is_empty()
            && self.orphan_head.is_none()
            && self.pending_orphans_add.is_empty()
            && self.pending_orphans_remove.is_empty()
            && self.orphan_activity_tokens.is_empty()
            && self.forget_inodes.is_empty()
            && self.extent_invalidate_inodes.is_empty()
            && self.xattr_invalidate_inodes.is_empty()
            && self.xattr_refresh_inodes.is_empty()
    }

    pub(crate) fn clear(&mut self) {
        self.group_deltas.clear();
        self.orphan_head = None;
        self.orphan_base = None;
        self.pending_orphans_add.clear();
        self.pending_orphans_remove.clear();
        self.orphan_activity_tokens.clear();
        self.reclaimed_inodes.clear();
        self.forget_inodes.clear();
        self.extent_invalidate_inodes.clear();
        self.xattr_invalidate_inodes.clear();
        self.xattr_refresh_inodes.clear();
    }
}

/// Commit boundary policy carried by an MVCC request scope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestCommitMode {
    /// The current FUSE behavior: commit before the request returns.
    #[default]
    PerRequest,
    /// A caller is deliberately holding the scope across several writes and
    /// will commit it at a flush/fsync/release boundary.
    DeferredUntilFlush,
}

/// MVCC scope acquired for a single VFS request or an explicit writeback batch.
///
/// Current read-only implementations can return an empty scope. Future write
/// implementations may attach a transaction captured at request
/// start so that begin/end hooks can manage commit/abort semantics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestScope {
    pub snapshot: Option<Snapshot>,
    pub tx: Option<ffs_mvcc::Transaction>,
    /// An explicitly selected read version, independent of GC pin ownership.
    /// Such a scope can borrow a snapshot retained by another request.
    #[serde(default)]
    pub(crate) fixed_snapshot: bool,
    /// A managed read request on a writable filesystem pins and reads its
    /// snapshot until `end_request_scope`. Unscoped mutation helpers still
    /// need the current view for read-your-writes.
    #[serde(default)]
    pub(crate) read_snapshot_pinned: bool,
    #[serde(default)]
    pub commit_mode: RequestCommitMode,
    #[serde(default)]
    pub isolation_mode: MvccIsolationMode,
    /// Operation that opened this managed request scope, if any.
    #[serde(skip)]
    pub(crate) origin_op: Option<RequestOp>,
    /// Whether multiple VFS operations are intentionally composed into this
    /// scope before `commit_request_scope` (e.g. `RENAME_WHITEOUT` or SDK
    /// multi-operation transactions).
    #[serde(skip)]
    pub(crate) composite: bool,
    /// Someone else decides the outcome of this scope (`crate::publication`).
    /// Nothing in it may take effect before that, so whatever cannot be staged
    /// refuses through [`Self::refuse_in_publication`].
    #[serde(skip)]
    pub(crate) decided_outside: bool,
    /// Read-set tracker populated when `isolation_mode == Serializable`.
    #[serde(skip)]
    pub(crate) ssi_reads: Option<SsiReadTracker>,
    /// SSI identity for an observation on a mutable filesystem. Keep this
    /// separate from `tx`: a read must not acquire mutation semantics merely
    /// because its dependencies need validation and committed history.
    #[serde(skip)]
    pub(crate) ssi_read_tx: Option<ffs_mvcc::Transaction>,
    /// Set by callers (e.g. `readdirplus`) that immediately `getattr` every
    /// returned entry themselves, so the readdir-internal inode-table prefetch
    /// fan-out is pure duplicate work (a second parallel pass over the same
    /// blocks the caller's getattr fan-out already reads). Default `false`
    /// preserves the prefetch for plain-`readdir`-then-stat callers (e.g. a
    /// `find | xargs stat` walk) that DO benefit from the cache warm.
    #[serde(default)]
    pub skip_readdir_prefetch: bool,
    /// Signed free-block changes staged with ext4 bitmap writes. Only successful
    /// publication transfers these credits/debits to the live allocator.
    #[serde(default)]
    pub(crate) ext4_block_deltas: BTreeMap<usize, i64>,
    /// Groups whose previously undefined bitmap was initialized in this scope.
    #[serde(default)]
    pub(crate) ext4_initialized_bitmaps: std::collections::BTreeSet<usize>,
    /// Additional ext4 allocator/orphan/cache mutations staged in this scope.
    #[serde(skip)]
    pub(crate) ext4_staged: Ext4StagedScopeState,
    /// Regular-file payload data blocks staged by `ext4_write_locked` when
    /// `Ext4DataMode::Ordered` is active. Kept outside `has_ext4_staged_effects`
    /// so pure overwrites do not take the allocator write lock unnecessarily.
    #[serde(skip)]
    pub(crate) ext4_ordered_data_blocks: Vec<ffs_types::BlockNumber>,
    /// True if any block-free operation executed inside this scope, even if a
    /// subsequent allocation in the same group netted `ext4_block_deltas <= 0`.
    #[serde(skip)]
    pub(crate) ext4_had_block_frees: bool,
    /// Nested mapping helpers already operate on the outer private allocator.
    #[serde(skip)]
    pub(crate) ext4_accounting_active: bool,
}

impl RequestScope {
    /// Whether reads must use the retained snapshot rather than the current view.
    /// A committed writer has consumed its transaction and resumes current reads.
    pub(crate) fn uses_fixed_snapshot(&self) -> bool {
        self.fixed_snapshot
            || self.read_snapshot_pinned
            || (self.tx.is_some() && self.snapshot.is_some())
    }

    pub(crate) fn has_ext4_staged_effects(&self) -> bool {
        !self.ext4_block_deltas.is_empty()
            || !self.ext4_initialized_bitmaps.is_empty()
            || !self.ext4_staged.is_empty()
    }

    pub(crate) fn record_ssi_read(&self, block: ffs_types::BlockNumber, seq: CommitSeq) {
        if let Some(tracker) = &self.ssi_reads {
            tracker.record(block, seq);
        }
    }

    /// Mark this request scope as composing multiple VFS mutations into a
    /// single atomic `commit_request_scope` publication.
    pub fn mark_composite(&mut self) {
        self.composite = true;
    }

    /// For an operation that takes effect at once, or not through this scope:
    /// it has no place in a publication that may still be aborted.
    pub(crate) fn refuse_in_publication(&self, operation: &str) -> Result<(), FfsError> {
        if self.decided_outside {
            return Err(FfsError::UnsupportedFeature(format!(
                "{operation} cannot be staged for a publication"
            )));
        }
        Ok(())
    }

    /// Whether an ext4 namespace/inode mutation should stage into `self.tx`
    /// and defer publication until `commit_request_scope` rather than running
    /// a standalone single-operation publication under `alloc_mutex`.
    pub(crate) fn defers_ext4_op_to_scope_commit(&self) -> bool {
        self.tx.is_some()
            && (self.is_deferred_until_flush()
                || self.composite
                || self.origin_op.is_none()
                || self.pending_write_count() > 0
                || self.has_ext4_staged_effects()
                || self
                    .ssi_reads
                    .as_ref()
                    .is_some_and(|reads| !reads.is_empty()))
    }

    /// Create a scope with no snapshot or transaction attached.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Create a scope that reads exactly the specified MVCC snapshot.
    ///
    /// This does not register or release a garbage-collection pin. The caller
    /// must retain the snapshot separately if its history must survive pruning;
    /// use [`FsOps::begin_request_scope`] for an automatically retained read view.
    /// Missing history returns a conflict instead of reading a newer version.
    #[must_use]
    pub fn with_snapshot(snapshot: Snapshot) -> Self {
        Self {
            snapshot: Some(snapshot),
            fixed_snapshot: true,
            ..Self::default()
        }
    }

    /// Create a scope around an existing write transaction.
    #[must_use]
    pub fn with_transaction(tx: ffs_mvcc::Transaction) -> Self {
        Self {
            snapshot: Some(tx.snapshot()),
            tx: Some(tx),
            ..Self::default()
        }
    }

    /// Mark this write scope as intentionally held until a flush boundary.
    pub fn defer_commit_until_flush(&mut self) {
        self.commit_mode = RequestCommitMode::DeferredUntilFlush;
    }

    /// Whether this scope is a deliberate writeback batch.
    #[must_use]
    pub const fn is_deferred_until_flush(&self) -> bool {
        matches!(self.commit_mode, RequestCommitMode::DeferredUntilFlush)
    }

    /// Number of currently staged block writes.
    #[must_use]
    pub fn pending_write_count(&self) -> usize {
        self.tx
            .as_ref()
            .map_or(0, ffs_mvcc::Transaction::pending_writes)
    }

    /// Whether a successful observation still needs SSI validation.
    ///
    /// Call [`FsOps::commit_request_scope`] before returning its result to the
    /// caller. [`FsOps::end_request_scope`] only releases or aborts the scope;
    /// it cannot distinguish a successful observation from a failed request.
    #[must_use]
    pub const fn requires_read_validation(&self) -> bool {
        self.ssi_read_tx.is_some()
    }

    /// Commit the transaction if one is present.
    ///
    /// Returns the commit sequence on success, or an error if the commit failed.
    /// Returns `Ok(CommitSeq(0))` if no transaction was attached.
    pub(crate) fn commit_if_write(
        &mut self,
        mvcc_store: &FsMvccStore,
    ) -> ffs_error::Result<CommitSeq> {
        if self.tx.is_none() {
            // A read observation keeps its tracker until commit_read_only.
            // Probing for a pending write must not erase those dependencies.
            return Ok(CommitSeq(0));
        }
        let use_ssi = self.validates_reads(mvcc_store);
        Self::commit_tracked_transaction(mvcc_store, self.tx.take(), self.ssi_reads.take(), use_ssi)
    }

    /// Whether the outcome of this scope rests on what it read. That is so if
    /// it was begun under serializable isolation, and also if the filesystem
    /// has switched to it since: from then on the store records its reads.
    pub(crate) fn validates_reads(&self, mvcc_store: &FsMvccStore) -> bool {
        self.isolation_mode == MvccIsolationMode::Serializable || mvcc_store.is_ssi_enabled()
    }

    pub(crate) fn commit_read_only(
        &mut self,
        mvcc_store: &FsMvccStore,
    ) -> ffs_error::Result<CommitSeq> {
        if self.tx.is_some() || self.has_ext4_staged_effects() {
            return Err(ffs_error::FfsError::Format(
                "an SSI read scope cannot publish mutations".to_owned(),
            ));
        }
        Self::commit_tracked_transaction(
            mvcc_store,
            self.ssi_read_tx.take(),
            self.ssi_reads.take(),
            true,
        )
    }

    fn commit_tracked_transaction(
        mvcc_store: &FsMvccStore,
        tx: Option<ffs_mvcc::Transaction>,
        ssi_reads: Option<SsiReadTracker>,
        use_ssi: bool,
    ) -> ffs_error::Result<CommitSeq> {
        tx.map_or(Ok(CommitSeq(0)), |mut tx| {
            if let Some(tracker) = ssi_reads {
                tracker.fold_into(&mut tx);
            }
            let tx_id = tx.id().0;
            let commit_res = if use_ssi {
                mvcc_store.commit_ssi(tx)
            } else {
                mvcc_store.commit(tx)
            };
            commit_res.map_err(|error| Self::commit_error(tx_id, &error))
        })
    }

    /// The request-level meaning of a refused commit or preparation.
    pub(crate) fn commit_error(tx_id: u64, error: &ffs_mvcc::CommitError) -> ffs_error::FfsError {
        match error {
            ffs_mvcc::CommitError::Conflict { block, .. }
            | ffs_mvcc::CommitError::Held { block, .. }
            | ffs_mvcc::CommitError::ChainBackpressure { block, .. } => {
                ffs_error::FfsError::MvccConflict {
                    tx: tx_id,
                    block: block.0,
                }
            }
            ffs_mvcc::CommitError::SsiConflict { pivot_block, .. } => {
                ffs_error::FfsError::MvccConflict {
                    tx: tx_id,
                    block: pivot_block.0,
                }
            }
            ffs_mvcc::CommitError::DurabilityFailure { detail } => {
                ffs_error::FfsError::Io(std::io::Error::other(format!(
                    "MVCC durability failure during request-scope commit: {detail}"
                )))
            }
        }
    }
}

/// Inode state surfaced by the `FS_IOC_FSGETXATTR` / `FS_IOC_FSSETXATTR`
/// ioctls — a Rust mirror of `struct fsxattr` from `<linux/fs.h>`.
///
/// The on-the-wire encoding is 28 bytes little-endian:
/// `xflags | extsize | nextents | projid | cowextsize | 8 bytes pad`.
/// xflags bits are documented in `uapi/linux/fs.h::FS_XFLAG_*` and are
/// the chattr/lsattr-visible projection of the underlying filesystem
/// inode flags. Backends populate the fields they support and zero
/// the rest; ext4 sets `xflags`, `nextents`, and `projid` and leaves
/// `extsize` + `cowextsize` at zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsxattrInfo {
    /// chattr-style flags mapped from filesystem-specific `i_flags`.
    pub xflags: u32,
    /// XFS-specific extent size hint (0 for ext4).
    pub extsize: u32,
    /// Live count of extents allocated to the inode (0 for inline-data
    /// or non-extent-tree inodes).
    pub nextents: u32,
    /// Project ID for project-based quota accounting.
    pub projid: u32,
    /// XFS-specific CoW extent size hint (0 for ext4).
    pub cowextsize: u32,
}

/// Search bounds supplied by `BTRFS_IOC_TREE_SEARCH`.
///
/// The kernel treats btrfs keys as a 136-bit ordered tuple
/// `(objectid, item_type, offset)` and returns every metadata item whose key
/// falls inside the inclusive `[min, max]` range, capped by `nr_items` and the
/// ioctl reply buffer size.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsTreeSearchKey {
    /// Tree objectid to search; zero means the mounted subvolume tree.
    pub tree_id: u64,
    pub min_objectid: u64,
    pub max_objectid: u64,
    pub min_offset: u64,
    pub max_offset: u64,
    pub min_transid: u64,
    pub max_transid: u64,
    pub min_type: u32,
    pub max_type: u32,
    /// Caller-requested item cap; the backend returns the actual count.
    pub nr_items: u32,
}

/// xflags bits per `<uapi/linux/fs.h>`. Only the subset that ext4
/// `i_flags` can map onto is used by the FrankenFS backend; the rest
/// are XFS- or DAX-specific and stay zero on a getxattr return.
pub mod xflags {
    pub const FS_XFLAG_IMMUTABLE: u32 = 0x0000_0008;
    pub const FS_XFLAG_APPEND: u32 = 0x0000_0010;
    pub const FS_XFLAG_SYNC: u32 = 0x0000_0020;
    pub const FS_XFLAG_NOATIME: u32 = 0x0000_0040;
    pub const FS_XFLAG_NODUMP: u32 = 0x0000_0080;
    pub const FS_XFLAG_PROJINHERIT: u32 = 0x0000_0200;
    pub const FS_XFLAG_NODEFRAG: u32 = 0x0000_2000;
    pub const FS_XFLAG_DAX: u32 = 0x0000_8000;
    /// Set when at least one inode-level xflag is in effect; ext4
    /// surfaces this whenever the mapped flag set is non-empty so
    /// userspace can tell "no chattrs" from "queried successfully".
    pub const FS_XFLAG_HASATTR: u32 = 0x8000_0000;
}

/// Request to modify inode attributes via `setattr`.
///
/// Each field is `Option` — only present fields are applied. Missing fields
/// leave the corresponding attribute unchanged.
#[derive(Debug, Clone, Default)]
pub struct SetAttrRequest {
    /// New permission mode bits (lower 12 bits of st_mode).
    pub mode: Option<u16>,
    /// New owner UID.
    pub uid: Option<u32>,
    /// New owner GID.
    pub gid: Option<u32>,
    /// New file size (truncate/extend).
    pub size: Option<u64>,
    /// New access time.
    pub atime: Option<SystemTime>,
    /// New modification time.
    pub mtime: Option<SystemTime>,
}

/// Request to release a backend-managed open file handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseRequest {
    /// Inode whose open file handle is being released.
    pub ino: InodeNumber,
    /// Backend file handle returned from `open`.
    pub fh: u64,
    /// Open flags supplied by the kernel.
    pub flags: i32,
    /// Optional lock owner supplied by the kernel.
    pub lock_owner: Option<u64>,
    /// Whether release should flush pending state.
    pub flush: bool,
}

/// How `setxattr` should treat pre-existing attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XattrSetMode {
    /// Create if missing, replace if existing.
    Set,
    /// Fail with `EEXIST` if the attribute already exists.
    Create,
    /// Fail with `ENODATA`/`ENOATTR` if the attribute does not exist.
    Replace,
}

/// Filesystem statistics returned by `statfs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsStat {
    /// Total data blocks in filesystem units.
    pub blocks: u64,
    /// Free data blocks.
    pub blocks_free: u64,
    /// Free blocks available to unprivileged callers.
    pub blocks_available: u64,
    /// Total inode count (or object count when available).
    pub files: u64,
    /// Free inode/object count.
    pub files_free: u64,
    /// Preferred block size in bytes.
    pub block_size: u32,
    /// Maximum filename length.
    pub name_max: u32,
    /// Fundamental fragment size in bytes.
    pub fragment_size: u32,
}

/// Quota type (user, group, or project).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum QuotaType {
    /// User quota (per-UID limits).
    User,
    /// Group quota (per-GID limits).
    Group,
    /// Project quota (per-project-ID limits).
    Project,
}

/// Quota usage and limits for a single ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaEntry {
    /// The ID (UID, GID, or project ID depending on quota type).
    pub id: u32,
    /// Current space usage in bytes.
    pub space_used: u64,
    /// Soft limit for space in bytes (0 = no limit).
    pub space_soft_limit: u64,
    /// Hard limit for space in bytes (0 = no limit).
    pub space_hard_limit: u64,
    /// Current inode usage count.
    pub inodes_used: u64,
    /// Soft limit for inode count (0 = no limit).
    pub inodes_soft_limit: u64,
    /// Hard limit for inode count (0 = no limit).
    pub inodes_hard_limit: u64,
}

/// Summary of filesystem quota configuration and status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaInfo {
    /// Whether user quotas are enabled.
    pub user_quota_enabled: bool,
    /// User quota inode number (if enabled).
    pub user_quota_inum: Option<u32>,
    /// Whether group quotas are enabled.
    pub group_quota_enabled: bool,
    /// Group quota inode number (if enabled).
    pub group_quota_inum: Option<u32>,
    /// Whether project quotas are enabled.
    pub project_quota_enabled: bool,
    /// Project quota inode number (if enabled).
    pub project_quota_inum: Option<u32>,
}

/// VFS operations trait for filesystem access.
///
/// This is the internal interface that FUSE and the test harness call.
/// Format-specific implementations (ext4, btrfs) live behind this trait so
/// that higher layers are filesystem-agnostic.
///
/// # Design Notes
///
/// - All methods take `&Cx` for cooperative cancellation and deadline
///   propagation via the asupersync runtime.
/// - Errors are returned as `ffs_error::FfsError`, which maps to POSIX
///   errnos via [`FfsError::to_errno()`].
/// - The trait is `Send + Sync` so that FUSE can call it from multiple
///   threads concurrently.
/// - Write operations have default implementations returning `FfsError::ReadOnly`.
/// - `begin_request_scope`/`end_request_scope` provide a policy hook for
///   per-request MVCC snapshot/transaction management.
///
/// What a filesystem can say about whether it carries extended attributes.
///
/// Three-state on purpose (bd-ha71t). `FFS_FUSE_XATTR_NO_SUPPORT` suppresses the
/// kernel's per-path-op `security.capability` probe, which is worth
/// `>= 4.661799x` on warm stat -- it is the whole of that gap -- but the
/// mechanism is connection-wide and ONE-WAY, so it is correct only where no
/// extended attribute exists anywhere. "I did not find one" and "there is none"
/// are different claims, and only the second may throw that switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XattrPresence {
    /// Every inode was examined and none carries an extended attribute.
    ProvenAbsent,
    /// At least one extended attribute exists.
    Present,
    /// Not established -- too many inodes to check, a read failed, or the
    /// format has no cheap answer. Callers must treat this exactly like
    /// `Present`: it is the safe direction.
    Unknown,
}

pub trait FsOps: Send + Sync {
    /// Whether this filesystem can PROVE it carries no extended attributes.
    ///
    /// Defaults to [`XattrPresence::Unknown`] so a filesystem that has not done
    /// the work cannot accidentally authorise the one-way suppression switch:
    /// silence means "unknown", never "none". Called at most once per mount.
    fn xattr_presence(&self, _cx: &Cx) -> XattrPresence {
        XattrPresence::Unknown
    }

    /// Whether this filesystem can PROVE it carries no POSIX ACL extended
    /// attributes (`system.posix_acl_access` / `system.posix_acl_default`).
    ///
    /// Distinct from [`FsOps::xattr_presence`]: an image carrying `user.*` or
    /// `security.*` xattrs but zero POSIX ACLs still reports
    /// [`XattrPresence::Present`] from `xattr_presence` (keeping all general
    /// xattr reads intact), while reporting [`XattrPresence::ProvenAbsent`]
    /// here. On a read-only mount, proving zero POSIX ACLs lets FUSE INIT omit
    /// `FUSE_POSIX_ACL` while retaining `default_permissions` and full
    /// `getxattr`/`listxattr`, eliminating Linux FUSE's uncached
    /// `ACL_DONT_CACHE` `getxattr("system.posix_acl_access")` crossings on
    /// non-owner path walks.
    ///
    /// Defaults to [`FsOps::xattr_presence`] so backends that do not override
    /// this inherit the conservative whole-xattr proof without risking a false
    /// `ProvenAbsent`.
    fn posix_acl_presence(&self, cx: &Cx) -> XattrPresence {
        self.xattr_presence(cx)
    }

    /// Get file attributes by inode number.
    ///
    /// Returns the attributes for the given inode. Returns
    /// `FfsError::NotFound` if the inode does not exist.
    fn getattr(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<InodeAttr>;

    /// Attributes for many inodes in ONE call.
    ///
    /// Exists because of what bd-xfe7z measured: on readdir+stat with the
    /// capability probe suppressed, `getattr` owns **60.80% of daemon dispatch
    /// time at 1.01 scopes per entry**, while wire crossings are 0.0053 per
    /// entry. The cost is not transport and not the readdir itself -- it is the
    /// per-entry attribute fill, and today that fill opens one request scope per
    /// entry because the readdir scope has already closed by the time the loop
    /// runs.
    ///
    /// The default implementation loops over [`FsOps::getattr`], so a filesystem
    /// that does not override this behaves EXACTLY as before -- the win, if
    /// any, comes from the caller opening one scope instead of N, and from an
    /// override being able to read the inode table in inode order rather than
    /// directory order.
    ///
    /// Returns one result per requested inode, in the order requested, so a
    /// caller can zip it against its entries without a second lookup. Errors are
    /// per-inode rather than for the batch: one unreadable inode must not
    /// discard the attributes of the others, which is what a
    /// `Result<Vec<_>>` would force.
    fn getattr_batch(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        inos: &[InodeNumber],
    ) -> Vec<ffs_error::Result<InodeAttr>> {
        inos.iter()
            .map(|ino| self.getattr(cx, scope, *ino))
            .collect()
    }

    /// Whether distinct byte spellings can address one directory entry.
    ///
    /// Case folding, normalization and short-name aliases require this to
    /// return true. A transport whose name cache compares raw bytes cannot
    /// invalidate every alias after a mutation, including cached misses for a
    /// newly created entry. Such a transport must revalidate names in writable
    /// directories that return true. Attribute and file-data caching are
    /// independent of this policy.
    ///
    /// The default describes an exact-byte namespace. Backends may
    /// conservatively return true without resolving the parent; the directory
    /// operation itself still validates its arguments. Errors must propagate
    /// before a namespace mutation, never be interpreted as an exact match.
    fn directory_has_name_aliases(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
    ) -> ffs_error::Result<bool> {
        Ok(false)
    }

    /// Look up a directory entry by name.
    ///
    /// Returns the attributes of the child inode named `name` within the
    /// directory `parent`. Returns `FfsError::NotFound` if the name does
    /// not exist, or `FfsError::NotDirectory` if `parent` is not a directory.
    fn lookup(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
    ) -> ffs_error::Result<InodeAttr>;

    /// List directory entries starting from `offset`.
    ///
    /// Returns a batch of entries from the directory identified by `ino`.
    /// The `offset` parameter is an opaque cookie from a previous call's
    /// `DirEntry::offset` field (use 0 for the first call). An empty
    /// result indicates the end of the directory.
    ///
    /// Returns `FfsError::NotDirectory` if `ino` is not a directory.
    fn readdir(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        offset: u64,
    ) -> ffs_error::Result<ReaddirPage>;

    /// Read file data.
    ///
    /// Returns up to `size` bytes starting at byte `offset` within the
    /// file identified by `ino`. Returns fewer bytes at EOF. Returns
    /// `FfsError::IsDirectory` if `ino` is a directory.
    fn read(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        offset: u64,
        size: u32,
    ) -> ffs_error::Result<Vec<u8>>;

    /// Open a file and optionally return backend-managed handle state.
    ///
    /// Stateless implementations should return `(0, 0)`, matching the FUSE
    /// open reply's default file handle and open flags.
    fn open(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _flags: i32,
    ) -> ffs_error::Result<(u64, u32)> {
        Ok((0, 0))
    }

    /// Require the transport to deliver every file open and release.
    ///
    /// Backends that enforce admission or retain storage through open handles
    /// must return `true`. The transport must then disable zero-message OPEN
    /// and preserve handles returned by [`Self::open`] and [`Self::create_open`].
    /// This answer must remain stable while the backend is mounted.
    /// The default keeps stateless backends' existing mount behavior.
    fn requires_stateful_open(&self) -> bool {
        false
    }

    /// Whether this backend natively supports POSIX ACL xattrs
    /// (`system.posix_acl_access` / `system.posix_acl_default`).
    ///
    /// Backends that do not implement POSIX ACLs (such as FAT, NTFS, and ZFS)
    /// must return `false` so `FrankenFuse::init` does not negotiate
    /// `FUSE_POSIX_ACL`, avoiding kernel `fuse_get_acl` `EOPNOTSUPP` failures.
    fn supports_posix_acl(&self) -> bool {
        true
    }

    /// Read the target of a symbolic link.
    ///
    /// Returns the raw bytes of the symlink target. Returns
    /// `FfsError::Format` if `ino` is not a symlink.
    fn readlink(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<Vec<u8>>;

    /// Return filesystem-level capacity and free-space statistics.
    fn statfs(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<FsStat> {
        Err(FfsError::UnsupportedFeature(
            "statfs is not supported by this backend".to_owned(),
        ))
    }

    /// List extended attribute names for an inode.
    ///
    /// Returns the full attribute names (including namespace prefix, e.g.
    /// `"user.myattr"`, `"security.selinux"`). The default first validates
    /// that the inode exists, then returns an empty list for filesystems that
    /// do not model xattrs.
    fn listxattr(&self, cx: &Cx, ino: InodeNumber) -> ffs_error::Result<Vec<String>> {
        let mut scope = RequestScope::empty();
        self.getattr(cx, &mut scope, ino)?;
        Ok(Vec::new())
    }

    /// Get the value of an extended attribute by full name.
    ///
    /// The `name` parameter is the full attribute name including namespace
    /// prefix (e.g. `"user.myattr"`). The default first validates that the
    /// inode exists, then returns `None` for filesystems that do not model
    /// xattrs.
    fn getxattr(
        &self,
        cx: &Cx,
        ino: InodeNumber,
        name: &str,
    ) -> ffs_error::Result<Option<Vec<u8>>> {
        let _ = name;
        let mut scope = RequestScope::empty();
        self.getattr(cx, &mut scope, ino)?;
        Ok(None)
    }

    // ── Write operations (default: return ReadOnly) ─────────────────────

    /// Create, replace, or upsert one extended attribute.
    fn setxattr(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _name: &str,
        _value: &[u8],
        _mode: XattrSetMode,
    ) -> ffs_error::Result<()> {
        Err(FfsError::ReadOnly)
    }

    /// Remove one extended attribute.
    ///
    /// Returns `true` if the attribute existed and was removed.
    fn removexattr(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _name: &str,
    ) -> ffs_error::Result<bool> {
        Err(FfsError::ReadOnly)
    }

    /// Create a regular file in directory `parent` with name `name`.
    ///
    /// Returns attributes of the newly created inode.
    #[allow(clippy::too_many_arguments)]
    fn create(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
        _name: &OsStr,
        _mode: u16,
        _uid: u32,
        _gid: u32,
    ) -> ffs_error::Result<InodeAttr> {
        Err(FfsError::ReadOnly)
    }

    /// Create and open a regular file for a transport CREATE request.
    ///
    /// Returns the attributes, backend handle, and FUSE open flags. Stateful
    /// backends can reserve the handle before committing the create and publish
    /// the inode and its open lifetime together. The default preserves the
    /// existing stateless CREATE reply and does not call [`Self::open`].
    #[allow(clippy::too_many_arguments)]
    fn create_open(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
        mode: u16,
        uid: u32,
        gid: u32,
        _flags: i32,
    ) -> ffs_error::Result<(InodeAttr, u64, u32)> {
        self.create(cx, scope, parent, name, mode, uid, gid)
            .map(|attr| (attr, 0, 0))
    }

    /// Record an access to `ino` at `now`: atime only, never ctime. With
    /// `strict` false the backend applies relatime (update only when atime is
    /// not after mtime/ctime or is a day old). Returns whether atime changed.
    /// Default: atime is not maintained.
    fn touch_atime(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _now: SystemTime,
        _strict: bool,
    ) -> ffs_error::Result<bool> {
        Ok(false)
    }

    /// `O_TMPFILE`: create an unnamed regular file near directory `parent`.
    ///
    /// The inode starts with no links and is reclaimed when the transport's
    /// last reference goes ([`Self::finalize_unlinked_inode`]) unless `link`
    /// names it first. Default: `EOPNOTSUPP`, which the kernel reports to
    /// `open(O_TMPFILE)` callers as "not supported".
    fn tmpfile(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
        _mode: u16,
        _uid: u32,
        _gid: u32,
    ) -> ffs_error::Result<InodeAttr> {
        Err(FfsError::UnsupportedFeature("O_TMPFILE".into()))
    }

    /// Create and open an unnamed file for a transport TMPFILE request.
    ///
    /// Stateful backends reserve the handle before committing the birth and
    /// publish it together with the zero-link inode. This keeps reclamation
    /// from winning before the transport publishes its lookup reference. The
    /// request flags also carry `O_EXCL`, which forbids subsequently naming
    /// the temporary file. Returns attributes, a backend handle and FUSE open
    /// flags, as for [`Self::create_open`]. The default retains the existing
    /// stateless behavior without a separate call to [`Self::open`].
    #[allow(clippy::too_many_arguments)]
    fn tmpfile_with_flags(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        mode: u16,
        uid: u32,
        gid: u32,
        _flags: i32,
    ) -> ffs_error::Result<(InodeAttr, u64, u32)> {
        self.tmpfile(cx, scope, parent, mode, uid, gid)
            .map(|attr| (attr, 0, 0))
    }

    /// Create a directory in `parent` with name `name`.
    #[allow(clippy::too_many_arguments)]
    fn mkdir(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
        _name: &OsStr,
        _mode: u16,
        _uid: u32,
        _gid: u32,
    ) -> ffs_error::Result<InodeAttr> {
        Err(FfsError::ReadOnly)
    }

    /// Remove a non-directory entry from `parent`.
    fn unlink(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
        _name: &OsStr,
    ) -> ffs_error::Result<()> {
        Err(FfsError::ReadOnly)
    }

    /// Remove an empty directory entry from `parent`.
    fn rmdir(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
        _name: &OsStr,
    ) -> ffs_error::Result<()> {
        Err(FfsError::ReadOnly)
    }

    /// Rename an entry from `parent`/`name` to `new_parent`/`new_name`.
    fn rename(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
        _name: &OsStr,
        _new_parent: InodeNumber,
        _new_name: &OsStr,
    ) -> ffs_error::Result<()> {
        Err(FfsError::ReadOnly)
    }

    /// `mknod(2)` for non-regular file types.
    ///
    /// `mode` carries the full S_IF* + permission bits. `rdev` is the
    /// `makedev(2)`-encoded device number, ignored for FIFO and socket.
    /// Regular-file creation goes through [`Self::create`] and dirs
    /// through [`Self::mkdir`]; this method handles char/block devices,
    /// FIFOs, and sockets — the file types that overlayfs whiteouts,
    /// POSIX named pipes, and Unix-domain socket files depend on.
    ///
    /// The default implementation returns `ENOTSUP` so backends that
    /// only support regular files (e.g. tests, read-only mounts) are
    /// not silently broken when callers expect device-creation
    /// semantics.
    #[allow(clippy::too_many_arguments)]
    fn mknod(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
        _name: &OsStr,
        _mode: u16,
        _rdev: u32,
        _uid: u32,
        _gid: u32,
    ) -> ffs_error::Result<InodeAttr> {
        Err(FfsError::Io(std::io::Error::from_raw_os_error(
            libc::ENOTSUP,
        )))
    }

    /// Rename with `renameat2(2)` flags (FUSE_RENAME2 opcode).
    ///
    /// `flags` is the bitset defined by `<linux/fs.h>`:
    /// - `0`  — classic rename (overwrite target if it exists).
    /// - `RENAME_NOREPLACE` (1) — fail with `EEXIST` if the destination
    ///   exists. The check + rename must be atomic under the parent
    ///   directory locks held by the caller.
    /// - `RENAME_EXCHANGE` (2) — atomically swap two existing entries.
    /// - `RENAME_WHITEOUT` (4) — atomically move source and leave a `0:0`
    ///   character-device whiteout node at the source path (ext4 supported).
    ///
    /// The default implementation delegates to [`Self::rename`] when
    /// `flags == 0` and returns `EINVAL` for any non-zero flags so that
    /// callers cannot silently get classic-rename semantics on an
    /// implementation that does not honour the requested mode.
    #[allow(clippy::too_many_arguments)]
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
        if flags == 0 {
            return self.rename(cx, scope, parent, name, new_parent, new_name);
        }
        Err(FfsError::Io(std::io::Error::from_raw_os_error(
            libc::EINVAL,
        )))
    }

    /// Rename atomically with the caller's ownership for a whiteout inode.
    ///
    /// `owner` is the caller's `(uid, gid)`, used only when creating a
    /// `RENAME_WHITEOUT` node. Backends that support whiteouts must publish
    /// the move and the caller-owned node together, or leave both names
    /// unchanged on failure. A transport must never emulate this operation
    /// with separate `rename` and `mknod` calls.
    ///
    /// The default refuses every whiteout request with `EINVAL`: an older
    /// `rename2` implementation cannot receive or enforce the caller's
    /// ownership. All other flags pass unchanged to `rename2`.
    #[allow(clippy::too_many_arguments)]
    fn rename2_with_owner(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
        new_parent: InodeNumber,
        new_name: &OsStr,
        flags: u32,
        _owner: (u32, u32),
    ) -> ffs_error::Result<()> {
        if flags & libc::RENAME_WHITEOUT != 0 {
            return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                libc::EINVAL,
            )));
        }
        self.rename2(cx, scope, parent, name, new_parent, new_name, flags)
    }

    /// Write data to file `ino` at byte `offset`. Returns bytes written.
    fn write(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _offset: u64,
        _data: &[u8],
    ) -> ffs_error::Result<u32> {
        Err(FfsError::ReadOnly)
    }

    /// Copy bytes between two regular files.
    ///
    /// The default implementation preserves Linux `copy_file_range(2)` safety
    /// semantics and streams through the existing read/write contract in large
    /// chunks. Format-specific implementations can override this with an
    /// extent-aware clone path.
    ///
    /// Without a pending transaction, a later read/write failure or cancellation
    /// returns the already copied prefix, so callers can advance their offsets
    /// past successful writes. With a transaction, failures remain errors so the
    /// caller aborts all staged changes, including any partial failed write.
    /// Errors before any progress remain errors. Cancellation is checked before
    /// each read and again before writing the returned bytes.
    #[allow(clippy::too_many_arguments)]
    fn copy_file_range(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino_in: InodeNumber,
        offset_in: u64,
        ino_out: InodeNumber,
        offset_out: u64,
        len: u64,
    ) -> ffs_error::Result<u64> {
        if len == 0 {
            return Ok(0);
        }
        if offset_in.checked_add(len).is_none() || offset_out.checked_add(len).is_none() {
            return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                libc::EINVAL,
            )));
        }
        if ino_in == ino_out && ranges_overlap(offset_in, len, offset_out, len) {
            return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                libc::EINVAL,
            )));
        }

        let mut copied = 0_u64;
        while copied < len {
            if cx.checkpoint().is_err() {
                if copied == 0 || scope.tx.is_some() {
                    return Err(FfsError::Cancelled);
                }
                break;
            }
            let remaining = len - copied;
            let request_len =
                COPY_FILE_RANGE_CHUNK_BYTES.min(u32::try_from(remaining).unwrap_or(u32::MAX));
            let src_offset = offset_in + copied;
            let dst_offset = offset_out + copied;
            let mut data = match self.read(cx, scope, ino_in, src_offset, request_len) {
                Ok(data) => data,
                Err(error) if copied == 0 || scope.tx.is_some() => return Err(error),
                Err(_) => break,
            };
            let request_len = usize::try_from(request_len).unwrap_or(usize::MAX);
            if data.len() > request_len {
                data.truncate(request_len);
            }
            if data.is_empty() {
                break;
            }

            // A backend read can observe cancellation after it obtained data.
            // Do not begin a new mutation once that cancellation is visible.
            if cx.checkpoint().is_err() {
                if copied == 0 || scope.tx.is_some() {
                    return Err(FfsError::Cancelled);
                }
                break;
            }
            let written = match self.write(cx, scope, ino_out, dst_offset, &data) {
                Ok(written) => written,
                Err(error) if copied == 0 || scope.tx.is_some() => return Err(error),
                Err(_) => break,
            };
            let written = usize::try_from(written)
                .unwrap_or(usize::MAX)
                .min(data.len());
            if written == 0 {
                break;
            }
            copied = copied.saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
            if written < data.len() {
                break;
            }
        }

        Ok(copied)
    }

    /// Create a hard link to `ino` in `new_parent` under `new_name`.
    fn link(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _new_parent: InodeNumber,
        _new_name: &OsStr,
    ) -> ffs_error::Result<InodeAttr> {
        Err(FfsError::ReadOnly)
    }

    /// Create a symlink in `parent` named `name` targeting `target`.
    #[allow(clippy::too_many_arguments)]
    fn symlink(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
        _name: &OsStr,
        _target: &Path,
        _uid: u32,
        _gid: u32,
    ) -> ffs_error::Result<InodeAttr> {
        Err(FfsError::ReadOnly)
    }

    /// Preallocate or punch file space (POSIX `fallocate`-style).
    fn fallocate(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _offset: u64,
        _length: u64,
        _mode: i32,
    ) -> ffs_error::Result<()> {
        Err(FfsError::ReadOnly)
    }

    /// Query extent mappings for a file (FIEMAP semantics).
    ///
    /// Returns extent entries covering the byte range `[start, start+length)`.
    /// If `length` is `u64::MAX`, returns all extents from `start` to EOF.
    /// Directories and symlinks return `FfsError::InvalidArgument`.
    fn fiemap(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _start: u64,
        _length: u64,
    ) -> ffs_error::Result<Vec<FiemapExtent>> {
        Err(FfsError::UnsupportedFeature(
            "fiemap is not supported by this backend".to_owned(),
        ))
    }

    /// Reposition read offset for SEEK_HOLE/SEEK_DATA support.
    ///
    /// Implements the `lseek(2)` system call semantics for sparse file queries:
    ///
    /// - `SeekWhence::Data`: Returns the offset of the next data (non-hole) region
    ///   at or after `offset`. If `offset` points to data, returns `offset`.
    /// - `SeekWhence::Hole`: Returns the offset of the next hole (unallocated) region
    ///   at or after `offset`. If `offset` points to a hole, returns `offset`.
    ///   The virtual hole at EOF counts as a hole.
    ///
    /// Returns `FfsError::InvalidArgument` (maps to `ENXIO`) if:
    /// - `offset` is at or beyond the file size
    /// - No data/hole exists after `offset` (for `SEEK_DATA`/`SEEK_HOLE` respectively)
    ///
    /// Standard `SEEK_SET`/`SEEK_CUR`/`SEEK_END` are handled by the FUSE layer
    /// and do not call this method.
    fn lseek(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _offset: u64,
        _whence: SeekWhence,
    ) -> ffs_error::Result<u64> {
        Err(FfsError::UnsupportedFeature(
            "lseek SEEK_HOLE/SEEK_DATA is not supported by this backend".to_owned(),
        ))
    }

    /// Read the inode-level state surfaced by `FS_IOC_FSGETXATTR`
    /// (28-byte `struct fsxattr` from `<linux/fs.h>`).
    ///
    /// The default implementation returns
    /// [`FfsError::UnsupportedFeature`]; backends that expose chattr-style
    /// flags + project IDs override this. ext4 maps `i_flags` ->
    /// `fsx_xflags` per uapi/linux/fs.h; `fsx_projid` from `i_projid`;
    /// `fsx_nextents` from the live extent count; `fsx_extsize` and
    /// `fsx_cowextsize` are 0 (ext4 does not implement them).
    fn get_inode_fsxattr(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<FsxattrInfo> {
        Err(FfsError::UnsupportedFeature(
            "get_inode_fsxattr is not supported by this backend".to_owned(),
        ))
    }

    /// Service `FITRIM` (`_IOWR('X', 121, struct fstrim_range)`).
    ///
    /// `start` + `len` describe the byte range that fstrim(8) wants
    /// the FS to release back to the underlying device; `min_len` is
    /// a hint at the smallest contiguous run worth discarding. The
    /// return value is the number of bytes actually discarded — the
    /// kernel writes it back into `fstrim_range.len` so userspace
    /// can report it.
    ///
    /// FrankenFS runs in userspace over a `BlockDevice` that does not
    /// expose a discard syscall, so the default implementation
    /// validates the range against the underlying device size and
    /// returns 0 (zero bytes discarded, call succeeded) — matches
    /// Linux's behaviour on filesystems mounted on non-discard-capable
    /// devices.
    fn trim_range(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _start: u64,
        _len: u64,
        _min_len: u64,
    ) -> ffs_error::Result<u64> {
        Err(FfsError::UnsupportedFeature(
            "trim_range is not supported by this backend".to_owned(),
        ))
    }

    /// Return the 16-byte filesystem UUID.
    ///
    /// Surfaces what `FS_IOC_GETFSUUID` (Linux 6.5+) returns. ext4
    /// reads `s_uuid`; btrfs reads `s_fsid`. The default returns
    /// [`FfsError::UnsupportedFeature`] for backends that do not
    /// model an FS-level UUID.
    fn fs_uuid(&self) -> ffs_error::Result<[u8; 16]> {
        Err(FfsError::UnsupportedFeature(
            "fs_uuid is not supported by this backend".to_owned(),
        ))
    }

    /// Return the kernel-side sysfs path of the underlying block device,
    /// or an empty `Vec` for backends with no sysfs visibility.
    ///
    /// Surfaces what `FS_IOC_GETFSSYSFSPATH` (Linux 6.7+) returns. The
    /// kernel struct is `u8 len + u8 name[128]` (129 bytes total).
    /// Userspace probes (systemd-mount, blkid, util-linux) treat
    /// `len == 0` as "no sysfs path available" and silently skip rather
    /// than erroring, so a userspace FUSE backend whose `ByteDevice` has
    /// no /sys entry should return an empty `Vec` here. The dispatcher
    /// pads to 128 bytes and writes `len` as the first byte.
    ///
    /// Backends that DO surface a sysfs path (e.g., a future loop-device
    /// adapter that knows its `/sys/block/loopN` path) must return at
    /// most 128 bytes; longer paths are rejected as `EINVAL` by the
    /// dispatcher to keep the wire-format contract.
    fn fs_sysfs_path(&self) -> ffs_error::Result<Vec<u8>> {
        Ok(Vec::new())
    }

    /// Apply userspace-supplied [`FsxattrInfo`] (the `FS_IOC_FSSETXATTR`
    /// payload) to the inode.
    ///
    /// Backends translate `xflags` back into their native flag set,
    /// stash `projid`, and reject unsupported fields with `EINVAL` /
    /// `EOPNOTSUPP`. The default implementation returns
    /// [`FfsError::UnsupportedFeature`] so backends that opt in must
    /// override it explicitly.
    fn set_inode_fsxattr(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _info: FsxattrInfo,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "set_inode_fsxattr is not supported by this backend".to_owned(),
        ))
    }

    /// Get filesystem-specific inode flags (ext4 `EXT4_IOC_GETFLAGS`).
    ///
    /// Returns the raw `i_flags` field for the given inode.
    fn get_inode_flags(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<u32> {
        Err(FfsError::UnsupportedFeature(
            "get_inode_flags is not supported by this backend".to_owned(),
        ))
    }

    /// Return the kernel-side runtime state bitmap for an inode.
    ///
    /// Surfaces what `EXT4_IOC_GETSTATE` reports — the
    /// `EXT4_STATE_FLAG_*` bits used by `e2fsprogs` and `debugfs` for
    /// diagnostic dumps (`EXT_PRECACHED`, `NEW`, `NEWENTRY`,
    /// `DA_ALLOC_CLOSE`). These are kernel-side transient flags with
    /// no persistent on-disk representation, so a userspace FUSE
    /// backend has nothing meaningful to expose; the default returns
    /// `0`. Backends with inode identity should override this to
    /// validate that `ino` exists.
    fn get_inode_state(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<u32> {
        Ok(0)
    }

    /// Hint that the caller is about to walk the inode and would like
    /// the extent metadata read into the page cache up-front.
    ///
    /// Surfaces what `EXT4_IOC_PRECACHE_EXTENTS` triggers in the kernel:
    /// `fs/ext4/ioctl.c::ext4_ext_precache` walks the on-disk extent
    /// tree for the inode and pulls every internal/leaf block into the
    /// page cache so subsequent reads don't stall on metadata I/O. The
    /// kernel returns 0 even when the inode has no extents — the
    /// contract is "best effort, never an error for a valid inode."
    /// Backends without an out-of-band cache are free to no-op (the
    /// default), but they should still validate that the inode exists.
    fn precache_extents(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<()> {
        Ok(())
    }

    /// Drop the in-memory extent status cache for an inode.
    ///
    /// Surfaces what `EXT4_IOC_CLEAR_ES_CACHE` triggers in the kernel:
    /// `fs/ext4/ioctl.c::ext4_clear_inode_es` removes every cached
    /// `ext4_es_status` entry so the next read repopulates state from
    /// the on-disk extent tree. e2fsprogs uses this to defeat caching
    /// after offline metadata edits via `debugfs`. FrankenFS keeps
    /// extent state per-`RequestScope` rather than in a long-lived
    /// inode-level cache, so the default implementation is a successful
    /// no-op — backends only need to override if they expose a
    /// process-lifetime cache that needs explicit invalidation.
    fn clear_extent_status_cache(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<()> {
        Ok(())
    }

    /// Get ext4 inode generation (`EXT4_IOC_GETVERSION`).
    ///
    /// Returns the raw `i_generation` field for the given inode.
    fn get_inode_generation(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<u32> {
        Err(FfsError::UnsupportedFeature(
            "get_inode_generation is not supported by this backend".to_owned(),
        ))
    }

    /// Set ext4 inode generation (`EXT4_IOC_SETVERSION`).
    fn set_inode_generation(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _generation: u32,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "set_inode_generation is not supported by this backend".to_owned(),
        ))
    }

    /// Get the legacy fscrypt v1 encryption policy (`FS_IOC_GET_ENCRYPTION_POLICY`).
    ///
    /// Returns the raw 12-byte `struct fscrypt_policy_v1` payload for the given
    /// inode. Backends should return `ENODATA` if the inode is not encrypted,
    /// and `EINVAL` if the inode uses a newer policy version.
    fn get_encryption_policy_v1(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<[u8; 12]> {
        Err(FfsError::UnsupportedFeature(
            "get_encryption_policy_v1 is not supported by this backend".to_owned(),
        ))
    }

    /// Get the fscrypt encryption policy (`FS_IOC_GET_ENCRYPTION_POLICY_EX`).
    ///
    /// Returns the policy version (0 for v1, 2 for v2) and the raw policy bytes.
    /// For v1: 12 bytes; for v2: 24 bytes.
    /// Returns `ENODATA` if the inode is not encrypted.
    fn get_encryption_policy_ex(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<(u8, Vec<u8>)> {
        Err(FfsError::UnsupportedFeature(
            "get_encryption_policy_ex is not supported by this backend".to_owned(),
        ))
    }

    /// Get the filesystem label (`FS_IOC_GETFSLABEL`).
    ///
    /// Returns the filesystem label as a null-terminated byte vector.
    /// ext4: up to 16 bytes from `s_volume_name`.
    /// btrfs: up to 256 bytes from superblock `label`.
    fn get_fs_label(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "get_fs_label is not supported by this backend".to_owned(),
        ))
    }

    /// Set the filesystem label (`FS_IOC_SETFSLABEL`).
    ///
    /// `label` is the userspace payload without the terminating NUL byte.
    /// Backends should reject labels that exceed their filesystem-specific
    /// maximum length with `EINVAL`.
    fn set_fs_label(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _label: &[u8],
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "set_fs_label is not supported by this backend".to_owned(),
        ))
    }

    /// Return the btrfs filesystem-info payload for `BTRFS_IOC_FS_INFO`.
    ///
    /// Implementations should encode a `struct btrfs_ioctl_fs_info_args`
    /// (1024 bytes on x86_64) populated with the live `fs_info` fields:
    /// `max_id`, `num_devices`, `fsid`, `nodesize`, `sectorsize`,
    /// `clone_alignment`, `csum_type`, `csum_size`, `flags`, `generation`,
    /// and `metadata_uuid`.  The returned `Vec<u8>` must be exactly
    /// 1024 bytes so `ffs-fuse` can forward it verbatim to the kernel ioctl
    /// reply buffer.
    ///
    /// Non-btrfs backends must return
    /// `FfsError::UnsupportedFeature`, which `ffs-fuse` maps to
    /// `EOPNOTSUPP` so callers on ext4 see a deterministic rejection
    /// rather than a bogus success.
    fn get_btrfs_fs_info(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "get_btrfs_fs_info is not supported by this backend".to_owned(),
        ))
    }

    /// Look up an inode path for `BTRFS_IOC_INO_LOOKUP`.
    ///
    /// Given a `treeid` (subvolume tree objectid, or 0 for the mounted tree)
    /// and an `objectid` (inode number), returns the path from that
    /// subvolume root to the inode. For the subvolume root itself
    /// (objectid == 256), returns an empty path and fills in the actual
    /// mounted treeid when callers pass 0.
    ///
    /// Returns `(treeid, path)` where `treeid` is the resolved tree objectid
    /// and `path` is the NUL-terminated path bytes (empty for root).
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_ino_lookup(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _treeid: u64,
        _objectid: u64,
    ) -> ffs_error::Result<(u64, Vec<u8>)> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_ino_lookup is not supported by this backend".to_owned(),
        ))
    }

    /// Return the btrfs per-device-info payload for `BTRFS_IOC_DEV_INFO`.
    ///
    /// `devid_in` and `uuid_in` are the lookup keys supplied in the ioctl
    /// input struct: the kernel resolves whichever of them is non-zero (or
    /// both) to a device and writes back the full `btrfs_ioctl_dev_info_args`
    /// struct (4096 bytes).  Implementations return the encoded payload on
    /// match, or `FfsError::Io(ENODEV)` when the caller's lookup keys do not
    /// identify a device this filesystem tracks.
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`, which
    /// `ffs-fuse` maps to `EOPNOTSUPP`.
    fn get_btrfs_dev_info(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _devid_in: u64,
        _uuid_in: [u8; 16],
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "get_btrfs_dev_info is not supported by this backend".to_owned(),
        ))
    }

    /// Get btrfs subvolume flags for `BTRFS_IOC_SUBVOL_GETFLAGS`.
    ///
    /// Returns the u64 flags field from the subvolume's ROOT_ITEM. The only
    /// user-visible flag is `BTRFS_SUBVOL_RDONLY` (bit 1).
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn get_subvol_flags(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<u64> {
        Err(FfsError::UnsupportedFeature(
            "get_subvol_flags is not supported by this backend".to_owned(),
        ))
    }

    /// Set btrfs subvolume flags for `BTRFS_IOC_SUBVOL_SETFLAGS`.
    ///
    /// Updates the flags field in the subvolume's ROOT_ITEM. The only
    /// user-settable flag is `BTRFS_SUBVOL_RDONLY` (bit 1).
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn set_subvol_flags(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _flags: u64,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "set_subvol_flags is not supported by this backend".to_owned(),
        ))
    }

    /// Set the default btrfs subvolume for `BTRFS_IOC_DEFAULT_SUBVOL`.
    ///
    /// `treeid` is the target ROOT_ITEM objectid. Non-btrfs backends must
    /// return `FfsError::UnsupportedFeature`; read-only btrfs backends should
    /// return `FfsError::ReadOnly`.
    fn btrfs_set_default_subvol(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _treeid: u64,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_set_default_subvol is not supported by this backend".to_owned(),
        ))
    }

    /// Start an explicit btrfs transaction for `BTRFS_IOC_TRANS_START`.
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`;
    /// read-only btrfs backends should return `FfsError::ReadOnly`.
    fn btrfs_start_transaction(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_start_transaction is not supported by this backend".to_owned(),
        ))
    }

    /// End an explicit btrfs transaction for `BTRFS_IOC_TRANS_END`.
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`;
    /// read-only btrfs backends should return `FfsError::ReadOnly`.
    fn btrfs_end_transaction(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_end_transaction is not supported by this backend".to_owned(),
        ))
    }

    /// Get quota configuration and status.
    ///
    /// Returns a summary of which quota types are enabled and their
    /// corresponding inode numbers. This allows inspection of quota
    /// configuration without parsing quota file contents.
    ///
    /// ext4: Reads `s_usr_quota_inum`, `s_grp_quota_inum`, `s_prj_quota_inum`
    /// from the superblock, conditioned on QUOTA/PROJECT feature bits.
    ///
    /// btrfs: Returns `UnsupportedFeature` (btrfs uses qgroups, not inodes).
    fn get_quota_info(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<QuotaInfo> {
        Err(FfsError::UnsupportedFeature(
            "get_quota_info is not supported by this backend".to_owned(),
        ))
    }

    /// Wait for a btrfs quota rescan to finish (`BTRFS_IOC_QUOTA_RESCAN_WAIT`).
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_wait_quota_rescan(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_wait_quota_rescan is not supported by this backend".to_owned(),
        ))
    }

    /// Query btrfs quota rescan progress (`BTRFS_IOC_QUOTA_RESCAN_STATUS`).
    ///
    /// The returned bytes are the kernel-compatible
    /// `btrfs_ioctl_quota_rescan_args` payload.
    fn btrfs_quota_rescan_status(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_quota_rescan_status is not supported by this backend".to_owned(),
        ))
    }

    /// Start a btrfs quota rescan (`BTRFS_IOC_QUOTA_RESCAN`).
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_start_quota_rescan(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _flags: u64,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_start_quota_rescan is not supported by this backend".to_owned(),
        ))
    }

    /// Control btrfs qgroup quota state (`BTRFS_IOC_QUOTA_CTL`).
    ///
    /// The returned bytes are the kernel-compatible
    /// `btrfs_ioctl_quota_ctl_args` payload.
    fn btrfs_quota_control(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _cmd: u64,
        _status: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_quota_control is not supported by this backend".to_owned(),
        ))
    }

    /// Assign or remove a btrfs qgroup parent/child relationship (`BTRFS_IOC_QGROUP_ASSIGN`).
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_assign_qgroup(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _assign: u64,
        _src: u64,
        _dst: u64,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_assign_qgroup is not supported by this backend".to_owned(),
        ))
    }

    /// Create or remove a btrfs qgroup (`BTRFS_IOC_QGROUP_CREATE`).
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_create_qgroup(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _create: u64,
        _qgroupid: u64,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_create_qgroup is not supported by this backend".to_owned(),
        ))
    }

    /// Set btrfs qgroup limits (`BTRFS_IOC_QGROUP_LIMIT`).
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_limit_qgroup(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _limit: BtrfsQgroupLimitRequest,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_limit_qgroup is not supported by this backend".to_owned(),
        ))
    }

    /// Force filesystem sync/commit (`BTRFS_IOC_SYNC`, `syncfs`).
    ///
    /// For btrfs: commits current transaction if in RW mode.
    /// For ext4: triggers journal checkpoint.
    /// Writable backends must implement their real durability boundary rather
    /// than inherit a successful no-op. Read-only FUSE dispatch does no I/O.
    fn sync_fs(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "filesystem-wide synchronization is not supported by this backend".to_owned(),
        ))
    }

    /// Start a btrfs transaction sync for `BTRFS_IOC_START_SYNC`.
    ///
    /// Returns the transaction/generation token that callers can later pass to
    /// `BTRFS_IOC_WAIT_SYNC`. Non-btrfs backends must return
    /// `FfsError::UnsupportedFeature`.
    fn btrfs_start_sync(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<u64> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_start_sync is not supported by this backend".to_owned(),
        ))
    }

    /// Wait for a btrfs transaction sync token for `BTRFS_IOC_WAIT_SYNC`.
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_wait_sync(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _transid: u64,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_wait_sync is not supported by this backend".to_owned(),
        ))
    }

    /// Get btrfs feature flags for `BTRFS_IOC_GET_FEATURES`.
    ///
    /// Returns 24 bytes: compat_flags (u64) + compat_ro_flags (u64) +
    /// incompat_flags (u64) from the superblock.
    fn get_btrfs_features(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "get_btrfs_features is not supported by this backend".to_owned(),
        ))
    }

    /// Get btrfs supported feature flags for `BTRFS_IOC_GET_SUPPORTED_FEATURES`.
    ///
    /// Returns 72 bytes containing three `btrfs_ioctl_feature_flags`
    /// records (each 24 bytes):
    /// 1. Supported features (what this implementation can mount)
    /// 2. Safe-to-set features (what can be enabled on a mounted filesystem)
    /// 3. Safe-to-clear features (what can be disabled on a mounted filesystem)
    ///
    /// Current superblock flags are returned by `get_btrfs_features`.
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn get_btrfs_supported_features(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "get_btrfs_supported_features is not supported by this backend".to_owned(),
        ))
    }

    /// Set btrfs feature flags for `BTRFS_IOC_SET_FEATURES`.
    ///
    /// Takes raw `btrfs_ioctl_feature_flags[2]` bytes. The kernel interprets
    /// the two 24-byte records as feature bits to enable and feature bits to
    /// clear.
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn set_btrfs_features(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _feature_flags: &[u8],
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "set_btrfs_features is not supported by this backend".to_owned(),
        ))
    }

    /// Get btrfs space info for `BTRFS_IOC_SPACE_INFO`.
    ///
    /// Returns per-profile space usage (Data/Metadata/System × Single/DUP/RAID).
    /// Output format: 16-byte header (space_slots=0, total_spaces=N) followed by
    /// N × 24-byte space_info entries (flags, total_bytes, used_bytes).
    ///
    /// `space_slots` is the number of entries the caller can receive. If 0, only
    /// the header is returned with total_spaces set. Otherwise, min(space_slots,
    /// total_spaces) entries are returned.
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn get_btrfs_space_info(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _space_slots: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "get_btrfs_space_info is not supported by this backend".to_owned(),
        ))
    }

    /// Search a btrfs metadata tree for `BTRFS_IOC_TREE_SEARCH`.
    ///
    /// Returns `(actual_item_count, encoded_headers_and_payloads)`. The byte
    /// vector is the ioctl `buf` tail only: a sequence of 32-byte
    /// `btrfs_ioctl_search_header` records, each immediately followed by the
    /// raw item payload. The FUSE layer writes `actual_item_count` back into
    /// the caller's search key and appends this tail after the 104-byte key.
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_tree_search(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _key: BtrfsTreeSearchKey,
    ) -> ffs_error::Result<(u32, Vec<u8>)> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_tree_search is not supported by this backend".to_owned(),
        ))
    }

    /// Get paths referencing an inode for `BTRFS_IOC_INO_PATHS`.
    ///
    /// Given an inode number, walks back-references to find all file paths.
    /// Returns serialized path data matching the kernel's output format.
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn get_btrfs_ino_paths(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _inum: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "get_btrfs_ino_paths is not supported by this backend".to_owned(),
        ))
    }

    /// Get inodes referencing a logical address for `BTRFS_IOC_LOGICAL_INO`.
    ///
    /// Given a logical byte address, finds inodes with extents covering it.
    /// Returns serialized inode data matching the kernel's output format.
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn get_btrfs_logical_ino(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _logical: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "get_btrfs_logical_ino is not supported by this backend".to_owned(),
        ))
    }

    /// Extended logical-to-inode lookup for `BTRFS_IOC_LOGICAL_INO_V2`.
    ///
    /// V2 adds flags field (BTRFS_LOGICAL_INO_ARGS_IGNORE_OFFSET).
    fn get_btrfs_logical_ino_v2(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _logical: u64,
        _args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "get_btrfs_logical_ino_v2 is not supported by this backend".to_owned(),
        ))
    }

    /// Start a btrfs scrub operation for `BTRFS_IOC_SCRUB`.
    ///
    /// Returns 1024-byte scrub_args struct with progress filled in.
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_scrub_start(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _devid: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_scrub_start is not supported by this backend".to_owned(),
        ))
    }

    /// Cancel a btrfs scrub operation for `BTRFS_IOC_SCRUB_CANCEL`.
    ///
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_scrub_cancel(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_scrub_cancel is not supported by this backend".to_owned(),
        ))
    }

    /// Query btrfs scrub progress for `BTRFS_IOC_SCRUB_PROGRESS`.
    ///
    /// Returns 1024-byte scrub_args struct with current progress.
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_scrub_progress(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _devid: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_scrub_progress is not supported by this backend".to_owned(),
        ))
    }

    /// Defragment a range of a file for `BTRFS_IOC_DEFRAG_RANGE`.
    ///
    /// Reorganizes extents in the specified range to reduce fragmentation.
    /// For read-only mounts, returns `FfsError::ReadOnly`.
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_defrag_range(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _fh: u64,
        _start: u64,
        _len: u64,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_defrag_range is not supported by this backend".to_owned(),
        ))
    }

    /// Create a snapshot for `BTRFS_IOC_SNAP_CREATE_V2`.
    ///
    /// The transport resolves the caller's source fd on this filesystem and
    /// authorizes write/search access to `parent`. The backend verifies that
    /// `source` is a supported subvolume root owned by `uid` (or uid 0).
    /// Raw vol_args_v2 bytes supply flags and the destination name; the backend
    /// must never resolve their fd in the daemon's own descriptor table.
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_snap_create(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
        _source: InodeNumber,
        _uid: u32,
        _vol_args: &[u8],
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_snap_create is not supported by this backend".to_owned(),
        ))
    }

    /// Delete a snapshot for `BTRFS_IOC_SNAP_DESTROY`.
    ///
    /// `parent` is the caller's directory and `uid` is the caller's user ID.
    /// Raw vol_args bytes contain the subvolume name. The backend enforces
    /// privileged deletion and returns the removed parent/name for cache
    /// invalidation after the request commits.
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_snap_destroy(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
        _uid: u32,
        _vol_args: &[u8],
    ) -> ffs_error::Result<(InodeNumber, Vec<u8>)> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_snap_destroy is not supported by this backend".to_owned(),
        ))
    }

    /// Delete a snapshot for `BTRFS_IOC_SNAP_DESTROY_V2`.
    ///
    /// V2 selects a name relative to `parent` or an explicit subvolume ID.
    /// The backend enforces privileged deletion using `uid` and returns the
    /// actual removed parent/name, which may differ from `parent` for an ID.
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_snap_destroy_v2(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
        _uid: u32,
        _vol_args: &[u8],
    ) -> ffs_error::Result<(InodeNumber, Vec<u8>)> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_snap_destroy_v2 is not supported by this backend".to_owned(),
        ))
    }

    /// Read compressed extents directly for `BTRFS_IOC_ENCODED_READ`.
    ///
    /// Returns raw compressed data without kernel decompression.
    fn btrfs_encoded_read(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: u64,
        _args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_encoded_read is not supported by this backend".to_owned(),
        ))
    }

    /// Write pre-compressed data for `BTRFS_IOC_ENCODED_WRITE`.
    ///
    /// Returns bytes written. Requires write access.
    fn btrfs_encoded_write(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: u64,
        _args: &[u8],
    ) -> ffs_error::Result<usize> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_encoded_write is not supported by this backend".to_owned(),
        ))
    }

    /// Resize filesystem for `BTRFS_IOC_RESIZE`.
    ///
    /// Takes vol_args with device:size string.
    fn btrfs_resize(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_resize is not supported by this backend".to_owned(),
        ))
    }

    /// Device replacement control for `BTRFS_IOC_DEV_REPLACE`.
    ///
    /// Start/cancel/query device replacement status.
    fn btrfs_dev_replace(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_dev_replace is not supported by this backend".to_owned(),
        ))
    }

    /// Defragment file for `BTRFS_IOC_DEFRAG` (v1).
    ///
    /// Legacy defrag ioctl, requires write access.
    fn btrfs_defrag(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: u64,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_defrag is not supported by this backend".to_owned(),
        ))
    }

    /// Scan device for `BTRFS_IOC_SCAN_DEV`.
    ///
    /// Not applicable in FUSE context.
    fn btrfs_scan_dev(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_scan_dev is not supported by this backend".to_owned(),
        ))
    }

    /// Forget a stale device path for `BTRFS_IOC_FORGET_DEV`.
    ///
    /// The ioctl uses `struct btrfs_ioctl_vol_args` and is write-scoped.
    fn btrfs_forget_dev(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_forget_dev is not supported by this backend".to_owned(),
        ))
    }

    /// Send subvolume for `BTRFS_IOC_SEND`.
    ///
    /// Implements btrfs send protocol for incremental/full sends.
    /// `caller_pid` is the PID of the calling process, used to resolve
    /// the `send_fd` via `/proc/<pid>/fd/<fd>`.
    fn btrfs_send(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
        _caller_pid: u32,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_send is not supported by this backend".to_owned(),
        ))
    }

    /// Set received subvol UUID for `BTRFS_IOC_SET_RECEIVED_SUBVOL`.
    ///
    /// Used after btrfs receive to set the received UUID.
    fn btrfs_set_received_subvol(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_set_received_subvol is not supported by this backend".to_owned(),
        ))
    }

    /// Set the btrfs filesystem label for `BTRFS_IOC_SET_FSLABEL`.
    fn btrfs_set_fslabel(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_set_fslabel is not supported by this backend".to_owned(),
        ))
    }

    /// Deduplicate file extents for `BTRFS_IOC_FILE_EXTENT_SAME`.
    fn btrfs_file_extent_same(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: u64,
        _args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_file_extent_same is not supported by this backend".to_owned(),
        ))
    }

    /// Create a subvolume for `BTRFS_IOC_SUBVOL_CREATE_V2`.
    ///
    /// `parent` is the directory on which the ioctl was issued; `uid`,
    /// `gid`, and `umask` are the caller's credentials and creation mask, not
    /// the mount daemon's identity or mask.
    /// Takes the native-endian `btrfs_ioctl_vol_args_v2` bytes. The transport
    /// must authorize write/search access to `parent` before calling this.
    /// Unlike the staged native `OpenFs::create_subvolume` operation, success
    /// waits for the new tree to commit so it is immediately traversable.
    /// A failed device commit can leave pending creation debt for a sync retry.
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    #[allow(clippy::too_many_arguments)]
    fn btrfs_subvol_create(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
        _umask: u16,
        _uid: u32,
        _gid: u32,
        _vol_args: &[u8],
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_subvol_create is not supported by this backend".to_owned(),
        ))
    }

    /// Remove a btrfs device for `BTRFS_IOC_RM_DEV_V2`.
    ///
    /// Takes raw `btrfs_ioctl_vol_args_v2` bytes, which can identify the device
    /// by name or by device id depending on the flags.
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_rm_dev_v2(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _vol_args: &[u8],
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_rm_dev_v2 is not supported by this backend".to_owned(),
        ))
    }

    /// Add a btrfs device for `BTRFS_IOC_ADD_DEV`.
    ///
    /// Takes raw `btrfs_ioctl_vol_args` bytes containing the device path.
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_add_dev(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _vol_args: &[u8],
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_add_dev is not supported by this backend".to_owned(),
        ))
    }

    /// Remove a btrfs device for `BTRFS_IOC_RM_DEV`.
    ///
    /// Takes raw `btrfs_ioctl_vol_args` bytes containing the device path.
    /// Non-btrfs backends must return `FfsError::UnsupportedFeature`.
    fn btrfs_rm_dev(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _vol_args: &[u8],
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_rm_dev is not supported by this backend".to_owned(),
        ))
    }

    /// Start a balance operation for `BTRFS_IOC_BALANCE_V2`.
    ///
    /// Takes raw `btrfs_ioctl_balance_args` struct bytes.
    /// Returns `FfsError::ReadOnly` for read-only mounts since balance
    /// requires metadata and data relocation.
    fn btrfs_balance_start(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_balance_start is not supported by this backend".to_owned(),
        ))
    }

    /// Control a running balance operation for `BTRFS_IOC_BALANCE_CTL`.
    ///
    /// `cmd` is the control command (e.g., pause/cancel).
    /// Returns `FfsError::ReadOnly` for read-only mounts.
    fn btrfs_balance_ctl(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _cmd: i32,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_balance_ctl is not supported by this backend".to_owned(),
        ))
    }

    /// Query balance progress for `BTRFS_IOC_BALANCE_PROGRESS`.
    ///
    /// Returns `btrfs_ioctl_balance_args` struct with current progress.
    fn btrfs_balance_progress(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_balance_progress is not supported by this backend".to_owned(),
        ))
    }

    /// Get filesystem label for `BTRFS_IOC_GET_FSLABEL`.
    ///
    /// Returns the label as raw bytes (max 256 bytes, NUL-terminated).
    fn btrfs_get_fslabel(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_get_fslabel is not supported by this backend".to_owned(),
        ))
    }

    /// Get device statistics for `BTRFS_IOC_GET_DEV_STATS`.
    ///
    /// `flags` carries caller flags such as `BTRFS_DEV_STATS_RESET` (`0x1`).
    /// Returns `btrfs_ioctl_get_dev_stats` struct bytes (1032 bytes).
    fn btrfs_get_dev_stats(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _devid: u64,
        _flags: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_get_dev_stats is not supported by this backend".to_owned(),
        ))
    }

    /// Get subvolume info for `BTRFS_IOC_GET_SUBVOL_INFO`.
    ///
    /// Returns `btrfs_ioctl_get_subvol_info_args` struct bytes (504 bytes).
    fn btrfs_get_subvol_info(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_get_subvol_info is not supported by this backend".to_owned(),
        ))
    }

    /// Extended tree search for `BTRFS_IOC_TREE_SEARCH_V2`.
    ///
    /// Like tree_search but with variable-sized output buffer.
    fn btrfs_tree_search_v2(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_tree_search_v2 is not supported by this backend".to_owned(),
        ))
    }

    /// Unprivileged inode lookup for `BTRFS_IOC_INO_LOOKUP_USER`.
    ///
    /// Returns path from subvolume root to inode.
    fn btrfs_ino_lookup_user(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _treeid: u64,
        _dirid: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_ino_lookup_user is not supported by this backend".to_owned(),
        ))
    }

    /// Get subvolume parent references for `BTRFS_IOC_GET_SUBVOL_ROOTREF`.
    ///
    /// Returns array of (dirid, name) pairs for parent directories.
    fn btrfs_get_subvol_rootref(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::UnsupportedFeature(
            "btrfs_get_subvol_rootref is not supported by this backend".to_owned(),
        ))
    }

    /// Clone (reflink) an entire file for `FICLONE`.
    ///
    /// Creates a CoW copy where `dest_ino` shares the source's data extents.
    /// The destination is not truncated: bytes and preallocation beyond the
    /// cloned range remain intact. An empty source leaves it unchanged.
    /// FUSE dispatch resolves the caller's source fd to `src_ino` (same-device
    /// check) before invoking this. Returns `FfsError::ReadOnly` for read-only
    /// mounts.
    fn clone_file(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _dest_ino: InodeNumber,
        _src_ino: InodeNumber,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "clone_file (FICLONE) is not supported by this backend".to_owned(),
        ))
    }

    /// Clone a range of blocks for `FICLONERANGE`.
    ///
    /// Creates a CoW copy of a range where `dest_ino` shares the source's
    /// extents. FUSE dispatch resolves the caller's source fd to `src_ino`
    /// first. `src_length == 0` means "to source EOF". The destination may grow,
    /// but its size never shrinks and data outside the range is preserved. Returns
    /// `FfsError::ReadOnly` for read-only mounts.
    #[allow(clippy::too_many_arguments)]
    fn clone_file_range(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _dest_ino: InodeNumber,
        _src_ino: InodeNumber,
        _src_offset: u64,
        _src_length: u64,
        _dest_offset: u64,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "clone_file_range (FICLONERANGE) is not supported by this backend".to_owned(),
        ))
    }

    /// Set filesystem-specific inode flags (ext4 `EXT4_IOC_SETFLAGS`).
    ///
    /// Updates the raw `i_flags` field. The implementation should validate
    /// which flags are user-settable and reject immutable/system-only flags.
    fn set_inode_flags(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _flags: u32,
    ) -> ffs_error::Result<()> {
        Err(FfsError::ReadOnly)
    }

    /// Move extents between files (ext4 `EXT4_IOC_MOVE_EXT`).
    ///
    /// `donor_fd` is the userspace donor file descriptor carried by the ioctl
    /// request. `orig_start`, `donor_start`, and `len` are block-based ranges
    /// matching Linux's `struct move_extent`. Implementations that do not
    /// support online defragmentation may return `UnsupportedFeature`.
    #[allow(clippy::too_many_arguments)]
    fn move_ext(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _donor_fd: u32,
        _orig_start: u64,
        _donor_start: u64,
        _len: u64,
    ) -> ffs_error::Result<u64> {
        Err(FfsError::UnsupportedFeature(
            "move_ext is not supported by this backend".to_owned(),
        ))
    }

    /// Register a userspace donor fd mapping for `EXT4_IOC_MOVE_EXT`.
    ///
    /// FUSE dispatch can resolve the caller's donor fd to a mounted-path inode
    /// before invoking [`FsOps::move_ext`]. Backends that key move-ext donor
    /// lookup by userspace fd can override this hook; other backends may keep
    /// the default no-op implementation.
    fn register_move_ext_donor_fd(
        &self,
        _donor_fd: u32,
        _donor_ino: InodeNumber,
    ) -> ffs_error::Result<()> {
        Ok(())
    }

    /// Release a temporary donor-fd registration for `EXT4_IOC_MOVE_EXT`.
    ///
    /// Called after `move_ext` returns, regardless of success.
    fn unregister_move_ext_donor_fd(&self, _donor_fd: u32) {}

    /// Extend filesystem by adding blocks for `EXT4_IOC_GROUP_EXTEND`.
    ///
    /// Takes raw argument bytes (8 bytes for block count).
    /// Returns `FfsError::ReadOnly` for read-only mounts.
    fn ext4_group_extend(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "ext4_group_extend is not supported by this backend".to_owned(),
        ))
    }

    /// Resize filesystem for `EXT4_IOC_RESIZE_FS`.
    ///
    /// Takes raw argument bytes (8 bytes for new block count).
    /// Returns `FfsError::ReadOnly` for read-only mounts.
    fn ext4_resize_fs(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "ext4_resize_fs is not supported by this backend".to_owned(),
        ))
    }

    /// Add a block group for `EXT4_IOC_GROUP_ADD`.
    ///
    /// Takes raw `ext4_new_group_input` struct bytes (16 bytes).
    /// Returns `FfsError::ReadOnly` for read-only mounts.
    fn ext4_group_add(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _args: &[u8],
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "ext4_group_add is not supported by this backend".to_owned(),
        ))
    }

    /// Force allocation of delayed-allocation blocks for `EXT4_IOC_ALLOC_DA_BLKS`.
    ///
    /// Flushes all delayed-alloc blocks for the given inode.
    /// Returns `FfsError::ReadOnly` for read-only mounts.
    fn ext4_alloc_da_blks(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: u64,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "ext4_alloc_da_blks is not supported by this backend".to_owned(),
        ))
    }

    /// Migrate inode to ext4 extent format for `EXT4_IOC_MIGRATE`.
    ///
    /// Converts inode from ext3 indirect blocks to ext4 extent tree.
    /// Returns `FfsError::ReadOnly` for read-only mounts.
    fn ext4_migrate(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: u64,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "ext4_migrate is not supported by this backend".to_owned(),
        ))
    }

    /// Swap contents with boot inode for `EXT4_IOC_SWAP_BOOT`.
    ///
    /// Atomically swaps inode contents with the reserved boot inode.
    /// Returns `FfsError::ReadOnly` for read-only mounts.
    fn ext4_swap_boot(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: u64,
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "ext4_swap_boot is not supported by this backend".to_owned(),
        ))
    }

    /// Shutdown filesystem for `FS_IOC_SHUTDOWN`.
    ///
    /// Emergency shutdown; may cause data loss. Takes 4-byte flags.
    fn fs_shutdown(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _flags: &[u8],
    ) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "fs_shutdown is not supported by this backend".to_owned(),
        ))
    }

    /// Freeze filesystem for `FIFREEZE`.
    ///
    /// Quiesces the filesystem for consistent snapshots.
    /// Returns the freeze level (nesting count).
    fn fs_freeze(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<i32> {
        Err(FfsError::UnsupportedFeature(
            "fs_freeze is not supported by this backend".to_owned(),
        ))
    }

    /// Thaw filesystem for `FITHAW`.
    ///
    /// Resumes a frozen filesystem.
    fn fs_thaw(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<()> {
        Err(FfsError::UnsupportedFeature(
            "fs_thaw is not supported by this backend".to_owned(),
        ))
    }

    /// Get filesystem block size for `FIGETBSZ`.
    fn get_block_size(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<u32> {
        Err(FfsError::UnsupportedFeature(
            "get_block_size is not supported by this backend".to_owned(),
        ))
    }

    /// Set inode attributes. Returns updated attributes.
    fn setattr(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _attrs: &SetAttrRequest,
    ) -> ffs_error::Result<InodeAttr> {
        Err(FfsError::ReadOnly)
    }

    /// Flush per-handle state on `close(2)`; no durability guarantee required.
    ///
    /// This hook exists for backends that keep per-handle locks or delayed
    /// write errors. Stateless implementations may return `Ok(())`.
    fn flush(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _fh: u64,
        _lock_owner: u64,
    ) -> ffs_error::Result<()> {
        Ok(())
    }

    /// Release the last reference to an open file handle.
    ///
    /// Stateless implementations may return `Ok(())`.
    fn release(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _request: ReleaseRequest,
    ) -> ffs_error::Result<()> {
        Ok(())
    }

    /// Install the open-handle-count oracle (bd-90aey orphan-on-unlink).
    ///
    /// See [`OpenHandleOracle`]. Default: store nothing (stateless
    /// implementations have no handle lifetimes to report).
    fn install_open_handle_oracle(&self, _oracle: OpenHandleOracle) {}

    /// Admit an observed inode before publishing a new transport lookup reference.
    ///
    /// Backends with concurrent administrative reclamation must revalidate the
    /// inode identity and generation and acquire the pin atomically against
    /// reclamation. If reclamation won the race after the attribute read, return
    /// an error instead of admitting the stale reply. The transport must keep
    /// the returned pin until its lookup count is visible to the lifetime
    /// oracle, or drop it without publishing a reference when the reply fails.
    ///
    /// The default needs no additional backend lifetime token.
    fn pin_lookup_inode(&self, cx: &Cx, _attr: &InodeAttr) -> ffs_error::Result<LookupPin> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        Ok(LookupPin::default())
    }

    /// Reclaim storage for an inode whose last directory link was dropped
    /// while open handles still pinned it (POSIX orphan-on-unlink).
    ///
    /// Called by the transport when its last handle for `ino` closes.
    /// Returns `Ok(true)` when storage was reclaimed now, `Ok(false)` when
    /// `ino` is not an orphan awaiting reclaim (still linked, unknown, or
    /// already final). Default: not subject to deferred reclaim.
    fn finalize_unlinked_inode(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<bool> {
        Ok(false)
    }

    /// Synchronize file data to stable storage.
    ///
    /// `datasync=true` allows skipping non-essential metadata where supported.
    fn fsync(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _fh: u64,
        _datasync: bool,
    ) -> ffs_error::Result<()> {
        Err(FfsError::ReadOnly)
    }

    /// Synchronize directory contents to stable storage.
    fn fsyncdir(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        fh: u64,
        datasync: bool,
    ) -> ffs_error::Result<()> {
        self.fsync(cx, scope, ino, fh, datasync)
    }

    // ── Request scope hooks ───────────────────────────────────────────

    /// Acquire request scope before executing a VFS operation.
    ///
    /// Default behavior is a no-op for read-only backends.
    fn begin_request_scope(&self, cx: &Cx, _op: RequestOp) -> ffs_error::Result<RequestScope> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        Ok(RequestScope::empty())
    }

    /// Release request scope after executing a VFS operation.
    ///
    /// Called even when the operation body fails. Default behavior is a no-op.
    fn end_request_scope(
        &self,
        _cx: &Cx,
        _op: RequestOp,
        _scope: RequestScope,
    ) -> ffs_error::Result<()> {
        Ok(())
    }

    /// Commit a write transaction or validate a successful SSI observation.
    ///
    /// A scope whose [`RequestScope::requires_read_validation`] is true must
    /// complete this step before the observation is returned to its caller.
    /// On operation failure, skip this method and call `end_request_scope` to
    /// abort. Default backends have no transaction or read validation to commit.
    fn commit_request_scope(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
    ) -> ffs_error::Result<CommitSeq> {
        Ok(CommitSeq(0))
    }

    /// Whether this backend supports [`Self::begin_writeback_batch_scope`]
    /// staging multiple FUSE writes into one caller-held scope.
    ///
    /// Defaults to `false` so backends that do not stage writes in MVCC scopes
    /// (FAT, NTFS, ZFS, btrfs) automatically keep per-request dispatch even if
    /// `FFS_FUSE_WRITEBACK_BATCH=1` is set in the environment.
    fn supports_writeback_batch(&self) -> bool {
        false
    }

    /// Optional byte cap for a single writeback batch, bounding dirty blocks
    /// below the backend's durability-log capacity (e.g. half of the ext4 JBD2
    /// journal) so a single batch cannot overflow the journal on kernels with
    /// large `max_write` (such as 1 MiB FUSE writes).
    fn writeback_batch_max_bytes(&self) -> Option<usize> {
        None
    }

    /// Begin a caller-held write scope for writeback batching (bd-2i2ez).
    ///
    /// The FUSE layer holds the returned scope across several WRITE requests and
    /// commits it once at a flush boundary, so a run of writes pays one MVCC
    /// commit — SSI validate, WAL append, snapshot bump, version insert — instead
    /// of one per request.
    ///
    /// `OpenFs` has had the concrete primitives since bd-xmh5g.401, but only as
    /// INHERENT methods, and the FUSE layer holds an `Arc<dyn FsOps>`. There was
    /// therefore no way to reach them from the code that ships, which is why
    /// bd-w3hol's wiring never landed despite the bead closing. Putting them on
    /// the trait is what makes the amortization reachable at all.
    ///
    /// # Errors
    ///
    /// The default refuses with `UnsupportedFeature`, so a backend that has not
    /// opted in keeps per-request commits and the caller falls back rather than
    /// silently batching against a store that cannot support it.
    fn begin_writeback_batch_scope(&self, _cx: &Cx) -> ffs_error::Result<RequestScope> {
        Err(FfsError::UnsupportedFeature(
            "writeback batch scopes are not supported by this backend".to_owned(),
        ))
    }

    /// Commit and release a scope obtained from
    /// [`Self::begin_writeback_batch_scope`].
    ///
    /// # Errors
    ///
    /// Returns the commit error, or the release error when commit succeeded and
    /// release did not.
    fn commit_writeback_batch_scope(
        &self,
        _cx: &Cx,
        _scope: RequestScope,
    ) -> ffs_error::Result<CommitSeq> {
        Err(FfsError::UnsupportedFeature(
            "writeback batch scopes are not supported by this backend".to_owned(),
        ))
    }

    /// Discard a writeback batch scope without committing it.
    ///
    /// Used when a staged write fails partway through a batch: the transaction
    /// may hold a partial mutation, so it is abandoned rather than published by
    /// a later flush.
    ///
    /// # Errors
    ///
    /// Returns the scope-release error.
    fn abort_writeback_batch_scope(&self, _cx: &Cx, _scope: RequestScope) -> ffs_error::Result<()> {
        Ok(())
    }

    /// Default periodic durability commit interval when mounted writable (`None` for read-only).
    fn default_commit_interval(&self) -> Option<std::time::Duration> {
        None
    }

    /// Perform one periodic durability checkpoint if dirty mutations are pending.
    fn periodic_commit(&self, _cx: &Cx) -> ffs_error::Result<bool> {
        Ok(false)
    }

    /// Flush all pending writes to durable storage before unmount.
    ///
    /// Called by the FUSE `destroy` callback to ensure in-memory MVCC
    /// data is materialised to the underlying image.  The default
    /// implementation is a no-op.
    fn flush_on_destroy(&self, _cx: &Cx) -> ffs_error::Result<()> {
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
impl<T: FsOps + ?Sized> FsOps for Arc<T> {
    fn getattr_batch(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        inos: &[InodeNumber],
    ) -> Vec<ffs_error::Result<InodeAttr>> {
        (**self).getattr_batch(cx, scope, inos)
    }

    // Forwarding this is load-bearing, not boilerplate: the production mount
    // passes `Box<Arc<OpenFs>>`, so a method left unforwarded silently resolves
    // to the TRAIT DEFAULT. That is how `xattr_presence` first shipped -- the
    // scan was correct, the mount just never called it, and the only symptom
    // was `auto` refusing on an image it had proved clean.
    fn xattr_presence(&self, cx: &Cx) -> XattrPresence {
        (**self).xattr_presence(cx)
    }

    fn posix_acl_presence(&self, cx: &Cx) -> XattrPresence {
        (**self).posix_acl_presence(cx)
    }

    // bd-90aey: unforwarded, the transport's pin-count oracle was dropped by
    // the trait default and every mounted unlink/rename freed an inode the
    // client still held open (xfstests generic/035: fstat on the fd ENOENT).
    fn install_open_handle_oracle(&self, oracle: OpenHandleOracle) {
        (**self).install_open_handle_oracle(oracle);
    }

    fn pin_lookup_inode(&self, cx: &Cx, attr: &InodeAttr) -> ffs_error::Result<LookupPin> {
        (**self).pin_lookup_inode(cx, attr)
    }

    fn finalize_unlinked_inode(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<bool> {
        (**self).finalize_unlinked_inode(cx, scope, ino)
    }

    fn getattr(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<InodeAttr> {
        self.as_ref().getattr(cx, scope, ino)
    }

    fn directory_has_name_aliases(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
    ) -> ffs_error::Result<bool> {
        self.as_ref().directory_has_name_aliases(cx, scope, parent)
    }

    fn lookup(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
    ) -> ffs_error::Result<InodeAttr> {
        self.as_ref().lookup(cx, scope, parent, name)
    }

    fn readdir(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        offset: u64,
    ) -> ffs_error::Result<ReaddirPage> {
        self.as_ref().readdir(cx, scope, ino, offset)
    }

    fn read(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        offset: u64,
        size: u32,
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().read(cx, scope, ino, offset, size)
    }

    fn open(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        flags: i32,
    ) -> ffs_error::Result<(u64, u32)> {
        self.as_ref().open(cx, scope, ino, flags)
    }

    fn requires_stateful_open(&self) -> bool {
        self.as_ref().requires_stateful_open()
    }

    fn supports_posix_acl(&self) -> bool {
        self.as_ref().supports_posix_acl()
    }

    fn readlink(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().readlink(cx, scope, ino)
    }

    fn statfs(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<FsStat> {
        self.as_ref().statfs(cx, scope, ino)
    }

    fn listxattr(&self, cx: &Cx, ino: InodeNumber) -> ffs_error::Result<Vec<String>> {
        self.as_ref().listxattr(cx, ino)
    }

    fn getxattr(
        &self,
        cx: &Cx,
        ino: InodeNumber,
        name: &str,
    ) -> ffs_error::Result<Option<Vec<u8>>> {
        self.as_ref().getxattr(cx, ino, name)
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
        self.as_ref().setxattr(cx, scope, ino, name, value, mode)
    }

    fn removexattr(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        name: &str,
    ) -> ffs_error::Result<bool> {
        self.as_ref().removexattr(cx, scope, ino, name)
    }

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
        self.as_ref()
            .create(cx, scope, parent, name, mode, uid, gid)
    }

    fn create_open(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
        mode: u16,
        uid: u32,
        gid: u32,
        flags: i32,
    ) -> ffs_error::Result<(InodeAttr, u64, u32)> {
        self.as_ref()
            .create_open(cx, scope, parent, name, mode, uid, gid, flags)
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
        self.as_ref().tmpfile(cx, scope, parent, mode, uid, gid)
    }

    fn tmpfile_with_flags(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        mode: u16,
        uid: u32,
        gid: u32,
        flags: i32,
    ) -> ffs_error::Result<(InodeAttr, u64, u32)> {
        self.as_ref()
            .tmpfile_with_flags(cx, scope, parent, mode, uid, gid, flags)
    }

    fn touch_atime(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        now: SystemTime,
        strict: bool,
    ) -> ffs_error::Result<bool> {
        self.as_ref().touch_atime(cx, scope, ino, now, strict)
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
        self.as_ref().mkdir(cx, scope, parent, name, mode, uid, gid)
    }

    fn unlink(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
    ) -> ffs_error::Result<()> {
        self.as_ref().unlink(cx, scope, parent, name)
    }

    fn rmdir(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        name: &OsStr,
    ) -> ffs_error::Result<()> {
        self.as_ref().rmdir(cx, scope, parent, name)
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
        self.as_ref()
            .rename(cx, scope, parent, name, new_parent, new_name)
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
        self.as_ref()
            .rename2(cx, scope, parent, name, new_parent, new_name, flags)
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
        self.as_ref()
            .rename2_with_owner(cx, scope, parent, name, new_parent, new_name, flags, owner)
    }

    fn write(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        offset: u64,
        data: &[u8],
    ) -> ffs_error::Result<u32> {
        self.as_ref().write(cx, scope, ino, offset, data)
    }

    fn copy_file_range(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino_in: InodeNumber,
        offset_in: u64,
        ino_out: InodeNumber,
        offset_out: u64,
        len: u64,
    ) -> ffs_error::Result<u64> {
        self.as_ref()
            .copy_file_range(cx, scope, ino_in, offset_in, ino_out, offset_out, len)
    }

    fn link(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        new_parent: InodeNumber,
        new_name: &OsStr,
    ) -> ffs_error::Result<InodeAttr> {
        self.as_ref().link(cx, scope, ino, new_parent, new_name)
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
        self.as_ref()
            .symlink(cx, scope, parent, name, target, uid, gid)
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
        self.as_ref()
            .fallocate(cx, scope, ino, offset, length, mode)
    }

    fn fiemap(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        start: u64,
        length: u64,
    ) -> ffs_error::Result<Vec<FiemapExtent>> {
        self.as_ref().fiemap(cx, scope, ino, start, length)
    }

    fn lseek(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        offset: u64,
        whence: SeekWhence,
    ) -> ffs_error::Result<u64> {
        self.as_ref().lseek(cx, scope, ino, offset, whence)
    }

    fn get_inode_fsxattr(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<FsxattrInfo> {
        self.as_ref().get_inode_fsxattr(cx, scope, ino)
    }

    fn set_inode_fsxattr(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        fsxattr: FsxattrInfo,
    ) -> ffs_error::Result<()> {
        self.as_ref().set_inode_fsxattr(cx, scope, ino, fsxattr)
    }

    fn get_inode_flags(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<u32> {
        self.as_ref().get_inode_flags(cx, scope, ino)
    }

    fn get_inode_state(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<u32> {
        self.as_ref().get_inode_state(cx, scope, ino)
    }

    fn precache_extents(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<()> {
        self.as_ref().precache_extents(cx, scope, ino)
    }

    fn clear_extent_status_cache(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<()> {
        self.as_ref().clear_extent_status_cache(cx, scope, ino)
    }

    fn get_inode_generation(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<u32> {
        self.as_ref().get_inode_generation(cx, scope, ino)
    }

    fn set_inode_generation(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        generation: u32,
    ) -> ffs_error::Result<()> {
        self.as_ref()
            .set_inode_generation(cx, scope, ino, generation)
    }

    fn get_encryption_policy_v1(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<[u8; 12]> {
        self.as_ref().get_encryption_policy_v1(cx, scope, ino)
    }

    fn get_encryption_policy_ex(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<(u8, Vec<u8>)> {
        self.as_ref().get_encryption_policy_ex(cx, scope, ino)
    }

    fn get_fs_label(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().get_fs_label(cx, scope)
    }

    fn set_fs_label(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        label: &[u8],
    ) -> ffs_error::Result<()> {
        self.as_ref().set_fs_label(cx, scope, label)
    }

    fn fs_uuid(&self) -> ffs_error::Result<[u8; 16]> {
        self.as_ref().fs_uuid()
    }

    fn fs_sysfs_path(&self) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().fs_sysfs_path()
    }

    fn get_btrfs_fs_info(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().get_btrfs_fs_info(cx, scope)
    }

    fn get_btrfs_features(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().get_btrfs_features(cx, scope)
    }

    fn get_btrfs_supported_features(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().get_btrfs_supported_features(cx, scope)
    }

    fn get_btrfs_space_info(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        space_slots: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().get_btrfs_space_info(cx, scope, space_slots)
    }

    fn set_btrfs_features(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        feature_flags: &[u8],
    ) -> ffs_error::Result<()> {
        self.as_ref().set_btrfs_features(cx, scope, feature_flags)
    }

    fn sync_fs(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<()> {
        self.as_ref().sync_fs(cx, scope)
    }

    fn btrfs_start_sync(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<u64> {
        self.as_ref().btrfs_start_sync(cx, scope)
    }

    fn btrfs_wait_sync(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        transid: u64,
    ) -> ffs_error::Result<()> {
        self.as_ref().btrfs_wait_sync(cx, scope, transid)
    }

    fn btrfs_set_default_subvol(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        treeid: u64,
    ) -> ffs_error::Result<()> {
        self.as_ref().btrfs_set_default_subvol(cx, scope, treeid)
    }

    fn btrfs_start_transaction(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<()> {
        self.as_ref().btrfs_start_transaction(cx, scope)
    }

    fn btrfs_end_transaction(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<()> {
        self.as_ref().btrfs_end_transaction(cx, scope)
    }

    fn btrfs_ino_lookup(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        treeid: u64,
        objectid: u64,
    ) -> ffs_error::Result<(u64, Vec<u8>)> {
        self.as_ref().btrfs_ino_lookup(cx, scope, treeid, objectid)
    }

    fn get_btrfs_dev_info(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        devid_in: u64,
        uuid_in: [u8; 16],
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref()
            .get_btrfs_dev_info(cx, scope, devid_in, uuid_in)
    }

    fn get_subvol_flags(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<u64> {
        self.as_ref().get_subvol_flags(cx, scope, ino)
    }

    fn set_subvol_flags(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        flags: u64,
    ) -> ffs_error::Result<()> {
        self.as_ref().set_subvol_flags(cx, scope, ino, flags)
    }

    fn btrfs_get_dev_stats(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        devid: u64,
        flags: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().btrfs_get_dev_stats(cx, scope, devid, flags)
    }

    fn btrfs_get_subvol_info(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().btrfs_get_subvol_info(cx, scope, ino)
    }

    fn btrfs_tree_search(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        key: BtrfsTreeSearchKey,
    ) -> ffs_error::Result<(u32, Vec<u8>)> {
        self.as_ref().btrfs_tree_search(cx, scope, key)
    }

    fn btrfs_tree_search_v2(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().btrfs_tree_search_v2(cx, scope, args)
    }

    fn get_btrfs_ino_paths(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        inum: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().get_btrfs_ino_paths(cx, scope, inum)
    }

    fn btrfs_ino_lookup_user(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        treeid: u64,
        dirid: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref()
            .btrfs_ino_lookup_user(cx, scope, treeid, dirid)
    }

    fn btrfs_get_subvol_rootref(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().btrfs_get_subvol_rootref(cx, scope, args)
    }

    fn btrfs_scrub_start(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        devid: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().btrfs_scrub_start(cx, scope, devid)
    }

    fn btrfs_scrub_cancel(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<()> {
        self.as_ref().btrfs_scrub_cancel(cx, scope)
    }

    fn btrfs_scrub_progress(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        devid: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().btrfs_scrub_progress(cx, scope, devid)
    }

    fn btrfs_defrag_range(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        fh: u64,
        start: u64,
        len: u64,
    ) -> ffs_error::Result<()> {
        self.as_ref().btrfs_defrag_range(cx, scope, fh, start, len)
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
        self.as_ref()
            .btrfs_snap_create(cx, scope, parent, source, uid, vol_args)
    }

    fn btrfs_snap_destroy(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        uid: u32,
        vol_args: &[u8],
    ) -> ffs_error::Result<(InodeNumber, Vec<u8>)> {
        self.as_ref()
            .btrfs_snap_destroy(cx, scope, parent, uid, vol_args)
    }

    fn btrfs_encoded_write(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: u64,
        args: &[u8],
    ) -> ffs_error::Result<usize> {
        self.as_ref().btrfs_encoded_write(cx, scope, ino, args)
    }

    fn btrfs_defrag(&self, cx: &Cx, scope: &mut RequestScope, ino: u64) -> ffs_error::Result<()> {
        self.as_ref().btrfs_defrag(cx, scope, ino)
    }

    fn btrfs_scan_dev(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<()> {
        self.as_ref().btrfs_scan_dev(cx, scope, args)
    }

    fn btrfs_send(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        args: &[u8],
        caller_pid: u32,
    ) -> ffs_error::Result<()> {
        self.as_ref().btrfs_send(cx, scope, args, caller_pid)
    }

    fn btrfs_set_received_subvol(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().btrfs_set_received_subvol(cx, scope, args)
    }

    fn btrfs_balance_start(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().btrfs_balance_start(cx, scope, args)
    }

    fn btrfs_balance_ctl(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        cmd: i32,
    ) -> ffs_error::Result<()> {
        self.as_ref().btrfs_balance_ctl(cx, scope, cmd)
    }

    fn btrfs_balance_progress(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().btrfs_balance_progress(cx, scope)
    }

    fn btrfs_get_fslabel(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().btrfs_get_fslabel(cx, scope)
    }

    fn get_btrfs_logical_ino_v2(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        logical: u64,
        args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref()
            .get_btrfs_logical_ino_v2(cx, scope, logical, args)
    }

    fn get_btrfs_logical_ino(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        logical: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().get_btrfs_logical_ino(cx, scope, logical)
    }

    fn btrfs_resize(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<()> {
        self.as_ref().btrfs_resize(cx, scope, args)
    }

    fn btrfs_dev_replace(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().btrfs_dev_replace(cx, scope, args)
    }

    fn btrfs_forget_dev(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<()> {
        self.as_ref().btrfs_forget_dev(cx, scope, args)
    }

    fn btrfs_set_fslabel(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<()> {
        self.as_ref().btrfs_set_fslabel(cx, scope, args)
    }

    fn btrfs_file_extent_same(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: u64,
        args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().btrfs_file_extent_same(cx, scope, ino, args)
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
        self.as_ref()
            .btrfs_subvol_create(cx, scope, parent, umask, uid, gid, vol_args)
    }

    fn get_quota_info(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<QuotaInfo> {
        self.as_ref().get_quota_info(cx, scope)
    }

    fn btrfs_wait_quota_rescan(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<()> {
        self.as_ref().btrfs_wait_quota_rescan(cx, scope)
    }

    fn btrfs_quota_rescan_status(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().btrfs_quota_rescan_status(cx, scope)
    }

    fn btrfs_start_quota_rescan(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        flags: u64,
    ) -> ffs_error::Result<()> {
        self.as_ref().btrfs_start_quota_rescan(cx, scope, flags)
    }

    fn btrfs_quota_control(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        cmd: u64,
        status: u64,
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().btrfs_quota_control(cx, scope, cmd, status)
    }

    fn btrfs_assign_qgroup(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        assign: u64,
        src: u64,
        dst: u64,
    ) -> ffs_error::Result<()> {
        self.as_ref()
            .btrfs_assign_qgroup(cx, scope, assign, src, dst)
    }

    fn btrfs_create_qgroup(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        create: u64,
        qgroupid: u64,
    ) -> ffs_error::Result<()> {
        self.as_ref()
            .btrfs_create_qgroup(cx, scope, create, qgroupid)
    }

    fn btrfs_limit_qgroup(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        limit: BtrfsQgroupLimitRequest,
    ) -> ffs_error::Result<()> {
        self.as_ref().btrfs_limit_qgroup(cx, scope, limit)
    }

    fn btrfs_rm_dev_v2(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        vol_args: &[u8],
    ) -> ffs_error::Result<()> {
        self.as_ref().btrfs_rm_dev_v2(cx, scope, vol_args)
    }

    fn btrfs_snap_destroy_v2(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        parent: InodeNumber,
        uid: u32,
        vol_args: &[u8],
    ) -> ffs_error::Result<(InodeNumber, Vec<u8>)> {
        self.as_ref()
            .btrfs_snap_destroy_v2(cx, scope, parent, uid, vol_args)
    }

    fn btrfs_encoded_read(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: u64,
        args: &[u8],
    ) -> ffs_error::Result<Vec<u8>> {
        self.as_ref().btrfs_encoded_read(cx, scope, ino, args)
    }

    fn btrfs_add_dev(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        vol_args: &[u8],
    ) -> ffs_error::Result<()> {
        self.as_ref().btrfs_add_dev(cx, scope, vol_args)
    }

    fn btrfs_rm_dev(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        vol_args: &[u8],
    ) -> ffs_error::Result<()> {
        self.as_ref().btrfs_rm_dev(cx, scope, vol_args)
    }

    fn set_inode_flags(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        flags: u32,
    ) -> ffs_error::Result<()> {
        self.as_ref().set_inode_flags(cx, scope, ino, flags)
    }

    fn trim_range(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        start: u64,
        len: u64,
        min_len: u64,
    ) -> ffs_error::Result<u64> {
        self.as_ref().trim_range(cx, scope, start, len, min_len)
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
        self.as_ref()
            .mknod(cx, scope, parent, name, mode, rdev, uid, gid)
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
        self.as_ref()
            .move_ext(cx, scope, ino, donor_fd, orig_start, donor_start, len)
    }

    fn clone_file(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        dest_ino: InodeNumber,
        src_ino: InodeNumber,
    ) -> ffs_error::Result<()> {
        self.as_ref().clone_file(cx, scope, dest_ino, src_ino)
    }

    fn clone_file_range(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        dest_ino: InodeNumber,
        src_ino: InodeNumber,
        src_offset: u64,
        src_length: u64,
        dest_offset: u64,
    ) -> ffs_error::Result<()> {
        self.as_ref().clone_file_range(
            cx,
            scope,
            dest_ino,
            src_ino,
            src_offset,
            src_length,
            dest_offset,
        )
    }

    fn register_move_ext_donor_fd(
        &self,
        donor_fd: u32,
        donor_ino: InodeNumber,
    ) -> ffs_error::Result<()> {
        self.as_ref()
            .register_move_ext_donor_fd(donor_fd, donor_ino)
    }

    fn unregister_move_ext_donor_fd(&self, donor_fd: u32) {
        self.as_ref().unregister_move_ext_donor_fd(donor_fd);
    }

    fn ext4_group_extend(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<()> {
        self.as_ref().ext4_group_extend(cx, scope, args)
    }

    fn ext4_resize_fs(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<()> {
        self.as_ref().ext4_resize_fs(cx, scope, args)
    }

    fn ext4_group_add(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        args: &[u8],
    ) -> ffs_error::Result<()> {
        self.as_ref().ext4_group_add(cx, scope, args)
    }

    fn ext4_alloc_da_blks(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: u64,
    ) -> ffs_error::Result<()> {
        self.as_ref().ext4_alloc_da_blks(cx, scope, ino)
    }

    fn ext4_migrate(&self, cx: &Cx, scope: &mut RequestScope, ino: u64) -> ffs_error::Result<()> {
        self.as_ref().ext4_migrate(cx, scope, ino)
    }

    fn ext4_swap_boot(&self, cx: &Cx, scope: &mut RequestScope, ino: u64) -> ffs_error::Result<()> {
        self.as_ref().ext4_swap_boot(cx, scope, ino)
    }

    fn fs_shutdown(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        flags: &[u8],
    ) -> ffs_error::Result<()> {
        self.as_ref().fs_shutdown(cx, scope, flags)
    }

    fn fs_freeze(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<i32> {
        self.as_ref().fs_freeze(cx, scope)
    }

    fn fs_thaw(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<()> {
        self.as_ref().fs_thaw(cx, scope)
    }

    fn get_block_size(&self, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<u32> {
        self.as_ref().get_block_size(cx, scope)
    }

    fn setattr(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        attrs: &SetAttrRequest,
    ) -> ffs_error::Result<InodeAttr> {
        self.as_ref().setattr(cx, scope, ino, attrs)
    }

    fn flush(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        fh: u64,
        lock_owner: u64,
    ) -> ffs_error::Result<()> {
        self.as_ref().flush(cx, scope, ino, fh, lock_owner)
    }

    fn release(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        request: ReleaseRequest,
    ) -> ffs_error::Result<()> {
        self.as_ref().release(cx, scope, request)
    }

    fn fsync(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        fh: u64,
        datasync: bool,
    ) -> ffs_error::Result<()> {
        self.as_ref().fsync(cx, scope, ino, fh, datasync)
    }

    fn fsyncdir(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        ino: InodeNumber,
        fh: u64,
        datasync: bool,
    ) -> ffs_error::Result<()> {
        self.as_ref().fsyncdir(cx, scope, ino, fh, datasync)
    }

    fn begin_request_scope(&self, cx: &Cx, op: RequestOp) -> ffs_error::Result<RequestScope> {
        self.as_ref().begin_request_scope(cx, op)
    }

    fn end_request_scope(
        &self,
        cx: &Cx,
        op: RequestOp,
        scope: RequestScope,
    ) -> ffs_error::Result<()> {
        self.as_ref().end_request_scope(cx, op, scope)
    }

    fn commit_request_scope(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
    ) -> ffs_error::Result<CommitSeq> {
        self.as_ref().commit_request_scope(cx, scope)
    }

    // ⚠️ These forwards are the load-bearing half of bd-2i2ez. A method added
    // to `FsOps` and NOT forwarded here is dead code in the production mount,
    // which serves `Arc<OpenFs>` — the same trap that left the writeback
    // primitives unreachable for two months.
    fn supports_writeback_batch(&self) -> bool {
        self.as_ref().supports_writeback_batch()
    }

    fn writeback_batch_max_bytes(&self) -> Option<usize> {
        self.as_ref().writeback_batch_max_bytes()
    }

    fn begin_writeback_batch_scope(&self, cx: &Cx) -> ffs_error::Result<RequestScope> {
        self.as_ref().begin_writeback_batch_scope(cx)
    }

    fn commit_writeback_batch_scope(
        &self,
        cx: &Cx,
        scope: RequestScope,
    ) -> ffs_error::Result<CommitSeq> {
        self.as_ref().commit_writeback_batch_scope(cx, scope)
    }

    fn abort_writeback_batch_scope(&self, cx: &Cx, scope: RequestScope) -> ffs_error::Result<()> {
        self.as_ref().abort_writeback_batch_scope(cx, scope)
    }

    fn default_commit_interval(&self) -> Option<std::time::Duration> {
        self.as_ref().default_commit_interval()
    }

    fn periodic_commit(&self, cx: &Cx) -> ffs_error::Result<bool> {
        self.as_ref().periodic_commit(cx)
    }

    fn flush_on_destroy(&self, cx: &Cx) -> ffs_error::Result<()> {
        self.as_ref().flush_on_destroy(cx)
    }
}

#[doc(hidden)]
pub mod __delegate_support {
    pub use super::{
        BtrfsQgroupLimitRequest, BtrfsTreeSearchKey, FiemapExtent, FsStat, FsxattrInfo, InodeAttr,
        LookupPin, OpenHandleOracle, QuotaInfo, ReaddirPage, ReleaseRequest, RequestOp,
        RequestScope, SeekWhence, SetAttrRequest, XattrPresence, XattrSetMode,
    };
    pub use asupersync::Cx;
    pub use ffs_error::Result;
    pub use ffs_types::{CommitSeq, InodeNumber};
    pub use std::ffi::OsStr;
    pub use std::path::Path;
    pub use std::time::{Duration, SystemTime};
}

/// Forward every [`FsOps`] method from a wrapper type to `$target` so manual
/// delegating wrappers (such as `ProtectedFs`) cannot silently omit trait
/// methods and fall through to [`FsOps`] defaults.
#[macro_export]
macro_rules! delegate_fs_ops {
    ($self:ident, $target:expr) => {
        fn getattr_batch(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            inos: &[$crate::vfs::__delegate_support::InodeNumber],
        ) -> ::std::vec::Vec<$crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::InodeAttr>> {
            ($target).getattr_batch(cx, scope, inos)
        }

        fn xattr_presence(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
        ) -> $crate::vfs::__delegate_support::XattrPresence {
            ($target).xattr_presence(cx)
        }

        fn posix_acl_presence(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
        ) -> $crate::vfs::__delegate_support::XattrPresence {
            ($target).posix_acl_presence(cx)
        }

        fn install_open_handle_oracle(
            &$self,
            oracle: $crate::vfs::__delegate_support::OpenHandleOracle,
        ) {
            ($target).install_open_handle_oracle(oracle);
        }

        fn pin_lookup_inode(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            attr: &$crate::vfs::__delegate_support::InodeAttr,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::LookupPin> {
            ($target).pin_lookup_inode(cx, attr)
        }

        fn finalize_unlinked_inode(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<bool> {
            ($target).finalize_unlinked_inode(cx, scope, ino)
        }

        fn getattr(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::InodeAttr> {
            ($target).getattr(cx, scope, ino)
        }

        fn directory_has_name_aliases(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<bool> {
            ($target).directory_has_name_aliases(cx, scope, parent)
        }

        fn lookup(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            name: &$crate::vfs::__delegate_support::OsStr,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::InodeAttr> {
            ($target).lookup(cx, scope, parent, name)
        }

        fn readdir(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            offset: u64,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::ReaddirPage> {
            ($target).readdir(cx, scope, ino, offset)
        }

        fn read(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            offset: u64,
            size: u32,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).read(cx, scope, ino, offset, size)
        }

        fn open(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            flags: i32,
        ) -> $crate::vfs::__delegate_support::Result<(u64, u32)> {
            ($target).open(cx, scope, ino, flags)
        }

        fn requires_stateful_open(&$self) -> bool {
            ($target).requires_stateful_open()
        }

        fn supports_posix_acl(&$self) -> bool {
            ($target).supports_posix_acl()
        }

        fn readlink(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).readlink(cx, scope, ino)
        }

        fn statfs(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::FsStat> {
            ($target).statfs(cx, scope, ino)
        }

        fn listxattr(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<::std::string::String>> {
            ($target).listxattr(cx, ino)
        }

        fn getxattr(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            name: &str,
        ) -> $crate::vfs::__delegate_support::Result<::std::option::Option<::std::vec::Vec<u8>>> {
            ($target).getxattr(cx, ino, name)
        }

        fn setxattr(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            name: &str,
            value: &[u8],
            mode: $crate::vfs::__delegate_support::XattrSetMode,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).setxattr(cx, scope, ino, name, value, mode)
        }

        fn removexattr(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            name: &str,
        ) -> $crate::vfs::__delegate_support::Result<bool> {
            ($target).removexattr(cx, scope, ino, name)
        }

        fn create(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            name: &$crate::vfs::__delegate_support::OsStr,
            mode: u16,
            uid: u32,
            gid: u32,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::InodeAttr> {
            ($target).create(cx, scope, parent, name, mode, uid, gid)
        }

        fn create_open(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            name: &$crate::vfs::__delegate_support::OsStr,
            mode: u16,
            uid: u32,
            gid: u32,
            flags: i32,
        ) -> $crate::vfs::__delegate_support::Result<(
            $crate::vfs::__delegate_support::InodeAttr,
            u64,
            u32,
        )> {
            ($target).create_open(cx, scope, parent, name, mode, uid, gid, flags)
        }

        fn tmpfile(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            mode: u16,
            uid: u32,
            gid: u32,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::InodeAttr> {
            ($target).tmpfile(cx, scope, parent, mode, uid, gid)
        }

        fn tmpfile_with_flags(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            mode: u16,
            uid: u32,
            gid: u32,
            flags: i32,
        ) -> $crate::vfs::__delegate_support::Result<(
            $crate::vfs::__delegate_support::InodeAttr,
            u64,
            u32,
        )> {
            ($target).tmpfile_with_flags(cx, scope, parent, mode, uid, gid, flags)
        }

        fn touch_atime(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            now: $crate::vfs::__delegate_support::SystemTime,
            strict: bool,
        ) -> $crate::vfs::__delegate_support::Result<bool> {
            ($target).touch_atime(cx, scope, ino, now, strict)
        }

        fn mkdir(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            name: &$crate::vfs::__delegate_support::OsStr,
            mode: u16,
            uid: u32,
            gid: u32,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::InodeAttr> {
            ($target).mkdir(cx, scope, parent, name, mode, uid, gid)
        }

        fn unlink(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            name: &$crate::vfs::__delegate_support::OsStr,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).unlink(cx, scope, parent, name)
        }

        fn rmdir(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            name: &$crate::vfs::__delegate_support::OsStr,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).rmdir(cx, scope, parent, name)
        }

        fn rename(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            name: &$crate::vfs::__delegate_support::OsStr,
            new_parent: $crate::vfs::__delegate_support::InodeNumber,
            new_name: &$crate::vfs::__delegate_support::OsStr,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).rename(cx, scope, parent, name, new_parent, new_name)
        }

        fn rename2(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            name: &$crate::vfs::__delegate_support::OsStr,
            new_parent: $crate::vfs::__delegate_support::InodeNumber,
            new_name: &$crate::vfs::__delegate_support::OsStr,
            flags: u32,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).rename2(cx, scope, parent, name, new_parent, new_name, flags)
        }

        fn rename2_with_owner(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            name: &$crate::vfs::__delegate_support::OsStr,
            new_parent: $crate::vfs::__delegate_support::InodeNumber,
            new_name: &$crate::vfs::__delegate_support::OsStr,
            flags: u32,
            owner: (u32, u32),
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).rename2_with_owner(
                cx, scope, parent, name, new_parent, new_name, flags, owner,
            )
        }

        fn write(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            offset: u64,
            data: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<u32> {
            ($target).write(cx, scope, ino, offset, data)
        }

        fn copy_file_range(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino_in: $crate::vfs::__delegate_support::InodeNumber,
            offset_in: u64,
            ino_out: $crate::vfs::__delegate_support::InodeNumber,
            offset_out: u64,
            len: u64,
        ) -> $crate::vfs::__delegate_support::Result<u64> {
            ($target).copy_file_range(cx, scope, ino_in, offset_in, ino_out, offset_out, len)
        }

        fn link(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            new_parent: $crate::vfs::__delegate_support::InodeNumber,
            new_name: &$crate::vfs::__delegate_support::OsStr,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::InodeAttr> {
            ($target).link(cx, scope, ino, new_parent, new_name)
        }

        fn symlink(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            name: &$crate::vfs::__delegate_support::OsStr,
            target: &$crate::vfs::__delegate_support::Path,
            uid: u32,
            gid: u32,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::InodeAttr> {
            ($target).symlink(cx, scope, parent, name, target, uid, gid)
        }

        fn fallocate(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            offset: u64,
            length: u64,
            mode: i32,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).fallocate(cx, scope, ino, offset, length, mode)
        }

        fn fiemap(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            start: u64,
            length: u64,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<$crate::vfs::__delegate_support::FiemapExtent>> {
            ($target).fiemap(cx, scope, ino, start, length)
        }

        fn lseek(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            offset: u64,
            whence: $crate::vfs::__delegate_support::SeekWhence,
        ) -> $crate::vfs::__delegate_support::Result<u64> {
            ($target).lseek(cx, scope, ino, offset, whence)
        }

        fn get_inode_fsxattr(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::FsxattrInfo> {
            ($target).get_inode_fsxattr(cx, scope, ino)
        }

        fn set_inode_fsxattr(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            fsxattr: $crate::vfs::__delegate_support::FsxattrInfo,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).set_inode_fsxattr(cx, scope, ino, fsxattr)
        }

        fn get_inode_flags(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<u32> {
            ($target).get_inode_flags(cx, scope, ino)
        }

        fn get_inode_state(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<u32> {
            ($target).get_inode_state(cx, scope, ino)
        }

        fn precache_extents(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).precache_extents(cx, scope, ino)
        }

        fn clear_extent_status_cache(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).clear_extent_status_cache(cx, scope, ino)
        }

        fn get_inode_generation(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<u32> {
            ($target).get_inode_generation(cx, scope, ino)
        }

        fn set_inode_generation(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            generation: u32,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).set_inode_generation(cx, scope, ino, generation)
        }

        fn get_encryption_policy_v1(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<[u8; 12]> {
            ($target).get_encryption_policy_v1(cx, scope, ino)
        }

        fn get_encryption_policy_ex(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<(u8, ::std::vec::Vec<u8>)> {
            ($target).get_encryption_policy_ex(cx, scope, ino)
        }

        fn get_fs_label(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).get_fs_label(cx, scope)
        }

        fn set_fs_label(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            label: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).set_fs_label(cx, scope, label)
        }

        fn fs_uuid(&$self) -> $crate::vfs::__delegate_support::Result<[u8; 16]> {
            ($target).fs_uuid()
        }

        fn fs_sysfs_path(&$self) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).fs_sysfs_path()
        }

        fn get_btrfs_fs_info(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).get_btrfs_fs_info(cx, scope)
        }

        fn get_btrfs_features(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).get_btrfs_features(cx, scope)
        }

        fn get_btrfs_supported_features(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).get_btrfs_supported_features(cx, scope)
        }

        fn get_btrfs_space_info(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            space_slots: u64,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).get_btrfs_space_info(cx, scope, space_slots)
        }

        fn set_btrfs_features(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            feature_flags: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).set_btrfs_features(cx, scope, feature_flags)
        }

        fn sync_fs(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).sync_fs(cx, scope)
        }

        fn btrfs_start_sync(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<u64> {
            ($target).btrfs_start_sync(cx, scope)
        }

        fn btrfs_wait_sync(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            transid: u64,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_wait_sync(cx, scope, transid)
        }

        fn btrfs_set_default_subvol(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            treeid: u64,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_set_default_subvol(cx, scope, treeid)
        }

        fn btrfs_start_transaction(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_start_transaction(cx, scope)
        }

        fn btrfs_end_transaction(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_end_transaction(cx, scope)
        }

        fn btrfs_ino_lookup(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            treeid: u64,
            objectid: u64,
        ) -> $crate::vfs::__delegate_support::Result<(u64, ::std::vec::Vec<u8>)> {
            ($target).btrfs_ino_lookup(cx, scope, treeid, objectid)
        }

        fn get_btrfs_dev_info(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            devid_in: u64,
            uuid_in: [u8; 16],
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).get_btrfs_dev_info(cx, scope, devid_in, uuid_in)
        }

        fn get_subvol_flags(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<u64> {
            ($target).get_subvol_flags(cx, scope, ino)
        }

        fn set_subvol_flags(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            flags: u64,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).set_subvol_flags(cx, scope, ino, flags)
        }

        fn btrfs_get_dev_stats(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            devid: u64,
            flags: u64,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_get_dev_stats(cx, scope, devid, flags)
        }

        fn btrfs_get_subvol_info(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_get_subvol_info(cx, scope, ino)
        }

        fn btrfs_tree_search(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            key: $crate::vfs::__delegate_support::BtrfsTreeSearchKey,
        ) -> $crate::vfs::__delegate_support::Result<(u32, ::std::vec::Vec<u8>)> {
            ($target).btrfs_tree_search(cx, scope, key)
        }

        fn btrfs_tree_search_v2(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_tree_search_v2(cx, scope, args)
        }

        fn get_btrfs_ino_paths(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            inum: u64,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).get_btrfs_ino_paths(cx, scope, inum)
        }

        fn btrfs_ino_lookup_user(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            treeid: u64,
            dirid: u64,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_ino_lookup_user(cx, scope, treeid, dirid)
        }

        fn btrfs_get_subvol_rootref(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_get_subvol_rootref(cx, scope, args)
        }

        fn btrfs_scrub_start(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            devid: u64,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_scrub_start(cx, scope, devid)
        }

        fn btrfs_scrub_cancel(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_scrub_cancel(cx, scope)
        }

        fn btrfs_scrub_progress(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            devid: u64,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_scrub_progress(cx, scope, devid)
        }

        fn btrfs_defrag_range(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            fh: u64,
            start: u64,
            len: u64,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_defrag_range(cx, scope, fh, start, len)
        }

        fn btrfs_snap_create(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            source: $crate::vfs::__delegate_support::InodeNumber,
            uid: u32,
            vol_args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_snap_create(cx, scope, parent, source, uid, vol_args)
        }

        fn btrfs_snap_destroy(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            uid: u32,
            vol_args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<(
            $crate::vfs::__delegate_support::InodeNumber,
            ::std::vec::Vec<u8>,
        )> {
            ($target).btrfs_snap_destroy(cx, scope, parent, uid, vol_args)
        }

        fn btrfs_encoded_write(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: u64,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<usize> {
            ($target).btrfs_encoded_write(cx, scope, ino, args)
        }

        fn btrfs_defrag(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: u64,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_defrag(cx, scope, ino)
        }

        fn btrfs_scan_dev(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_scan_dev(cx, scope, args)
        }

        fn btrfs_send(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            args: &[u8],
            caller_pid: u32,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_send(cx, scope, args, caller_pid)
        }

        fn btrfs_set_received_subvol(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_set_received_subvol(cx, scope, args)
        }

        fn btrfs_balance_start(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_balance_start(cx, scope, args)
        }

        fn btrfs_balance_ctl(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            cmd: i32,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_balance_ctl(cx, scope, cmd)
        }

        fn btrfs_balance_progress(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_balance_progress(cx, scope)
        }

        fn btrfs_get_fslabel(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_get_fslabel(cx, scope)
        }

        fn get_btrfs_logical_ino_v2(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            logical: u64,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).get_btrfs_logical_ino_v2(cx, scope, logical, args)
        }

        fn get_btrfs_logical_ino(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            logical: u64,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).get_btrfs_logical_ino(cx, scope, logical)
        }

        fn btrfs_resize(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_resize(cx, scope, args)
        }

        fn btrfs_dev_replace(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_dev_replace(cx, scope, args)
        }

        fn btrfs_forget_dev(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_forget_dev(cx, scope, args)
        }

        fn btrfs_set_fslabel(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_set_fslabel(cx, scope, args)
        }

        fn btrfs_file_extent_same(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: u64,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_file_extent_same(cx, scope, ino, args)
        }

        fn btrfs_subvol_create(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            umask: u16,
            uid: u32,
            gid: u32,
            vol_args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_subvol_create(cx, scope, parent, umask, uid, gid, vol_args)
        }

        fn get_quota_info(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::QuotaInfo> {
            ($target).get_quota_info(cx, scope)
        }

        fn btrfs_wait_quota_rescan(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_wait_quota_rescan(cx, scope)
        }

        fn btrfs_quota_rescan_status(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_quota_rescan_status(cx, scope)
        }

        fn btrfs_start_quota_rescan(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            flags: u64,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_start_quota_rescan(cx, scope, flags)
        }

        fn btrfs_quota_control(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            cmd: u64,
            status: u64,
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_quota_control(cx, scope, cmd, status)
        }

        fn btrfs_assign_qgroup(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            assign: u64,
            src: u64,
            dst: u64,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_assign_qgroup(cx, scope, assign, src, dst)
        }

        fn btrfs_create_qgroup(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            create: u64,
            qgroupid: u64,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_create_qgroup(cx, scope, create, qgroupid)
        }

        fn btrfs_limit_qgroup(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            limit: $crate::vfs::__delegate_support::BtrfsQgroupLimitRequest,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_limit_qgroup(cx, scope, limit)
        }

        fn btrfs_rm_dev_v2(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            vol_args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_rm_dev_v2(cx, scope, vol_args)
        }

        fn btrfs_snap_destroy_v2(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            uid: u32,
            vol_args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<(
            $crate::vfs::__delegate_support::InodeNumber,
            ::std::vec::Vec<u8>,
        )> {
            ($target).btrfs_snap_destroy_v2(cx, scope, parent, uid, vol_args)
        }

        fn btrfs_encoded_read(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: u64,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<::std::vec::Vec<u8>> {
            ($target).btrfs_encoded_read(cx, scope, ino, args)
        }

        fn btrfs_add_dev(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            vol_args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_add_dev(cx, scope, vol_args)
        }

        fn btrfs_rm_dev(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            vol_args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).btrfs_rm_dev(cx, scope, vol_args)
        }

        fn set_inode_flags(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            flags: u32,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).set_inode_flags(cx, scope, ino, flags)
        }

        fn trim_range(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            start: u64,
            len: u64,
            min_len: u64,
        ) -> $crate::vfs::__delegate_support::Result<u64> {
            ($target).trim_range(cx, scope, start, len, min_len)
        }

        fn mknod(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            parent: $crate::vfs::__delegate_support::InodeNumber,
            name: &$crate::vfs::__delegate_support::OsStr,
            mode: u16,
            rdev: u32,
            uid: u32,
            gid: u32,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::InodeAttr> {
            ($target).mknod(cx, scope, parent, name, mode, rdev, uid, gid)
        }

        fn move_ext(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            donor_fd: u32,
            orig_start: u64,
            donor_start: u64,
            len: u64,
        ) -> $crate::vfs::__delegate_support::Result<u64> {
            ($target).move_ext(cx, scope, ino, donor_fd, orig_start, donor_start, len)
        }

        fn clone_file(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            dest_ino: $crate::vfs::__delegate_support::InodeNumber,
            src_ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).clone_file(cx, scope, dest_ino, src_ino)
        }

        fn clone_file_range(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            dest_ino: $crate::vfs::__delegate_support::InodeNumber,
            src_ino: $crate::vfs::__delegate_support::InodeNumber,
            src_offset: u64,
            src_length: u64,
            dest_offset: u64,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).clone_file_range(
                cx,
                scope,
                dest_ino,
                src_ino,
                src_offset,
                src_length,
                dest_offset,
            )
        }

        fn register_move_ext_donor_fd(
            &$self,
            donor_fd: u32,
            donor_ino: $crate::vfs::__delegate_support::InodeNumber,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).register_move_ext_donor_fd(donor_fd, donor_ino)
        }

        fn unregister_move_ext_donor_fd(&$self, donor_fd: u32) {
            ($target).unregister_move_ext_donor_fd(donor_fd);
        }

        fn ext4_group_extend(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).ext4_group_extend(cx, scope, args)
        }

        fn ext4_resize_fs(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).ext4_resize_fs(cx, scope, args)
        }

        fn ext4_group_add(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            args: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).ext4_group_add(cx, scope, args)
        }

        fn ext4_alloc_da_blks(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: u64,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).ext4_alloc_da_blks(cx, scope, ino)
        }

        fn ext4_migrate(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: u64,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).ext4_migrate(cx, scope, ino)
        }

        fn ext4_swap_boot(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: u64,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).ext4_swap_boot(cx, scope, ino)
        }

        fn fs_shutdown(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            flags: &[u8],
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).fs_shutdown(cx, scope, flags)
        }

        fn fs_freeze(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<i32> {
            ($target).fs_freeze(cx, scope)
        }

        fn fs_thaw(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).fs_thaw(cx, scope)
        }

        fn get_block_size(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<u32> {
            ($target).get_block_size(cx, scope)
        }

        fn setattr(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            attrs: &$crate::vfs::__delegate_support::SetAttrRequest,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::InodeAttr> {
            ($target).setattr(cx, scope, ino, attrs)
        }

        fn flush(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            fh: u64,
            lock_owner: u64,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).flush(cx, scope, ino, fh, lock_owner)
        }

        fn release(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            request: $crate::vfs::__delegate_support::ReleaseRequest,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).release(cx, scope, request)
        }

        fn fsync(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            fh: u64,
            datasync: bool,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).fsync(cx, scope, ino, fh, datasync)
        }

        fn fsyncdir(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
            ino: $crate::vfs::__delegate_support::InodeNumber,
            fh: u64,
            datasync: bool,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).fsyncdir(cx, scope, ino, fh, datasync)
        }

        fn begin_request_scope(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            op: $crate::vfs::__delegate_support::RequestOp,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::RequestScope> {
            ($target).begin_request_scope(cx, op)
        }

        fn end_request_scope(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            op: $crate::vfs::__delegate_support::RequestOp,
            scope: $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).end_request_scope(cx, op, scope)
        }

        fn commit_request_scope(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: &mut $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::CommitSeq> {
            ($target).commit_request_scope(cx, scope)
        }

        fn supports_writeback_batch(&$self) -> bool {
            ($target).supports_writeback_batch()
        }

        fn writeback_batch_max_bytes(&$self) -> Option<usize> {
            ($target).writeback_batch_max_bytes()
        }

        fn begin_writeback_batch_scope(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::RequestScope> {
            ($target).begin_writeback_batch_scope(cx)
        }

        fn commit_writeback_batch_scope(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<$crate::vfs::__delegate_support::CommitSeq> {
            ($target).commit_writeback_batch_scope(cx, scope)
        }

        fn abort_writeback_batch_scope(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
            scope: $crate::vfs::__delegate_support::RequestScope,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).abort_writeback_batch_scope(cx, scope)
        }

        fn default_commit_interval(&$self) -> Option<$crate::vfs::__delegate_support::Duration> {
            ($target).default_commit_interval()
        }

        fn periodic_commit(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
        ) -> $crate::vfs::__delegate_support::Result<bool> {
            ($target).periodic_commit(cx)
        }

        fn flush_on_destroy(
            &$self,
            cx: &$crate::vfs::__delegate_support::Cx,
        ) -> $crate::vfs::__delegate_support::Result<()> {
            ($target).flush_on_destroy(cx)
        }
    };
}

#[cfg(test)]
mod copy_file_range_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// `RequestOp::ALL` must be the opcode space exactly once each, in order.
    ///
    /// The array's length is already tied to `COUNT`, so an ADDED variant is a
    /// compile error. This covers the two mistakes the length cannot see: a
    /// variant listed twice (which keeps the length right while dropping
    /// another one) and a reordering. Both would make `ALL` claim complete
    /// coverage while an opcode is missing — the same class of silent gap
    /// bd-i353e exists to close.
    #[test]
    fn request_op_all_is_the_opcode_space_exactly_once_in_order() {
        for (i, op) in RequestOp::ALL.iter().enumerate() {
            assert_eq!(
                op.as_index(),
                i,
                "RequestOp::ALL[{i}] is {op:?}, whose dense index is {}; ALL must \
                 list every variant once in declaration order, or anything \
                 iterating it silently skips an opcode",
                op.as_index()
            );
        }
    }

    struct DefaultXattrFsOpsFixture;

    impl FsOps for DefaultXattrFsOpsFixture {
        fn getattr(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            ino: InodeNumber,
        ) -> ffs_error::Result<InodeAttr> {
            if ino != InodeNumber(1) {
                return Err(FfsError::NotFound(format!("inode {ino}")));
            }

            Ok(InodeAttr {
                ino,
                size: 4096,
                blocks: 8,
                atime: SystemTime::UNIX_EPOCH,
                mtime: SystemTime::UNIX_EPOCH,
                ctime: SystemTime::UNIX_EPOCH,
                crtime: SystemTime::UNIX_EPOCH,
                kind: FileType::Directory,
                perm: 0o755,
                nlink: 2,
                uid: 0,
                gid: 0,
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
            name: &OsStr,
        ) -> ffs_error::Result<InodeAttr> {
            Err(FfsError::NotFound(name.to_string_lossy().into_owned()))
        }

        fn readdir(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _offset: u64,
        ) -> ffs_error::Result<ReaddirPage> {
            Err(FfsError::UnsupportedFeature(
                "readdir fixture path is not supported".to_owned(),
            ))
        }

        fn read(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _offset: u64,
            _size: u32,
        ) -> ffs_error::Result<Vec<u8>> {
            Err(FfsError::UnsupportedFeature(
                "read fixture path is not supported".to_owned(),
            ))
        }

        fn readlink(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<Vec<u8>> {
            Err(FfsError::UnsupportedFeature(
                "readlink fixture path is not supported".to_owned(),
            ))
        }
    }

    #[test]
    fn listxattr_default_propagates_missing_inode() {
        let fs = DefaultXattrFsOpsFixture;
        let cx = Cx::for_testing();
        let err = fs.listxattr(&cx, InodeNumber(99)).unwrap_err();

        assert!(matches!(&err, FfsError::NotFound(_)));
        assert_eq!(err.to_errno(), libc::ENOENT);
    }

    #[test]
    fn getxattr_default_propagates_missing_inode() {
        let fs = DefaultXattrFsOpsFixture;
        let cx = Cx::for_testing();
        let err = fs.getxattr(&cx, InodeNumber(99), "user.test").unwrap_err();

        assert!(matches!(&err, FfsError::NotFound(_)));
        assert_eq!(err.to_errno(), libc::ENOENT);
    }

    #[test]
    fn seek_whence_from_raw_valid_values() {
        assert_eq!(SeekWhence::from_raw(0), Some(SeekWhence::Set));
        assert_eq!(SeekWhence::from_raw(1), Some(SeekWhence::Cur));
        assert_eq!(SeekWhence::from_raw(2), Some(SeekWhence::End));
        assert_eq!(SeekWhence::from_raw(3), Some(SeekWhence::Data));
        assert_eq!(SeekWhence::from_raw(4), Some(SeekWhence::Hole));
    }

    #[test]
    fn seek_whence_from_raw_invalid_values() {
        assert_eq!(SeekWhence::from_raw(-1), None);
        assert_eq!(SeekWhence::from_raw(5), None);
        assert_eq!(SeekWhence::from_raw(100), None);
        assert_eq!(SeekWhence::from_raw(i32::MAX), None);
        assert_eq!(SeekWhence::from_raw(i32::MIN), None);
    }

    #[test]
    fn request_op_is_write_true_for_mutating_ops() {
        use RequestOp::*;
        let write_ops = [
            Create,
            Mkdir,
            Unlink,
            Rmdir,
            Rename,
            Link,
            Symlink,
            Fallocate,
            Setattr,
            Setxattr,
            Removexattr,
            Write,
            RepairWriteback,
            IoctlWrite,
            Fsync,
            Fsyncdir,
        ];
        for op in write_ops {
            assert!(op.is_write(), "{op:?} should be a write op");
        }
    }

    #[test]
    fn request_op_is_write_false_for_read_ops() {
        use RequestOp::*;
        let read_ops = [
            Getattr, Statfs, Getxattr, Lookup, Listxattr, Flush, Open, Release, Opendir, Read,
            Readdir, Readlink, Lseek, IoctlRead,
        ];
        for op in read_ops {
            assert!(!op.is_write(), "{op:?} should NOT be a write op");
        }
    }

    #[test]
    fn request_op_is_metadata_write_true_for_metadata_ops() {
        use RequestOp::*;
        let metadata_ops = [
            Create,
            Mkdir,
            Unlink,
            Rmdir,
            Rename,
            Link,
            Symlink,
            Setattr,
            Setxattr,
            Removexattr,
            IoctlWrite,
        ];
        for op in metadata_ops {
            assert!(op.is_metadata_write(), "{op:?} should be a metadata write");
        }
    }

    #[test]
    fn request_op_is_metadata_write_false_for_data_ops() {
        use RequestOp::*;
        assert!(!Write.is_metadata_write(), "Write is data, not metadata");
        assert!(
            !Fallocate.is_metadata_write(),
            "Fallocate is data, not metadata"
        );
        assert!(!RepairWriteback.is_metadata_write());
        assert!(!Fsync.is_metadata_write());
        assert!(!Fsyncdir.is_metadata_write());
    }

    // ── ranges_overlap: copy_file_range overlap detection ────────────────

    #[test]
    fn ranges_overlap_disjoint() {
        assert!(!ranges_overlap(0, 10, 20, 10));
        assert!(!ranges_overlap(20, 10, 0, 10));
    }

    #[test]
    fn ranges_overlap_adjacent() {
        assert!(!ranges_overlap(0, 10, 10, 10));
        assert!(!ranges_overlap(10, 10, 0, 10));
    }

    #[test]
    fn ranges_overlap_partial() {
        assert!(ranges_overlap(0, 15, 10, 10));
        assert!(ranges_overlap(10, 10, 0, 15));
    }

    #[test]
    fn ranges_overlap_contained() {
        assert!(ranges_overlap(0, 100, 10, 10));
        assert!(ranges_overlap(10, 10, 0, 100));
    }

    #[test]
    fn ranges_overlap_zero_length() {
        assert!(!ranges_overlap(0, 0, 0, 10));
        assert!(!ranges_overlap(0, 10, 0, 0));
        assert!(!ranges_overlap(0, 0, 0, 0));
    }

    #[test]
    fn ranges_overlap_same() {
        assert!(ranges_overlap(10, 10, 10, 10));
    }

    // ── SeekWhence::from_raw: whence value parsing ───────────────────────

    #[test]
    fn seek_whence_from_raw_known_values() {
        assert_eq!(SeekWhence::from_raw(0), Some(SeekWhence::Set));
        assert_eq!(SeekWhence::from_raw(1), Some(SeekWhence::Cur));
        assert_eq!(SeekWhence::from_raw(2), Some(SeekWhence::End));
        assert_eq!(SeekWhence::from_raw(3), Some(SeekWhence::Data));
        assert_eq!(SeekWhence::from_raw(4), Some(SeekWhence::Hole));
    }

    #[test]
    fn seek_whence_from_raw_unknown_returns_none() {
        assert!(SeekWhence::from_raw(-1).is_none());
        assert!(SeekWhence::from_raw(5).is_none());
        assert!(SeekWhence::from_raw(999).is_none());
    }

    // ── DirEntry::name_str: lossy UTF-8 conversion ───────────────────────

    #[test]
    fn dir_entry_name_str_ascii() {
        let entry = DirEntry {
            ino: InodeNumber(2),
            offset: 0,
            kind: FileType::RegularFile,
            name: b"hello.txt".to_vec(),
        };
        assert_eq!(entry.name_str(), "hello.txt");
    }

    #[test]
    fn dir_entry_name_str_utf8() {
        let entry = DirEntry {
            ino: InodeNumber(3),
            offset: 0,
            kind: FileType::Directory,
            name: "日本語.dir".as_bytes().to_vec(),
        };
        assert_eq!(entry.name_str(), "日本語.dir");
    }

    #[test]
    fn dir_entry_name_str_invalid_utf8_lossy() {
        let entry = DirEntry {
            ino: InodeNumber(4),
            offset: 0,
            kind: FileType::RegularFile,
            name: vec![0xFF, 0xFE, b'.', b't', b'x', b't'],
        };
        let name = entry.name_str();
        assert!(name.contains(".txt"), "should preserve valid suffix");
        assert!(name.contains('\u{FFFD}'), "should contain replacement char");
    }
}

#[cfg(test)]
mod getattr_batch_tests {
    use super::*;

    fn attr_for(ino: InodeNumber) -> InodeAttr {
        InodeAttr {
            ino,
            size: ino.0,
            blocks: 8,
            atime: SystemTime::UNIX_EPOCH,
            mtime: SystemTime::UNIX_EPOCH,
            ctime: SystemTime::UNIX_EPOCH,
            crtime: SystemTime::UNIX_EPOCH,
            kind: FileType::Directory,
            perm: 0o755,
            nlink: 2,
            uid: 0,
            gid: 0,
            rdev: 0,
            blksize: 4096,
            generation: 1,
        }
    }

    #[derive(Default)]
    struct CountingFs {
        batches: std::sync::atomic::AtomicUsize,
        oracles: std::sync::atomic::AtomicUsize,
        finalizes: std::sync::atomic::AtomicUsize,
    }

    impl FsOps for CountingFs {
        fn install_open_handle_oracle(&self, _oracle: OpenHandleOracle) {
            self.oracles
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        fn finalize_unlinked_inode(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<bool> {
            self.finalizes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(true)
        }

        fn getattr(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            ino: InodeNumber,
        ) -> ffs_error::Result<InodeAttr> {
            if ino.0 == 13 {
                return Err(FfsError::NotFound("13".into()));
            }
            Ok(attr_for(ino))
        }

        fn getattr_batch(
            &self,
            cx: &Cx,
            scope: &mut RequestScope,
            inos: &[InodeNumber],
        ) -> Vec<ffs_error::Result<InodeAttr>> {
            self.batches
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            inos.iter()
                .map(|ino| self.getattr(cx, scope, *ino))
                .collect()
        }

        fn lookup(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _parent: InodeNumber,
            name: &OsStr,
        ) -> ffs_error::Result<InodeAttr> {
            Err(FfsError::NotFound(name.to_string_lossy().into_owned()))
        }

        fn readdir(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _offset: u64,
        ) -> ffs_error::Result<ReaddirPage> {
            Err(FfsError::UnsupportedFeature(
                "readdir fixture path is not supported".to_owned(),
            ))
        }

        fn read(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _offset: u64,
            _size: u32,
        ) -> ffs_error::Result<Vec<u8>> {
            Err(FfsError::UnsupportedFeature(
                "read fixture path is not supported".to_owned(),
            ))
        }

        fn readlink(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<Vec<u8>> {
            Err(FfsError::UnsupportedFeature(
                "readlink fixture path is not supported".to_owned(),
            ))
        }
    }

    struct DefaultOnlyFs;

    impl FsOps for DefaultOnlyFs {
        fn getattr(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            ino: InodeNumber,
        ) -> ffs_error::Result<InodeAttr> {
            Ok(attr_for(ino))
        }

        fn lookup(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _parent: InodeNumber,
            name: &OsStr,
        ) -> ffs_error::Result<InodeAttr> {
            Err(FfsError::NotFound(name.to_string_lossy().into_owned()))
        }

        fn readdir(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _offset: u64,
        ) -> ffs_error::Result<ReaddirPage> {
            Err(FfsError::UnsupportedFeature(
                "readdir fixture path is not supported".to_owned(),
            ))
        }

        fn read(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _offset: u64,
            _size: u32,
        ) -> ffs_error::Result<Vec<u8>> {
            Err(FfsError::UnsupportedFeature(
                "read fixture path is not supported".to_owned(),
            ))
        }

        fn readlink(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<Vec<u8>> {
            Err(FfsError::UnsupportedFeature(
                "readlink fixture path is not supported".to_owned(),
            ))
        }
    }

    /// bd-xfe7z: the DEFAULT batch must be indistinguishable from looping
    /// `getattr`, so a filesystem that does not override it behaves exactly as
    /// before. The safety argument for the readdirplus change rests on this --
    /// it isolates SCOPE overhead precisely because the ops layer does the same
    /// work either way.
    #[test]
    fn the_default_batch_matches_looping_getattr_bd_xfe7z() {
        let cx = Cx::for_testing();
        let fs = DefaultOnlyFs;
        let mut scope = RequestScope::default();
        let inos = [InodeNumber(7), InodeNumber(2), InodeNumber(99)];
        let batched = fs.getattr_batch(&cx, &mut scope, &inos);
        assert_eq!(batched.len(), inos.len(), "one result per requested inode");
        for (result, ino) in batched.iter().zip(inos) {
            assert_eq!(
                result.as_ref().expect("ok").size,
                ino.0,
                "results must come back IN THE ORDER REQUESTED; readdirplus zips \
                 them against its entries by index"
            );
        }
    }

    /// One unreadable inode must not discard the others. That is why this
    /// returns `Vec<Result<_>>` and not `Result<Vec<_>>`: readdirplus skips the
    /// bad entry and still replies with the rest, exactly as the per-entry path
    /// did.
    #[test]
    fn one_failing_inode_does_not_discard_the_batch_bd_xfe7z() {
        let cx = Cx::for_testing();
        let fs = CountingFs::default();
        let mut scope = RequestScope::default();
        let batched = fs.getattr_batch(
            &cx,
            &mut scope,
            &[InodeNumber(1), InodeNumber(13), InodeNumber(5)],
        );
        assert!(batched[0].is_ok());
        assert!(batched[1].is_err(), "inode 13 must fail");
        assert!(batched[2].is_ok(), "a later inode must still be filled");
    }

    /// THE TRAP THAT COST A DAY. The production mount passes `Box<Arc<OpenFs>>`,
    /// so a method the blanket `impl FsOps for Arc<T>` does not forward silently
    /// resolves to the trait DEFAULT -- correct-looking, and not what the
    /// filesystem implements. `xattr_presence` shipped that way and the scan it
    /// was written for never ran in production.
    #[test]
    fn arc_forwards_getattr_batch_rather_than_taking_the_default_bd_xfe7z() {
        let cx = Cx::for_testing();
        let fs = std::sync::Arc::new(CountingFs::default());
        let mut scope = RequestScope::default();
        let _ = FsOps::getattr_batch(&fs, &cx, &mut scope, &[InodeNumber(1), InodeNumber(2)]);
        assert_eq!(
            fs.batches.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "Arc must forward to the implementor's getattr_batch; 0 means it fell \
             through to the trait default and the override is dead in production"
        );
    }

    /// bd-90aey, the same trap: the orphan-on-unlink oracle and its finalize
    /// were not forwarded through `Arc`, so on the production mount unlink and
    /// rename-overwrite freed inodes the client still held open.
    #[test]
    fn arc_forwards_the_orphan_oracle_and_finalize_bd_90aey() {
        let cx = Cx::for_testing();
        let fs = std::sync::Arc::new(CountingFs::default());
        FsOps::install_open_handle_oracle(&fs, std::sync::Arc::new(|_| 1));
        assert!(
            FsOps::finalize_unlinked_inode(&fs, &cx, &mut RequestScope::default(), InodeNumber(12))
                .expect("finalize")
        );
        assert_eq!(fs.oracles.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(fs.finalizes.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
}

#[cfg(test)]
#[allow(clippy::too_many_lines)]
mod fs_ops_wrapper_completeness_pins {
    use super::*;
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    fn extract_fn_names(block: &str, indent: &str) -> BTreeSet<String> {
        let prefix = format!("\n{indent}fn ");
        let mut names = BTreeSet::new();
        let mut rest = block;
        while let Some(pos) = rest.find(&prefix) {
            let after = &rest[pos + prefix.len()..];
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            let method_name = &after[..end];
            assert!(
                !method_name.is_empty(),
                "empty fn identifier in {prefix:?} scan"
            );
            assert!(
                names.insert(method_name.to_owned()),
                "duplicate FsOps method `{method_name}` in scanned block"
            );
            rest = &after[end..];
        }
        names
    }

    #[test]
    fn arc_and_delegate_macro_forward_every_single_fsops_method() {
        let source = include_str!("vfs.rs");
        let trait_start = source
            .find("\npub trait FsOps: Send + Sync {\n")
            .expect("pub trait FsOps header must exist");
        let trait_tail = &source[trait_start + 1..];
        let trait_end = trait_tail
            .find("\n}\n")
            .expect("pub trait FsOps closing brace must exist");
        let trait_block = &trait_tail[..trait_end];

        let arc_start = source
            .find("\nimpl<T: FsOps + ?Sized> FsOps for Arc<T> {\n")
            .expect("impl FsOps for Arc<T> header must exist");
        let arc_tail = &source[arc_start + 1..];
        let arc_end = arc_tail
            .find("\n}\n")
            .expect("impl FsOps for Arc<T> closing brace must exist");
        let arc_block = &arc_tail[..arc_end];

        let macro_start = source
            .find("\nmacro_rules! delegate_fs_ops {\n")
            .expect("macro_rules! delegate_fs_ops header must exist");
        let macro_tail = &source[macro_start + 1..];
        let macro_end = macro_tail
            .find("\n}\n")
            .expect("macro_rules! delegate_fs_ops closing brace must exist");
        let macro_block = &macro_tail[..macro_end];

        let trait_methods = extract_fn_names(trait_block, "    ");
        let arc_methods = extract_fn_names(arc_block, "    ");
        let macro_methods = extract_fn_names(macro_block, "        ");

        assert!(
            trait_methods.len() >= 132,
            "expected at least 132 FsOps trait methods, found {}",
            trait_methods.len()
        );

        let missing_arc: Vec<_> = trait_methods.difference(&arc_methods).cloned().collect();
        let extra_arc: Vec<_> = arc_methods.difference(&trait_methods).cloned().collect();
        assert!(
            missing_arc.is_empty() && extra_arc.is_empty(),
            "impl FsOps for Arc<T> drifted from trait FsOps! \
             missing_from_arc={missing_arc:?}, extra_in_arc={extra_arc:?}"
        );

        let missing_macro: Vec<_> = trait_methods.difference(&macro_methods).cloned().collect();
        let extra_macro: Vec<_> = macro_methods.difference(&trait_methods).cloned().collect();
        assert!(
            missing_macro.is_empty() && extra_macro.is_empty(),
            "delegate_fs_ops! drifted from trait FsOps! \
             missing_from_macro={missing_macro:?}, extra_in_macro={extra_macro:?}"
        );

        let protected_mount = include_str!("../../ffs-cli/src/bin/ffs-protected-mount/main.rs");
        assert!(
            protected_mount.contains("impl FsOps for ProtectedFs {\n    ffs_core::delegate_fs_ops!(self, self.as_ops());\n}"),
            "ProtectedFs must delegate all FsOps methods via ffs_core::delegate_fs_ops!"
        );
    }

    #[derive(Default)]
    struct SpyFsOps {
        calls: Mutex<Vec<&'static str>>,
        lookup_token: Mutex<std::sync::Weak<()>>,
    }

    impl SpyFsOps {
        fn record(&self, name: &'static str) {
            self.calls.lock().expect("spy mutex").push(name);
        }

        fn dummy_attr(ino: InodeNumber) -> InodeAttr {
            InodeAttr {
                ino,
                size: 64,
                blocks: 1,
                atime: SystemTime::UNIX_EPOCH,
                mtime: SystemTime::UNIX_EPOCH,
                ctime: SystemTime::UNIX_EPOCH,
                crtime: SystemTime::UNIX_EPOCH,
                kind: FileType::RegularFile,
                perm: 0o644,
                nlink: 1,
                uid: 0,
                gid: 0,
                rdev: 0,
                blksize: 4096,
                generation: 1,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    impl FsOps for SpyFsOps {
        fn getattr_batch(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            inos: &[InodeNumber],
        ) -> Vec<ffs_error::Result<InodeAttr>> {
            self.record("getattr_batch");
            inos.iter()
                .copied()
                .map(|i| Ok(Self::dummy_attr(i)))
                .collect()
        }
        fn xattr_presence(&self, _cx: &Cx) -> XattrPresence {
            self.record("xattr_presence");
            XattrPresence::ProvenAbsent
        }
        fn posix_acl_presence(&self, _cx: &Cx) -> XattrPresence {
            self.record("posix_acl_presence");
            XattrPresence::ProvenAbsent
        }
        fn install_open_handle_oracle(&self, _oracle: OpenHandleOracle) {
            self.record("install_open_handle_oracle");
        }
        fn pin_lookup_inode(&self, _cx: &Cx, attr: &InodeAttr) -> ffs_error::Result<LookupPin> {
            self.record("pin_lookup_inode");
            if attr.generation != 1 {
                return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                    libc::ESTALE,
                )));
            }
            let token = Arc::new(());
            *self.lookup_token.lock().expect("lookup token mutex") = Arc::downgrade(&token);
            Ok(LookupPin::new(token))
        }
        fn finalize_unlinked_inode(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<bool> {
            self.record("finalize_unlinked_inode");
            Ok(true)
        }
        fn getattr(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            ino: InodeNumber,
        ) -> ffs_error::Result<InodeAttr> {
            self.record("getattr");
            Ok(Self::dummy_attr(ino))
        }
        fn directory_has_name_aliases(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _parent: InodeNumber,
        ) -> ffs_error::Result<bool> {
            self.record("directory_has_name_aliases");
            Ok(true)
        }
        fn lookup(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            parent: InodeNumber,
            _name: &OsStr,
        ) -> ffs_error::Result<InodeAttr> {
            self.record("lookup");
            Ok(Self::dummy_attr(parent))
        }
        fn readdir(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _offset: u64,
        ) -> ffs_error::Result<ReaddirPage> {
            self.record("readdir");
            Ok(ReaddirPage::new(Vec::new()))
        }
        fn read(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _offset: u64,
            _size: u32,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("read");
            Ok(vec![0xAB])
        }
        fn open(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _flags: i32,
        ) -> ffs_error::Result<(u64, u32)> {
            self.record("open");
            Ok((7, 3))
        }
        fn requires_stateful_open(&self) -> bool {
            self.record("requires_stateful_open");
            true
        }
        fn supports_posix_acl(&self) -> bool {
            self.record("supports_posix_acl");
            false
        }
        fn readlink(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("readlink");
            Ok(b"target".to_vec())
        }
        fn statfs(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<FsStat> {
            self.record("statfs");
            Ok(FsStat {
                blocks: 10,
                blocks_free: 5,
                blocks_available: 5,
                files: 10,
                files_free: 5,
                block_size: 4096,
                name_max: 255,
                fragment_size: 4096,
            })
        }
        fn listxattr(&self, _cx: &Cx, _ino: InodeNumber) -> ffs_error::Result<Vec<String>> {
            self.record("listxattr");
            Ok(vec!["user.spy".to_owned()])
        }
        fn getxattr(
            &self,
            _cx: &Cx,
            _ino: InodeNumber,
            _name: &str,
        ) -> ffs_error::Result<Option<Vec<u8>>> {
            self.record("getxattr");
            Ok(Some(b"v".to_vec()))
        }
        fn setxattr(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _name: &str,
            _value: &[u8],
            _mode: XattrSetMode,
        ) -> ffs_error::Result<()> {
            self.record("setxattr");
            Ok(())
        }
        fn removexattr(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _name: &str,
        ) -> ffs_error::Result<bool> {
            self.record("removexattr");
            Ok(true)
        }
        fn create(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            parent: InodeNumber,
            _name: &OsStr,
            _mode: u16,
            _uid: u32,
            _gid: u32,
        ) -> ffs_error::Result<InodeAttr> {
            self.record("create");
            Ok(Self::dummy_attr(parent))
        }
        fn create_open(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            parent: InodeNumber,
            _name: &OsStr,
            _mode: u16,
            _uid: u32,
            _gid: u32,
            flags: i32,
        ) -> ffs_error::Result<(InodeAttr, u64, u32)> {
            self.record("create_open");
            assert_eq!(flags, libc::O_RDWR);
            Ok((Self::dummy_attr(parent), 9, 5))
        }
        fn tmpfile(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            parent: InodeNumber,
            _mode: u16,
            _uid: u32,
            _gid: u32,
        ) -> ffs_error::Result<InodeAttr> {
            self.record("tmpfile");
            Ok(Self::dummy_attr(parent))
        }
        fn tmpfile_with_flags(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            parent: InodeNumber,
            _mode: u16,
            _uid: u32,
            _gid: u32,
            flags: i32,
        ) -> ffs_error::Result<(InodeAttr, u64, u32)> {
            self.record("tmpfile_with_flags");
            assert_eq!(flags, libc::O_RDWR | libc::O_EXCL);
            Ok((Self::dummy_attr(parent), 13, 4))
        }
        fn touch_atime(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _now: SystemTime,
            _strict: bool,
        ) -> ffs_error::Result<bool> {
            self.record("touch_atime");
            Ok(true)
        }
        fn mkdir(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            parent: InodeNumber,
            _name: &OsStr,
            _mode: u16,
            _uid: u32,
            _gid: u32,
        ) -> ffs_error::Result<InodeAttr> {
            self.record("mkdir");
            Ok(Self::dummy_attr(parent))
        }
        fn unlink(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _parent: InodeNumber,
            _name: &OsStr,
        ) -> ffs_error::Result<()> {
            self.record("unlink");
            Ok(())
        }
        fn rmdir(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _parent: InodeNumber,
            _name: &OsStr,
        ) -> ffs_error::Result<()> {
            self.record("rmdir");
            Ok(())
        }
        fn rename(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _parent: InodeNumber,
            _name: &OsStr,
            _new_parent: InodeNumber,
            _new_name: &OsStr,
        ) -> ffs_error::Result<()> {
            self.record("rename");
            Ok(())
        }
        fn rename2(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _parent: InodeNumber,
            _name: &OsStr,
            _new_parent: InodeNumber,
            _new_name: &OsStr,
            _flags: u32,
        ) -> ffs_error::Result<()> {
            self.record("rename2");
            Ok(())
        }
        fn rename2_with_owner(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _parent: InodeNumber,
            _name: &OsStr,
            _new_parent: InodeNumber,
            _new_name: &OsStr,
            flags: u32,
            owner: (u32, u32),
        ) -> ffs_error::Result<()> {
            assert_eq!(flags, libc::RENAME_WHITEOUT | libc::RENAME_NOREPLACE);
            assert_eq!(owner, (1000, 1001));
            self.record("rename2_with_owner");
            Ok(())
        }
        fn write(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _offset: u64,
            data: &[u8],
        ) -> ffs_error::Result<u32> {
            self.record("write");
            Ok(u32::try_from(data.len()).unwrap_or(0))
        }
        fn copy_file_range(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino_in: InodeNumber,
            _offset_in: u64,
            _ino_out: InodeNumber,
            _offset_out: u64,
            len: u64,
        ) -> ffs_error::Result<u64> {
            self.record("copy_file_range");
            Ok(len)
        }
        fn link(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            ino: InodeNumber,
            _new_parent: InodeNumber,
            _new_name: &OsStr,
        ) -> ffs_error::Result<InodeAttr> {
            self.record("link");
            Ok(Self::dummy_attr(ino))
        }
        fn symlink(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            parent: InodeNumber,
            _name: &OsStr,
            _target: &Path,
            _uid: u32,
            _gid: u32,
        ) -> ffs_error::Result<InodeAttr> {
            self.record("symlink");
            Ok(Self::dummy_attr(parent))
        }
        fn fallocate(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _offset: u64,
            _length: u64,
            _mode: i32,
        ) -> ffs_error::Result<()> {
            self.record("fallocate");
            Ok(())
        }
        fn fiemap(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _start: u64,
            _length: u64,
        ) -> ffs_error::Result<Vec<FiemapExtent>> {
            self.record("fiemap");
            Ok(Vec::new())
        }
        fn lseek(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            offset: u64,
            _whence: SeekWhence,
        ) -> ffs_error::Result<u64> {
            self.record("lseek");
            Ok(offset)
        }
        fn get_inode_fsxattr(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<FsxattrInfo> {
            self.record("get_inode_fsxattr");
            Ok(FsxattrInfo::default())
        }
        fn set_inode_fsxattr(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _fsxattr: FsxattrInfo,
        ) -> ffs_error::Result<()> {
            self.record("set_inode_fsxattr");
            Ok(())
        }
        fn get_inode_flags(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<u32> {
            self.record("get_inode_flags");
            Ok(0)
        }
        fn get_inode_state(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<u32> {
            self.record("get_inode_state");
            Ok(1)
        }
        fn precache_extents(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<()> {
            self.record("precache_extents");
            Ok(())
        }
        fn clear_extent_status_cache(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<()> {
            self.record("clear_extent_status_cache");
            Ok(())
        }
        fn get_inode_generation(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<u32> {
            self.record("get_inode_generation");
            Ok(42)
        }
        fn set_inode_generation(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _generation: u32,
        ) -> ffs_error::Result<()> {
            self.record("set_inode_generation");
            Ok(())
        }
        fn get_encryption_policy_v1(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<[u8; 12]> {
            self.record("get_encryption_policy_v1");
            Ok([0; 12])
        }
        fn get_encryption_policy_ex(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<(u8, Vec<u8>)> {
            self.record("get_encryption_policy_ex");
            Ok((2, vec![0; 24]))
        }
        fn get_fs_label(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<Vec<u8>> {
            self.record("get_fs_label");
            Ok(b"lbl".to_vec())
        }
        fn set_fs_label(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _label: &[u8],
        ) -> ffs_error::Result<()> {
            self.record("set_fs_label");
            Ok(())
        }
        fn fs_uuid(&self) -> ffs_error::Result<[u8; 16]> {
            self.record("fs_uuid");
            Ok([1; 16])
        }
        fn fs_sysfs_path(&self) -> ffs_error::Result<Vec<u8>> {
            self.record("fs_sysfs_path");
            Ok(b"/sys/fs".to_vec())
        }
        fn get_btrfs_fs_info(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("get_btrfs_fs_info");
            Ok(vec![0; 1024])
        }
        fn get_btrfs_features(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("get_btrfs_features");
            Ok(vec![0; 24])
        }
        fn get_btrfs_supported_features(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("get_btrfs_supported_features");
            Ok(vec![0; 72])
        }
        fn get_btrfs_space_info(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _space_slots: u64,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("get_btrfs_space_info");
            Ok(vec![0; 16])
        }
        fn set_btrfs_features(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _feature_flags: &[u8],
        ) -> ffs_error::Result<()> {
            self.record("set_btrfs_features");
            Ok(())
        }
        fn sync_fs(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<()> {
            self.record("sync_fs");
            Ok(())
        }
        fn btrfs_start_sync(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<u64> {
            self.record("btrfs_start_sync");
            Ok(1)
        }
        fn btrfs_wait_sync(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _transid: u64,
        ) -> ffs_error::Result<()> {
            self.record("btrfs_wait_sync");
            Ok(())
        }
        fn btrfs_set_default_subvol(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _treeid: u64,
        ) -> ffs_error::Result<()> {
            self.record("btrfs_set_default_subvol");
            Ok(())
        }
        fn btrfs_start_transaction(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
        ) -> ffs_error::Result<()> {
            self.record("btrfs_start_transaction");
            Ok(())
        }
        fn btrfs_end_transaction(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
        ) -> ffs_error::Result<()> {
            self.record("btrfs_end_transaction");
            Ok(())
        }
        fn btrfs_ino_lookup(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            treeid: u64,
            _objectid: u64,
        ) -> ffs_error::Result<(u64, Vec<u8>)> {
            self.record("btrfs_ino_lookup");
            Ok((treeid, Vec::new()))
        }
        fn get_btrfs_dev_info(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _devid_in: u64,
            _uuid_in: [u8; 16],
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("get_btrfs_dev_info");
            Ok(vec![0; 4096])
        }
        fn get_subvol_flags(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<u64> {
            self.record("get_subvol_flags");
            Ok(2)
        }
        fn set_subvol_flags(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _flags: u64,
        ) -> ffs_error::Result<()> {
            self.record("set_subvol_flags");
            Ok(())
        }
        fn btrfs_get_dev_stats(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _devid: u64,
            _flags: u64,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_get_dev_stats");
            Ok(vec![0; 1032])
        }
        fn btrfs_get_subvol_info(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_get_subvol_info");
            Ok(vec![0; 504])
        }
        fn btrfs_tree_search(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _key: BtrfsTreeSearchKey,
        ) -> ffs_error::Result<(u32, Vec<u8>)> {
            self.record("btrfs_tree_search");
            Ok((0, Vec::new()))
        }
        fn btrfs_tree_search_v2(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _args: &[u8],
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_tree_search_v2");
            Ok(Vec::new())
        }
        fn get_btrfs_ino_paths(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _inum: u64,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("get_btrfs_ino_paths");
            Ok(Vec::new())
        }
        fn btrfs_ino_lookup_user(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _treeid: u64,
            _dirid: u64,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_ino_lookup_user");
            Ok(Vec::new())
        }
        fn btrfs_get_subvol_rootref(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _args: &[u8],
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_get_subvol_rootref");
            Ok(Vec::new())
        }
        fn btrfs_scrub_start(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _devid: u64,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_scrub_start");
            Ok(vec![0; 1024])
        }
        fn btrfs_scrub_cancel(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<()> {
            self.record("btrfs_scrub_cancel");
            Ok(())
        }
        fn btrfs_scrub_progress(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _devid: u64,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_scrub_progress");
            Ok(vec![0; 1024])
        }
        fn btrfs_defrag_range(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _fh: u64,
            _start: u64,
            _len: u64,
        ) -> ffs_error::Result<()> {
            self.record("btrfs_defrag_range");
            Ok(())
        }
        fn btrfs_snap_create(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _parent: InodeNumber,
            _source: InodeNumber,
            _uid: u32,
            _vol_args: &[u8],
        ) -> ffs_error::Result<()> {
            self.record("btrfs_snap_create");
            Ok(())
        }
        fn btrfs_snap_destroy(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            parent: InodeNumber,
            _uid: u32,
            _vol_args: &[u8],
        ) -> ffs_error::Result<(InodeNumber, Vec<u8>)> {
            self.record("btrfs_snap_destroy");
            Ok((parent, b"snap".to_vec()))
        }
        fn btrfs_encoded_write(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: u64,
            _args: &[u8],
        ) -> ffs_error::Result<usize> {
            self.record("btrfs_encoded_write");
            Ok(0)
        }
        fn btrfs_defrag(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: u64,
        ) -> ffs_error::Result<()> {
            self.record("btrfs_defrag");
            Ok(())
        }
        fn btrfs_scan_dev(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _args: &[u8],
        ) -> ffs_error::Result<()> {
            self.record("btrfs_scan_dev");
            Ok(())
        }
        fn btrfs_send(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _args: &[u8],
            _caller_pid: u32,
        ) -> ffs_error::Result<()> {
            self.record("btrfs_send");
            Ok(())
        }
        fn btrfs_set_received_subvol(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _args: &[u8],
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_set_received_subvol");
            Ok(Vec::new())
        }
        fn btrfs_balance_start(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _args: &[u8],
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_balance_start");
            Ok(Vec::new())
        }
        fn btrfs_balance_ctl(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _cmd: i32,
        ) -> ffs_error::Result<()> {
            self.record("btrfs_balance_ctl");
            Ok(())
        }
        fn btrfs_balance_progress(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_balance_progress");
            Ok(Vec::new())
        }
        fn btrfs_get_fslabel(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_get_fslabel");
            Ok(b"btrfs-lbl".to_vec())
        }
        fn get_btrfs_logical_ino_v2(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _logical: u64,
            _args: &[u8],
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("get_btrfs_logical_ino_v2");
            Ok(Vec::new())
        }
        fn get_btrfs_logical_ino(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _logical: u64,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("get_btrfs_logical_ino");
            Ok(Vec::new())
        }
        fn btrfs_resize(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _args: &[u8],
        ) -> ffs_error::Result<()> {
            self.record("btrfs_resize");
            Ok(())
        }
        fn btrfs_dev_replace(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _args: &[u8],
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_dev_replace");
            Ok(vec![0; 2600])
        }
        fn btrfs_forget_dev(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _args: &[u8],
        ) -> ffs_error::Result<()> {
            self.record("btrfs_forget_dev");
            Ok(())
        }
        fn btrfs_set_fslabel(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _args: &[u8],
        ) -> ffs_error::Result<()> {
            self.record("btrfs_set_fslabel");
            Ok(())
        }
        fn btrfs_file_extent_same(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: u64,
            _args: &[u8],
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_file_extent_same");
            Ok(Vec::new())
        }
        fn btrfs_subvol_create(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _parent: InodeNumber,
            _umask: u16,
            _uid: u32,
            _gid: u32,
            _vol_args: &[u8],
        ) -> ffs_error::Result<()> {
            self.record("btrfs_subvol_create");
            Ok(())
        }
        fn get_quota_info(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
        ) -> ffs_error::Result<QuotaInfo> {
            self.record("get_quota_info");
            Ok(QuotaInfo {
                user_quota_enabled: false,
                user_quota_inum: None,
                group_quota_enabled: false,
                group_quota_inum: None,
                project_quota_enabled: false,
                project_quota_inum: None,
            })
        }
        fn btrfs_wait_quota_rescan(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
        ) -> ffs_error::Result<()> {
            self.record("btrfs_wait_quota_rescan");
            Ok(())
        }
        fn btrfs_quota_rescan_status(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_quota_rescan_status");
            Ok(Vec::new())
        }
        fn btrfs_start_quota_rescan(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _flags: u64,
        ) -> ffs_error::Result<()> {
            self.record("btrfs_start_quota_rescan");
            Ok(())
        }
        fn btrfs_quota_control(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _cmd: u64,
            _status: u64,
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_quota_control");
            Ok(Vec::new())
        }
        fn btrfs_assign_qgroup(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _assign: u64,
            _src: u64,
            _dst: u64,
        ) -> ffs_error::Result<()> {
            self.record("btrfs_assign_qgroup");
            Ok(())
        }
        fn btrfs_create_qgroup(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _create: u64,
            _qgroupid: u64,
        ) -> ffs_error::Result<()> {
            self.record("btrfs_create_qgroup");
            Ok(())
        }
        fn btrfs_limit_qgroup(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _limit: BtrfsQgroupLimitRequest,
        ) -> ffs_error::Result<()> {
            self.record("btrfs_limit_qgroup");
            Ok(())
        }
        fn btrfs_rm_dev_v2(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _vol_args: &[u8],
        ) -> ffs_error::Result<()> {
            self.record("btrfs_rm_dev_v2");
            Ok(())
        }
        fn btrfs_snap_destroy_v2(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            parent: InodeNumber,
            _uid: u32,
            _vol_args: &[u8],
        ) -> ffs_error::Result<(InodeNumber, Vec<u8>)> {
            self.record("btrfs_snap_destroy_v2");
            Ok((parent, b"snap".to_vec()))
        }
        fn btrfs_encoded_read(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: u64,
            _args: &[u8],
        ) -> ffs_error::Result<Vec<u8>> {
            self.record("btrfs_encoded_read");
            Ok(Vec::new())
        }
        fn btrfs_add_dev(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _vol_args: &[u8],
        ) -> ffs_error::Result<()> {
            self.record("btrfs_add_dev");
            Ok(())
        }
        fn btrfs_rm_dev(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _vol_args: &[u8],
        ) -> ffs_error::Result<()> {
            self.record("btrfs_rm_dev");
            Ok(())
        }
        fn set_inode_flags(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _flags: u32,
        ) -> ffs_error::Result<()> {
            self.record("set_inode_flags");
            Ok(())
        }
        fn trim_range(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _start: u64,
            _len: u64,
            _min_len: u64,
        ) -> ffs_error::Result<u64> {
            self.record("trim_range");
            Ok(0)
        }
        fn mknod(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            parent: InodeNumber,
            _name: &OsStr,
            _mode: u16,
            _rdev: u32,
            _uid: u32,
            _gid: u32,
        ) -> ffs_error::Result<InodeAttr> {
            self.record("mknod");
            Ok(Self::dummy_attr(parent))
        }
        fn move_ext(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _donor_fd: u32,
            _orig_start: u64,
            _donor_start: u64,
            len: u64,
        ) -> ffs_error::Result<u64> {
            self.record("move_ext");
            Ok(len)
        }
        fn clone_file(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _dest_ino: InodeNumber,
            _src_ino: InodeNumber,
        ) -> ffs_error::Result<()> {
            self.record("clone_file");
            Ok(())
        }
        fn clone_file_range(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _dest_ino: InodeNumber,
            _src_ino: InodeNumber,
            _src_offset: u64,
            _src_length: u64,
            _dest_offset: u64,
        ) -> ffs_error::Result<()> {
            self.record("clone_file_range");
            Ok(())
        }
        fn register_move_ext_donor_fd(
            &self,
            _donor_fd: u32,
            _donor_ino: InodeNumber,
        ) -> ffs_error::Result<()> {
            self.record("register_move_ext_donor_fd");
            Ok(())
        }
        fn unregister_move_ext_donor_fd(&self, _donor_fd: u32) {
            self.record("unregister_move_ext_donor_fd");
        }
        fn ext4_group_extend(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _args: &[u8],
        ) -> ffs_error::Result<()> {
            self.record("ext4_group_extend");
            Ok(())
        }
        fn ext4_resize_fs(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _args: &[u8],
        ) -> ffs_error::Result<()> {
            self.record("ext4_resize_fs");
            Ok(())
        }
        fn ext4_group_add(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _args: &[u8],
        ) -> ffs_error::Result<()> {
            self.record("ext4_group_add");
            Ok(())
        }
        fn ext4_alloc_da_blks(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: u64,
        ) -> ffs_error::Result<()> {
            self.record("ext4_alloc_da_blks");
            Ok(())
        }
        fn ext4_migrate(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: u64,
        ) -> ffs_error::Result<()> {
            self.record("ext4_migrate");
            Ok(())
        }
        fn ext4_swap_boot(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: u64,
        ) -> ffs_error::Result<()> {
            self.record("ext4_swap_boot");
            Ok(())
        }
        fn fs_shutdown(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _flags: &[u8],
        ) -> ffs_error::Result<()> {
            self.record("fs_shutdown");
            Ok(())
        }
        fn fs_freeze(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<i32> {
            self.record("fs_freeze");
            Ok(1)
        }
        fn fs_thaw(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<()> {
            self.record("fs_thaw");
            Ok(())
        }
        fn get_block_size(&self, _cx: &Cx, _scope: &mut RequestScope) -> ffs_error::Result<u32> {
            self.record("get_block_size");
            Ok(4096)
        }
        fn setattr(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            ino: InodeNumber,
            _attrs: &SetAttrRequest,
        ) -> ffs_error::Result<InodeAttr> {
            self.record("setattr");
            Ok(Self::dummy_attr(ino))
        }
        fn flush(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _fh: u64,
            _lock_owner: u64,
        ) -> ffs_error::Result<()> {
            self.record("flush");
            Ok(())
        }
        fn release(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _request: ReleaseRequest,
        ) -> ffs_error::Result<()> {
            self.record("release");
            Ok(())
        }
        fn fsync(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _fh: u64,
            _datasync: bool,
        ) -> ffs_error::Result<()> {
            self.record("fsync");
            Ok(())
        }
        fn fsyncdir(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
            _ino: InodeNumber,
            _fh: u64,
            _datasync: bool,
        ) -> ffs_error::Result<()> {
            self.record("fsyncdir");
            Ok(())
        }
        fn begin_request_scope(&self, _cx: &Cx, _op: RequestOp) -> ffs_error::Result<RequestScope> {
            self.record("begin_request_scope");
            Ok(RequestScope::empty())
        }
        fn end_request_scope(
            &self,
            _cx: &Cx,
            _op: RequestOp,
            _scope: RequestScope,
        ) -> ffs_error::Result<()> {
            self.record("end_request_scope");
            Ok(())
        }
        fn commit_request_scope(
            &self,
            _cx: &Cx,
            _scope: &mut RequestScope,
        ) -> ffs_error::Result<CommitSeq> {
            self.record("commit_request_scope");
            Ok(CommitSeq(1))
        }
        fn supports_writeback_batch(&self) -> bool {
            self.record("supports_writeback_batch");
            true
        }
        fn writeback_batch_max_bytes(&self) -> Option<usize> {
            self.record("writeback_batch_max_bytes");
            Some(4096 * 64)
        }
        fn begin_writeback_batch_scope(&self, _cx: &Cx) -> ffs_error::Result<RequestScope> {
            self.record("begin_writeback_batch_scope");
            Ok(RequestScope::empty())
        }
        fn commit_writeback_batch_scope(
            &self,
            _cx: &Cx,
            _scope: RequestScope,
        ) -> ffs_error::Result<CommitSeq> {
            self.record("commit_writeback_batch_scope");
            Ok(CommitSeq(2))
        }
        fn abort_writeback_batch_scope(
            &self,
            _cx: &Cx,
            _scope: RequestScope,
        ) -> ffs_error::Result<()> {
            self.record("abort_writeback_batch_scope");
            Ok(())
        }
        fn default_commit_interval(&self) -> Option<std::time::Duration> {
            self.record("default_commit_interval");
            Some(std::time::Duration::from_secs(5))
        }
        fn periodic_commit(&self, _cx: &Cx) -> ffs_error::Result<bool> {
            self.record("periodic_commit");
            Ok(true)
        }
        fn flush_on_destroy(&self, _cx: &Cx) -> ffs_error::Result<()> {
            self.record("flush_on_destroy");
            Ok(())
        }
    }

    struct DelegatedSpyFsOps {
        inner: SpyFsOps,
    }

    #[allow(clippy::too_many_arguments)]
    impl FsOps for DelegatedSpyFsOps {
        crate::delegate_fs_ops!(self, &self.inner);
    }

    fn invoke_all_methods(ops: &dyn FsOps) {
        let cx = Cx::for_testing();
        let mut s = RequestScope::empty();
        let ino = InodeNumber(2);
        let name = OsStr::new("entry");
        let path = Path::new("target");

        let _ = ops.getattr_batch(&cx, &mut s, &[ino]);
        let _ = ops.xattr_presence(&cx);
        let _ = ops.posix_acl_presence(&cx);
        ops.install_open_handle_oracle(Arc::new(|_| 0));
        let _ = ops.pin_lookup_inode(&cx, &SpyFsOps::dummy_attr(ino));
        let _ = ops.finalize_unlinked_inode(&cx, &mut s, ino);
        let _ = ops.getattr(&cx, &mut s, ino);
        assert!(ops.directory_has_name_aliases(&cx, &mut s, ino).unwrap());
        let _ = ops.lookup(&cx, &mut s, ino, name);
        let _ = ops.readdir(&cx, &mut s, ino, 0);
        let _ = ops.read(&cx, &mut s, ino, 0, 16);
        let _ = ops.open(&cx, &mut s, ino, 0);
        assert!(ops.requires_stateful_open());
        assert!(!ops.supports_posix_acl());
        let _ = ops.readlink(&cx, &mut s, ino);
        let _ = ops.statfs(&cx, &mut s, ino);
        let _ = ops.listxattr(&cx, ino);
        let _ = ops.getxattr(&cx, ino, "user.k");
        let _ = ops.setxattr(&cx, &mut s, ino, "user.k", b"v", XattrSetMode::Set);
        let _ = ops.removexattr(&cx, &mut s, ino, "user.k");
        let _ = ops.create(&cx, &mut s, ino, name, 0o644, 0, 0);
        let (_, fh, flags) = ops
            .create_open(&cx, &mut s, ino, name, 0o644, 0, 0, libc::O_RDWR)
            .expect("forward create-open");
        assert_eq!((fh, flags), (9, 5));
        let _ = ops.tmpfile(&cx, &mut s, ino, 0o600, 0, 0);
        let (_, fh, flags) = ops
            .tmpfile_with_flags(&cx, &mut s, ino, 0o600, 0, 0, libc::O_RDWR | libc::O_EXCL)
            .expect("forward temporary-file creation and open flags");
        assert_eq!((fh, flags), (13, 4));
        let _ = ops.touch_atime(&cx, &mut s, ino, SystemTime::UNIX_EPOCH, false);
        let _ = ops.mkdir(&cx, &mut s, ino, name, 0o755, 0, 0);
        let _ = ops.unlink(&cx, &mut s, ino, name);
        let _ = ops.rmdir(&cx, &mut s, ino, name);
        let _ = ops.rename(&cx, &mut s, ino, name, ino, name);
        let _ = ops.rename2(&cx, &mut s, ino, name, ino, name, 0);
        let _ = ops.rename2_with_owner(
            &cx,
            &mut s,
            ino,
            name,
            ino,
            name,
            libc::RENAME_WHITEOUT | libc::RENAME_NOREPLACE,
            (1000, 1001),
        );
        let _ = ops.write(&cx, &mut s, ino, 0, b"x");
        let _ = ops.copy_file_range(&cx, &mut s, ino, 0, ino, 0, 1);
        let _ = ops.link(&cx, &mut s, ino, ino, name);
        let _ = ops.symlink(&cx, &mut s, ino, name, path, 0, 0);
        let _ = ops.fallocate(&cx, &mut s, ino, 0, 4096, 0);
        let _ = ops.fiemap(&cx, &mut s, ino, 0, 4096);
        let _ = ops.lseek(&cx, &mut s, ino, 0, SeekWhence::Data);
        let _ = ops.get_inode_fsxattr(&cx, &mut s, ino);
        let _ = ops.set_inode_fsxattr(&cx, &mut s, ino, FsxattrInfo::default());
        let _ = ops.get_inode_flags(&cx, &mut s, ino);
        let _ = ops.get_inode_state(&cx, &mut s, ino);
        let _ = ops.precache_extents(&cx, &mut s, ino);
        let _ = ops.clear_extent_status_cache(&cx, &mut s, ino);
        let _ = ops.get_inode_generation(&cx, &mut s, ino);
        let _ = ops.set_inode_generation(&cx, &mut s, ino, 1);
        let _ = ops.get_encryption_policy_v1(&cx, &mut s, ino);
        let _ = ops.get_encryption_policy_ex(&cx, &mut s, ino);
        let _ = ops.get_fs_label(&cx, &mut s);
        let _ = ops.set_fs_label(&cx, &mut s, b"lbl");
        let _ = ops.fs_uuid();
        let _ = ops.fs_sysfs_path();
        let _ = ops.get_btrfs_fs_info(&cx, &mut s);
        let _ = ops.get_btrfs_features(&cx, &mut s);
        let _ = ops.get_btrfs_supported_features(&cx, &mut s);
        let _ = ops.get_btrfs_space_info(&cx, &mut s, 8);
        let _ = ops.set_btrfs_features(&cx, &mut s, &[0; 48]);
        let _ = ops.sync_fs(&cx, &mut s);
        let _ = ops.btrfs_start_sync(&cx, &mut s);
        let _ = ops.btrfs_wait_sync(&cx, &mut s, 1);
        let _ = ops.btrfs_set_default_subvol(&cx, &mut s, 5);
        let _ = ops.btrfs_start_transaction(&cx, &mut s);
        let _ = ops.btrfs_end_transaction(&cx, &mut s);
        let _ = ops.btrfs_ino_lookup(&cx, &mut s, 5, 256);
        let _ = ops.get_btrfs_dev_info(&cx, &mut s, 1, [0; 16]);
        let _ = ops.get_subvol_flags(&cx, &mut s, ino);
        let _ = ops.set_subvol_flags(&cx, &mut s, ino, 2);
        let _ = ops.btrfs_get_dev_stats(&cx, &mut s, 1, 0);
        let _ = ops.btrfs_get_subvol_info(&cx, &mut s, ino);
        let _ = ops.btrfs_tree_search(&cx, &mut s, BtrfsTreeSearchKey::default());
        let _ = ops.btrfs_tree_search_v2(&cx, &mut s, &[0; 112]);
        let _ = ops.get_btrfs_ino_paths(&cx, &mut s, 256);
        let _ = ops.btrfs_ino_lookup_user(&cx, &mut s, 5, 256);
        let _ = ops.btrfs_get_subvol_rootref(&cx, &mut s, &[0; 4096]);
        let _ = ops.btrfs_scrub_start(&cx, &mut s, 1);
        let _ = ops.btrfs_scrub_cancel(&cx, &mut s);
        let _ = ops.btrfs_scrub_progress(&cx, &mut s, 1);
        let _ = ops.btrfs_defrag_range(&cx, &mut s, 0, 0, 4096);
        let _ = ops.btrfs_snap_create(&cx, &mut s, InodeNumber(1), InodeNumber(1), 0, &[0; 4096]);
        let _ = ops.btrfs_snap_destroy(&cx, &mut s, ino, 0, &[0; 4096]);
        let _ = ops.btrfs_encoded_write(&cx, &mut s, 256, &[0; 64]);
        let _ = ops.btrfs_defrag(&cx, &mut s, 256);
        let _ = ops.btrfs_scan_dev(&cx, &mut s, &[0; 4096]);
        let _ = ops.btrfs_send(&cx, &mut s, &[0; 72], 1);
        let _ = ops.btrfs_set_received_subvol(&cx, &mut s, &[0; 200]);
        let _ = ops.btrfs_balance_start(&cx, &mut s, &[0; 1024]);
        let _ = ops.btrfs_balance_ctl(&cx, &mut s, 1);
        let _ = ops.btrfs_balance_progress(&cx, &mut s);
        let _ = ops.btrfs_get_fslabel(&cx, &mut s);
        let _ = ops.get_btrfs_logical_ino_v2(&cx, &mut s, 0, &[0; 56]);
        let _ = ops.get_btrfs_logical_ino(&cx, &mut s, 0);
        let _ = ops.btrfs_resize(&cx, &mut s, &[0; 4096]);
        let _ = ops.btrfs_dev_replace(&cx, &mut s, &[0; 2600]);
        let _ = ops.btrfs_forget_dev(&cx, &mut s, &[0; 4096]);
        let _ = ops.btrfs_set_fslabel(&cx, &mut s, b"lbl");
        let _ = ops.btrfs_file_extent_same(&cx, &mut s, 256, &[0; 64]);
        let _ = ops.btrfs_subvol_create(&cx, &mut s, ino, 0o022, 0, 0, &[0; 4096]);
        let _ = ops.get_quota_info(&cx, &mut s);
        let _ = ops.btrfs_wait_quota_rescan(&cx, &mut s);
        let _ = ops.btrfs_quota_rescan_status(&cx, &mut s);
        let _ = ops.btrfs_start_quota_rescan(&cx, &mut s, 0);
        let _ = ops.btrfs_quota_control(&cx, &mut s, 1, 0);
        let _ = ops.btrfs_assign_qgroup(&cx, &mut s, 1, 5, 256);
        let _ = ops.btrfs_create_qgroup(&cx, &mut s, 1, 256);
        let _ = ops.btrfs_limit_qgroup(&cx, &mut s, BtrfsQgroupLimitRequest::default());
        let _ = ops.btrfs_rm_dev_v2(&cx, &mut s, &[0; 4096]);
        let _ = ops.btrfs_snap_destroy_v2(&cx, &mut s, ino, 0, &[0; 4096]);
        let _ = ops.btrfs_encoded_read(&cx, &mut s, 256, &[0; 64]);
        let _ = ops.btrfs_add_dev(&cx, &mut s, &[0; 4096]);
        let _ = ops.btrfs_rm_dev(&cx, &mut s, &[0; 4096]);
        let _ = ops.set_inode_flags(&cx, &mut s, ino, 0);
        let _ = ops.trim_range(&cx, &mut s, 0, 4096, 0);
        let _ = ops.mknod(&cx, &mut s, ino, name, 0o010_644, 0, 0, 0);
        let _ = ops.move_ext(&cx, &mut s, ino, 3, 0, 0, 1);
        let _ = ops.clone_file(&cx, &mut s, ino, ino);
        let _ = ops.clone_file_range(&cx, &mut s, ino, ino, 0, 4096, 0);
        let _ = ops.register_move_ext_donor_fd(3, ino);
        ops.unregister_move_ext_donor_fd(3);
        let _ = ops.ext4_group_extend(&cx, &mut s, &[0; 8]);
        let _ = ops.ext4_resize_fs(&cx, &mut s, &[0; 8]);
        let _ = ops.ext4_group_add(&cx, &mut s, &[0; 16]);
        let _ = ops.ext4_alloc_da_blks(&cx, &mut s, 2);
        let _ = ops.ext4_migrate(&cx, &mut s, 2);
        let _ = ops.ext4_swap_boot(&cx, &mut s, 2);
        let _ = ops.fs_shutdown(&cx, &mut s, &[0; 4]);
        let _ = ops.fs_freeze(&cx, &mut s);
        let _ = ops.fs_thaw(&cx, &mut s);
        let _ = ops.get_block_size(&cx, &mut s);
        let _ = ops.setattr(&cx, &mut s, ino, &SetAttrRequest::default());
        let _ = ops.flush(&cx, &mut s, ino, 1, 0);
        let _ = ops.release(
            &cx,
            &mut s,
            ReleaseRequest {
                ino,
                fh: 1,
                flags: 0,
                lock_owner: None,
                flush: false,
            },
        );
        let _ = ops.fsync(&cx, &mut s, ino, 1, false);
        let _ = ops.fsyncdir(&cx, &mut s, ino, 1, false);
        let _ = ops.begin_request_scope(&cx, RequestOp::Getattr);
        let _ = ops.end_request_scope(&cx, RequestOp::Getattr, RequestScope::empty());
        let _ = ops.commit_request_scope(&cx, &mut s);
        assert!(ops.supports_writeback_batch());
        assert_eq!(ops.writeback_batch_max_bytes(), Some(4096 * 64));
        let _ = ops.begin_writeback_batch_scope(&cx);
        let _ = ops.commit_writeback_batch_scope(&cx, RequestScope::empty());
        let _ = ops.abort_writeback_batch_scope(&cx, RequestScope::empty());
        let _ = ops.default_commit_interval();
        let _ = ops.periodic_commit(&cx);
        let _ = ops.flush_on_destroy(&cx);
    }

    #[test]
    fn lookup_pins_preserve_backend_lifetime_and_stale_errors_through_wrappers() {
        let cx = Cx::for_testing();
        let spy = Arc::new(SpyFsOps::default());
        let boxed_arc: Box<dyn FsOps> = Box::new(Arc::clone(&spy));
        let delegated = DelegatedSpyFsOps {
            inner: SpyFsOps::default(),
        };
        for (ops, backend) in [
            (boxed_arc.as_ref(), spy.as_ref()),
            (&delegated as &dyn FsOps, &delegated.inner),
        ] {
            let mut attr = SpyFsOps::dummy_attr(InodeNumber(2));
            let pin = ops.pin_lookup_inode(&cx, &attr).expect("admitted lookup");
            let token = backend
                .lookup_token
                .lock()
                .expect("lookup token mutex")
                .clone();
            assert_eq!(
                token.strong_count(),
                1,
                "wrapper must return the backend pin"
            );
            drop(pin);
            assert!(
                token.upgrade().is_none(),
                "abandoned reply must release its pin"
            );

            attr.generation += 1;
            let error = ops
                .pin_lookup_inode(&cx, &attr)
                .expect_err("stale attribute generation must be refused");
            assert_eq!(error.to_errno(), libc::ESTALE);
            assert!(
                backend
                    .lookup_token
                    .lock()
                    .expect("lookup token mutex")
                    .upgrade()
                    .is_none(),
                "refusal must not recreate a pin"
            );
        }
    }

    #[test]
    fn arc_and_delegate_macro_invoke_every_implementor_method_at_runtime() {
        let source = include_str!("vfs.rs");
        let trait_start = source.find("\npub trait FsOps: Send + Sync {\n").unwrap();
        let trait_tail = &source[trait_start + 1..];
        let trait_end = trait_tail.find("\n}\n").unwrap();
        let expected = extract_fn_names(&trait_tail[..trait_end], "    ");

        // 1. Box<Arc<SpyFsOps>> behind &dyn FsOps (exact production mount topology)
        let spy = Arc::new(SpyFsOps::default());
        let boxed_arc: Box<dyn FsOps> = Box::new(Arc::clone(&spy));
        invoke_all_methods(boxed_arc.as_ref());
        let recorded_arc: BTreeSet<String> = spy
            .calls
            .lock()
            .expect("spy mutex")
            .iter()
            .map(|&s| s.to_owned())
            .collect();
        let missing_arc_runtime: Vec<_> = expected.difference(&recorded_arc).cloned().collect();
        assert!(
            missing_arc_runtime.is_empty(),
            "Box<Arc<SpyFsOps>> fell through to FsOps trait default for: {missing_arc_runtime:?}"
        );
        assert_eq!(spy.calls.lock().expect("spy mutex").len(), expected.len());

        // 2. DelegatedSpyFsOps (delegate_fs_ops! used by ProtectedFs) behind &dyn FsOps
        let delegated = DelegatedSpyFsOps {
            inner: SpyFsOps::default(),
        };
        invoke_all_methods(&delegated);
        let recorded_delegated: BTreeSet<String> = delegated
            .inner
            .calls
            .lock()
            .expect("spy mutex")
            .iter()
            .map(|&s| s.to_owned())
            .collect();
        let missing_delegated_runtime: Vec<_> =
            expected.difference(&recorded_delegated).cloned().collect();
        assert!(
            missing_delegated_runtime.is_empty(),
            "delegate_fs_ops! fell through to FsOps trait default for: {missing_delegated_runtime:?}"
        );
        assert_eq!(
            delegated.inner.calls.lock().expect("spy mutex").len(),
            expected.len()
        );
    }
}
