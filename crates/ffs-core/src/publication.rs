//! Private preparation of an ext4 mutation whose one outcome is decided by
//! someone else (bd-fos-ucr-37-ied).
//!
//! [`FsOps::commit_request_scope`] validates, decides and publishes in one
//! step inside this library. A kernel that must know what became of a request
//! even if its file server dies cannot use that: it would learn the outcome
//! only from a reply that may never come. Here the three steps are apart:
//!
//! 1. [`OpenFs::begin_publication_scope`] opens a request scope, and
//!    [`PublicationScope::stage`] runs operations in it. An operation that
//!    cannot be staged refuses. After one that failed, the scope can only be
//!    abandoned, because part of that operation may be in it.
//! 2. [`OpenFs::prepare_publication`] validates the whole scope, fixes its
//!    block images and exports them as one frozen, self-checking record. The
//!    scope is over: no lock, snapshot or mutation gate is kept, nothing is
//!    visible to any reader, and nothing has reached the journal.
//! 3. The kernel decides, once and atomically: committed under the next log
//!    sequence number (LSN), or aborted. This library only ever receives a
//!    verdict. It has no call that makes one.
//! 4. [`OpenFs::apply_publication`] makes a committed preparation visible in a
//!    single MVCC commit, in LSN order. [`OpenFs::discard_publication`] drops
//!    an aborted one without a trace. A request has one outcome, so an abort
//!    is refused once a commit of the same preparation was offered.
//!
//! The same MVCC commit advances a watermark: `(lineage, LSN, decision
//! digest)`, sealed with the mount's key, in an extended attribute whose block
//! was allocated beforehand. A journal boundary captures whole MVCC commits, so
//! after a crash the watermark names exactly the decisions that survived.
//! [`OpenFs::replay_publication`] applies the committed records above it, each
//! once.
//!
//! # What holds while an outcome is open
//!
//! A preparation keeps its blocks (and the orphan-list head, if it moves it)
//! to itself. Other mutations that need one of them fail with
//! [`FfsError::MvccConflict`], the same error as for any lost race. Bitmap and
//! directory blocks are shared by many names, so in practice allocating
//! operations on one block group wait for each other's verdicts. Readers never
//! wait.
//!
//! # What cannot be staged
//!
//! These operations take effect outside a transaction, so no verdict could
//! hold them back: a nameless file, a sync, a trim, reclaiming an unlinked
//! inode, and a commit of the scope itself. A new filesystem label is refused
//! for another reason. It lives in the superblock, which every journal
//! boundary rewrites beside the transactions, so a record that names the old
//! superblock could not be replayed. Group descriptors are rewritten in the
//! same way, and no staged operation writes them. The record carries the
//! changes of their counters instead.
//!
//! Only the scope that [`PublicationScope::stage`] hands to an operation is
//! private. What the operation does with another scope, directly on the
//! filesystem, or with a transaction that it takes out of the scope, is no
//! part of the request.
//!
//! # Changes outside this protocol
//!
//! Other mutations may run beside publications. Each is visible at once and can
//! be lost in a crash, as always. No record may stand on one that can still be
//! lost: if a block of a preparation does, [`OpenFs::prepare_publication`]
//! first runs a journal boundary. Replay therefore needs only what the journal
//! preserved and the records before it, and it checks that: every journaled
//! block of a record names the content it was prepared over. Other content
//! means that someone else wrote to the image in between. The record is then
//! refused, instead of laying an older block over newer state, and the mount is
//! fenced.
//!
//! # Files that lose their last name
//!
//! If somebody has the file open, a preparation puts its inode on the orphan
//! list, and it is reclaimed after the last close. That close happens once. It
//! may come before the verdict, or while another preparation holds a block
//! that reclaiming has to change. Then a later verdict on this mount makes up
//! for it, a commit as well as an abort: the first one after which nothing is
//! in the way and whose caller is not cancelled.
//!
//! If nobody has the file open, the preparation frees it, and
//! [`FrozenPreparation::reclaims`] names it: a kernel that lets someone open
//! it before the verdict has to abort. If it commits all the same,
//! [`OpenFs::apply_publication`] answers [`PublicationError::OpenedSince`] and
//! changes nothing. The preparation stays, and so do all later ones, until the
//! file is closed and the verdict is offered again. A client that keeps the
//! file open therefore stops every later publication. From its decision until
//! that is applied, the kernel has to keep opens of these files out.
//!
//! Opening an image normally reclaims what a crash left on that list. That
//! rewrites blocks which records may stand on, so recovery goes in this order:
//! open with [`crate::OpenOptions::ext4_defer_orphan_recovery`], attach the
//! journal, [`OpenFs::open_publications`], replay, and then
//! [`OpenFs::reclaim_deferred_ext4_orphans`].

use crate::vfs::{Ext4StagedGroupDelta, Ext4StagedScopeState};
use crate::{FsOps, OpenFs, RequestOp, RequestScope, XattrSetMode, clear_readdir_snapshot};
use asupersync::Cx;
use ffs_error::FfsError;
use ffs_mvcc::sharded::PreparedCommit;
use ffs_ondisk::Ext4Inode;
use ffs_types::{BlockNumber, CommitSeq, InodeNumber};
use ffs_xattr::{XattrReadAccess, XattrStorage, XattrWriteAccess};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::sync::atomic::Ordering;
use thiserror::Error;
use tracing::{debug, error};

/// Name, in the root directory, of the immutable file whose attribute carries
/// the watermark.
pub const PUBLICATION_FILE: &str = ".ffs-publication";

const WATERMARK_XATTR: &str = "trusted.ffs.publication";
const WATERMARK_MAGIC: &[u8; 8] = b"FFSPUBW1";
/// Magic, lineage, server generation, LSN and decision digest.
const WATERMARK_SEALED_LEN: usize = 72;
/// What an external attribute block needs besides this value: its header, one
/// entry with the name, and the terminator. The value fills the rest, so it
/// never fits the inode body and its block exists from the start.
const WATERMARK_BLOCK_OVERHEAD: usize = 128;

const RECORD_MAGIC: &[u8; 8] = b"FFSPREP1";
const RECORD_DOMAIN: &str = "frankenfs 2026-12-22 publication record v1";
const BLOCK_DOMAIN: &str = "frankenfs 2026-12-22 publication base block v1";
const DECISION_DOMAIN: &str = "frankenfs 2026-12-22 publication decision v1";

const EXT4_ROOT: InodeNumber = InodeNumber(2);
const ABSENT: u64 = u64::MAX;

type Digest = [u8; 32];

/// Who publishes on this mount.
#[derive(Clone)]
pub struct PublicationConfig {
    /// Names this filesystem's history. A watermark of another lineage is
    /// refused.
    pub lineage: [u8; 16],
    /// Rises with every server start. A server older than the one that wrote
    /// the watermark is refused.
    pub server_generation: u64,
    /// Seals the watermark. Without it nobody can move the watermark by
    /// writing to the image.
    pub seal_key: [u8; 32],
}

impl std::fmt::Debug for PublicationConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicationConfig")
            .field("lineage", &self.lineage)
            .field("server_generation", &self.server_generation)
            .finish_non_exhaustive()
    }
}

/// The kernel's slot for one request: its number, and how often the slot has
/// been reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicationKey {
    pub request_id: u64,
    pub slot_generation: u64,
}

/// A preparation as the kernel keeps it: enough to apply it after this server
/// is gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenPreparation {
    pub key: PublicationKey,
    /// Covers every byte of `record`. The kernel's decision names it.
    pub staging_digest: Digest,
    pub record: Vec<u8>,
    /// Inodes whose storage the change frees. Nobody had them open when it was
    /// prepared. If someone opens one before the verdict, the verdict must be
    /// to abort; prepared again, the change keeps the inode until it is closed.
    pub reclaims: Vec<InodeNumber>,
}

/// The kernel's verdict that one preparation is committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommittedDecision {
    pub key: PublicationKey,
    /// Position in the mount's sequence of committed publications; the first
    /// is 1, and none is skipped.
    pub lsn: u64,
    pub staging_digest: Digest,
}

impl CommittedDecision {
    /// What the watermark records of this decision. `server_generation` is the
    /// generation that prepared it.
    #[must_use]
    pub fn digest(&self, lineage: &[u8; 16], server_generation: u64) -> Digest {
        let mut hasher = blake3::Hasher::new_derive_key(DECISION_DOMAIN);
        hasher.update(lineage);
        hasher.update(&server_generation.to_le_bytes());
        hasher.update(&self.key.request_id.to_le_bytes());
        hasher.update(&self.key.slot_generation.to_le_bytes());
        hasher.update(&self.lsn.to_le_bytes());
        hasher.update(&self.staging_digest);
        *hasher.finalize().as_bytes()
    }
}

/// The last publication that this filesystem's state contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicationWatermark {
    pub lsn: u64,
    /// All zero while `lsn` is 0.
    pub decision_digest: Digest,
    pub server_generation: u64,
}

/// What [`OpenFs::replay_publication`] did with a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationReplay {
    /// The recovered state already contains it.
    AlreadyApplied,
    Applied(CommitSeq),
}

#[derive(Debug, Error)]
pub enum PublicationError {
    #[error("publications are not open on this mount")]
    NotOpen,
    #[error("publications are already open on this mount")]
    AlreadyOpen,
    #[error("publication LSN {lsn} was committed but could not be applied; the mount is fenced")]
    Fenced { lsn: u64 },
    #[error("{0:?} already has an open preparation")]
    Duplicate(PublicationKey),
    #[error("{0:?} has no open preparation")]
    Unknown(PublicationKey),
    #[error("the decision names other staged bytes than those prepared for {0:?}")]
    DigestMismatch(PublicationKey),
    #[error("publication {0:?} is committed and cannot be aborted")]
    Committed(PublicationKey),
    #[error("publication LSN {lsn} does not follow {applied}")]
    OutOfOrder { applied: u64, lsn: u64 },
    #[error("LSN {lsn} is recorded with a different decision")]
    Diverged { lsn: u64 },
    #[error("the watermark belongs to another lineage")]
    WrongLineage,
    #[error("server generation {offered} is older than the recorded {recorded}")]
    StaleServer { recorded: u64, offered: u64 },
    #[error("block {block} is not in the state that LSN {lsn} was prepared over")]
    BaseChanged { lsn: u64, block: u64 },
    #[error("the orphan list is not in the state that LSN {lsn} was prepared over")]
    OrphanListChanged { lsn: u64 },
    #[error("inode {0} was opened after a change that frees it was prepared, and still is")]
    OpenedSince(u64),
    #[error("an operation in the scope failed, so what it staged may be incomplete")]
    StepFailed,
    #[error("a preparation of {blocks} journaled blocks exceeds the limit of {limit}")]
    TooLarge { blocks: u64, limit: u64 },
    #[error("invalid publication data: {0}")]
    Corrupt(&'static str),
    #[error(transparent)]
    Filesystem(#[from] FfsError),
}

/// A request scope whose operations are all staged for one publication.
///
/// End it with [`OpenFs::prepare_publication`] or
/// [`OpenFs::abandon_publication_scope`], on the thread that began it.
#[derive(Debug)]
#[must_use = "an open scope keeps journal boundaries waiting"]
pub struct PublicationScope {
    op: RequestOp,
    scope: RequestScope,
    failed: bool,
}

impl PublicationScope {
    /// Run one operation of the request, such as an [`FsOps`] mutation, in the
    /// scope it is given.
    ///
    /// An operation that fails may leave some of its writes behind, and only
    /// the scope as a whole can be undone. So after any error the scope can no
    /// longer be prepared. Where an error is an answer, as from a lookup of a
    /// name that may be missing, `operation` has to return it as a value.
    pub fn stage<T, E>(
        &mut self,
        operation: impl FnOnce(&mut RequestScope) -> Result<T, E>,
    ) -> Result<T, E> {
        let result = operation(&mut self.scope);
        self.failed |= result.is_err();
        result
    }
}

struct Pending {
    digest: Digest,
    /// The server generation in the record: this one, or a predecessor's
    /// during replay.
    server_generation: u64,
    /// A commit was offered for it, so it can no longer be aborted.
    committed: bool,
    prepared: PreparedCommit,
    /// Staged counters, orphan changes and cache effects. Its transaction is
    /// `prepared`.
    effects: RequestScope,
}

impl Pending {
    const fn moves_orphan_head(&self) -> bool {
        self.effects.ext4_staged.orphan_base.is_some()
    }
}

pub(crate) struct PublicationState {
    config: PublicationConfig,
    inode: Ext4Inode,
    /// The attribute block that holds the watermark, and its current bytes.
    block: BlockNumber,
    image: Vec<u8>,
    applied: PublicationWatermark,
    /// MVCC commits of the latest publications, back to the last one known to
    /// be durable.
    recent: BTreeSet<CommitSeq>,
    pending: BTreeMap<PublicationKey, Pending>,
    /// LSN of a committed publication that could not be applied.
    fenced: Option<u64>,
}

impl PublicationState {
    const fn check_live(&self) -> Result<(), PublicationError> {
        match self.fenced {
            Some(lsn) => Err(PublicationError::Fenced { lsn }),
            None => Ok(()),
        }
    }

    /// The attribute block for `watermark`: same block, same attribute, same
    /// length, so nothing has to be allocated when a decision is applied.
    fn stamped_block(
        &self,
        fs: &OpenFs,
        watermark: &PublicationWatermark,
    ) -> Result<Vec<u8>, PublicationError> {
        let mut inode = self.inode.clone();
        let mut image = self.image.clone();
        let value = encode_watermark(&self.config, watermark, self.image.len())?;
        let storage = ffs_xattr::set_xattr(
            &mut inode,
            Some(&mut image),
            WATERMARK_XATTR,
            &value,
            XattrWriteAccess {
                is_owner: true,
                has_cap_fowner: true,
                has_cap_sys_admin: true,
            },
        )?;
        if storage != XattrStorage::External {
            return Err(PublicationError::Corrupt("watermark left its own block"));
        }
        fs.stamp_ext4_xattr_block_csum(&mut image, self.block);
        Ok(image)
    }
}

impl OpenFs {
    /// Start publishing on this writable ext4 mount, before any client is
    /// served.
    ///
    /// The mount must have its own journal attached
    /// ([`Self::attach_ext4_internal_jbd2_writer`]): only a journal transaction
    /// keeps a change and its watermark together through a crash.
    ///
    /// The first call on a filesystem creates the watermark. Later ones check
    /// it against `config` and record a newer server generation. Either way
    /// the result is durable when this returns. Records above the returned
    /// watermark that the kernel committed are to be replayed next.
    pub fn open_publications(
        &self,
        cx: &Cx,
        config: PublicationConfig,
    ) -> Result<PublicationWatermark, PublicationError> {
        if !self.is_ext4()
            || !self.mvcc_store.is_sharded()
            || !self.has_jbd2_writer()
            || self.metadata_log_enabled()
        {
            return Err(FfsError::UnsupportedFeature(
                "publications need an ext4 mount with its own journal attached and no side log"
                    .to_owned(),
            )
            .into());
        }
        self.require_alloc_state()?;
        if self.publications.lock().is_some() {
            return Err(PublicationError::AlreadyOpen);
        }

        let ino = match self.lookup(cx, EXT4_ROOT, OsStr::new(PUBLICATION_FILE)) {
            Ok(attr) => attr.ino,
            Err(FfsError::NotFound(_)) => self.create_publication_file(cx, &config)?,
            Err(error) => return Err(error.into()),
        };
        let mut state = self.load_publication_state(cx, ino, config)?;
        if state.applied.server_generation < state.config.server_generation {
            self.record_server_generation(&mut state)?;
        }
        // A record names the content it was prepared over. Nothing that this
        // mount did before the first one may still be lost in a crash.
        self.flush_mvcc_to_device(cx)?;

        let applied = state.applied;
        let mut publications = self.publications.lock();
        if publications.is_some() {
            return Err(PublicationError::AlreadyOpen);
        }
        self.publication_inode
            .store(state.inode.number, Ordering::Release);
        *publications = Some(Box::new(state));
        Ok(applied)
    }

    /// The last publication applied to the visible state.
    pub fn publication_watermark(&self) -> Result<PublicationWatermark, PublicationError> {
        self.publications
            .lock()
            .as_ref()
            .map(|state| state.applied)
            .ok_or(PublicationError::NotOpen)
    }

    /// LSN of the last publication that a crash can no longer undo. The kernel
    /// has to keep every later record, and may drop the others.
    pub fn durable_publication_lsn(&self) -> Result<u64, PublicationError> {
        let publications = self.publications.lock();
        let state = publications.as_ref().ok_or(PublicationError::NotOpen)?;
        let durable = self.durable_commit_seq();
        let volatile = state.recent.iter().filter(|seq| **seq > durable).count();
        Ok(state.applied.lsn.saturating_sub(volatile as u64))
    }

    /// Every commit up to here is in the journal or in place.
    fn durable_commit_seq(&self) -> CommitSeq {
        CommitSeq(self.mvcc_flushed_through_seq.load(Ordering::Acquire))
    }

    pub(crate) fn is_publication_inode(&self, ino: InodeNumber) -> bool {
        ino.0 != 0 && self.publication_inode.load(Ordering::Acquire) == ino.0
    }

    /// Begin a request whose operations will be published together or not at
    /// all. An operation that cannot be staged refuses.
    pub fn begin_publication_scope(
        &self,
        cx: &Cx,
        op: RequestOp,
    ) -> Result<PublicationScope, PublicationError> {
        self.publications
            .lock()
            .as_ref()
            .ok_or(PublicationError::NotOpen)?
            .check_live()?;
        if !Self::request_op_is_gated_mutation(op) {
            return Err(FfsError::RequestRejected {
                errno: libc::EINVAL,
                detail: format!("{op:?} is not a mutation that can be published"),
            }
            .into());
        }
        let mut scope = <Self as FsOps>::begin_request_scope(self, cx, op)?;
        scope.mark_composite();
        scope.decided_outside = true;
        Ok(PublicationScope {
            op,
            scope,
            failed: false,
        })
    }

    /// End a scope without preparing it. Nothing staged in it remains.
    pub fn abandon_publication_scope(
        &self,
        cx: &Cx,
        scope: PublicationScope,
    ) -> Result<(), PublicationError> {
        <Self as FsOps>::end_request_scope(self, cx, scope.op, scope.scope)?;
        Ok(())
    }

    /// Validate everything staged in `scope` and freeze it under `key`.
    ///
    /// `payload` is opaque here. It is frozen with the blocks, so a kernel puts
    /// into it what it needs once the outcome is known: the typed change to
    /// its caches and the exact reply.
    ///
    /// If the change stands on another mutation that a crash could still undo,
    /// a journal boundary makes that one durable first.
    ///
    /// The scope is over when this returns, also on error, and on error nothing
    /// staged in it remains.
    pub fn prepare_publication(
        &self,
        cx: &Cx,
        scope: PublicationScope,
        key: PublicationKey,
        payload: &[u8],
    ) -> Result<FrozenPreparation, PublicationError> {
        let PublicationScope {
            op,
            mut scope,
            failed,
        } = scope;
        let prepared = if failed {
            Err(PublicationError::StepFailed)
        } else {
            self.prepare_staged_scope(cx, &mut scope, key, payload)
        };
        // The transaction, if preparation took it, is no longer in the scope.
        // What ends here is its snapshot and its place in the mutation gate.
        let ended = <Self as FsOps>::end_request_scope(self, cx, op, scope);
        let (frozen, needs_boundary) = prepared?;
        // Outside the gate, because a boundary closes it. The blocks are held,
        // so what the record stands on cannot change before it is durable.
        let durable = ended.and_then(|()| {
            if needs_boundary {
                self.flush_mvcc_to_device(cx)?;
            }
            Ok(())
        });
        if let Err(error) = durable {
            self.discard_publication(cx, key)?;
            return Err(error.into());
        }
        Ok(frozen)
    }

    fn prepare_staged_scope(
        &self,
        cx: &Cx,
        scope: &mut RequestScope,
        key: PublicationKey,
        payload: &[u8],
    ) -> Result<(FrozenPreparation, bool), PublicationError> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        let (lineage, server_generation, watermark_block) = {
            let publications = self.publications.lock();
            let state = publications.as_ref().ok_or(PublicationError::NotOpen)?;
            state.check_live()?;
            if state.pending.contains_key(&key) {
                return Err(PublicationError::Duplicate(key));
            }
            (
                state.config.lineage,
                state.config.server_generation,
                state.block,
            )
        };
        let (prepared, effects) = self.prepare_effects(scope)?;
        let mut pending = Pending {
            digest: [0; 32],
            server_generation,
            committed: false,
            prepared,
            effects,
        };
        let frozen = self
            .freeze_blocks(cx, &pending, watermark_block)
            .and_then(|blocks| {
                encode_record(&FrozenRecord {
                    lineage,
                    server_generation,
                    key,
                    block_size: self.block_size(),
                    effects: FrozenEffects::of(&pending.effects),
                    blocks,
                    payload,
                })
            });
        let record = match frozen {
            Ok(record) => record,
            Err(error) => {
                self.release_preparation(pending);
                return Err(error);
            }
        };
        let staging_digest = trailing_digest(&record);
        pending.digest = staging_digest;
        let frozen = FrozenPreparation {
            key,
            staging_digest,
            record,
            reclaims: pending
                .effects
                .ext4_staged
                .reclaimed_inodes
                .iter()
                .copied()
                .map(InodeNumber)
                .collect(),
        };
        let needs_boundary = self.stands_on_volatile_change(&pending);
        self.insert_pending(key, pending)?;
        Ok((frozen, needs_boundary))
    }

    /// Whether a crash could take away something that `pending` was prepared
    /// over and that no earlier record would bring back.
    fn stands_on_volatile_change(&self, pending: &Pending) -> bool {
        let publications = self.publications.lock();
        let Some(state) = publications.as_ref() else {
            return true;
        };
        let durable = self.durable_commit_seq();
        let volatile = |seq: CommitSeq| seq > durable && !state.recent.contains(&seq);
        let mut writes = pending.prepared.writes().iter();
        if writes.any(|(block, _)| volatile(self.mvcc_store.latest_commit_seq(*block))) {
            return true;
        }
        // The list head has no version of its own. Any commit may have moved it.
        let latest = self.mvcc_store.current_snapshot().high;
        pending.moves_orphan_head()
            && (durable.0 + 1..=latest.0).any(|seq| volatile(CommitSeq(seq)))
    }

    /// Validate the scope's transaction and counters and take both out of it.
    fn prepare_effects(
        &self,
        scope: &mut RequestScope,
    ) -> Result<(PreparedCommit, RequestScope), PublicationError> {
        let alloc = self.require_alloc_state()?.write();
        if let Some(base) = scope.ext4_staged.orphan_base
            && self.ext4_orphan_head_for_update()? != base
        {
            return Err(FfsError::MvccConflict {
                tx: scope.tx.as_ref().map_or(0, |tx| tx.id().0),
                block: self.ext4_superblock_location().0.0,
            }
            .into());
        }
        // The counter changes must fit now, because nothing may fail later.
        #[cfg(feature = "bhh0i_sharded_alloc")]
        let mut groups = match self
            .ext4_sharded_alloc
            .as_ref()
            .filter(|_| self.bhh0i_sharded_ops_active())
        {
            Some(sharded) => sharded.birth_group_stats(&alloc.groups)?,
            None => alloc.groups.clone(),
        };
        #[cfg(not(feature = "bhh0i_sharded_alloc"))]
        let mut groups = alloc.groups.clone();
        Self::ext4_apply_scoped_block_counts(scope, &mut groups)?;
        let mut tx = scope.tx.take().ok_or_else(|| {
            FfsError::Format("the publication scope has no open transaction".to_owned())
        })?;
        if let Some(reads) = scope.ssi_reads.take() {
            reads.fold_into(&mut tx);
        }
        let ssi = scope.validates_reads(&self.mvcc_store);
        let prepared = match self.mvcc_store.prepare_commit(tx, ssi) {
            Ok(prepared) => prepared,
            Err((error, tx)) => {
                let refused = RequestScope::commit_error(tx.id().0, &error);
                scope.tx = Some(tx);
                return Err(refused.into());
            }
        };
        let effects = RequestScope {
            ext4_block_deltas: std::mem::take(&mut scope.ext4_block_deltas),
            ext4_initialized_bitmaps: std::mem::take(&mut scope.ext4_initialized_bitmaps),
            ext4_staged: std::mem::take(&mut scope.ext4_staged),
            ext4_ordered_data_blocks: std::mem::take(&mut scope.ext4_ordered_data_blocks),
            ext4_had_block_frees: std::mem::take(&mut scope.ext4_had_block_frees),
            ..RequestScope::empty()
        };
        if effects.ext4_staged.orphan_base.is_some() {
            self.ext4_orphan_head_held.store(true, Ordering::Release);
        }
        drop(alloc);
        Ok((prepared, effects))
    }

    /// Pair every prepared block with a digest of what it replaces.
    ///
    /// The blocks are held, so what is visible now is what publication will
    /// replace. Ordered-mode file data has no such digest: a boundary writes it
    /// in place before its journal commit, so after a crash the old bytes may
    /// be gone while the decision is still above the watermark.
    fn freeze_blocks<'a>(
        &self,
        cx: &Cx,
        pending: &'a Pending,
        watermark_block: BlockNumber,
    ) -> Result<Vec<FrozenBlock<'a>>, PublicationError> {
        let ordered: BTreeSet<BlockNumber> = pending
            .effects
            .ext4_ordered_data_blocks
            .iter()
            .copied()
            .collect();
        let writes = pending.prepared.writes();
        // The watermark takes part in the same journal transaction.
        let journaled = writes
            .iter()
            .filter(|(block, _)| !ordered.contains(block))
            .count() as u64
            + 1;
        let limit = self.jbd2_pressure_limit.load(Ordering::Acquire);
        if limit != 0 && journaled > limit {
            return Err(PublicationError::TooLarge {
                blocks: journaled,
                limit,
            });
        }
        let mut blocks = Vec::with_capacity(writes.len());
        for (block, image) in writes {
            if *block == watermark_block {
                return Err(PublicationError::Corrupt(
                    "the preparation writes the watermark block",
                ));
            }
            let base = if ordered.contains(block) {
                None
            } else {
                Some(base_digest(*block, &self.read_block_vec(cx, *block)?))
            };
            blocks.push(FrozenBlock {
                block: *block,
                base,
                image,
            });
        }
        Ok(blocks)
    }

    fn insert_pending(
        &self,
        key: PublicationKey,
        pending: Pending,
    ) -> Result<(), PublicationError> {
        let refused = {
            let mut publications = self.publications.lock();
            match publications.as_mut() {
                None => PublicationError::NotOpen,
                Some(state) => {
                    if let Err(error) = state.check_live() {
                        error
                    } else if let Entry::Vacant(free) = state.pending.entry(key) {
                        free.insert(pending);
                        return Ok(());
                    } else {
                        PublicationError::Duplicate(key)
                    }
                }
            }
        };
        self.release_preparation(pending);
        Err(refused)
    }

    fn release_preparation(&self, pending: Pending) {
        let moved_head = pending.moves_orphan_head();
        self.mvcc_store.discard_prepared(pending.prepared);
        if moved_head {
            self.ext4_orphan_head_held.store(false, Ordering::Release);
        }
    }

    /// Drop a preparation that the kernel aborted. It is refused if a commit
    /// of the same preparation was offered before, applied or not: a request
    /// has one outcome.
    pub fn discard_publication(
        &self,
        cx: &Cx,
        key: PublicationKey,
    ) -> Result<(), PublicationError> {
        let pending = {
            let mut publications = self.publications.lock();
            let state = publications.as_mut().ok_or(PublicationError::NotOpen)?;
            state.check_live()?;
            match state.pending.entry(key) {
                Entry::Vacant(_) => return Err(PublicationError::Unknown(key)),
                Entry::Occupied(pending) if pending.get().committed => {
                    return Err(PublicationError::Committed(key));
                }
                Entry::Occupied(pending) => pending.remove(),
            }
        };
        self.release_preparation(pending);
        self.reclaim_closed_orphans(cx);
        Ok(())
    }

    /// Make a committed preparation visible.
    ///
    /// Decisions apply in LSN order. One that comes early is refused with
    /// [`PublicationError::OutOfOrder`] and stays prepared; offer it again
    /// after its predecessors. The same holds for
    /// [`PublicationError::OpenedSince`]: offer it again after the last close.
    /// Cancelling `cx` has no effect: the outcome is already fixed.
    ///
    /// If the change cannot be applied the mount is fenced: it refuses every
    /// further mutation, and the kernel has to recover it from the journal and
    /// the frozen records.
    pub fn apply_publication(
        &self,
        cx: &Cx,
        decision: &CommittedDecision,
    ) -> Result<CommitSeq, PublicationError> {
        let seq = self.apply_decided(cx, decision)?;
        self.reclaim_closed_orphans(cx);
        Ok(seq)
    }

    fn apply_decided(
        &self,
        cx: &Cx,
        decision: &CommittedDecision,
    ) -> Result<CommitSeq, PublicationError> {
        let (seq, txn_id, blocks) = {
            // The gate first: a journal boundary waits for it, and must never
            // find a publication that waits for the boundary.
            let gate = self.publication_guard(true);
            let mut publications = self.publications.lock();
            let state = publications.as_mut().ok_or(PublicationError::NotOpen)?;
            state.check_live()?;
            let pending = state
                .pending
                .get_mut(&decision.key)
                .ok_or(PublicationError::Unknown(decision.key))?;
            if pending.digest != decision.staging_digest {
                return Err(PublicationError::DigestMismatch(decision.key));
            }
            // From here on an abort would contradict it, also if it is early.
            pending.committed |= decision.lsn > state.applied.lsn;
            if Some(decision.lsn) != state.applied.lsn.checked_add(1) {
                return Err(PublicationError::OutOfOrder {
                    applied: state.applied.lsn,
                    lsn: decision.lsn,
                });
            }
            if let Err(error) = &gate {
                // This mount lost its write authority. The decision stands.
                return Err(self.fence(state, decision.lsn, error));
            }
            let txn_id = pending.prepared.txn_id();
            let blocks: Vec<BlockNumber> = if self.repair_flush_lifecycle.is_some() {
                let written = pending.prepared.writes().iter().map(|(block, _)| *block);
                written.chain(std::iter::once(state.block)).collect()
            } else {
                Vec::new()
            };
            match self.publish_decided(state, decision) {
                Ok(seq) => (seq, txn_id, blocks),
                Err(error @ PublicationError::OpenedSince(_)) => return Err(error),
                Err(error) => return Err(self.fence(state, decision.lsn, &error)),
            }
        };
        // The change is visible. Nothing below may report it as failed.
        self.prune_mvcc_after_commit_if_due(seq);
        let _logged = self.notify_repair_flush_lifecycle_with_cx(cx, txn_id, &blocks);
        self.commit_on_dirty_pressure(cx);
        Ok(seq)
    }

    /// On [`PublicationError::OpenedSince`] nothing has changed, and the
    /// preparation is still there.
    fn publish_decided(
        &self,
        state: &mut PublicationState,
        decision: &CommittedDecision,
    ) -> Result<CommitSeq, PublicationError> {
        // Name caches filled between the operation and now describe the state
        // before it.
        let _namespace = self.begin_namespace_mutation();
        clear_readdir_snapshot(&self.readdir_snapshot);
        self.mvcc_store
            .ensure_extent_read_cache(&self.file_data_extent_cache);
        let mut alloc = self.require_alloc_state()?.write();
        let unknown = PublicationError::Unknown(decision.key);
        let pending = state.pending.get(&decision.key).ok_or(unknown)?;
        // Publishing would hand out the blocks of a file that is being read.
        let reclaimed = &pending.effects.ext4_staged.reclaimed_inodes;
        if let Some(ino) = reclaimed
            .iter()
            .find(|ino| self.ext4_open_handle_count(InodeNumber(**ino)) > 0)
        {
            return Err(PublicationError::OpenedSince(*ino));
        }
        let applied = PublicationWatermark {
            lsn: decision.lsn,
            decision_digest: decision.digest(&state.config.lineage, pending.server_generation),
            server_generation: state.config.server_generation,
        };
        let image = state.stamped_block(self, &applied)?;
        let unknown = PublicationError::Unknown(decision.key);
        let pending = state.pending.remove(&decision.key).ok_or(unknown)?;
        if pending.moves_orphan_head() {
            // The allocation lock now protects the head that the hold did.
            self.ext4_orphan_head_held.store(false, Ordering::Release);
        }
        let Pending {
            prepared,
            mut effects,
            ..
        } = pending;
        let orphaned = effects.ext4_staged.pending_orphans_add.clone();
        let carrier = InodeNumber(state.inode.number);
        effects.ext4_staged.xattr_invalidate_inodes.push(carrier);
        let written: Vec<BlockNumber> = prepared
            .writes()
            .iter()
            .map(|(block, _)| *block)
            .chain(std::iter::once(state.block))
            .collect();
        let stamp = (state.block, image.clone());
        let seq = self.publish_ext4_scope_effects_locked(&mut effects, &mut alloc, |effects| {
            self.publish_with_ordered_tracking(effects, &written, |_| {
                let txn_id = prepared.txn_id().0;
                self.mvcc_store
                    .publish_prepared(prepared, stamp)
                    .map_err(|(error, _)| RequestScope::commit_error(txn_id, &error))
            })
        })?;
        // Whoever closed one of these before now was told that it is not ours.
        self.ext4_reclaims_due.lock().extend(orphaned);
        drop(alloc);
        clear_readdir_snapshot(&self.readdir_snapshot);
        state.image = image;
        state.applied = applied;
        state.recent = state.recent.split_off(&self.durable_commit_seq());
        state.recent.insert(seq);
        Ok(seq)
    }

    /// Reclaim the unlinked files whose last close may have passed without
    /// doing it: before the unlink was applied, or while a preparation held a
    /// block that reclaiming has to change.
    ///
    /// Never during a replay. Reclaiming rewrites blocks that a later record
    /// may stand on.
    fn reclaim_closed_orphans(&self, cx: &Cx) {
        let due = self.ext4_reclaims_due.lock().clone();
        for ino in due.into_iter().map(InodeNumber) {
            if self.ext4_open_handle_count(ino) > 0 {
                continue;
            }
            // After a failure it is still due, for a later verdict.
            if let Err(error) = self.ext4_reclaim_orphan(cx, ino, true) {
                debug!(
                    target: "ffs::publication",
                    ino = ino.0,
                    error = %error,
                    "unlinked_inode_waits_for_a_later_verdict"
                );
            }
        }
    }

    /// A committed publication could not be applied. It stays committed, so
    /// this mount can no longer show the truth.
    fn fence(
        &self,
        state: &mut PublicationState,
        lsn: u64,
        cause: &impl std::fmt::Display,
    ) -> PublicationError {
        error!(
            target: "ffs::publication",
            lsn,
            error = %cause,
            "publication_apply_failed_mount_fenced"
        );
        state.fenced = Some(lsn);
        self.ext4_forced_read_only.store(true, Ordering::SeqCst);
        PublicationError::Fenced { lsn }
    }

    /// Apply a committed record that outlived the server that prepared it.
    ///
    /// Call it after [`Self::open_publications`] and before any client is
    /// served, for every record the kernel committed, in LSN order. A record at
    /// or below the watermark is recognised and changes nothing. One that does
    /// not fit the recovered state fences the mount and says why.
    pub fn replay_publication(
        &self,
        cx: &Cx,
        record: &[u8],
        decision: &CommittedDecision,
    ) -> Result<PublicationReplay, PublicationError> {
        let frozen = decode_record(record)?;
        if frozen.key != decision.key || trailing_digest(record) != decision.staging_digest {
            return Err(PublicationError::DigestMismatch(decision.key));
        }
        {
            let publications = self.publications.lock();
            let state = publications.as_ref().ok_or(PublicationError::NotOpen)?;
            state.check_live()?;
            if frozen.lineage != state.config.lineage {
                return Err(PublicationError::WrongLineage);
            }
            if frozen.server_generation > state.config.server_generation {
                return Err(PublicationError::StaleServer {
                    recorded: frozen.server_generation,
                    offered: state.config.server_generation,
                });
            }
            if frozen.block_size != self.block_size() {
                return Err(PublicationError::Corrupt("record of another block size"));
            }
            let applied = state.applied;
            if decision.lsn == applied.lsn
                && decision.digest(&frozen.lineage, frozen.server_generation)
                    != applied.decision_digest
            {
                return Err(PublicationError::Diverged { lsn: decision.lsn });
            }
            if decision.lsn <= applied.lsn {
                return Ok(PublicationReplay::AlreadyApplied);
            }
            if decision.lsn - applied.lsn != 1 {
                return Err(PublicationError::OutOfOrder {
                    applied: applied.lsn,
                    lsn: decision.lsn,
                });
            }
            // Still prepared here: that is what `apply_publication` is for.
            if state.pending.contains_key(&decision.key) {
                return Err(PublicationError::Duplicate(decision.key));
            }
        }
        let staged = self
            .stage_record(cx, &frozen, decision)
            .and_then(|pending| self.insert_pending(decision.key, pending));
        if let Err(cause) = staged {
            if let Some(state) = self.publications.lock().as_mut() {
                self.fence(state, decision.lsn, &cause);
            }
            return Err(cause);
        }
        let seq = self.apply_decided(cx, decision)?;
        // The record carries no parsed inodes, so extent caches go entirely.
        self.extent_cache.invalidate_all();
        self.invalidate_all_ext4_write_extent_snapshots();
        Ok(PublicationReplay::Applied(seq))
    }

    /// Reclaim the inodes that an earlier mount left on the orphan list.
    ///
    /// For a mount opened with
    /// [`crate::OpenOptions::ext4_defer_orphan_recovery`]: call it after the
    /// last replay and before any client is served. Returns how many inodes
    /// were reclaimed.
    pub fn reclaim_deferred_ext4_orphans(&self, cx: &Cx) -> Result<usize, FfsError> {
        let head = self.ext4_read_orphan_head();
        let orphans = self.read_ext4_orphan_chain(cx, head)?.inodes;
        for ino in &orphans {
            if self.ext4_open_handle_count(*ino) > 0 {
                return Err(FfsError::RequestRejected {
                    errno: libc::EBUSY,
                    detail: format!("orphaned inode {ino} is open"),
                });
            }
            if self.read_inode_raw(cx, *ino)?.links_count != 0 {
                return Err(FfsError::UnsupportedFeature(format!(
                    "inode {ino} is on the orphan list for an interrupted truncation, which only \
                     an open without deferred orphan recovery completes"
                )));
            }
        }
        for ino in &orphans {
            self.ext4_pending_orphans_insert(ino.0);
        }
        self.ext4_finalize_orphans_on_destroy(cx)
    }

    /// Prepare a decoded record again, over the same content as the first
    /// time.
    fn stage_record(
        &self,
        cx: &Cx,
        frozen: &FrozenRecord<'_>,
        decision: &CommittedDecision,
    ) -> Result<Pending, PublicationError> {
        // Begun before the comparison: a block that changes after it fails
        // validation.
        let mut tx = self.mvcc_store.begin();
        let mut ordered = Vec::new();
        for block in &frozen.blocks {
            match block.base {
                None => ordered.push(block.block),
                Some(base) => {
                    let current = self.read_block_vec(cx, block.block)?;
                    if base_digest(block.block, &current) != base {
                        return Err(PublicationError::BaseChanged {
                            lsn: decision.lsn,
                            block: block.block.0,
                        });
                    }
                }
            }
            tx.stage_write(block.block, block.image.to_vec());
        }
        if let Some(base) = frozen.effects.orphan_base
            && self.ext4_read_orphan_head() != base
        {
            return Err(PublicationError::OrphanListChanged { lsn: decision.lsn });
        }
        let mut scope = RequestScope {
            tx: Some(tx),
            ext4_ordered_data_blocks: if self.ext4_tracks_ordered_commits() {
                ordered
            } else {
                Vec::new()
            },
            ..frozen.effects.to_scope()
        };
        let (prepared, effects) = self.prepare_effects(&mut scope)?;
        Ok(Pending {
            digest: decision.staging_digest,
            server_generation: frozen.server_generation,
            committed: true,
            prepared,
            effects,
        })
    }

    fn create_publication_file(
        &self,
        cx: &Cx,
        config: &PublicationConfig,
    ) -> Result<InodeNumber, PublicationError> {
        let value = encode_watermark(
            config,
            &PublicationWatermark {
                lsn: 0,
                decision_digest: [0; 32],
                server_generation: config.server_generation,
            },
            usize::try_from(self.block_size())
                .map_err(|_| PublicationError::Corrupt("block size"))?,
        )?;
        // No kernel knows of this change, so the scope commits by itself.
        let op = RequestOp::Create;
        let mut scope = <Self as FsOps>::begin_request_scope(self, cx, op)?;
        scope.mark_composite();
        let created = (|| {
            let ino = <Self as FsOps>::create(
                self,
                cx,
                &mut scope,
                EXT4_ROOT,
                OsStr::new(PUBLICATION_FILE),
                0o400,
                0,
                0,
            )?
            .ino;
            <Self as FsOps>::setxattr(
                self,
                cx,
                &mut scope,
                ino,
                WATERMARK_XATTR,
                &value,
                XattrSetMode::Create,
            )?;
            <Self as FsOps>::set_inode_flags(
                self,
                cx,
                &mut scope,
                ino,
                ffs_types::EXT4_IMMUTABLE_FL | ffs_types::EXT4_NODUMP_FL,
            )?;
            <Self as FsOps>::commit_request_scope(self, cx, &mut scope)?;
            Ok::<_, FfsError>(ino)
        })();
        let ended = <Self as FsOps>::end_request_scope(self, cx, op, scope);
        let ino = created?;
        ended?;
        Ok(ino)
    }

    fn load_publication_state(
        &self,
        cx: &Cx,
        ino: InodeNumber,
        config: PublicationConfig,
    ) -> Result<PublicationState, PublicationError> {
        let mut inode = self.read_inode(cx, ino)?;
        inode.number = ino.0;
        if !inode.is_regular()
            || inode.uid != 0
            || inode.links_count != 1
            || inode.flags & ffs_types::EXT4_IMMUTABLE_FL == 0
            || inode.file_acl == 0
        {
            return Err(PublicationError::Corrupt(
                "the watermark file is not the one this library creates",
            ));
        }
        let block = BlockNumber(inode.file_acl);
        let image = self.read_block_vec(cx, block)?;
        // The block is rewritten in place, so no other inode may share it.
        if image.get(4..8) != Some(&1_u32.to_le_bytes()[..]) {
            return Err(PublicationError::Corrupt("the watermark block is shared"));
        }
        let value = ffs_xattr::get_xattr_for_access(
            &inode,
            Some(&image),
            WATERMARK_XATTR,
            XattrReadAccess {
                has_cap_sys_admin: true,
            },
        )?
        .ok_or(PublicationError::Corrupt("the watermark is missing"))?;
        let applied = decode_watermark(&config, &value)?;
        Ok(PublicationState {
            config,
            inode,
            block,
            image,
            applied,
            recent: BTreeSet::new(),
            pending: BTreeMap::new(),
            fenced: None,
        })
    }

    /// From here on an older server is refused at open.
    fn record_server_generation(
        &self,
        state: &mut PublicationState,
    ) -> Result<(), PublicationError> {
        let applied = PublicationWatermark {
            server_generation: state.config.server_generation,
            ..state.applied
        };
        let image = state.stamped_block(self, &applied)?;
        let _gate = self.publication_guard(true)?;
        let mut tx = self.mvcc_store.begin();
        tx.stage_write(state.block, image.clone());
        let mut scope = RequestScope::with_transaction(tx);
        self.commit_scope_tx_with_ordered_tracking(&mut scope)?;
        self.forget_ext4_inode_caches(InodeNumber(state.inode.number));
        state.image = image;
        state.applied = applied;
        Ok(())
    }
}

/// The payload that was frozen with a record, after checking the record.
pub fn frozen_payload(record: &[u8]) -> Result<Vec<u8>, PublicationError> {
    decode_record(record).map(|frozen| frozen.payload.to_vec())
}

fn base_digest(block: BlockNumber, bytes: &[u8]) -> Digest {
    let mut hasher = blake3::Hasher::new_derive_key(BLOCK_DOMAIN);
    hasher.update(&block.0.to_le_bytes());
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

// ── Watermark ────────────────────────────────────────────────────────────

fn encode_watermark(
    config: &PublicationConfig,
    watermark: &PublicationWatermark,
    block_size: usize,
) -> Result<Vec<u8>, PublicationError> {
    let len = block_size
        .checked_sub(WATERMARK_BLOCK_OVERHEAD)
        .filter(|len| *len >= WATERMARK_SEALED_LEN + 32)
        .ok_or(PublicationError::Corrupt("block size"))?;
    let mut value = Vec::with_capacity(len);
    value.extend_from_slice(WATERMARK_MAGIC);
    value.extend_from_slice(&config.lineage);
    value.extend_from_slice(&watermark.server_generation.to_le_bytes());
    value.extend_from_slice(&watermark.lsn.to_le_bytes());
    value.extend_from_slice(&watermark.decision_digest);
    let seal = blake3::keyed_hash(&config.seal_key, &value);
    value.extend_from_slice(seal.as_bytes());
    value.resize(len, 0);
    Ok(value)
}

fn decode_watermark(
    config: &PublicationConfig,
    value: &[u8],
) -> Result<PublicationWatermark, PublicationError> {
    let mut reader = Reader(value);
    let sealed = reader.take(WATERMARK_SEALED_LEN)?;
    let seal: Digest = reader.array()?;
    if blake3::keyed_hash(&config.seal_key, sealed) != blake3::Hash::from_bytes(seal) {
        return Err(PublicationError::Corrupt("the watermark seal is wrong"));
    }
    let mut fields = Reader(sealed);
    if &fields.array::<8>()? != WATERMARK_MAGIC {
        return Err(PublicationError::Corrupt("unknown watermark format"));
    }
    if fields.array::<16>()? != config.lineage {
        return Err(PublicationError::WrongLineage);
    }
    let server_generation = fields.u64()?;
    if server_generation > config.server_generation {
        return Err(PublicationError::StaleServer {
            recorded: server_generation,
            offered: config.server_generation,
        });
    }
    Ok(PublicationWatermark {
        server_generation,
        lsn: fields.u64()?,
        decision_digest: fields.array()?,
    })
}

// ── Frozen record ────────────────────────────────────────────────────────

struct FrozenBlock<'a> {
    block: BlockNumber,
    /// `None` for ordered-mode file data.
    base: Option<Digest>,
    image: &'a [u8],
}

struct FrozenRecord<'a> {
    lineage: [u8; 16],
    server_generation: u64,
    key: PublicationKey,
    block_size: u32,
    effects: FrozenEffects,
    blocks: Vec<FrozenBlock<'a>>,
    payload: &'a [u8],
}

/// The part of a scope that is not block images. Counters are differences, so
/// they hold over whatever the allocator loaded at mount.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct FrozenEffects {
    had_block_frees: bool,
    block_deltas: BTreeMap<usize, i64>,
    initialized_bitmaps: BTreeSet<usize>,
    group_deltas: BTreeMap<usize, Ext4StagedGroupDelta>,
    orphan_base: Option<u32>,
    orphan_head: Option<u32>,
    orphans_added: BTreeSet<u64>,
    orphans_removed: BTreeSet<u64>,
    /// Inodes whose cached attributes the change makes obsolete.
    stale_inodes: BTreeSet<u64>,
}

impl FrozenEffects {
    fn of(scope: &RequestScope) -> Self {
        let staged = &scope.ext4_staged;
        Self {
            had_block_frees: scope.ext4_had_block_frees,
            block_deltas: scope.ext4_block_deltas.clone(),
            initialized_bitmaps: scope.ext4_initialized_bitmaps.clone(),
            group_deltas: staged.group_deltas.clone(),
            orphan_base: staged.orphan_base,
            orphan_head: staged.orphan_head,
            orphans_added: staged.pending_orphans_add.clone(),
            orphans_removed: staged.pending_orphans_remove.clone(),
            stale_inodes: staged
                .forget_inodes
                .iter()
                .chain(&staged.xattr_invalidate_inodes)
                .map(|ino| ino.0)
                .collect(),
        }
    }

    fn to_scope(&self) -> RequestScope {
        RequestScope {
            ext4_had_block_frees: self.had_block_frees,
            ext4_block_deltas: self.block_deltas.clone(),
            ext4_initialized_bitmaps: self.initialized_bitmaps.clone(),
            ext4_staged: Ext4StagedScopeState {
                group_deltas: self.group_deltas.clone(),
                orphan_base: self.orphan_base,
                orphan_head: self.orphan_head,
                pending_orphans_add: self.orphans_added.clone(),
                pending_orphans_remove: self.orphans_removed.clone(),
                forget_inodes: self.stale_inodes.iter().copied().map(InodeNumber).collect(),
                ..Ext4StagedScopeState::default()
            },
            ..RequestScope::empty()
        }
    }
}

struct Writer(Vec<u8>);

impl Writer {
    fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn i64(&mut self, value: i64) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn count(&mut self, len: usize) -> Result<(), PublicationError> {
        self.u32(
            u32::try_from(len).map_err(|_| PublicationError::Corrupt("record field too long"))?,
        );
        Ok(())
    }

    fn numbers(&mut self, values: &BTreeSet<u64>) -> Result<(), PublicationError> {
        self.count(values.len())?;
        for value in values {
            self.u64(*value);
        }
        Ok(())
    }
}

/// Body and trailing digest. Little-endian; every list has its length first.
fn encode_record(record: &FrozenRecord<'_>) -> Result<Vec<u8>, PublicationError> {
    let image_bytes: usize = record.blocks.iter().map(|block| block.image.len()).sum();
    let mut out = Writer(Vec::with_capacity(
        image_bytes + record.blocks.len() * 41 + record.payload.len() + 512,
    ));
    out.0.extend_from_slice(RECORD_MAGIC);
    out.0.extend_from_slice(&record.lineage);
    out.u64(record.server_generation);
    out.u64(record.key.request_id);
    out.u64(record.key.slot_generation);
    out.u32(record.block_size);

    let effects = &record.effects;
    out.0.push(u8::from(effects.had_block_frees));
    out.u64(effects.orphan_base.map_or(ABSENT, u64::from));
    out.u64(effects.orphan_head.map_or(ABSENT, u64::from));
    out.count(effects.block_deltas.len())?;
    for (group, delta) in &effects.block_deltas {
        out.u64(*group as u64);
        out.i64(*delta);
    }
    out.count(effects.initialized_bitmaps.len())?;
    for group in &effects.initialized_bitmaps {
        out.u64(*group as u64);
    }
    out.count(effects.group_deltas.len())?;
    for (group, delta) in &effects.group_deltas {
        out.u64(*group as u64);
        out.i64(delta.free_inodes_delta);
        out.i64(delta.used_dirs_delta);
        out.u32(delta.retired_inodes);
        out.u32(delta.retired_dirs);
        out.0.push(u8::from(delta.inode_bitmap_initialized));
        out.u32(delta.block_bitmap_csum_xor);
        out.u32(delta.inode_bitmap_csum_xor);
        out.u64(delta.inode_search_start.map_or(ABSENT, u64::from));
    }
    out.numbers(&effects.orphans_added)?;
    out.numbers(&effects.orphans_removed)?;
    out.numbers(&effects.stale_inodes)?;

    out.count(record.blocks.len())?;
    for block in &record.blocks {
        if block.image.len() as u64 != u64::from(record.block_size) {
            return Err(PublicationError::Corrupt("staged block of another size"));
        }
        out.u64(block.block.0);
        out.0.push(u8::from(block.base.is_some()));
        out.0.extend_from_slice(&block.base.unwrap_or([0; 32]));
        out.0.extend_from_slice(block.image);
    }
    out.count(record.payload.len())?;
    out.0.extend_from_slice(record.payload);
    let digest = blake3::derive_key(RECORD_DOMAIN, &out.0);
    out.0.extend_from_slice(&digest);
    Ok(out.0)
}

/// The last 32 bytes of a record that has passed [`encode_record`] or
/// [`decode_record`]; zero for anything shorter.
fn trailing_digest(record: &[u8]) -> Digest {
    record.last_chunk::<32>().copied().unwrap_or([0; 32])
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], PublicationError> {
        let (head, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(PublicationError::Corrupt("truncated"))?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], PublicationError> {
        let (head, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(PublicationError::Corrupt("truncated"))?;
        self.0 = rest;
        Ok(*head)
    }

    fn u32(&mut self) -> Result<u32, PublicationError> {
        self.array().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Result<u64, PublicationError> {
        self.array().map(u64::from_le_bytes)
    }

    fn i64(&mut self) -> Result<i64, PublicationError> {
        self.array().map(i64::from_le_bytes)
    }

    fn flag(&mut self) -> Result<bool, PublicationError> {
        match self.array::<1>()? {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(PublicationError::Corrupt("flag is neither 0 nor 1")),
        }
    }

    fn optional_u32(&mut self) -> Result<Option<u32>, PublicationError> {
        match self.u64()? {
            ABSENT => Ok(None),
            value => u32::try_from(value)
                .map(Some)
                .map_err(|_| PublicationError::Corrupt("number out of range")),
        }
    }

    fn group(&mut self) -> Result<usize, PublicationError> {
        usize::try_from(self.u64()?).map_err(|_| PublicationError::Corrupt("group out of range"))
    }

    /// `u32` length, then that many items in strictly ascending order.
    fn ascending<T: Ord + Copy, V>(
        &mut self,
        mut item: impl FnMut(&mut Self) -> Result<(T, V), PublicationError>,
    ) -> Result<Vec<(T, V)>, PublicationError> {
        let len = self.u32()?;
        // Not reserved from `len`, which nobody has checked yet.
        let mut items: Vec<(T, V)> = Vec::new();
        for _ in 0..len {
            let next = item(self)?;
            if items.last().is_some_and(|(last, _)| *last >= next.0) {
                return Err(PublicationError::Corrupt("list is not in ascending order"));
            }
            items.push(next);
        }
        Ok(items)
    }

    fn numbers(&mut self) -> Result<BTreeSet<u64>, PublicationError> {
        let items = self.ascending(|reader| Ok((reader.u64()?, ())))?;
        Ok(items.into_iter().map(|(value, ())| value).collect())
    }
}

fn decode_record(record: &[u8]) -> Result<FrozenRecord<'_>, PublicationError> {
    let (body, digest) = record
        .split_last_chunk::<32>()
        .ok_or(PublicationError::Corrupt("truncated"))?;
    if blake3::Hash::from_bytes(blake3::derive_key(RECORD_DOMAIN, body))
        != blake3::Hash::from_bytes(*digest)
    {
        return Err(PublicationError::Corrupt("record digest"));
    }
    let mut reader = Reader(body);
    if &reader.array::<8>()? != RECORD_MAGIC {
        return Err(PublicationError::Corrupt("unknown record format"));
    }
    let lineage = reader.array()?;
    let server_generation = reader.u64()?;
    let key = PublicationKey {
        request_id: reader.u64()?,
        slot_generation: reader.u64()?,
    };
    let block_size = reader.u32()?;
    let image_len =
        usize::try_from(block_size).map_err(|_| PublicationError::Corrupt("block size"))?;

    let effects = FrozenEffects {
        had_block_frees: reader.flag()?,
        orphan_base: reader.optional_u32()?,
        orphan_head: reader.optional_u32()?,
        block_deltas: reader
            .ascending(|reader| Ok((reader.group()?, reader.i64()?)))?
            .into_iter()
            .collect(),
        initialized_bitmaps: reader
            .ascending(|reader| Ok((reader.group()?, ())))?
            .into_iter()
            .map(|(group, ())| group)
            .collect(),
        group_deltas: reader
            .ascending(|reader| {
                Ok((
                    reader.group()?,
                    Ext4StagedGroupDelta {
                        free_inodes_delta: reader.i64()?,
                        used_dirs_delta: reader.i64()?,
                        retired_inodes: reader.u32()?,
                        retired_dirs: reader.u32()?,
                        inode_bitmap_initialized: reader.flag()?,
                        block_bitmap_csum_xor: reader.u32()?,
                        inode_bitmap_csum_xor: reader.u32()?,
                        inode_search_start: reader.optional_u32()?,
                    },
                ))
            })?
            .into_iter()
            .collect(),
        orphans_added: reader.numbers()?,
        orphans_removed: reader.numbers()?,
        stale_inodes: reader.numbers()?,
    };
    if effects.orphan_base.is_some() != effects.orphan_head.is_some() {
        return Err(PublicationError::Corrupt("orphan head without its base"));
    }
    let blocks = reader
        .ascending(|reader| {
            let block = BlockNumber(reader.u64()?);
            let journaled = reader.flag()?;
            let base: Digest = reader.array()?;
            if !journaled && base != [0; 32] {
                return Err(PublicationError::Corrupt("ordered data with a base"));
            }
            Ok((block, (journaled.then_some(base), reader.take(image_len)?)))
        })?
        .into_iter()
        .map(|(block, (base, image))| FrozenBlock { block, base, image })
        .collect();
    let payload_len =
        usize::try_from(reader.u32()?).map_err(|_| PublicationError::Corrupt("payload length"))?;
    let payload = reader.take(payload_len)?;
    if !reader.0.is_empty() {
        return Err(PublicationError::Corrupt("bytes after the record"));
    }
    Ok(FrozenRecord {
        lineage,
        server_generation,
        key,
        block_size,
        effects,
        blocks,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: usize = 64;

    fn config() -> PublicationConfig {
        PublicationConfig {
            lineage: *b"lineage-lineage!",
            server_generation: 7,
            seal_key: [0x5A; 32],
        }
    }

    fn effects() -> FrozenEffects {
        FrozenEffects {
            had_block_frees: true,
            block_deltas: BTreeMap::from([(0, -3), (4, i64::MAX)]),
            initialized_bitmaps: BTreeSet::from([1, 9]),
            group_deltas: BTreeMap::from([
                (
                    2,
                    Ext4StagedGroupDelta {
                        free_inodes_delta: -1,
                        used_dirs_delta: 1,
                        retired_inodes: 5,
                        retired_dirs: 6,
                        inode_bitmap_initialized: true,
                        block_bitmap_csum_xor: 0xDEAD_BEEF,
                        inode_bitmap_csum_xor: 0x0BAD_F00D,
                        inode_search_start: Some(17),
                    },
                ),
                (3, Ext4StagedGroupDelta::default()),
            ]),
            orphan_base: Some(0),
            orphan_head: Some(u32::MAX),
            orphans_added: BTreeSet::from([12]),
            orphans_removed: BTreeSet::from([13, 14]),
            stale_inodes: BTreeSet::from([2, 12]),
        }
    }

    fn encoded(images: &[[u8; SIZE]; 2]) -> Vec<u8> {
        encode_record(&FrozenRecord {
            lineage: config().lineage,
            server_generation: 7,
            key: PublicationKey {
                request_id: 41,
                slot_generation: 2,
            },
            block_size: SIZE as u32,
            effects: effects(),
            blocks: vec![
                FrozenBlock {
                    block: BlockNumber(5),
                    base: Some([9; 32]),
                    image: &images[0],
                },
                FrozenBlock {
                    block: BlockNumber(u64::MAX),
                    base: None,
                    image: &images[1],
                },
            ],
            payload: b"reply",
        })
        .expect("encode")
    }

    #[test]
    fn a_record_returns_every_field() {
        let images = [[1; SIZE], [2; SIZE]];
        let record = encoded(&images);
        let frozen = decode_record(&record).expect("decode");
        assert_eq!(frozen.lineage, config().lineage);
        assert_eq!(frozen.server_generation, 7);
        assert_eq!(frozen.key.request_id, 41);
        assert_eq!(frozen.key.slot_generation, 2);
        assert_eq!(frozen.block_size as usize, SIZE);
        assert_eq!(frozen.effects, effects());
        assert_eq!(frozen.payload, b"reply");
        let blocks: Vec<_> = frozen
            .blocks
            .iter()
            .map(|block| (block.block.0, block.base, block.image))
            .collect();
        assert_eq!(
            blocks,
            [
                (5, Some([9; 32]), &images[0][..]),
                (u64::MAX, None, &images[1][..]),
            ]
        );
        assert_eq!(frozen_payload(&record).expect("payload"), b"reply");
    }

    #[test]
    fn effects_survive_the_way_through_a_scope() {
        assert_eq!(FrozenEffects::of(&effects().to_scope()), effects());
    }

    #[test]
    fn every_changed_byte_and_every_truncation_is_refused() {
        let record = encoded(&[[1; SIZE], [2; SIZE]]);
        for at in 0..record.len() {
            let mut changed = record.clone();
            changed[at] ^= 1;
            assert!(decode_record(&changed).is_err(), "byte {at}");
            assert!(decode_record(&record[..at]).is_err(), "length {at}");
        }
    }

    /// Even with a correct digest, a record says one thing or is refused.
    #[test]
    fn a_resealed_record_must_still_be_well_formed() {
        let reseal = |mut body: Vec<u8>| {
            let digest = blake3::derive_key(RECORD_DOMAIN, &body);
            body.extend_from_slice(&digest);
            body
        };
        let record = encoded(&[[1; SIZE], [2; SIZE]]);
        let body = &record[..record.len() - 32];
        assert!(decode_record(&reseal(body.to_vec())).is_ok());

        // Every shorter body is truncated, wherever the cut falls.
        for len in 0..body.len() {
            assert!(
                decode_record(&reseal(body[..len].to_vec())).is_err(),
                "{len}"
            );
        }
        let mut longer = body.to_vec();
        longer.push(0);
        assert!(decode_record(&reseal(longer)).is_err());

        // The first list starts after magic, lineage, three numbers, the block
        // size, one flag and the two orphan numbers. A length that promises
        // four billion items must fail without allocating them.
        let first_list = 8 + 16 + 24 + 4 + 1 + 16;
        let mut huge = body.to_vec();
        huge[first_list..first_list + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_record(&reseal(huge)).is_err());

        // The same group twice.
        let mut twice = body.to_vec();
        let second_group = first_list + 4 + 16;
        twice[second_group..second_group + 8].copy_from_slice(&0_u64.to_le_bytes());
        assert!(matches!(
            decode_record(&reseal(twice)),
            Err(PublicationError::Corrupt("list is not in ascending order"))
        ));
    }

    #[test]
    fn a_watermark_needs_its_key_lineage_and_generation() {
        let watermark = PublicationWatermark {
            lsn: 9,
            decision_digest: [3; 32],
            server_generation: 7,
        };
        let value = encode_watermark(&config(), &watermark, 1024).expect("encode");
        assert_eq!(value.len(), 1024 - WATERMARK_BLOCK_OVERHEAD);
        assert_eq!(
            decode_watermark(&config(), &value).expect("decode"),
            watermark
        );
        let newer = PublicationConfig {
            server_generation: 8,
            ..config()
        };
        assert_eq!(decode_watermark(&newer, &value).expect("newer"), watermark);

        let older = PublicationConfig {
            server_generation: 6,
            ..config()
        };
        assert!(matches!(
            decode_watermark(&older, &value),
            Err(PublicationError::StaleServer {
                recorded: 7,
                offered: 6
            })
        ));
        let stranger = PublicationConfig {
            lineage: [0; 16],
            ..config()
        };
        assert!(matches!(
            decode_watermark(&stranger, &value),
            Err(PublicationError::WrongLineage)
        ));
        let keyless = PublicationConfig {
            seal_key: [0; 32],
            ..config()
        };
        assert!(decode_watermark(&keyless, &value).is_err());
        for at in 0..WATERMARK_SEALED_LEN + 32 {
            let mut changed = value.clone();
            changed[at] ^= 1;
            assert!(decode_watermark(&config(), &changed).is_err(), "byte {at}");
        }
        assert!(encode_watermark(&config(), &watermark, 128).is_err());
    }

    #[test]
    fn a_decision_digest_binds_every_part() {
        let decision = CommittedDecision {
            key: PublicationKey {
                request_id: 1,
                slot_generation: 2,
            },
            lsn: 3,
            staging_digest: [4; 32],
        };
        let digest = decision.digest(&[5; 16], 6);
        let mut others = vec![decision.digest(&[0; 16], 6), decision.digest(&[5; 16], 7)];
        for (request_id, slot_generation, lsn, byte) in
            [(9, 2, 3, 4), (1, 9, 3, 4), (1, 2, 9, 4), (1, 2, 3, 9)]
        {
            let other = CommittedDecision {
                key: PublicationKey {
                    request_id,
                    slot_generation,
                },
                lsn,
                staging_digest: [byte; 32],
            };
            others.push(other.digest(&[5; 16], 6));
        }
        assert!(!others.contains(&digest));
    }

    #[test]
    fn debug_output_does_not_contain_the_key() {
        let printed = format!("{:?}", config());
        assert!(!printed.contains("90, 90"), "{printed}");
        assert!(printed.contains("server_generation: 7"), "{printed}");
    }
}
