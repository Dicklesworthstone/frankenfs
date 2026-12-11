//! Open-unlinked retention with persistent native ownership on clean restarts.
//!
//! Unlink/rmdir hide a collision-checked native rename from this mount,
//! rather than freeing clusters still pinned by an open handle or the transport.
//! The record keeps exact EOF, metadata and allocation durable, so all existing
//! positioned I/O, truncate, allocation, copy and fsync paths continue to work.
//! No checker exception, synthetic FAT, temporary payload copy or dirty-admission
//! bypass is needed. Last release/FORGET reclaims through native unlink/rmdir.
//! Held directories retain their original `..` identity even if overwrite
//! exchanges the recovery record into another physical parent. That logical
//! parent stays pinned until the last retained child releases it. Removed
//! directories cannot gain new children through their surviving inode IDs.
//!
//! Records normally live in a hidden FFSORPHN directory whose OWNER.FFS marker
//! binds ownership to this volume and the exact directory. A clean writable
//! restart reclaims that verified container; read-only mounts never reclaim.
//! The container and marker are initialized together, and retired together
//! when idle. Ordinary user Fxxxxxxx.DEL or unmarked FFSORPHN entries are never
//! claimed. No dirty-admission bypass or power-cut atomicity is implied.
//!
//! A strictly pre-write container-capacity refusal retains the established
//! allocation-free, same-parent behavior. These legacy records, and directories
//! containing them, remain runtime-owned only and are ordinary native entries
//! after restart. Original parent pins remain valid in both representations.
//! Interrupted native moves may require existing native recovery/salvage tools.

use super::{
    Directory, Entry, FatFs, FfsError, InodeNumber, OsStr, ROOT, Result, checkpoint,
    map_mutation_error, now_unix_secs, rename_in_volume, rmdir_in_volume, unlink_in_volume,
};
use asupersync::Cx;
use ffs_core::vfs::OpenHandleOracle;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};

const MAX_HANDLES: usize = 65_536;
const MAX_RETAINED: usize = 4_096;

#[derive(Clone, Copy)]
struct Retained {
    slot: u64,
    visible_to_handles: bool,
    physical_parent: InodeNumber,
    // Preserve the original retention-parent pin when the native record moves
    // into the private directory. Overwrite uses the source's old parent.
    origin_parent: InodeNumber,
    owned: bool,
    // An overwritten directory may physically move into the source's old
    // footprint. Keep its held inode's original '..' identity separately from
    // Node::parent, which follows the recovery record for native I/O.
    directory_parent: Option<InodeNumber>,
}

#[derive(Default)]
pub(super) struct Lifetime {
    oracle: Option<OpenHandleOracle>,
    handles: BTreeMap<u64, InodeNumber>,
    counts: BTreeMap<InodeNumber, u64>,
    retained: BTreeMap<InodeNumber, Retained>,
    orphans: Option<(InodeNumber, u64)>,
    next_handle: u64,
    next_name: u32,
}

fn locked(lifetime: &Mutex<Lifetime>) -> Result<MutexGuard<'_, Lifetime>> {
    lifetime
        .lock()
        .map_err(|_| FfsError::Io(std::io::Error::other("FAT lifetime registry poisoned")))
}

fn errno(value: i32) -> FfsError {
    FfsError::Io(std::io::Error::from_raw_os_error(value))
}

impl Lifetime {
    fn holds_parent(&self, ino: InodeNumber) -> bool {
        self.retained.values().any(|record| {
            record.visible_to_handles
                && (record.physical_parent == ino
                    || record.origin_parent == ino
                    || record.directory_parent == Some(ino))
        })
    }

    fn remove_handle(&mut self, handle: u64, ino: InodeNumber) -> Result<()> {
        if self.handles.get(&handle) != Some(&ino) {
            return Err(errno(libc::EBADF));
        }
        let count = self
            .counts
            .get_mut(&ino)
            .ok_or_else(|| FfsError::Io(std::io::Error::other("FAT handle count missing")))?;
        *count = count
            .checked_sub(1)
            .ok_or_else(|| FfsError::Io(std::io::Error::other("FAT handle count underflow")))?;
        if *count == 0 {
            self.counts.remove(&ino);
        }
        self.handles.remove(&handle);
        Ok(())
    }
}

/// Reserve before O_TRUNC or other backing writes. A failed open drops only its
/// registry reservation, never performs filesystem I/O in a destructor.
pub(super) struct OpenReservation<'a> {
    lifetime: &'a Mutex<Lifetime>,
    handle: u64,
    ino: InodeNumber,
    accepted: bool,
}

impl OpenReservation<'_> {
    pub(super) fn accept(mut self) -> u64 {
        self.accepted = true;
        self.handle
    }
}

impl Drop for OpenReservation<'_> {
    fn drop(&mut self) {
        if !self.accepted
            && let Ok(mut state) = self.lifetime.lock()
        {
            // A mismatched internal reservation must fail closed, not silently
            // permit reclamation. Such a mismatch leaves the remaining pins.
            let _ = state.remove_handle(self.handle, self.ino);
        }
    }
}

/// Preallocate the bounded registry entry before native namespace mutation.
/// Readers cannot observe a pending reservation: the caller owns the writer gate.
struct RetentionReservation<'a> {
    lifetime: &'a Mutex<Lifetime>,
    ino: InodeNumber,
    accepted: bool,
}

impl RetentionReservation<'_> {
    fn publish(mut self, slot: u64) -> Result<()> {
        let mut state = locked(self.lifetime)?;
        let record = state.retained.get_mut(&self.ino).ok_or_else(|| {
            FfsError::Io(std::io::Error::other("FAT retention reservation missing"))
        })?;
        if record.slot != slot || record.visible_to_handles {
            return Err(FfsError::Corruption {
                block: slot / 512,
                detail: "native retention moved or reused its reserved slot".into(),
            });
        }
        record.visible_to_handles = true;
        self.accepted = true;
        Ok(())
    }
}

impl Drop for RetentionReservation<'_> {
    fn drop(&mut self) {
        if !self.accepted
            && let Ok(mut state) = self.lifetime.lock()
        {
            state.retained.remove(&self.ino);
        }
    }
}

impl FatFs {
    pub(super) fn is_orphan_directory(&self, ino: InodeNumber) -> Result<bool> {
        Ok(locked(&self.lifetime)?
            .orphans
            .is_some_and(|(directory, _)| directory == ino))
    }

    pub(super) fn install_orphan_directory(&self, cx: &Cx, entry: Entry) -> Result<InodeNumber> {
        // The native container may already be committed. Complete its hidden
        // identity publication before observing a late cancellation.
        cx.masked(|| {
            let slot = entry.offset;
            let ino = self.register(cx, ROOT, entry)?;
            locked(&self.lifetime)?.orphans = Some((ino, slot));
            self.state()?.free_clusters = None;
            Ok(ino)
        })
    }

    fn check_retention_capacity(&self, ino: InodeNumber) -> Result<()> {
        let state = locked(&self.lifetime)?;
        if state.retained.len() >= MAX_RETAINED {
            return Err(errno(libc::ENOSPC));
        }
        if state.retained.contains_key(&ino) {
            return Err(FfsError::Corruption {
                block: 0,
                detail: "FAT retention identity is already registered".into(),
            });
        }
        Ok(())
    }

    fn retention_parent(
        &self,
        cx: &Cx,
        origin: InodeNumber,
        contains_legacy_children: bool,
    ) -> Result<(InodeNumber, bool)> {
        if contains_legacy_children {
            // Nested legacy records have no persistent ownership marker.
            // Keep their parent outside the flat persistent container too.
            // An unrelated reserved-name collision must still fail closed.
            match self.volume.lookup(cx, Directory::Root, "FFSORPHN") {
                Ok(_) => {
                    if self
                        .volume
                        .owned_orphan_directory(cx)
                        .map_err(map_mutation_error)?
                        .is_none()
                    {
                        return Err(FfsError::Exists);
                    }
                }
                Err(FfsError::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
            return Ok((origin, false));
        }
        let orphans = locked(&self.lifetime)?.orphans;
        if let Some((ino, slot)) = orphans {
            let entry = self
                .volume
                .owned_orphan_directory(cx)
                .map_err(map_mutation_error)?
                .ok_or_else(|| FfsError::Corruption {
                    block: slot / 512,
                    detail: "FAT private orphan ownership changed".into(),
                })?;
            let state = self.state()?;
            if entry.offset != slot
                || state
                    .nodes
                    .get(&ino)
                    .and_then(|node| node.entry.as_ref())
                    .is_none_or(|cached| cached.native != entry.native)
            {
                return Err(FfsError::Corruption {
                    block: slot / 512,
                    detail: "FAT private orphan directory identity changed".into(),
                });
            }
            return Ok((ino, true));
        }
        // No native write may precede a deterministic mount-inode refusal.
        self.state()?.ensure_new_node(self.writable)?;
        match self.volume.ensure_orphan_directory(cx, now_unix_secs()) {
            Ok(entry) => Ok((self.install_orphan_directory(cx, entry)?, true)),
            Err(error) if super::FatVolume::orphan_capacity_refusal(&error) => Ok((origin, false)),
            Err(error) => Err(map_mutation_error(error)),
        }
    }

    fn prepare_retention_move(
        &self,
        cx: &Cx,
        origin: InodeNumber,
        contains_legacy_children: bool,
        from: &str,
        retained_path: &str,
    ) -> Result<(String, InodeNumber, u64, bool)> {
        let existing_container = locked(&self.lifetime)?.orphans.is_some();
        let (parent, owned) = self.retention_parent(cx, origin, contains_legacy_children)?;
        let recovery = self.recovery_name(cx, parent)?;
        // Before exchange, `from` still names the replacement source. Only
        // the displaced target will move into private storage, so its subtree
        // must satisfy that destination's depth and work limits. Legacy plans
        // instead reserve the source's reusable same-parent name footprint.
        let planned_source = if owned { retained_path } else { from };
        match self
            .volume
            .preflight_retained_move(cx, planned_source, &recovery)
        {
            Ok(slot) => Ok((recovery, parent, slot, owned)),
            Err(error)
                if owned
                    && existing_container
                    && super::FatVolume::orphan_capacity_refusal(&error) =>
            {
                // A full existing container may need a cluster to grow even
                // though the old source slot can retain the object in place.
                // No container creation, exchange or move has written bytes
                // in this branch. Keep the legacy capacity guarantee without
                // claiming persistent ownership for the fallback record.
                let recovery = self.recovery_name(cx, origin)?;
                let slot = self
                    .volume
                    .preflight_retained_move(cx, from, &recovery)
                    .map_err(map_mutation_error)?;
                Ok((recovery, origin, slot, false))
            }
            Err(error) => Err(map_mutation_error(error)),
        }
    }

    pub(super) fn install_lifetime_oracle(&self, oracle: OpenHandleOracle) {
        // Installation is a once-per-mount transport hook. Replacing a live
        // oracle with one returning zero could release another caller's pins.
        // Poison is not recovered: subsequent operations report the error.
        if let Ok(mut state) = self.lifetime.lock()
            && state.oracle.is_none()
        {
            state.oracle = Some(oracle);
        }
    }

    pub(super) fn reserve_open(&self, ino: InodeNumber) -> Result<OpenReservation<'_>> {
        let mut state = locked(&self.lifetime)?;
        if state.handles.len() >= MAX_HANDLES {
            return Err(errno(libc::EMFILE));
        }
        let handle = state
            .next_handle
            .checked_add(1)
            .ok_or_else(|| errno(libc::EOVERFLOW))?;
        let count = state
            .counts
            .get(&ino)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| errno(libc::EOVERFLOW))?;
        state.handles.insert(handle, ino);
        state.counts.insert(ino, count);
        state.next_handle = handle;
        Ok(OpenReservation {
            lifetime: &self.lifetime,
            handle,
            ino,
            accepted: false,
        })
    }

    pub(super) fn release_open(&self, ino: InodeNumber, handle: u64) -> Result<()> {
        // A transport may CREATE without calling backend open, returning the
        // stateless handle zero. Its oracle/FORGET hook still owns that lifetime.
        if handle == 0 {
            return Ok(());
        }
        locked(&self.lifetime)?.remove_handle(handle, ino)
    }

    pub(super) fn pinned(&self, ino: InodeNumber) -> Result<bool> {
        let (own, child, oracle) = {
            let state = locked(&self.lifetime)?;
            (
                state.counts.get(&ino).copied().unwrap_or(0),
                state.holds_parent(ino),
                state.oracle.clone(),
            )
        };
        // No registry/namespace mutex is held while invoking transport code.
        Ok(own != 0 || child || oracle.is_some_and(|oracle| oracle(ino) != 0))
    }

    pub(super) fn retained(&self, ino: InodeNumber) -> Result<bool> {
        Ok(locked(&self.lifetime)?
            .retained
            .get(&ino)
            .is_some_and(|record| record.visible_to_handles))
    }

    pub(super) fn directory_parent(
        &self,
        ino: InodeNumber,
        physical_parent: InodeNumber,
    ) -> Result<InodeNumber> {
        Ok(locked(&self.lifetime)?
            .retained
            .get(&ino)
            .filter(|record| record.visible_to_handles)
            .and_then(|record| record.directory_parent)
            .unwrap_or(physical_parent))
    }

    pub(super) fn visible_lookup(
        &self,
        cx: &Cx,
        directory: Directory,
        name: &str,
    ) -> Result<Entry> {
        let entry = self.volume.lookup(cx, directory, name)?;
        let lifetime = locked(&self.lifetime)?;
        if lifetime
            .orphans
            .is_some_and(|(_, slot)| slot == entry.offset)
            || lifetime
                .retained
                .values()
                .any(|record| record.visible_to_handles && record.slot == entry.offset)
        {
            return Err(FfsError::NotFound(name.to_owned()));
        }
        drop(lifetime);
        checkpoint(cx)?;
        Ok(entry)
    }

    pub(super) fn require_unreserved_target(&self, slot: u64) -> Result<()> {
        // Invisible is NOT free. Otherwise rename to a guessed recovery name
        // would let the native writer overwrite and free a still-open object.
        let lifetime = locked(&self.lifetime)?;
        if lifetime.orphans.is_some_and(|(_, offset)| offset == slot)
            || lifetime
                .retained
                .values()
                .any(|record| record.visible_to_handles && record.slot == slot)
        {
            return Err(FfsError::Exists);
        }
        Ok(())
    }

    pub(super) fn visible_entries(&self, mut entries: Vec<Entry>) -> Result<Vec<Entry>> {
        let state = locked(&self.lifetime)?;
        let hidden: BTreeSet<_> = state
            .retained
            .values()
            .filter(|record| record.visible_to_handles)
            .map(|record| record.slot)
            .chain(state.orphans.map(|(_, slot)| slot))
            .collect();
        entries.retain(|entry| !hidden.contains(&entry.offset));
        Ok(entries)
    }

    fn reserve_retention(
        &self,
        cx: &Cx,
        ino: InodeNumber,
        slot: u64,
        physical_parent: InodeNumber,
        origin_parent: InodeNumber,
        owned: bool,
    ) -> Result<RetentionReservation<'_>> {
        let node = self.node(cx, ino)?;
        let directory_parent = node
            .entry
            .as_ref()
            .filter(|entry| entry.native.is_directory())
            .map(|_| node.parent);
        let mut state = locked(&self.lifetime)?;
        if state.retained.len() >= MAX_RETAINED {
            return Err(errno(libc::ENOSPC));
        }
        if state.retained.contains_key(&ino)
            || state.retained.values().any(|record| record.slot == slot)
        {
            return Err(FfsError::Corruption {
                block: slot / 512,
                detail: "FAT retention identity or slot already registered".into(),
            });
        }
        state.retained.insert(
            ino,
            Retained {
                slot,
                visible_to_handles: false,
                physical_parent,
                origin_parent,
                owned,
                directory_parent,
            },
        );
        Ok(RetentionReservation {
            lifetime: &self.lifetime,
            ino,
            accepted: false,
        })
    }

    fn recovery_name(&self, cx: &Cx, parent: InodeNumber) -> Result<String> {
        // Public node lookup intentionally refuses the private container.
        // Only this writer-gated helper addresses it through internal state.
        let directory = self
            .state()?
            .nodes
            .get(&parent)
            .ok_or_else(|| FfsError::NotFound(format!("FAT parent inode {}", parent.0)))?
            .directory()?;
        let entries = self.volume.list(cx, directory)?;
        let page = self.volume.oem_code_page();
        let mut keys = BTreeSet::new();
        let mut conservative = BTreeSet::new();
        for entry in &entries {
            checkpoint(cx)?;
            let name = entry.name()?;
            let alias = entry.short_alias().ok_or_else(|| {
                FfsError::UnsupportedFeature(
                    "retention requires representable native aliases".into(),
                )
            })?;
            for value in [name, alias] {
                keys.insert(page.name_key(&value));
                conservative.insert(value.to_uppercase().to_lowercase());
            }
        }
        // Every existing object reserves at most a display name and an alias.
        // Bound the search by that set, not an unbounded collision retry loop.
        for _ in 0..=2 * entries.len() {
            checkpoint(cx)?;
            let serial = {
                let mut state = locked(&self.lifetime)?;
                let serial = state.next_name & 0x0FFF_FFFF;
                state.next_name = serial + 1;
                serial
            };
            let name = format!("F{serial:07X}.DEL");
            if !keys.contains(&page.name_key(&name))
                && !conservative.contains(&name.to_uppercase().to_lowercase())
            {
                let path = self.path_for_inode(parent)?;
                return Ok(format!("{}/{name}", path.trim_end_matches('/')));
            }
        }
        Err(errno(libc::ENOSPC))
    }

    // Native rmdir/overwrite rejects every physical child. When retaining the
    // directory itself the subsequent exchange/rename keeps its chain intact.
    // Extend only the typed nonempty refusal, and only for validated records
    // owned by this live mount. Ordinary Fxxxxxxx.DEL files remain visible.
    fn admit_retained_removal(
        &self,
        cx: &Cx,
        ino: InodeNumber,
        preflight: anyhow::Result<serde_json::Value>,
    ) -> Result<()> {
        let Err(error) = preflight else {
            return Ok(());
        };
        if !matches!(error.downcast_ref::<FfsError>(), Some(FfsError::NotEmpty)) {
            return Err(map_mutation_error(error));
        }
        let children = self.volume.list(cx, self.node(cx, ino)?.directory()?)?;
        let lifetime = locked(&self.lifetime)?;
        let owned: BTreeMap<_, _> = lifetime
            .retained
            .iter()
            .filter(|(_, record)| record.visible_to_handles && record.physical_parent == ino)
            .map(|(&child, record)| (record.slot, child))
            .collect();
        drop(lifetime);
        if children.is_empty() || children.len() != owned.len() {
            return Err(FfsError::NotEmpty);
        }
        let state = self.state()?;
        for entry in children {
            checkpoint(cx)?;
            let child = owned.get(&entry.offset).ok_or(FfsError::NotEmpty)?;
            let cached = state.nodes.get(child).and_then(|node| node.entry.as_ref());
            if state.slot_to_ino.get(&entry.offset) != Some(child)
                || cached.is_none_or(|known| known.native != entry.native)
            {
                return Err(FfsError::Corruption {
                    block: entry.offset / 512,
                    detail: "FAT retained child changed before parent removal".into(),
                });
            }
        }
        Ok(())
    }

    /// The supplied source is already resolved through the visible namespace.
    /// Ordinary removal policy (including empty-directory and native read-only
    /// checks) applies before reserving or changing the recovery record.
    pub(super) fn retain_remove_locked(
        &self,
        cx: &Cx,
        parent: InodeNumber,
        path: &str,
        entry: &Entry,
        ino: InodeNumber,
    ) -> Result<()> {
        if entry.native.is_directory() {
            self.admit_retained_removal(cx, ino, rmdir_in_volume(cx, &self.volume, path, true))?;
        } else {
            unlink_in_volume(cx, &self.volume, path, true).map_err(map_mutation_error)?;
        }
        self.check_retention_capacity(ino)?;
        let legacy_children =
            entry.native.is_directory() && !self.volume.list(cx, entry.directory()?)?.is_empty();
        let (recovery, physical_parent, slot, owned) =
            self.prepare_retention_move(cx, parent, legacy_children, path, path)?;
        let reservation = self.reserve_retention(cx, ino, slot, physical_parent, parent, owned)?;
        rename_in_volume(cx, &self.volume, path, &recovery, false).map_err(map_mutation_error)?;
        cx.masked(|| {
            let node = self.refresh_node_from_path(cx, ino, &recovery)?;
            let slot = node.entry.ok_or(FfsError::IsDirectory)?.offset;
            self.state()?
                .nodes
                .get_mut(&ino)
                .ok_or_else(|| FfsError::NotFound(format!("FAT retained inode {}", ino.0)))?
                .parent = physical_parent;
            reservation.publish(slot)
        })
    }

    /// A pinned overwrite target must not be freed or disappear on a later
    /// deterministic refusal. Preflight both native steps, then exchange the
    /// objects and retain the displaced target in the private container. The
    /// proven pre-write capacity fallback keeps its source-footprint behavior.
    pub(super) fn replace_pinned_locked(
        &self,
        cx: &Cx,
        parent: InodeNumber,
        name: &OsStr,
        new_parent: InodeNumber,
        new_name: &OsStr,
        target_ino: InodeNumber,
    ) -> Result<()> {
        let (from, _) = self.child_path(parent, name)?;
        let (to, _) = self.child_path(new_parent, new_name)?;
        self.admit_retained_removal(
            cx,
            target_ino,
            rename_in_volume(cx, &self.volume, &from, &to, true),
        )?;
        self.volume
            .rename_exchange(cx, &from, &to, true)
            .map_err(map_mutation_error)?;
        self.check_retention_capacity(target_ino)?;
        let source = self
            .volume
            .resolve(cx, &from)?
            .ok_or(FfsError::IsDirectory)?;
        // Exchange needs both cached identities. Reserve the source before
        // container creation as well as before publishing the exchange.
        self.register(cx, parent, source)?;
        let target = self.node(cx, target_ino)?;
        let legacy_children = target
            .entry
            .as_ref()
            .is_some_and(|entry| entry.native.is_directory())
            && !self.volume.list(cx, target.directory()?)?.is_empty();
        let (recovery, physical_parent, slot, owned) =
            self.prepare_retention_move(cx, parent, legacy_children, &from, &to)?;
        let reservation =
            self.reserve_retention(cx, target_ino, slot, physical_parent, parent, owned)?;
        self.exchange_locked(cx, parent, name, new_parent, new_name)?;
        // The exchange has committed. Finish moving the displaced object to
        // its reserved name before releasing the writer gate or acknowledging
        // the rename. Otherwise a late interrupt exposes the intermediate
        // exchange and leaves the mount unable to serve its existing handles.
        cx.masked(|| {
            rename_in_volume(cx, &self.volume, &from, &recovery, false)
                .map_err(map_mutation_error)?;
            let node = self.refresh_node_from_path(cx, target_ino, &recovery)?;
            self.state()?
                .nodes
                .get_mut(&target_ino)
                .ok_or_else(|| FfsError::NotFound(format!("FAT retained inode {}", target_ino.0)))?
                .parent = physical_parent;
            reservation.publish(node.entry.ok_or(FfsError::IsDirectory)?.offset)
        })
    }

    /// Called under the operation writer gate by RELEASE, FORGET or destroy.
    /// Live retirement always uses the registry, never a filename inference.
    pub(super) fn reap_retained_locked(
        &self,
        cx: &Cx,
        ino: InodeNumber,
        destroying: bool,
    ) -> Result<bool> {
        let Some(record) = self.reap_one_retained_locked(cx, ino, destroying)? else {
            return Ok(false);
        };
        // Each reclaimed record releases up to three distinct parent pins. A
        // shared ancestor may need another probe after its other child goes.
        // Only successful removals add work, bounding probes by 3*MAX_RETAINED.
        // The first retirement has committed and can be the last FORGET for
        // the whole chain. Finish the parent obligations it just released.
        cx.masked(|| {
            let mut removed = vec![record];
            while let Some(child) = removed.pop() {
                let parents: BTreeSet<_> = [
                    Some(child.physical_parent),
                    Some(child.origin_parent),
                    child.directory_parent,
                ]
                .into_iter()
                .flatten()
                .collect();
                for parent in parents {
                    if let Some(record) = self.reap_one_retained_locked(cx, parent, destroying)? {
                        removed.push(record);
                    }
                }
            }
            self.reap_idle_orphan_directory(cx)?;
            Ok(true)
        })
    }

    fn reap_idle_orphan_directory(&self, cx: &Cx) -> Result<()> {
        let candidate = {
            let lifetime = locked(&self.lifetime)?;
            if lifetime.retained.values().any(|record| record.owned) {
                return Ok(());
            }
            lifetime.orphans
        };
        let Some((ino, slot)) = candidate else {
            return Ok(());
        };
        if !self
            .volume
            .reclaim_owned_orphans(cx, true)
            .map_err(map_mutation_error)?
        {
            return Err(FfsError::Corruption {
                block: slot / 512,
                detail: "FAT orphan ownership disappeared before idle cleanup".into(),
            });
        }
        cx.masked(|| {
            let mut state = self.state()?;
            if state.slot_to_ino.get(&slot) != Some(&ino) {
                return Err(FfsError::Corruption {
                    block: slot / 512,
                    detail: "FAT orphan directory mapping changed during cleanup".into(),
                });
            }
            state.slot_to_ino.remove(&slot);
            state.nodes.remove(&ino);
            Self::invalidate_cached_chain(&mut state, ino);
            state.free_clusters = None;
            drop(state);
            locked(&self.lifetime)?.orphans = None;
            Ok(())
        })
    }

    fn reap_one_retained_locked(
        &self,
        cx: &Cx,
        ino: InodeNumber,
        destroying: bool,
    ) -> Result<Option<Retained>> {
        if !self.retained(ino)? {
            return Ok(None);
        }
        // Destroy may discard transport pins, but it must still remove native
        // children before parents regardless of inode enumeration order.
        let pinned = if destroying {
            locked(&self.lifetime)?.holds_parent(ino)
        } else {
            self.pinned(ino)?
        };
        if pinned {
            return Ok(None);
        }
        checkpoint(cx)?;
        self.ensure_writable()?;
        let path = self.path_for_inode(ino)?;
        let node = self.node(cx, ino)?;
        let entry = node.entry.as_ref().ok_or(FfsError::IsDirectory)?;
        let expected = locked(&self.lifetime)?
            .retained
            .get(&ino)
            .copied()
            .ok_or_else(|| FfsError::NotFound(format!("FAT retained inode {}", ino.0)))?;
        if entry.offset != expected.slot
            || node.parent != expected.physical_parent
            || entry.native.is_directory() != expected.directory_parent.is_some()
        {
            return Err(FfsError::Corruption {
                block: expected.slot / 512,
                detail: "retained FAT record changed before final reclamation".into(),
            });
        }
        self.volume
            .reclaim_retained_entry(cx, &path, entry)
            .map_err(map_mutation_error)?;
        {
            let mut state = self.state()?;
            if state.slot_to_ino.get(&expected.slot) != Some(&ino) {
                return Err(FfsError::Corruption {
                    block: expected.slot / 512,
                    detail: "FAT retained inode mapping changed during finalization".into(),
                });
            }
            state.slot_to_ino.remove(&expected.slot);
            Self::invalidate_cached_chain(&mut state, ino);
            state.nodes.remove(&ino);
            state.free_clusters = None;
        }
        locked(&self.lifetime)?.retained.remove(&ino);
        Ok(Some(expected))
    }

    pub(super) fn reap_all_retained_locked(&self, cx: &Cx) -> Result<()> {
        let ids: Vec<_> = locked(&self.lifetime)?
            .retained
            .iter()
            .filter_map(|(&ino, record)| record.visible_to_handles.then_some(ino))
            .collect();
        for ino in ids {
            // The inner reaper checkpoints before each actual native removal.
            // IDs reclaimed by an earlier parent cascade are now no-op probes.
            self.reap_retained_locked(cx, ino, true)?;
        }
        self.reap_idle_orphan_directory(cx)?;
        Ok(())
    }
}

companion_bin_tests! {
    #[cfg(test)]
    mod tests;
}
