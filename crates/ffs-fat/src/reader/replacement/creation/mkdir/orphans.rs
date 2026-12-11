//! Persistent ownership for mount-lifetime objects on a clean native volume.
//!
//! The directory and its volume-bound sentinel are published by one native
//! operation. Reclamation similarly retires the entire root binding before
//! freeing any owned allocation. A failed operation remains subject to ordinary
//! dirty-volume admission and native recovery; FAT ordering is not atomicity.

use super::{
    Directory, DirectoryCreation, Entry, EntryPublication, FatKind, FatVolume, NativeMutation,
    checkpoint, delete_entry_slots, directory_entry, find_entry_slots, release_map, rename_chain,
    reserve_clusters, set_dirty, set_hints, validate_boot_state,
};
use anyhow::{Context, Result, bail};
use asupersync::Cx;
use ffs_error::FfsError;
use ffs_ondisk::fat::FatEntry;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const DIRECTORY_NAME: &str = "FFSORPHN";
const DIRECTORY_SHORT: &[u8; 11] = b"FFSORPHN   ";
const OWNER_SHORT: &[u8; 11] = b"OWNER   FFS";
const OWNER_BYTES: usize = 68;
const MAX_ORPHANS: usize = 4096;

/// Only native reservation failures before the first mutation can select the
/// allocation-free, mount-lifetime-only fallback. Device ENOSPC during writes
/// must never be mistaken for this preflight outcome.
#[derive(Debug)]
struct OrphanCapacity;

impl std::fmt::Display for OrphanCapacity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("insufficient native capacity for a persistent orphan container")
    }
}

impl std::error::Error for OrphanCapacity {}

fn reservation_error(error: anyhow::Error) -> anyhow::Error {
    let message = error.to_string();
    if message.contains("full FAT16 fixed root")
        || message.contains("insufficient disjoint free allocation")
    {
        OrphanCapacity.into()
    } else {
        error
    }
}

/// Bind the marker to this volume's boot identity and the exact container.
/// The dirty-state byte changes during every native operation and is excluded
/// from the fingerprint. A checksum is an ownership format, not authentication.
fn owner_bytes(
    cx: &Cx,
    volume: &FatVolume,
    offset: u64,
    cluster: u32,
) -> Result<[u8; OWNER_BYTES]> {
    let mut boot = [0; 512];
    volume.read_exact(cx, 0, &mut boot)?;
    let (state, serial, kind) = match volume.geometry.kind() {
        FatKind::Fat16 => (37, 39, 16),
        FatKind::Fat32 => (65, 67, 32),
    };
    let mut bytes = [0; OWNER_BYTES];
    bytes[..8].copy_from_slice(b"FFSORPH1");
    bytes[8..12].copy_from_slice(&boot[serial..serial + 4]);
    bytes[12..14].copy_from_slice(&boot[510..512]);
    bytes[14] = kind;
    bytes[15] = boot[state + 1];
    bytes[16..24].copy_from_slice(&offset.to_le_bytes());
    bytes[24..28].copy_from_slice(&cluster.to_le_bytes());
    boot[state] = 0;
    bytes[32..64].copy_from_slice(&Sha256::digest(boot));
    let crc = ffs_types::crc32c(&bytes[..64]);
    bytes[64..68].copy_from_slice(&crc.to_le_bytes());
    Ok(bytes)
}

fn canonical(entry: &Entry, short: &[u8; 11], attributes: u8) -> bool {
    entry.native.short_name == *short
        && entry.native.attributes == attributes
        && entry.native.case_flags == 0
        && entry.native.long_name.is_none()
}

fn managed_name(entry: &Entry) -> bool {
    let short = &entry.native.short_name;
    short[0] == b'F'
        && short[1..8]
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(byte))
        && &short[8..] == b"DEL"
        && entry.native.case_flags == 0
        && entry.native.long_name.is_none()
}

impl FatVolume {
    pub(crate) fn orphan_capacity_refusal(error: &anyhow::Error) -> bool {
        error.downcast_ref::<OrphanCapacity>().is_some()
    }

    /// Preserve a distinct capacity outcome only for the read-only native
    /// destination plan. No device write error can enter this fallback class.
    pub(crate) fn preflight_retained_move(&self, cx: &Cx, from: &str, to: &str) -> Result<u64> {
        let report =
            super::rename_in_volume(cx, self, from, to, true).map_err(reservation_error)?;
        report["new_entry_offset"]
            .as_u64()
            .context("native retention preflight omitted its destination slot")
    }

    /// A reserved spelling alone never establishes ownership. Invalid,
    /// truncated or foreign sentinels leave ordinary user directories intact.
    pub(crate) fn owned_orphan_directory(&self, cx: &Cx) -> Result<Option<Entry>> {
        let directory = match self.lookup(cx, Directory::Root, DIRECTORY_NAME) {
            Ok(entry) => entry,
            Err(FfsError::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if !canonical(&directory, DIRECTORY_SHORT, 0x16) {
            return Ok(None);
        }
        let marker = match self.lookup(cx, directory.directory()?, "OWNER.FFS") {
            Ok(entry) => entry,
            Err(FfsError::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if !canonical(&marker, OWNER_SHORT, 0x21) || marker.native.size != OWNER_BYTES as u32 {
            return Ok(None);
        }
        let chain = self.file_chain(cx, &marker)?;
        // The ownership record always has exactly one native cluster.
        if chain.clusters.len() != 1 {
            return Ok(None);
        }
        let actual = self.read(cx, &chain, 0, OWNER_BYTES)?;
        let expected = owner_bytes(cx, self, directory.offset, directory.native.first_cluster)?;
        if actual != expected {
            return Ok(None);
        }
        Ok(Some(directory))
    }

    /// Create the private directory and marker as a single ordered operation.
    /// There is no completed clean state containing an unmarked container.
    pub(crate) fn ensure_orphan_directory(&self, cx: &Cx, now: u64) -> Result<Entry> {
        if let Some(entry) = self.owned_orphan_directory(cx)? {
            return Ok(entry);
        }
        match self.lookup(cx, Directory::Root, DIRECTORY_NAME) {
            Ok(_) => return Err(FfsError::Exists.into()),
            Err(FfsError::NotFound(_)) => {}
            Err(error) => return Err(error.into()),
        }
        let mut plan =
            DirectoryCreation::prepare(cx, self, DIRECTORY_NAME, now).map_err(reservation_error)?;
        let reserved = 1 + plan.namespace.directory_clusters();
        let before_free = plan.free_after + reserved as u64;
        let clusters =
            reserve_clusters(cx, self, reserved + 1, before_free).map_err(reservation_error)?;
        let expected: Vec<_> = std::iter::once(plan.directory_cluster)
            .chain(
                plan.namespace
                    .extension
                    .iter()
                    .flat_map(super::super::Extension::clusters),
            )
            .collect();
        if clusters[..reserved] != expected {
            bail!("orphan storage reservation changed after directory planning");
        }
        let owner_cluster = clusters[reserved];
        plan.updated[11] = 0x16;
        plan.free_after = plan
            .free_after
            .checked_sub(1)
            .context("insufficient orphan storage")?;
        let marker = owner_bytes(
            cx,
            self,
            plan.namespace.entry.offset,
            plan.directory_cluster,
        )?;
        let mut owner_data = super::super::super::allocate(self.geometry.cluster_bytes() as usize)?;
        owner_data[..OWNER_BYTES].copy_from_slice(&marker);
        let mut directory_data =
            super::super::super::allocate(self.geometry.cluster_bytes() as usize)?;
        let date = u16::from_le_bytes(plan.updated[16..18].try_into().expect("native date"));
        let time = u16::from_le_bytes(plan.updated[14..16].try_into().expect("native time"));
        directory_data[..32].copy_from_slice(&directory_entry(
            b".          ",
            0,
            plan.directory_cluster,
            date,
            time,
        ));
        directory_data[32..64].copy_from_slice(&directory_entry(b"..         ", 0, 0, date, time));
        let mut owner_entry = directory_entry(OWNER_SHORT, 0, owner_cluster, date, time);
        owner_entry[11] = 0x21;
        owner_entry[28..32].copy_from_slice(&(OWNER_BYTES as u32).to_le_bytes());
        directory_data[64..96].copy_from_slice(&owner_entry);

        plan.namespace.validate(cx, self)?;
        let mut table = super::super::super::FatTable::new(self);
        for &cluster in &clusters {
            if table.entry(cx, cluster)? != FatEntry::Free {
                bail!("reserved orphan storage is no longer free");
            }
        }
        let mut publication = EntryPublication::new(self, plan.namespace.entry.offset)?;
        let native = NativeMutation::begin(cx, self)?;
        let result = (|| -> Result<Entry> {
            set_dirty(cx, self, true)?;
            set_hints(cx, self, u32::MAX)?;
            self.device.sync(cx)?;
            super::super::initialize_directory(
                cx,
                self,
                &std::iter::once(owner_cluster),
                &owner_data,
            )?;
            super::super::initialize_directory(
                cx,
                self,
                &std::iter::once(plan.directory_cluster),
                &directory_data,
            )?;
            let end = match self.geometry.kind() {
                FatKind::Fat16 => 0xFFFF,
                FatKind::Fat32 => 0x0FFF_FFFF,
            };
            super::super::super::change_fat(
                cx,
                self,
                &[plan.directory_cluster, owner_cluster]
                    .into_iter()
                    .map(|cluster| (cluster, 0, end)),
            )?;
            self.device.sync(cx)?;
            let mut table = super::super::super::FatTable::new(self);
            for cluster in [plan.directory_cluster, owner_cluster] {
                if table.entry(cx, cluster)? != FatEntry::End {
                    bail!("orphan allocation failed readback before namespace publication");
                }
            }
            plan.namespace.stage(cx, self)?;
            publication.publish_binding(
                cx,
                self,
                &plan.namespace.entry.initialized(),
                &plan.updated,
            )?;
            let entry = self
                .owned_orphan_directory(cx)?
                .context("orphan ownership failed native readback")?;
            set_hints(cx, self, plan.free_after as u32)?;
            self.device.sync(cx)?;
            let verification = self.check(cx)?;
            if !verification.clean
                || !verification.complete
                || !verification.namespace_complete
                || verification.free_clusters != plan.free_after
                || verification.files != plan.files + 1
                || verification.directories != plan.directories
            {
                bail!("orphan container creation failed native allocation verification");
            }
            native.finish(cx, ())?;
            Ok(entry)
        })();
        result.context(
            "FAT orphan container creation failed; image may be dirty and require native recovery",
        )
    }

    /// Reclaim only a verified private container on an ordinarily admitted
    /// clean volume. Live-mount cleanup permits only its empty container;
    /// cold cleanup may reclaim the bounded flat set of owned retained objects.
    pub(crate) fn reclaim_owned_orphans(&self, cx: &Cx, empty_only: bool) -> Result<bool> {
        checkpoint(cx)?;
        let Some(directory) = self.owned_orphan_directory(cx)? else {
            return Ok(false);
        };
        validate_boot_state(cx, self)?;
        let before = self.check(cx)?;
        if !before.clean || !before.complete || !before.namespace_complete {
            bail!("orphan reclamation requires a complete clean native allocation check");
        }
        let children = self.list(cx, directory.directory()?)?;
        if children.len() > MAX_ORPHANS + 1 || (empty_only && children.len() != 1) {
            bail!("orphan container has unexpected live contents; allocation retained");
        }
        let mut entries = vec![directory.clone()];
        let mut markers = 0;
        for child in children {
            checkpoint(cx)?;
            if canonical(&child, OWNER_SHORT, 0x21) {
                markers += 1;
            } else if !managed_name(&child) {
                bail!("orphan container has an unowned child; allocation retained");
            } else if child.native.is_directory() && !self.list(cx, child.directory()?)?.is_empty()
            {
                // New retention moves every object directly into the container.
                // Never infer ownership of an arbitrary nested user subtree.
                bail!("orphan directory has unexpected children; allocation retained");
            }
            entries.push(child);
        }
        if markers != 1 {
            bail!("orphan ownership changed during reclamation preflight");
        }
        let mut owned = BTreeSet::new();
        let mut release = Vec::new();
        let mut files = 0;
        let mut directories = 0;
        for entry in &entries {
            checkpoint(cx)?;
            if entry.native.is_directory() {
                directories += 1;
            } else {
                files += 1;
            }
            let chain = rename_chain(cx, self, entry)?;
            for &cluster in &chain {
                if !owned.insert(cluster) {
                    bail!("orphan allocation is cross-linked; allocation retained");
                }
            }
            release.extend(release_map(&chain));
        }
        release.sort_unstable_by_key(|&(cluster, _)| cluster);
        let free_after = before
            .free_clusters
            .checked_add(release.len() as u64)
            .context("orphan free-cluster count overflow")?;
        let files_after = before
            .files
            .checked_sub(files)
            .context("orphan file-count mismatch")?;
        let directories_after = before
            .directories
            .checked_sub(directories)
            .context("orphan directory-count mismatch")?;
        let (short, long) = find_entry_slots(cx, self, Directory::Root, directory.offset)?;
        let native = NativeMutation::begin(cx, self)?;
        let result = (|| -> Result<bool> {
            set_dirty(cx, self, true)?;
            set_hints(cx, self, u32::MAX)?;
            self.device.sync(cx)?;
            // Removing the single root binding makes every owned entry
            // unreachable before any chain is freed. Keep OWNER intact until
            // that binding is durably retired, even for idle cleanup.
            delete_entry_slots(cx, self, &short, &long)?;
            super::super::super::change_fat(
                cx,
                self,
                &release
                    .iter()
                    .map(|&(cluster, expected)| (cluster, expected, 0)),
            )?;
            self.device.sync(cx)?;
            set_hints(cx, self, free_after as u32)?;
            self.device.sync(cx)?;
            let verification = self.check(cx)?;
            if !verification.clean
                || !verification.complete
                || !verification.namespace_complete
                || verification.free_clusters != free_after
                || verification.files != files_after
                || verification.directories != directories_after
            {
                bail!("orphan reclamation failed native allocation verification");
            }
            native.finish(cx, true)
        })();
        result.context(
            "FAT orphan reclamation failed; image may be dirty and require native recovery",
        )
    }
}
