//! Durable ownership of files and empty directories retained after their last unlink.
//!
//! The ownership record is ordinary resident named DATA, not a second journal.
//! It commits with its sole retained FILE_NAME and $I30 entry through $LogFile.
//! Native readers can inspect that valid object after a crash; only a newly
//! admitted FrankenFS writer interprets this private stream as cleanup intent.
//! This does not implement or claim Windows $Extend/$Deleted recovery.

use super::{
    EditableCatalog, EditableDataStream, EditableFileName, EditableStreamStorage,
    FIRST_NON_RESERVED_SLOT, I30RawEntry, MIN_USER_MFT_SLOT, NtfsTransactionEngine, NtfsTxOutcome,
    TxWorkspace, checkpoint, corrupt, parse_err, physical_spans_of_runs, read_mft_record_via_runs,
    remove_link_from_workspace, stale_target, unsupported, validate_ntfs_component_utf16,
    validate_ntfs_stream_name_utf16,
};
use crate::NtfsVolume;
use crate::transaction::{NtfsDurableToken, NtfsStorageIdentity};
use asupersync::Cx;
use ffs_error::{FfsError, Result};
use ffs_ondisk::ntfs::index::NtfsFileName;
use ffs_ondisk::ntfs::usn::{
    USN_REASON_CLOSE, USN_REASON_NAMED_DATA_EXTEND, USN_REASON_RENAME_NEW_NAME,
    USN_REASON_RENAME_OLD_NAME, USN_REASON_STREAM_CHANGE,
};
use ffs_ondisk::ntfs::{DATA, ENCRYPTED, NtfsReference, NtfsValue};
use std::collections::{BTreeMap, BTreeSet};

pub const ORPHAN_STREAM_NAME: &str = "$FrankenFS.Orphan";
const ORPHAN_NAME_PREFIX: &str = ".ffs-unlinked-";
const ORPHAN_MAGIC: &[u8; 16] = b"FFS_NTFS_ORPHAN\0";
const ORPHAN_VERSION: u64 = 1;
const MAX_RECOVERED_ORPHANS: usize = 4_096;

// Each stream marker remains a small resident DATA attribute. Bounding their
// count also bounds growth of the root's native $ATTRIBUTE_LIST and extensions.
pub const MAX_RETAINED_STREAMS: usize = 128;
const STREAM_MARKER_PREFIX: &str = "$FrankenFS.RetainedStream.";
const RETAINED_STREAM_PREFIX: &str = "$FrankenFS.UnlinkedStream.";
const STREAM_MAGIC: &[u8; 16] = b"FFS_NTFS_STREAM\0";
const STREAM_VERSION: u64 = 1;
const STREAM_MARKER_BYTES: usize = 184;

/// Stable ownership of one removed DATA stream. Attribute numbers are not
/// lifetime identities: native catalog packing may assign them again. The FILE
/// generation, exact canonical DATA name and separate root marker bind cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedStream {
    pub root: NtfsReference,
    pub target: NtfsReference,
    nonce: u64,
}

impl RetainedStream {
    pub fn new(root: NtfsReference, target: NtfsReference, nonce: u64) -> Result<Self> {
        root.encode().map_err(|error| parse_err(&error))?;
        target.encode().map_err(|error| parse_err(&error))?;
        if root.record != 5 || target.record < MIN_USER_MFT_SLOT || nonce == 0 {
            return Err(corrupt(
                0,
                "invalid NTFS retained-stream ownership identity",
            ));
        }
        Ok(Self {
            root,
            target,
            nonce,
        })
    }

    fn name_with_prefix(&self, prefix: &str) -> Vec<u16> {
        format!(
            "{prefix}{:012x}-{:04x}-{:016x}",
            self.target.record, self.target.sequence, self.nonce
        )
        .encode_utf16()
        .collect()
    }

    pub fn name(&self) -> Vec<u16> {
        self.name_with_prefix(RETAINED_STREAM_PREFIX)
    }

    fn marker_name(&self) -> Vec<u16> {
        self.name_with_prefix(STREAM_MARKER_PREFIX)
    }

    fn marker(&self, volume_serial: u64, boot_blake3: &[u8; 32]) -> Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(STREAM_MARKER_BYTES);
        bytes.extend_from_slice(STREAM_MAGIC);
        bytes.extend_from_slice(&STREAM_VERSION.to_le_bytes());
        bytes.extend_from_slice(&volume_serial.to_le_bytes());
        bytes.extend_from_slice(boot_blake3);
        bytes.extend_from_slice(
            &self
                .target
                .encode()
                .map_err(|error| parse_err(&error))?
                .to_le_bytes(),
        );
        bytes.extend_from_slice(
            &self
                .root
                .encode()
                .map_err(|error| parse_err(&error))?
                .to_le_bytes(),
        );
        bytes.extend_from_slice(&self.nonce.to_le_bytes());
        for name in [self.name(), self.marker_name()] {
            let mut hash = blake3::Hasher::new();
            for unit in name {
                hash.update(&unit.to_le_bytes());
            }
            bytes.extend_from_slice(hash.finalize().as_bytes());
        }
        let checksum = blake3::hash(&bytes);
        bytes.extend_from_slice(checksum.as_bytes());
        Ok(bytes)
    }

    fn from_marker(
        root: NtfsReference,
        marker_name: &[u16],
        bytes: &[u8],
        volume_serial: u64,
        boot_blake3: &[u8; 32],
    ) -> Result<Self> {
        if bytes.len() != STREAM_MARKER_BYTES || &bytes[..16] != STREAM_MAGIC {
            return Err(corrupt(0, "invalid NTFS retained-stream ownership record"));
        }
        let word = |offset: usize| -> Result<u64> {
            let raw: [u8; 8] = bytes[offset..offset + 8]
                .try_into()
                .map_err(|_| corrupt(0, "short NTFS retained-stream ownership field"))?;
            Ok(u64::from_le_bytes(raw))
        };
        let encoded = word(64)?;
        let target = NtfsReference {
            record: encoded & 0x0000_ffff_ffff_ffff,
            sequence: (encoded >> 48) as u16,
        };
        let retained = Self::new(root, target, word(80)?)?;
        // Re-encoding verifies the version, volume identity, root generation,
        // both exact names and checksum together. A prefix alone owns nothing.
        if marker_name != retained.marker_name()
            || bytes != retained.marker(volume_serial, boot_blake3)?
        {
            return Err(corrupt(
                0,
                "NTFS retained-stream ownership identity mismatch",
            ));
        }
        Ok(retained)
    }
}

fn exact_stream_index(
    engine: &NtfsTransactionEngine,
    catalog: &EditableCatalog,
    name: &[u16],
) -> Result<usize> {
    let folded = engine.fold_upcase(name);
    let mut matches = catalog
        .data_streams
        .iter()
        .enumerate()
        .filter(|(_, stream)| engine.fold_upcase(&stream.name) == folded);
    let (index, stream) = matches
        .next()
        .ok_or_else(|| FfsError::NotFound("NTFS retained DATA stream not found".into()))?;
    if stream.name != name || matches.next().is_some() {
        return Err(corrupt(0, "ambiguous NTFS retained DATA stream identity"));
    }
    Ok(index)
}

/// Inspect the complete bounded marker set without writing. Read-only mounts
/// use the same parser as writable recovery, while leaving every survivor
/// intact. Root markers are reserved metadata; unrelated prefix-only streams
/// on ordinary FILE records are neither hidden nor treated as cleanup intent.
pub fn validated_retained_streams(
    cx: &Cx,
    volume: &NtfsVolume,
    volume_serial: u64,
    boot_blake3: &[u8; 32],
    upcase: &[u16],
) -> Result<Vec<RetainedStream>> {
    checkpoint(cx)?;
    if upcase.len() != 65_536 {
        return Err(corrupt(0, "invalid NTFS UpCase table for stream ownership"));
    }
    let fold =
        |name: &[u16]| -> Vec<u16> { name.iter().map(|unit| upcase[usize::from(*unit)]).collect() };
    let root_record = volume.record(cx, 5, None)?;
    if !root_record.in_use() || !root_record.is_directory() {
        return Err(corrupt(
            0,
            "NTFS retained-stream root is not an allocated directory",
        ));
    }
    let root = NtfsReference {
        record: 5,
        sequence: root_record.sequence,
    };
    let prefix = fold(&STREAM_MARKER_PREFIX.encode_utf16().collect::<Vec<_>>());
    let catalog = volume.attributes(cx, &root_record)?;
    let mut retained = Vec::new();
    let mut identities = BTreeSet::new();
    let mut mft_bitmap = None;
    for attribute in catalog.all()? {
        checkpoint(cx)?;
        if attribute.kind != DATA || !fold(&attribute.name).starts_with(&prefix) {
            continue;
        }
        if retained.len() >= MAX_RETAINED_STREAMS {
            return Err(unsupported(
                "NTFS retained-stream ownership budget exceeded",
            ));
        }
        if attribute.flags != 0 {
            return Err(corrupt(
                0,
                "NTFS retained-stream marker has storage transforms",
            ));
        }
        let NtfsValue::Resident(bytes) = attribute.value else {
            return Err(corrupt(
                0,
                "NTFS retained-stream ownership must be resident",
            ));
        };
        let owned =
            RetainedStream::from_marker(root, &attribute.name, bytes, volume_serial, boot_blake3)?;
        if !identities.insert((owned.target.record, owned.target.sequence, owned.nonce)) {
            return Err(corrupt(
                0,
                "duplicate NTFS retained-stream ownership record",
            ));
        }
        let target = volume.record(cx, owned.target.record, Some(owned.target.sequence))?;
        if !target.in_use() || target.is_directory() {
            return Err(corrupt(
                0,
                "NTFS retained-stream target is not an allocated file",
            ));
        }
        let name = owned.name();
        let folded = fold(&name);
        let target_catalog = volume.attributes(cx, &target)?;
        if mft_bitmap.is_none() {
            let mft = volume.record(cx, 0, None)?;
            mft_bitmap = Some(volume.select_stream(cx, &mft, 0xB0, &[])?);
        }
        for number in std::iter::once(root.record)
            .chain(catalog.extension_numbers())
            .chain(std::iter::once(owned.target.record))
            .chain(target_catalog.extension_numbers())
        {
            checkpoint(cx)?;
            let byte = volume.read(
                cx,
                mft_bitmap.as_ref().expect("loaded MFT bitmap"),
                number / 8,
                1,
            )?;
            if byte
                .first()
                .is_none_or(|byte| byte & (1 << (number % 8)) == 0)
            {
                return Err(corrupt(
                    0,
                    "NTFS retained-stream ownership uses a free MFT slot",
                ));
            }
        }
        let mut found = false;
        let mut encrypted = false;
        for data in target_catalog.all()? {
            if data.kind != DATA || fold(&data.name) != folded {
                continue;
            }
            if data.name != name {
                return Err(corrupt(0, "NTFS retained DATA name changed spelling"));
            }
            found = true;
            encrypted |= data.flags & ENCRYPTED != 0;
        }
        if !found {
            return Err(corrupt(0, "NTFS retained-stream marker has no owned DATA"));
        }
        // Resolve all extents, including $ATTRIBUTE_LIST continuations, without
        // reading/decrypting payload. Cleanup preserves the admitted native
        // transform; it does not require plaintext credentials to free storage.
        if encrypted {
            target_catalog.select_raw_encrypted(&volume.geometry, DATA, &name)?;
        } else {
            target_catalog.select(&volume.geometry, DATA, &name)?;
        }
        retained.push(owned);
    }
    checkpoint(cx)?;
    Ok(retained)
}

struct RetainedFile {
    root: NtfsReference,
    target: NtfsReference,
    name: Vec<u16>,
}

fn ownership_record(
    identity: &NtfsStorageIdentity,
    target: NtfsReference,
    root: NtfsReference,
    name: &[u16],
) -> Result<Vec<u8>> {
    let mut name_hash = blake3::Hasher::new();
    for unit in name {
        name_hash.update(&unit.to_le_bytes());
    }
    let mut bytes = Vec::with_capacity(144);
    bytes.extend_from_slice(ORPHAN_MAGIC);
    bytes.extend_from_slice(&ORPHAN_VERSION.to_le_bytes());
    bytes.extend_from_slice(&identity.volume_serial.to_le_bytes());
    bytes.extend_from_slice(&identity.boot_blake3);
    bytes.extend_from_slice(
        &target
            .encode()
            .map_err(|error| parse_err(&error))?
            .to_le_bytes(),
    );
    bytes.extend_from_slice(
        &root
            .encode()
            .map_err(|error| parse_err(&error))?
            .to_le_bytes(),
    );
    bytes.extend_from_slice(name_hash.finalize().as_bytes());
    let checksum = blake3::hash(&bytes);
    bytes.extend_from_slice(checksum.as_bytes());
    Ok(bytes)
}

impl NtfsTransactionEngine {
    fn retained_stream_catalogs(
        &self,
        cx: &Cx,
        ws: &mut TxWorkspace,
        owned: &RetainedStream,
    ) -> Result<(usize, usize)> {
        let target = ws.load_catalog(self, cx, owned.target)?;
        if target.is_directory || owned.target.record < MIN_USER_MFT_SLOT {
            return Err(corrupt(
                0,
                "NTFS retained-stream ownership targets a non-user file",
            ));
        }
        let data_index = exact_stream_index(self, target, &owned.name())?;
        let root = ws.load_catalog(self, cx, owned.root)?;
        if owned.root.record != 5 || !root.is_directory {
            return Err(corrupt(
                0,
                "NTFS retained-stream marker has no native root owner",
            ));
        }
        let marker_index = exact_stream_index(self, root, &owned.marker_name())?;
        let expected = owned.marker(
            self.storage_identity().volume_serial,
            &self.storage_identity().boot_blake3,
        )?;
        match &root.data_streams[marker_index].storage {
            EditableStreamStorage::Resident(bytes) if bytes == &expected => {}
            _ => return Err(corrupt(0, "NTFS retained-stream root marker changed")),
        }
        Ok((data_index, marker_index))
    }

    fn checked_retained_streams(&self, cx: &Cx) -> Result<Vec<RetainedStream>> {
        let mut ws = TxWorkspace::load(self, cx)?;
        self.checked_retained_streams_in(cx, &mut ws)
    }

    fn checked_retained_streams_in(
        &self,
        cx: &Cx,
        ws: &mut TxWorkspace,
    ) -> Result<Vec<RetainedStream>> {
        let volume = self.volume_view(cx)?;
        let retained = validated_retained_streams(
            cx,
            &volume,
            self.storage_identity().volume_serial,
            &self.storage_identity().boot_blake3,
            self.upcase(),
        )?;
        let mut groups: BTreeMap<(u64, u16), Vec<&RetainedStream>> = BTreeMap::new();
        for owned in &retained {
            groups
                .entry((owned.target.record, owned.target.sequence))
                .or_default()
                .push(owned);
        }
        for ((number, _), streams) in groups {
            for owned in streams {
                checkpoint(cx)?;
                // Besides names and generations, check native MFT allocation,
                // extension ownership, $Bitmap bits and cross-linked extents.
                self.retained_stream_catalogs(cx, ws, owned)?;
            }
            // Keep the allocation claims across the entire preflight, but only
            // retain root and one target's potentially large catalog at a time.
            ws.catalogs.remove(&number);
        }
        Ok(retained)
    }

    /// Retire one named DATA without moving or copying its payload. An optional
    /// source rename replaces that same public name in this one WAL transaction.
    /// The root marker and retained DATA name are never published separately.
    pub(crate) fn retain_stream_at(
        &mut self,
        cx: &Cx,
        owned: &RetainedStream,
        exact_name: &[u16],
        replacement: Option<(&[u16], &[u16])>,
        now_ticks: u64,
    ) -> NtfsTxOutcome<()> {
        let plan = (|| {
            checkpoint(cx)?;
            self.require_clean_writer()?;
            validate_ntfs_stream_name_utf16(exact_name)?;
            if exact_name.is_empty() {
                return Err(corrupt(0, "NTFS stream retention requires a named DATA"));
            }
            let current = self.checked_retained_streams(cx)?;
            if current.len() >= MAX_RETAINED_STREAMS {
                return Err(FfsError::NoSpace);
            }
            if current.contains(owned) {
                return Err(FfsError::Exists);
            }
            let canonical = RetainedStream::new(owned.root, owned.target, owned.nonce)?;
            let name = canonical.name();
            let marker_name = canonical.marker_name();
            let marker = canonical.marker(
                self.storage_identity().volume_serial,
                &self.storage_identity().boot_blake3,
            )?;
            let mut ws = TxWorkspace::load(self, cx)?;
            let root = ws.load_catalog(self, cx, canonical.root)?;
            if !root.is_directory {
                return Err(corrupt(
                    0,
                    "NTFS retained-stream marker root is not a directory",
                ));
            }
            if root
                .data_streams
                .iter()
                .any(|stream| self.fold_upcase(&stream.name) == self.fold_upcase(&marker_name))
            {
                return Err(FfsError::Exists);
            }
            {
                let cat = ws.catalog_mut(self, cx, canonical.target)?;
                if cat.is_directory {
                    return Err(FfsError::IsDirectory);
                }
                self.admit_named_stream_mutation(cat, exact_name)?;
                let file_marker: Vec<_> = ORPHAN_STREAM_NAME.encode_utf16().collect();
                if self.fold_upcase(exact_name) == self.fold_upcase(&file_marker) {
                    return Err(FfsError::PermissionDenied);
                }
                let victim = exact_stream_index(self, cat, exact_name)?;
                let retained_folded = self.fold_upcase(&name);
                if cat
                    .data_streams
                    .iter()
                    .any(|stream| self.fold_upcase(&stream.name) == retained_folded)
                {
                    return Err(FfsError::Exists);
                }
                let source = if let Some((old_name, new_name)) = replacement {
                    validate_ntfs_stream_name_utf16(old_name)?;
                    validate_ntfs_stream_name_utf16(new_name)?;
                    if old_name.is_empty() || new_name.is_empty() {
                        return Err(corrupt(0, "NTFS retained rename requires named DATA"));
                    }
                    self.admit_named_stream_mutation(cat, old_name)?;
                    self.admit_named_stream_mutation(cat, new_name)?;
                    let source = exact_stream_index(self, cat, old_name)?;
                    if source == victim
                        || self.fold_upcase(new_name) != self.fold_upcase(exact_name)
                        || self.fold_upcase(old_name) == self.fold_upcase(&file_marker)
                    {
                        return Err(corrupt(0, "NTFS retained rename has a different victim"));
                    }
                    Some((source, new_name))
                } else {
                    None
                };
                // Only names change. Resident bytes and nonresident mappings,
                // initialized length, compression/encryption and sparse state
                // stay attached to their original base FILE and descriptor.
                cat.data_streams[victim].name = name;
                if let Some((source, new_name)) = source {
                    cat.data_streams[source].name = new_name.to_vec();
                }
                cat.set_std_times(
                    None,
                    replacement.is_none().then_some(now_ticks),
                    Some(now_ticks),
                    None,
                );
            }
            ws.catalog_mut(self, cx, canonical.root)?
                .data_streams
                .push(EditableDataStream {
                    name: marker_name,
                    storage: EditableStreamStorage::Resident(marker.clone()),
                });
            let snapshot = ws.load_catalog(self, cx, canonical.target)?.clone();
            ws.push_usn_event_for_catalog(
                &snapshot,
                USN_REASON_STREAM_CHANGE | USN_REASON_CLOSE,
                now_ticks,
            );
            ws.sync_target_into_parent_dirs(self, cx, canonical.target)?;
            let mut digest = blake3::Hasher::new();
            digest.update(b"ntfs.retain_stream_at:");
            digest.update(&marker);
            for part in
                std::iter::once(exact_name).chain(replacement.into_iter().flat_map(<[_; 2]>::from))
            {
                digest.update(&(part.len() as u64).to_le_bytes());
                for unit in part {
                    digest.update(&unit.to_le_bytes());
                }
            }
            ws.finalize(
                self,
                cx,
                "retain_stream_at",
                *digest.finalize().as_bytes(),
                (),
            )
        })();
        match plan {
            Ok(plan) => self.execute_logged_tx(cx, plan),
            Err(error) => NtfsTxOutcome::NotCommitted(error),
        }
    }

    /// Reclaim exactly one owned DATA and its root marker together. Public
    /// stream deletion cannot publish or consume this ownership metadata.
    pub(crate) fn reclaim_retained_stream_at(
        &mut self,
        cx: &Cx,
        owned: &RetainedStream,
        now_ticks: u64,
    ) -> NtfsTxOutcome<()> {
        let plan = (|| {
            checkpoint(cx)?;
            self.require_clean_writer()?;
            if !self.checked_retained_streams(cx)?.contains(owned) {
                return Err(corrupt(0, "NTFS retained-stream cleanup lacks ownership"));
            }
            let mut ws = TxWorkspace::load(self, cx)?;
            let (data_index, marker_index) = self.retained_stream_catalogs(cx, &mut ws, owned)?;
            let removed = ws
                .catalog_mut(self, cx, owned.target)?
                .data_streams
                .remove(data_index);
            let freed = match removed.storage {
                EditableStreamStorage::Resident(_) => Vec::new(),
                EditableStreamStorage::NonResident { runs, .. } => physical_spans_of_runs(&runs),
            };
            ws.catalog_mut(self, cx, owned.root)?
                .data_streams
                .remove(marker_index);
            ws.free_clusters_deferred(&freed);
            let snapshot = ws.load_catalog(self, cx, owned.target)?.clone();
            ws.push_usn_event_for_catalog(
                &snapshot,
                USN_REASON_STREAM_CHANGE | USN_REASON_CLOSE,
                now_ticks,
            );
            ws.sync_target_into_parent_dirs(self, cx, owned.target)?;
            let marker = owned.marker(
                self.storage_identity().volume_serial,
                &self.storage_identity().boot_blake3,
            )?;
            let mut digest = blake3::Hasher::new();
            digest.update(b"ntfs.reclaim_retained_stream_at:");
            digest.update(&marker);
            ws.finalize(
                self,
                cx,
                "reclaim_retained_stream_at",
                *digest.finalize().as_bytes(),
                (),
            )
        })();
        match plan {
            Ok(plan) => self.execute_logged_tx(cx, plan),
            Err(error) => NtfsTxOutcome::NotCommitted(error),
        }
    }

    /// Move the final visible link into native retained storage, publishing its
    /// ownership record in the same transaction. No marker-only or rename-only
    /// state may become committed, including when catalog growth needs space.
    pub(crate) fn retain_unlinked_at(
        &mut self,
        cx: &Cx,
        parent: NtfsReference,
        name: &[u16],
        expected: NtfsReference,
        retained_name: &[u16],
        now_ticks: u64,
    ) -> NtfsTxOutcome<NtfsReference> {
        let plan = (|| {
            checkpoint(cx)?;
            validate_ntfs_component_utf16(name)?;
            let mut ws = TxWorkspace::load(self, cx)?;
            let matched = ws
                .lookup_in_dir(self, cx, parent, name)?
                .ok_or_else(|| FfsError::NotFound("NTFS unlink source not found".into()))?;
            if matched.reference != expected {
                return Err(stale_target());
            }
            let original = ws.load_catalog(self, cx, expected)?.clone();
            let remaining = remove_link_from_workspace(
                self,
                cx,
                &mut ws,
                parent,
                expected,
                &matched.file_name,
                now_ticks,
            )?;
            if remaining != 0 {
                return Err(unsupported(
                    "NTFS retention requires the final visible link",
                ));
            }
            ws.push_usn_event_explicit(
                expected,
                parent,
                USN_REASON_RENAME_OLD_NAME,
                original.std_flags(),
                now_ticks,
                matched.file_name.name,
            );
            self.stage_retained_link(cx, &mut ws, expected, retained_name, now_ticks)?;
            let mut digest = blake3::Hasher::new();
            digest.update(b"ntfs.retain_unlinked_at:");
            digest.update(
                &parent
                    .encode()
                    .map_err(|error| parse_err(&error))?
                    .to_le_bytes(),
            );
            digest.update(
                &expected
                    .encode()
                    .map_err(|error| parse_err(&error))?
                    .to_le_bytes(),
            );
            for part in [name, retained_name] {
                digest.update(&(part.len() as u64).to_le_bytes());
                for unit in part {
                    digest.update(&unit.to_le_bytes());
                }
            }
            ws.finalize(
                self,
                cx,
                "retain_unlinked_at",
                *digest.finalize().as_bytes(),
                expected,
            )
        })();
        match plan {
            Ok(plan) => self.execute_logged_tx(cx, plan),
            Err(error) => NtfsTxOutcome::NotCommitted(error),
        }
    }

    /// Add a retained link and its identity-bound marker to the caller's
    /// workspace. Rename-overwrite uses this same planner before its one commit.
    pub(super) fn stage_retained_link(
        &self,
        cx: &Cx,
        ws: &mut TxWorkspace,
        target: NtfsReference,
        name: &[u16],
        now_ticks: u64,
    ) -> Result<()> {
        validate_ntfs_component_utf16(name)?;
        let prefix: Vec<_> = ORPHAN_NAME_PREFIX.encode_utf16().collect();
        if !name.starts_with(&prefix) || target.record < FIRST_NON_RESERVED_SLOT {
            return Err(FfsError::PermissionDenied);
        }
        let root_record =
            read_mft_record_via_runs(&self.device, cx, &self.geometry, &ws.mft_runs, 5)?;
        let root = NtfsReference {
            record: 5,
            sequence: root_record.sequence,
        };
        if ws.lookup_in_dir(self, cx, root, name)?.is_some() {
            return Err(FfsError::Exists);
        }
        let target_catalog = ws.load_catalog(self, cx, target)?;
        if target_catalog.is_directory {
            let index = target_catalog
                .dir_index
                .as_ref()
                .ok_or_else(|| corrupt(0, "retained directory lacks $I30"))?;
            if !self.catalog_directory_is_empty(cx, index)? {
                return Err(FfsError::NotEmpty);
            }
        }
        let marker_name: Vec<_> = ORPHAN_STREAM_NAME.encode_utf16().collect();
        let marker_folded = self.fold_upcase(&marker_name);
        let marker = ownership_record(self.storage_identity(), target, root, name)?;
        let file_name = NtfsFileName {
            parent: root,
            namespace: 1,
            name: name.to_vec(),
        };
        let (raw_fn_bytes, flags) = {
            let cat = ws.catalog_mut(self, cx, target)?;
            if !cat.file_names.is_empty() {
                return Err(unsupported("NTFS retained file still has native links"));
            }
            if cat
                .data_streams
                .iter()
                .any(|stream| self.fold_upcase(&stream.name) == marker_folded)
            {
                return Err(unsupported(
                    "NTFS retention marker collides with an existing stream",
                ));
            }
            cat.data_streams.push(EditableDataStream {
                name: marker_name,
                storage: EditableStreamStorage::Resident(marker),
            });
            cat.file_names.push(EditableFileName {
                file_name: file_name.clone(),
                ctime: 0,
                mtime: 0,
                mft_time: 0,
                atime: 0,
                allocated_size: 0,
                data_size: 0,
                flags: 0,
                reparse: 0,
            });
            cat.set_std_times(None, None, Some(now_ticks), None);
            cat.sync_filename_duplicated_fields(self.geometry.cluster_bytes());
            (cat.file_names[0].encode()?, cat.std_flags())
        };
        ws.dir_entries_mut(self, cx, root)?.push(I30RawEntry {
            reference: target,
            file_name,
            raw_fn_bytes,
        });
        ws.catalog_mut(self, cx, root)?
            .set_std_times(None, Some(now_ticks), Some(now_ticks), None);
        ws.push_usn_event_explicit(
            target,
            root,
            USN_REASON_RENAME_NEW_NAME
                | USN_REASON_NAMED_DATA_EXTEND
                | USN_REASON_STREAM_CHANGE
                | USN_REASON_CLOSE,
            flags,
            now_ticks,
            name.to_vec(),
        );
        Ok(())
    }

    /// Called only when adopting a fresh writable mount, before any namespace
    /// or handles are exposed. Validate the complete bounded candidate set
    /// before starting a deletion; a late malformed marker must not consume an
    /// earlier valid file. Prefix-only files, including legacy survivors, stay.
    pub(crate) fn recover_retained_files(
        &mut self,
        cx: &Cx,
        now_ticks: u64,
    ) -> Result<Option<NtfsDurableToken>> {
        checkpoint(cx)?;
        self.require_clean_writer()?;
        self.check_clean_consistency(cx)?;
        // Validate both ownership domains before the first reclamation. A late
        // malformed FILE or stream marker must preserve all earlier survivors.
        let mut ws = TxWorkspace::load(self, cx)?;
        let streams = self.checked_retained_streams_in(cx, &mut ws)?;
        let stream_targets: BTreeSet<_> = streams
            .iter()
            .map(|owned| (owned.target.record, owned.target.sequence))
            .collect();
        let retained = self.validated_retained_files(cx, &mut ws, &stream_targets)?;
        drop(ws);
        let mut last_token = None;
        // Stream markers live in root, so they must disappear before a retained
        // base FILE can be deallocated by the second loop.
        for owned in streams {
            checkpoint(cx)?;
            self.device.begin_durability_commit(cx)?;
            match self.reclaim_retained_stream_at(cx, &owned, now_ticks) {
                NtfsTxOutcome::Committed { token, .. } => {
                    if !token.matches_engine(self) {
                        self.device.abort_durability_commit();
                        return Err(corrupt(0, "NTFS stream cleanup changed storage identity"));
                    }
                    self.device.complete_durability_commit();
                    last_token = Some(token);
                }
                NtfsTxOutcome::NotCommitted(error)
                | NtfsTxOutcome::Uncertain { reason: error, .. } => {
                    self.device.abort_durability_commit();
                    return Err(error);
                }
            }
        }
        for file in retained {
            checkpoint(cx)?;
            if self.lookup_reference(cx, file.root, &file.name)? != file.target {
                return Err(stale_target());
            }
            self.device.begin_durability_commit(cx)?;
            match self.unlink_entry_at(cx, file.root, &file.name, None, now_ticks) {
                NtfsTxOutcome::Committed { token, .. } => {
                    if !token.matches_engine(self) {
                        self.device.abort_durability_commit();
                        return Err(corrupt(0, "NTFS orphan cleanup changed storage identity"));
                    }
                    self.device.complete_durability_commit();
                    last_token = Some(token);
                }
                NtfsTxOutcome::NotCommitted(error)
                | NtfsTxOutcome::Uncertain { reason: error, .. } => {
                    self.device.abort_durability_commit();
                    return Err(error);
                }
            }
        }
        Ok(last_token)
    }

    fn validated_retained_files(
        &self,
        cx: &Cx,
        ws: &mut TxWorkspace,
        stream_targets: &BTreeSet<(u64, u16)>,
    ) -> Result<Vec<RetainedFile>> {
        let volume = self.volume_view(cx)?;
        let root_record = volume.record(cx, 5, None)?;
        let root = NtfsReference {
            record: 5,
            sequence: root_record.sequence,
        };
        let prefix: Vec<_> = ORPHAN_NAME_PREFIX.encode_utf16().collect();
        let prefix_folded = self.fold_upcase(&prefix);
        let marker_name: Vec<_> = ORPHAN_STREAM_NAME.encode_utf16().collect();
        let marker_folded = self.fold_upcase(&marker_name);
        ws.load_catalog(self, cx, root)?;
        let mut retained = Vec::new();
        for entry in volume.list_directory(cx, &root_record)? {
            checkpoint(cx)?;
            if !self
                .fold_upcase(&entry.filename.name)
                .starts_with(&prefix_folded)
            {
                continue;
            }
            let record =
                volume.record(cx, entry.reference.record, Some(entry.reference.sequence))?;
            let marked = {
                let catalog = volume.attributes(cx, &record)?;
                let mut marked = false;
                for attribute in catalog.all()? {
                    if attribute.kind != DATA || self.fold_upcase(&attribute.name) != marker_folded
                    {
                        continue;
                    }
                    if marked || attribute.name != marker_name || attribute.flags != 0 {
                        return Err(corrupt(0, "ambiguous NTFS retained-file ownership stream"));
                    }
                    let NtfsValue::Resident(bytes) = attribute.value else {
                        return Err(corrupt(0, "NTFS retained-file ownership must be resident"));
                    };
                    let expected = ownership_record(
                        self.storage_identity(),
                        entry.reference,
                        root,
                        &entry.filename.name,
                    )?;
                    if bytes != expected {
                        return Err(corrupt(
                            0,
                            "NTFS retained-file identity or checksum mismatch",
                        ));
                    }
                    marked = true;
                }
                marked
            };
            if !marked {
                continue;
            }
            // Share ownership/allocation admission with all retained streams
            // and other FILE candidates before any recovery write begins.
            if entry.reference.record < FIRST_NON_RESERVED_SLOT {
                return Err(corrupt(
                    0,
                    "NTFS retained-file ownership targets a system FILE",
                ));
            }
            let cat =
                if stream_targets.contains(&(entry.reference.record, entry.reference.sequence)) {
                    // This exact base generation already contributed every one of
                    // its allocation claims during stream preflight. Reload its
                    // catalog without claiming the same physical runs twice.
                    self.load_editable_catalog(cx, &ws.mft_runs, entry.reference)?
                } else {
                    ws.load_catalog(self, cx, entry.reference)?;
                    ws.catalogs
                        .remove(&entry.reference.record)
                        .expect("validated catalog")
                };
            if cat.file_names.len() != 1
                || cat.file_names[0].file_name != entry.filename
                || entry.filename.parent != root
                || entry.filename.namespace != 1
            {
                return Err(corrupt(
                    0,
                    "NTFS retained-file ownership has unexpected native links",
                ));
            }
            if cat.is_directory {
                let index = cat
                    .dir_index
                    .as_ref()
                    .ok_or_else(|| corrupt(0, "retained directory lacks $I30"))?;
                if !self.catalog_directory_is_empty(cx, index)? {
                    return Err(corrupt(0, "NTFS retained directory has acquired children"));
                }
            }
            if retained.len() >= MAX_RECOVERED_ORPHANS {
                return Err(unsupported("NTFS retained-file recovery budget exceeded"));
            }
            retained.push(RetainedFile {
                root,
                target: entry.reference,
                name: entry.filename.name,
            });
        }
        checkpoint(cx)?;
        Ok(retained)
    }
}

#[cfg(test)]
mod stream_ownership_tests {
    use super::*;

    fn identity() -> RetainedStream {
        RetainedStream::new(
            NtfsReference {
                record: 5,
                sequence: 3,
            },
            NtfsReference {
                record: 0x1234_5678,
                sequence: 11,
            },
            0x1234_5678_9abc_def0,
        )
        .unwrap()
    }

    #[test]
    fn retained_ads_marker_binds_volume_file_generation_root_and_exact_names() {
        let owned = identity();
        let boot = [0x71; 32];
        let marker = owned.marker(0x1234, &boot).unwrap();
        let name = owned.marker_name();
        assert_eq!(marker.len(), STREAM_MARKER_BYTES);
        assert_eq!(
            RetainedStream::from_marker(owned.root, &name, &marker, 0x1234, &boot).unwrap(),
            owned
        );

        // A correctly checksummed marker from another volume or root generation
        // must never authorize cleanup of an otherwise matching FILE slot.
        assert!(RetainedStream::from_marker(owned.root, &name, &marker, 0x1235, &boot,).is_err());
        assert!(
            RetainedStream::from_marker(owned.root, &name, &marker, 0x1234, &[0x72; 32],).is_err()
        );
        let changed_root = NtfsReference {
            sequence: 4,
            ..owned.root
        };
        assert!(RetainedStream::from_marker(changed_root, &name, &marker, 0x1234, &boot,).is_err());

        let reused = RetainedStream::new(
            owned.root,
            NtfsReference {
                sequence: 12,
                ..owned.target
            },
            owned.nonce,
        )
        .unwrap();
        assert_ne!(owned.name(), reused.name());
        assert!(
            RetainedStream::from_marker(owned.root, &reused.marker_name(), &marker, 0x1234, &boot,)
                .is_err()
        );
        let upper: Vec<_> = String::from_utf16(&name)
            .unwrap()
            .to_uppercase()
            .encode_utf16()
            .collect();
        assert!(RetainedStream::from_marker(owned.root, &upper, &marker, 0x1234, &boot,).is_err());
    }

    #[test]
    fn retained_ads_marker_rejects_truncation_unknown_versions_and_corruption() {
        let owned = identity();
        let boot = [0x71; 32];
        let marker = owned.marker(7, &boot).unwrap();
        let name = owned.marker_name();
        for length in 0..marker.len() {
            assert!(
                RetainedStream::from_marker(owned.root, &name, &marker[..length], 7, &boot,)
                    .is_err(),
                "accepted truncated marker at {length}"
            );
        }
        for offset in 0..marker.len() {
            let mut changed = marker.clone();
            changed[offset] ^= 0x80;
            assert!(
                RetainedStream::from_marker(owned.root, &name, &changed, 7, &boot,).is_err(),
                "accepted changed ownership byte {offset}"
            );
        }
        let mut unknown_version = marker.clone();
        unknown_version[16..24].copy_from_slice(&2_u64.to_le_bytes());
        let checksum = blake3::hash(&unknown_version[..152]);
        unknown_version[152..].copy_from_slice(checksum.as_bytes());
        assert!(
            RetainedStream::from_marker(owned.root, &name, &unknown_version, 7, &boot,).is_err()
        );

        let mut oversized = marker;
        oversized.push(0);
        assert!(RetainedStream::from_marker(owned.root, &name, &oversized, 7, &boot,).is_err());
    }

    #[test]
    fn retained_ads_marker_refuses_system_targets_and_invalid_native_identities() {
        let root = NtfsReference {
            record: 5,
            sequence: 3,
        };
        let target = NtfsReference {
            record: 24,
            sequence: 7,
        };
        assert!(RetainedStream::new(root, target, 0).is_err());
        assert!(RetainedStream::new(NtfsReference { record: 6, ..root }, target, 1,).is_err());
        for record in 0..MIN_USER_MFT_SLOT {
            assert!(RetainedStream::new(root, NtfsReference { record, ..target }, 1,).is_err());
        }
        assert!(
            RetainedStream::new(
                root,
                NtfsReference {
                    record: 1 << 48,
                    ..target
                },
                1,
            )
            .is_err()
        );
        let last = RetainedStream::new(
            root,
            NtfsReference {
                record: (1 << 48) - 1,
                sequence: u16::MAX,
            },
            u64::MAX,
        )
        .unwrap();
        assert!(last.name().len() < 255);
        assert!(last.marker_name().len() < 255);
        validate_ntfs_stream_name_utf16(&last.name()).unwrap();
        validate_ntfs_stream_name_utf16(&last.marker_name()).unwrap();
    }
}
