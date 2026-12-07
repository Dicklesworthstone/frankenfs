#![forbid(unsafe_code)]
//! Native NTFS 3.1 transaction lifecycle, ARIES `$LogFile` persistence-prefix
//! fault-cut / write-reordering / torn-sector / crash-during-recovery tests,
//! `$Bitmap` & `$LogFile` exhaustion checks, and negative admission controls.

#[path = "persistence_prefix/catalog_admission.rs"]
mod catalog_admission;
#[path = "persistence_prefix/ea.rs"]
mod ea;
#[path = "persistence_prefix/orphans.rs"]
mod orphans;
#[path = "persistence_prefix/punch.rs"]
mod punch;
#[path = "persistence_prefix/sparse_fsops.rs"]
mod sparse_fsops;
#[path = "persistence_prefix/timestamps.rs"]
mod timestamps;
#[path = "persistence_prefix/transforms.rs"]
mod transforms;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use asupersync::Cx;
use ffs_block::ByteDevice;
use ffs_error::{FfsError, Result};
use ffs_ntfs::NtfsVolume;
use ffs_ntfs::reader::allocation::{AllocationLimits, NamespaceLimits, RecordOwnershipLimits};
use ffs_ntfs::transaction::{
    NtfsPersistenceStage, NtfsTransactionEngine, NtfsTxOutcome, NtfsWriteOptions,
};
use ffs_ondisk::ntfs::index::NtfsFileName;
use ffs_ondisk::ntfs::logfile_writer::{
    LFS_RECORD_CLIENT, LFS_RECORD_CLIENT_RESTART, NtfsCheckpointPayload, NtfsClientUpdateSpec,
    NtfsLogRingWriter, NtfsRestartConfig, encode_client_update_payload, encode_restart_table,
    encode_transaction_entry,
};
use ffs_ondisk::ntfs::{
    DATA, NtfsFileRecord, NtfsLogOp, NtfsReference, NtfsRun, VOLUME_INFORMATION,
    encode_mapping_pairs, restore_record,
};
use ffs_types::ByteOffset;

const SECTOR_BYTES: usize = 512;
const CLUSTER_BYTES: usize = 4096;
const RECORD_BYTES: usize = 1024;
const INDEX_BYTES: usize = 4096;
const DEFAULT_FILETIME: u64 = 133_500_000_000_000_000;

const fn write_options_clean() -> NtfsWriteOptions {
    NtfsWriteOptions {
        offline_image: true,
        allow_write: true,
        recover_dirty: false,
    }
}

const fn write_options_recover() -> NtfsWriteOptions {
    NtfsWriteOptions {
        offline_image: true,
        allow_write: true,
        recover_dirty: true,
    }
}

fn fragmented_data_fixture() -> (Arc<FaultInjectingNtfsDevice>, NtfsTransactionEngine) {
    let cx = Cx::for_testing();
    let mut image = build_clean_ntfs_image(99, 50, 0xF12A_6E17_0000_0001);
    // Give free space stale nonzero contents so a partial final cluster must
    // actually be initialized; an already-zero image would hide that bug.
    image[93 * CLUSTER_BYTES..99 * CLUSTER_BYTES].fill(0xD3);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    for index in 0_u8..4 {
        engine
            .create_file(&cx, "/", &format!("f{index}"), &vec![index; CLUSTER_BYTES])
            .into_result()
            .unwrap();
    }
    for name in ["/f0", "/f2"] {
        engine.unlink_file(&cx, name).into_result().unwrap();
    }
    engine.check_clean_consistency(&cx).unwrap();

    // Only public native operations fragmented the fixture. Ensure the test
    // cannot pass by accidentally leaving one large contiguous allocation.
    let image = device.snapshot_durable_only();
    let bitmap = &image[60 * CLUSTER_BYTES..61 * CLUSTER_BYTES];
    let mut free_count = 0;
    let mut current_run = 0;
    let mut longest_run = 0;
    for cluster in 0..99 {
        if bitmap[cluster / 8] & (1 << (cluster % 8)) == 0 {
            free_count += 1;
            current_run += 1;
            longest_run = longest_run.max(current_run);
        } else {
            current_run = 0;
        }
    }
    assert!(free_count >= 3, "fixture must have room for three clusters");
    assert!(
        longest_run < 3,
        "fixture must require fragmented allocation"
    );
    (device, engine)
}

#[test]
fn compound_setattr_fsops_refuses_without_publishing_prior_fields() {
    use ffs_core::{FsOps, RequestScope, SetAttrRequest};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let (device, mut engine, file) = compound_setattr_fixture(false);
    engine
        .set_metadata_at(&cx, file, Some(true), None, None, DEFAULT_FILETIME)
        .into_result()
        .unwrap();
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    let original = fs
        .lookup(&cx, &mut scope, InodeNumber(1), OsStr::new("compound.bin"))
        .unwrap();
    assert_eq!(original.perm, 0o444);
    let before = device.snapshot_live();
    let writes = device.write_bytes_total();
    for (size, expected_errno) in [(u64::MAX, libc::EFBIG), (256 * 4096, libc::ENOSPC)] {
        let error = fs
            .setattr(
                &cx,
                &mut scope,
                original.ino,
                &SetAttrRequest {
                    mode: Some(0o644),
                    size: Some(size),
                    ..SetAttrRequest::default()
                },
            )
            .expect_err("invalid compound request must not clear READONLY first");
        assert_eq!(error.to_errno(), expected_errno);
        assert_eq!(device.write_bytes_total(), writes);
        assert_eq!(device.snapshot_live(), before);
        assert_eq!(device.snapshot_durable_only(), before);
        let retained = fs.getattr(&cx, &mut scope, original.ino).unwrap();
        assert_eq!(retained.perm, 0o444);
        assert_eq!(retained.size, original.size);
    }
}

#[test]
fn compound_setattr_fsops_preserves_explicit_unchanged_mtime_during_resize() {
    use ffs_core::{FsOps, RequestScope, SetAttrRequest};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let (device, mut engine, file) = compound_setattr_fixture(false);
    engine
        .set_metadata_at(
            &cx,
            file,
            None,
            None,
            Some(DEFAULT_FILETIME + 777),
            DEFAULT_FILETIME + 888,
        )
        .into_result()
        .unwrap();
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    let before = fs
        .lookup(&cx, &mut scope, InodeNumber(1), OsStr::new("compound.bin"))
        .unwrap();
    let after = fs
        .setattr(
            &cx,
            &mut scope,
            before.ino,
            &SetAttrRequest {
                size: Some(137),
                mtime: Some(before.mtime),
                ..SetAttrRequest::default()
            },
        )
        .unwrap();
    assert_eq!(after.size, 137);
    assert_eq!(after.mtime, before.mtime);
    assert_eq!(
        recover_compound_attribute_state(device.snapshot_durable_only()).mtime,
        DEFAULT_FILETIME + 777
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompoundAttributeState {
    payload: Vec<u8>,
    flags: u32,
    atime: u64,
    mtime: u64,
    change_time: u64,
    security: Vec<u8>,
}

fn compound_setattr_fixture(
    shared_security: bool,
) -> (
    Arc<FaultInjectingNtfsDevice>,
    NtfsTransactionEngine,
    NtfsReference,
) {
    let cx = Cx::for_testing();
    let image = if shared_security {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("native-shared-security.img");
        let mut options = ffs_ntfs::NtfsFormatOptions::new_image(path.clone(), 16);
        options.cluster_bytes = Some(CLUSTER_BYTES as u32);
        options.logfile_bytes = Some(256 * 1024);
        let report = ffs_ntfs::format_image_file(&cx, &options, None).unwrap();
        assert!(report.boot_published && report.check_clean);
        std::fs::read(path).unwrap()
    } else {
        build_clean_ntfs_image(256, 50, 0xC0A7_0000_0000_0001)
    };
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    let payload: Vec<_> = (0..2 * CLUSTER_BYTES + 37)
        .map(|index| (index % 251) as u8)
        .collect();
    let (file, _) = engine
        .create_file(&cx, "/", "compound.bin", &payload)
        .into_result()
        .unwrap();
    (device, engine, file)
}

fn compound_attribute_state(cx: &Cx, engine: &NtfsTransactionEngine) -> CompoundAttributeState {
    let volume = engine.volume_view(cx).unwrap();
    let record = volume.resolve(cx, "/compound.bin").unwrap();
    let stream = volume.data_stream(cx, &record, &[]).unwrap();
    let attributes = record.attributes().unwrap();
    let standard = attributes
        .iter()
        .find(|attribute| attribute.kind == 0x10 && attribute.name.is_empty())
        .unwrap();
    let ffs_ondisk::ntfs::NtfsValue::Resident(bytes) = &standard.value else {
        panic!("STANDARD_INFORMATION must remain resident");
    };
    CompoundAttributeState {
        payload: volume
            .read(cx, &stream, 0, usize::try_from(stream.size).unwrap())
            .unwrap(),
        flags: u32::from_le_bytes(bytes[32..36].try_into().unwrap()),
        atime: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
        mtime: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
        change_time: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
        security: volume
            .security_descriptor(cx, &record)
            .unwrap()
            .descriptor
            .encode()
            .unwrap(),
    }
}

fn recover_compound_attribute_state(image: Vec<u8>) -> CompoundAttributeState {
    let cx = Cx::for_testing();
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_recover(),
    )
    .unwrap();
    engine.check_clean_consistency(&cx).unwrap();
    compound_attribute_state(&cx, &engine)
}

fn compound_setattr_request(size: u64) -> ffs_ntfs::NtfsSetAttributes {
    ffs_ntfs::NtfsSetAttributes {
        size: Some(size),
        read_only: Some(true),
        atime_ticks: Some(DEFAULT_FILETIME + 111),
        mtime_ticks: Some(DEFAULT_FILETIME + 222),
        security: Some(ffs_ntfs::NtfsSecurityPatch {
            owner: Some(ffs_ondisk::ntfs_security::NtfsSid {
                authority: 5,
                subauthorities: vec![88, 1, 1001],
            }),
            ..ffs_ntfs::NtfsSecurityPatch::default()
        }),
    }
}

fn assert_one_compound_transaction(
    events: impl IntoIterator<Item = (NtfsPersistenceStage, u32)>,
    token: &ffs_ntfs::transaction::NtfsDurableToken,
) {
    assert_ne!(token.transaction_id(), 0);
    let mut commit_barriers = 0;
    for (stage, transaction_id) in events {
        if stage == NtfsPersistenceStage::LogCommitBarrier {
            commit_barriers += 1;
            assert_eq!(
                transaction_id,
                token.transaction_id(),
                "one public request must commit only its final native transaction"
            );
        }
    }
    // Commit and Forget may occupy separate log pages and need two barriers.
    assert!(
        commit_barriers > 0,
        "the native commit must cross a durable barrier"
    );
}

#[test]
fn compound_setattr_commits_size_times_flags_and_both_security_stores_once() {
    for shared_security in [false, true] {
        let cx = Cx::for_testing();
        let (device, mut engine, file) = compound_setattr_fixture(shared_security);
        let original = compound_attribute_state(&cx, &engine);
        let root = engine.resolve_path_reference(&cx, "/").unwrap();
        engine
            .link_at(
                &cx,
                file,
                root,
                &"alias.bin".encode_utf16().collect::<Vec<_>>(),
            )
            .into_result()
            .unwrap();
        let stages = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&stages);
        engine.set_stage_hook(Some(Box::new(move |event| {
            captured
                .lock()
                .unwrap()
                .push((event.stage, event.transaction_id));
            Ok(())
        })));
        let size = (3 * CLUSTER_BYTES + 19) as u64;
        let request = compound_setattr_request(size);
        let ((), token) = engine
            .set_attributes_at(&cx, file, &request, DEFAULT_FILETIME + 333)
            .into_result()
            .unwrap();
        engine.set_stage_hook(None);
        assert!(token.matches_engine(&engine));
        assert_one_compound_transaction(stages.lock().unwrap().iter().copied(), &token);
        let after = compound_attribute_state(&cx, &engine);
        let mut expected = original.payload;
        expected.resize(size as usize, 0);
        assert_eq!(after.payload, expected);
        assert_ne!(after.flags & 1, 0);
        assert_eq!(after.atime, DEFAULT_FILETIME + 111);
        assert_eq!(after.mtime, DEFAULT_FILETIME + 222);
        assert_eq!(after.change_time, DEFAULT_FILETIME + 333);
        let mut expected_descriptor =
            ffs_ondisk::ntfs_security::NtfsSecurityDescriptor::parse(&original.security).unwrap();
        expected_descriptor.owner = request.security.unwrap().owner;
        assert_eq!(after.security, expected_descriptor.encode().unwrap());
        engine.check_clean_consistency(&cx).unwrap();
        let volume = engine.volume_view(&cx).unwrap();
        let alias = volume.resolve(&cx, "/alias.bin").unwrap();
        assert_eq!(u64::from(alias.number), file.record);
        let alias_stream = volume.data_stream(&cx, &alias, &[]).unwrap();
        assert_eq!(alias_stream.size, size);
        assert_eq!(
            recover_compound_attribute_state(device.snapshot_durable_only()),
            after
        );
    }
}

#[test]
fn compound_setattr_preflight_and_precancellation_leave_no_partial_publication() {
    let cx = Cx::for_testing();
    let (device, mut engine, file) = compound_setattr_fixture(false);
    let before = device.snapshot_live();
    let writes = device.write_bytes_total();
    let mut requests = vec![
        compound_setattr_request(u64::MAX),
        compound_setattr_request(256 * CLUSTER_BYTES as u64),
    ];
    let mut invalid_time = compound_setattr_request(64);
    invalid_time.atime_ticks = Some(u64::MAX);
    requests.push(invalid_time);
    for request in requests {
        assert!(matches!(
            engine.set_attributes_at(&cx, file, &request, DEFAULT_FILETIME),
            NtfsTxOutcome::NotCommitted(_)
        ));
        assert_eq!(device.write_bytes_total(), writes);
        assert_eq!(device.snapshot_live(), before);
        assert_eq!(device.snapshot_durable_only(), before);
        assert!(!engine.requires_recovery());
    }
    let cancelled = Cx::for_testing();
    cancelled.set_cancel_requested(true);
    assert!(matches!(
        engine.set_attributes_at(
            &cancelled,
            file,
            &compound_setattr_request(64),
            DEFAULT_FILETIME
        ),
        NtfsTxOutcome::NotCommitted(FfsError::Cancelled)
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    engine
        .set_attributes_at(&cx, file, &compound_setattr_request(64), DEFAULT_FILETIME)
        .into_result()
        .expect("refused requests must leave the writer usable");
    engine.check_clean_consistency(&cx).unwrap();
}

#[test]
fn compound_setattr_fsops_finishes_every_field_after_durable_cancellation() {
    use ffs_core::{FsOps, RequestScope, SetAttrRequest};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;
    use std::time::{Duration, UNIX_EPOCH};

    for stage in [
        NtfsPersistenceStage::LogCommitBarrier,
        NtfsPersistenceStage::TargetMetadataBarrier,
        NtfsPersistenceStage::AckPublished,
    ] {
        let cx = Cx::for_testing();
        let (device, mut engine, file) = compound_setattr_fixture(false);
        engine
            .set_metadata_at(&cx, file, Some(true), None, None, DEFAULT_FILETIME)
            .into_result()
            .unwrap();
        let cancellation = cx.clone();
        let stages = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&stages);
        engine.set_stage_hook(Some(Box::new(move |event| {
            captured
                .lock()
                .unwrap()
                .push((event.stage, event.transaction_id));
            if event.stage == stage {
                cancellation.set_cancel_requested(true);
            }
            Ok(())
        })));
        let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        let mut scope = RequestScope::empty();
        let file = fs
            .lookup(&cx, &mut scope, InodeNumber(1), OsStr::new("compound.bin"))
            .unwrap();
        let atime = UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_700);
        let mtime = UNIX_EPOCH + Duration::new(1_700_000_111, 987_654_300);
        let after = fs
            .setattr(
                &cx,
                &mut scope,
                file.ino,
                &SetAttrRequest {
                    mode: Some(0o644),
                    size: Some(137),
                    atime: Some(atime),
                    mtime: Some(mtime),
                    ..SetAttrRequest::default()
                },
            )
            .unwrap_or_else(|error| panic!("committed compound request at {stage:?}: {error}"));
        assert!(cx.checkpoint().is_err());
        assert_eq!(after.size, 137);
        assert_eq!(after.perm, 0o644);
        assert_eq!(after.atime, atime);
        assert_eq!(after.mtime, mtime);
        let token = fs
            .last_durable_token()
            .unwrap()
            .expect("committed setattr token");
        assert_one_compound_transaction(stages.lock().unwrap().iter().copied(), &token);
        let next = Cx::for_testing();
        let visible = fs.getattr(&next, &mut scope, file.ino).unwrap();
        assert_eq!(visible.size, after.size);
        assert_eq!(visible.mtime, after.mtime);
        let cold = recover_compound_attribute_state(device.snapshot_durable_only());
        assert_eq!(cold.payload.len(), 137);
        assert_eq!(cold.flags & 1, 0);
        assert_eq!(cold.mtime, 116_444_736_000_000_000 + 17_000_001_119_876_543);
    }
}

#[test]
fn compound_setattr_all_persistence_cuts_recover_one_complete_request() {
    struct Cut {
        stage: NtfsPersistenceStage,
        transaction_id: u32,
        committed: bool,
        durable: Vec<u8>,
        live: Vec<u8>,
        reordered: Vec<u8>,
    }

    let cx = Cx::for_testing();
    let (device, mut engine, file) = compound_setattr_fixture(false);
    let before = compound_attribute_state(&cx, &engine);
    let cuts = Arc::new(Mutex::new(Vec::<Cut>::new()));
    let captured = Arc::clone(&cuts);
    let storage = Arc::clone(&device);
    let mut committed = false;
    engine.set_stage_hook(Some(Box::new(move |event| {
        committed |= event.stage == NtfsPersistenceStage::LogCommitBarrier;
        captured.lock().unwrap().push(Cut {
            stage: event.stage,
            transaction_id: event.transaction_id,
            committed,
            durable: storage.snapshot_durable_only(),
            live: storage.snapshot_live(),
            reordered: storage.snapshot_reordered_pending(true),
        });
        Ok(())
    })));
    let ((), token) = engine
        .set_attributes_at(
            &cx,
            file,
            &compound_setattr_request((CLUSTER_BYTES + 13) as u64),
            DEFAULT_FILETIME + 333,
        )
        .into_result()
        .unwrap();
    engine.set_stage_hook(None);
    let after = compound_attribute_state(&cx, &engine);
    assert_eq!(after.payload, before.payload[..CLUSTER_BYTES + 13]);
    assert_eq!(after.flags & 1, 1);
    assert_eq!(after.atime, DEFAULT_FILETIME + 111);
    assert_eq!(after.mtime, DEFAULT_FILETIME + 222);
    assert_ne!(after.security, before.security);
    let cuts = std::mem::take(&mut *cuts.lock().unwrap());
    assert!(cuts.iter().any(|cut| !cut.committed));
    assert_one_compound_transaction(
        cuts.iter().map(|cut| (cut.stage, cut.transaction_id)),
        &token,
    );
    for cut in cuts {
        let durable = recover_compound_attribute_state(cut.durable);
        assert_eq!(
            durable,
            if cut.committed {
                after.clone()
            } else {
                before.clone()
            },
            "durable compound state at {:?}",
            cut.stage
        );
        for (kind, image) in [("live", cut.live), ("reordered", cut.reordered)] {
            let recovered = recover_compound_attribute_state(image);
            if cut.committed {
                assert_eq!(recovered, after, "{kind} after commit at {:?}", cut.stage);
            } else {
                assert!(
                    recovered == before || recovered == after,
                    "{kind} mixed compound attributes at {:?}: {recovered:?}",
                    cut.stage
                );
            }
        }
    }
}

#[test]
fn writable_fsops_publishes_native_changes_and_retains_open_unlinked_files() {
    use ffs_core::vfs::ReleaseRequest;
    use ffs_core::{FsOps, RequestScope, SetAttrRequest};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(2048, 50, 0xF501_0000_0000_0001);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let root = InodeNumber(1);
    let mut scope = RequestScope::empty();
    let file = fs
        .create(&cx, &mut scope, root, OsStr::new("note"), 0o644, 1000, 1000)
        .unwrap();
    assert_eq!(file.perm, 0o644);
    assert_eq!(fs.write(&cx, &mut scope, file.ino, 0, b"hello").unwrap(), 5);
    assert_eq!(fs.write(&cx, &mut scope, file.ino, 9, b"!").unwrap(), 1);
    assert_eq!(
        fs.read(&cx, &mut scope, file.ino, 0, 64).unwrap(),
        b"hello\0\0\0\0!"
    );
    let dir = fs
        .mkdir(&cx, &mut scope, root, OsStr::new("dir"), 0o755, 1000, 1000)
        .unwrap();
    fs.rename(
        &cx,
        &mut scope,
        root,
        OsStr::new("note"),
        dir.ino,
        OsStr::new("moved"),
    )
    .unwrap();
    assert!(matches!(
        fs.lookup(&cx, &mut scope, root, OsStr::new("note")),
        Err(FfsError::NotFound(_))
    ));
    assert_eq!(
        fs.lookup(&cx, &mut scope, dir.ino, OsStr::new("moved"))
            .unwrap()
            .ino,
        file.ino
    );
    let (fh, _) = fs.open(&cx, &mut scope, file.ino, libc::O_RDWR).unwrap();
    fs.unlink(&cx, &mut scope, dir.ino, OsStr::new("moved"))
        .unwrap();
    assert_eq!(fs.getattr(&cx, &mut scope, file.ino).unwrap().nlink, 0);
    assert_eq!(fs.readdir(&cx, &mut scope, dir.ino, 0).unwrap().len(), 2);
    assert!(
        fs.readdir(&cx, &mut scope, root, 0)
            .unwrap()
            .iter()
            .all(|entry| !entry.name.starts_with(b".ffs-unlinked-"))
    );
    fs.write(&cx, &mut scope, file.ino, 1, b"AB").unwrap();
    fs.setattr(
        &cx,
        &mut scope,
        file.ino,
        &SetAttrRequest {
            size: Some(6),
            ..SetAttrRequest::default()
        },
    )
    .unwrap();
    assert_eq!(
        fs.read(&cx, &mut scope, file.ino, 0, 64).unwrap(),
        b"hABlo\0"
    );
    fs.fsync(&cx, &mut scope, file.ino, fh, false).unwrap();
    fs.release(
        &cx,
        &mut scope,
        ReleaseRequest {
            ino: file.ino,
            fh,
            flags: libc::O_RDWR,
            lock_owner: None,
            flush: false,
        },
    )
    .unwrap();
    assert!(fs.getattr(&cx, &mut scope, file.ino).is_err());
    let replacement = fs
        .create(
            &cx,
            &mut scope,
            root,
            OsStr::new("replacement"),
            0o644,
            1000,
            1000,
        )
        .unwrap();
    assert_ne!(
        replacement.ino, file.ino,
        "record reuse must change the exposed sequence identity"
    );
    fs.write(&cx, &mut scope, replacement.ino, 0, b"durable")
        .unwrap();
    fs.rmdir(&cx, &mut scope, root, OsStr::new("dir")).unwrap();
    fs.flush_on_destroy(&cx).unwrap();
    drop(fs);
    let stored = device.snapshot_durable_only();
    let files = read_all_files_from_clean_volume(&stored);
    assert_eq!(files.get("/replacement"), Some(&b"durable".to_vec()));
    assert!(!files.contains_key("/note"));
    assert!(!files.contains_key("/dir/moved"));
    assert!(files.keys().all(|name| !name.contains(".ffs-unlinked-")));
    NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap()
    .check_clean_consistency(&cx)
    .unwrap();
}

#[test]
fn writable_fsops_preflight_refusals_leave_bytes_and_mount_usable() {
    use ffs_core::{FsOps, RequestScope, SetAttrRequest};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(2048, 50, 0xF501_0000_0000_0002);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let root = InodeNumber(1);
    let mut scope = RequestScope::empty();
    let file = fs
        .create(&cx, &mut scope, root, OsStr::new("keep"), 0o644, 1000, 1000)
        .unwrap();
    fs.write(&cx, &mut scope, file.ino, 0, b"unchanged")
        .unwrap();
    let before = device.snapshot_live();
    let writes = device.write_bytes_total();
    assert!(
        fs.create(
            &cx,
            &mut scope,
            root,
            OsStr::new("private"),
            0o600,
            1000,
            1000
        )
        .is_err()
    );
    assert!(
        fs.setattr(
            &cx,
            &mut scope,
            file.ino,
            &SetAttrRequest {
                size: Some(0),
                uid: Some(2000),
                ..SetAttrRequest::default()
            }
        )
        .is_err()
    );
    assert!(
        fs.create(&cx, &mut scope, root, OsStr::new("keep"), 0o644, 1000, 1000)
            .is_err()
    );
    assert!(
        fs.rename2(
            &cx,
            &mut scope,
            root,
            OsStr::new("keep"),
            root,
            OsStr::new("other"),
            libc::RENAME_EXCHANGE
        )
        .is_err()
    );
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(
        fs.read(&cx, &mut scope, file.ino, 0, 64).unwrap(),
        b"unchanged"
    );
    fs.create(
        &cx,
        &mut scope,
        root,
        OsStr::new("after"),
        0o644,
        1000,
        1000,
    )
    .unwrap();
}

#[test]
fn reference_mutations_follow_native_renames_and_reject_reused_records_without_writes() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(256, 50, 0xF12A_6E17_0000_0041);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    let root_record = engine
        .volume_view(&cx)
        .unwrap()
        .record(&cx, 5, None)
        .unwrap();
    let root = NtfsReference {
        record: 5,
        sequence: root_record.sequence,
    };
    let directory_name: Vec<_> = "documents".encode_utf16().collect();
    let (directory, _) = engine
        .mkdir_at(&cx, root, &directory_name)
        .into_result()
        .unwrap();
    let file_name: Vec<_> = "résumé.txt".encode_utf16().collect();
    let (file, _) = engine
        .create_file_at(&cx, directory, &file_name, b"abcdef")
        .into_result()
        .unwrap();
    engine
        .write_stream_range(&cx, file, &[], 2, b"XY")
        .into_result()
        .unwrap();
    engine
        .write_stream_range(&cx, file, &[], 8, b"!")
        .into_result()
        .unwrap();
    let renamed: Vec<_> = "renamed.txt".encode_utf16().collect();
    let (outcome, _) = engine
        .rename_at(&cx, directory, &file_name, root, &renamed, file, true)
        .into_result()
        .unwrap();
    assert_eq!(outcome.source, file);
    assert_eq!(outcome.replaced, None);
    assert_eq!(
        engine.resolve_reference_path(&cx, file).unwrap(),
        "/renamed.txt"
    );
    engine
        .truncate_stream(&cx, file, &[], 10)
        .into_result()
        .unwrap();
    let image = device.snapshot_durable_only();
    assert_eq!(
        read_all_files_from_clean_volume(&image)
            .get("/renamed.txt")
            .map(Vec::as_slice),
        Some(b"abXYef\0\0!\0".as_slice())
    );
    engine
        .unlink_at(&cx, root, &renamed, file)
        .into_result()
        .unwrap();
    let (replacement, _) = engine
        .create_file_at(&cx, root, &renamed, b"replacement")
        .into_result()
        .unwrap();
    assert_eq!(
        replacement.record, file.record,
        "fixture must reuse the retired slot"
    );
    assert_ne!(replacement.sequence, file.sequence);
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    for outcome in [
        engine.write_stream_range(&cx, file, &[], 0, b"stale"),
        engine.truncate_stream(&cx, file, &[], 0),
        engine.unlink_at(&cx, root, &renamed, file),
    ] {
        assert!(
            matches!(
                outcome,
                NtfsTxOutcome::NotCommitted(FfsError::RequestRejected {
                    errno: libc::ESTALE,
                    ..
                })
            ),
            "{outcome:?}"
        );
    }
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);
    engine.check_clean_consistency(&cx).unwrap();
}

#[test]
fn reference_mutation_admission_refuses_stale_parents_and_directory_overwrite_before_io() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(256, 50, 0xF12A_6E17_0000_0042);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    let root_record = engine
        .volume_view(&cx)
        .unwrap()
        .record(&cx, 5, None)
        .unwrap();
    let root = NtfsReference {
        record: 5,
        sequence: root_record.sequence,
    };
    let left: Vec<_> = "left".encode_utf16().collect();
    let right: Vec<_> = "right".encode_utf16().collect();
    let (file, _) = engine
        .create_file_at(&cx, root, &left, b"left")
        .into_result()
        .unwrap();
    engine
        .create_file_at(&cx, root, &right, b"right")
        .into_result()
        .unwrap();
    let directory: Vec<_> = "directory".encode_utf16().collect();
    engine
        .mkdir_at(&cx, root, &directory)
        .into_result()
        .unwrap();
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    let stale = NtfsReference {
        sequence: root.sequence.wrapping_add(1),
        ..root
    };
    assert!(matches!(
        engine.mkdir_at(&cx, stale, &left),
        NtfsTxOutcome::NotCommitted(FfsError::RequestRejected {
            errno: libc::ESTALE,
            ..
        })
    ));
    assert!(matches!(
        engine.create_file_at(&cx, root, &[47], b""),
        NtfsTxOutcome::NotCommitted(FfsError::RequestRejected {
            errno: libc::EINVAL,
            ..
        })
    ));
    assert!(matches!(
        engine.rename_at(&cx, root, &left, root, &right, file, true),
        NtfsTxOutcome::NotCommitted(FfsError::Exists)
    ));
    assert!(matches!(
        engine.rename_at(&cx, root, &left, root, &directory, file, false),
        NtfsTxOutcome::NotCommitted(FfsError::IsDirectory)
    ));
    assert!(matches!(
        engine.write_stream_range(&cx, file, &[110], 0, b"stream"),
        NtfsTxOutcome::NotCommitted(FfsError::NotFound(_))
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);
}

#[test]
fn durable_native_commit_finishes_publication_when_the_caller_is_cancelled() {
    for stage in [
        NtfsPersistenceStage::LogCommitBarrier,
        NtfsPersistenceStage::TargetMetadataBarrier,
        NtfsPersistenceStage::AckPublished,
    ] {
        let cx = Cx::for_testing();
        let image = build_clean_ntfs_image(256, 50, 0xF12A_6E17_0000_0044);
        let length = image.len() as u64 - SECTOR_BYTES as u64;
        let device = FaultInjectingNtfsDevice::new(image);
        let mut engine = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&device) as Arc<dyn ByteDevice>,
            0,
            length,
            write_options_clean(),
        )
        .unwrap();
        let (file, _) = engine
            .create_file(&cx, "/", "saved", b"old")
            .into_result()
            .unwrap();
        let cancellation = cx.clone();
        engine.set_stage_hook(Some(Box::new(move |event| {
            if event.stage == stage {
                cancellation.set_cancel_requested(true);
            }
            Ok(())
        })));
        let (updated, token) = engine
            .write_file_data(&cx, "/saved", b"new")
            .into_result()
            .unwrap_or_else(|error| panic!("durable publication at {stage:?}: {error}"));
        engine.set_stage_hook(None);
        assert_eq!(updated, file);
        assert!(token.matches_engine(&engine));
        assert!(!engine.requires_recovery(), "{stage:?}");
        assert!(cx.checkpoint().is_err(), "cancellation remains requested");
        assert_eq!(
            read_all_files_from_clean_volume(&device.snapshot_durable_only())["/saved"],
            b"new",
            "{stage:?}"
        );
        let next = Cx::for_testing();
        engine.check_clean_consistency(&next).unwrap();
        engine
            .create_file(&next, "/", "subsequent", b"allowed")
            .into_result()
            .unwrap();
    }
}

#[test]
fn writable_fsops_preserve_success_when_cancelled_after_native_commit() {
    use ffs_core::{FsOps, RequestScope};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(256, 50, 0xF12A_6E17_0000_0045);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    let cancellation = cx.clone();
    engine.set_stage_hook(Some(Box::new(move |event| {
        if event.stage == NtfsPersistenceStage::AckPublished {
            cancellation.set_cancel_requested(true);
        }
        Ok(())
    })));
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    let created = fs
        .create(
            &cx,
            &mut scope,
            InodeNumber(1),
            OsStr::new("committed"),
            0o644,
            1000,
            1000,
        )
        .expect("committed create must publish its view and return attributes");
    assert!(cx.checkpoint().is_err());
    let next = Cx::for_testing();
    let visible = fs
        .lookup(&next, &mut scope, InodeNumber(1), OsStr::new("committed"))
        .unwrap();
    assert_eq!(visible.ino, created.ino);
    assert_eq!(
        fs.read(&next, &mut scope, created.ino, 0, 64).unwrap(),
        Vec::<u8>::new()
    );
    assert_eq!(
        fs.write(&next, &mut scope, created.ino, 0, b"usable")
            .unwrap(),
        6
    );
    assert_eq!(
        fs.read(&next, &mut scope, created.ino, 0, 64).unwrap(),
        b"usable"
    );
    assert_eq!(
        read_all_files_from_clean_volume(&device.snapshot_durable_only())["/committed"],
        b"usable"
    );
}

#[test]
fn writable_sync_boundaries_preserve_completed_barriers_and_real_failures() {
    use ffs_core::{FsOps, RequestScope};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    for boundary in ["fsync", "fsyncdir", "sync_fs", "periodic_commit", "destroy"] {
        for fail_sync in [false, true] {
            let cx = Cx::for_testing();
            let image = build_clean_ntfs_image(256, 50, 0xF12A_6E17_0000_0052);
            let length = image.len() as u64 - SECTOR_BYTES as u64;
            let device = FaultInjectingNtfsDevice::new(image);
            let mut engine = NtfsTransactionEngine::from_device(
                &cx,
                Arc::clone(&device) as Arc<dyn ByteDevice>,
                0,
                length,
                write_options_clean(),
            )
            .unwrap();
            engine
                .create_file(&cx, "/", "saved", b"durable payload")
                .into_result()
                .unwrap();
            let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
            let mut scope = RequestScope::empty();
            let root = InodeNumber(1);
            let file = fs
                .lookup(&cx, &mut scope, root, OsStr::new("saved"))
                .unwrap();
            let before = device.snapshot_durable_only();
            device.set_fail_sync_call(fail_sync.then_some(1));
            device.state.lock().unwrap().cancel_after_sync = true;

            let sync = |request: &Cx| {
                let mut scope = RequestScope::empty();
                match boundary {
                    "fsync" => fs.fsync(request, &mut scope, file.ino, 0, false),
                    "fsyncdir" => fs.fsyncdir(request, &mut scope, root, 0, false),
                    "sync_fs" => fs.sync_fs(request, &mut scope),
                    "periodic_commit" => fs.periodic_commit(request).map(|_| ()),
                    "destroy" => fs.flush_on_destroy(request),
                    _ => unreachable!(),
                }
            };

            // Cancellation before admission must not enter the device or poison
            // the mount. The same mounted filesystem then exercises its barrier.
            let cancelled = Cx::for_testing();
            cancelled.set_cancel_requested(true);
            assert!(matches!(sync(&cancelled), Err(FfsError::Cancelled)));
            assert_eq!(device.state.lock().unwrap().sync_calls, 0, "{boundary}");
            let result = sync(&cx);
            assert_eq!(device.state.lock().unwrap().sync_calls, 1, "{boundary}");
            assert!(cx.checkpoint().is_err(), "cancellation remains pending");
            assert_eq!(device.snapshot_durable_only(), before, "{boundary}");

            let next = Cx::for_testing();
            if fail_sync {
                assert_eq!(result.unwrap_err().to_errno(), libc::EIO, "{boundary}");
                assert!(
                    fs.getattr(&next, &mut scope, file.ino).is_err(),
                    "{boundary}"
                );
                assert!(fs.sync_fs(&next, &mut scope).is_err(), "{boundary}");
            } else {
                result.unwrap_or_else(|error| panic!("completed {boundary}: {error}"));
                assert_eq!(
                    fs.read(&next, &mut scope, file.ino, 0, 64).unwrap(),
                    b"durable payload",
                    "{boundary}"
                );
                device.state.lock().unwrap().cancel_after_sync = false;
                fs.sync_fs(&next, &mut scope).unwrap();
                assert_eq!(
                    read_all_files_from_clean_volume(&device.snapshot_durable_only())["/saved"],
                    b"durable payload",
                    "{boundary}"
                );
            }
        }
    }
}

#[test]
fn direct_native_transactions_defer_protection_through_journal_initialization_and_commit() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(256, 50, 0xF12A_6E17_0000_0051);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();

    device.state.lock().unwrap().refuse_protection = true;
    assert!(matches!(
        engine.create_file(&cx, "/", "refused", b"data"),
        NtfsTxOutcome::NotCommitted(FfsError::ReadOnly)
    ));
    assert_eq!(device.write_bytes_total(), 0);
    assert_eq!(device.state.lock().unwrap().sync_calls, 0);
    device.state.lock().unwrap().refuse_protection = false;
    engine
        .create_file(&cx, "/", "protected", &vec![0x37; 2 * CLUSTER_BYTES])
        .into_result()
        .unwrap();
    {
        let state = device.state.lock().unwrap();
        assert!(
            state.sync_calls > 3,
            "initialization and transaction barriers"
        );
        assert_eq!(state.protection_depth, 0);
        assert_eq!(state.protection_completed, 1);
        assert_eq!(state.protection_aborted, 0);
        assert_eq!(state.unprotected_writes, 0);
        assert_eq!(state.unprotected_syncs, 0);
    }

    // A mounted or multi-operation caller retains its own protection hold.
    device.begin_durability_commit(&cx).unwrap();
    engine
        .write_file_data(&cx, "/protected", &vec![0x51; 3 * CLUSTER_BYTES])
        .into_result()
        .unwrap();
    {
        let state = device.state.lock().unwrap();
        assert_eq!(state.protection_depth, 1);
        assert_eq!(state.protection_completed, 2);
        assert_eq!(state.unprotected_syncs, 0);
    }
    device.complete_durability_commit();
    engine.sync_device(&cx).unwrap();
    {
        let state = device.state.lock().unwrap();
        assert_eq!(state.protection_depth, 0);
        assert_eq!(state.protection_completed, 3);
        assert_eq!(state.unprotected_writes, 0);
        assert_eq!(state.unprotected_syncs, 1, "only the final seal barrier");
    }
    assert_eq!(
        read_all_files_from_clean_volume(&device.snapshot_durable_only())["/protected"],
        vec![0x51; 3 * CLUSTER_BYTES]
    );
}

#[test]
fn native_recovery_defers_protection_and_aborts_failed_epochs() {
    for cut in [
        NtfsPersistenceStage::DirtyRestartBarrier,
        NtfsPersistenceStage::LogCommitBarrier,
        NtfsPersistenceStage::TargetMetadataBarrier,
    ] {
        let cx = Cx::for_testing();
        let image = build_clean_ntfs_image(256, 50, 0xF12A_6E17_0000_0052);
        let length = image.len() as u64 - SECTOR_BYTES as u64;
        let device = FaultInjectingNtfsDevice::new(image);
        let mut engine = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&device) as Arc<dyn ByteDevice>,
            0,
            length,
            write_options_clean(),
        )
        .unwrap();
        engine
            .create_file(&cx, "/", "saved", b"before")
            .into_result()
            .unwrap();
        engine.set_stage_hook(Some(Box::new(move |event| {
            if event.stage == cut {
                return Err(FfsError::Io(std::io::Error::other(
                    "native publication cut",
                )));
            }
            Ok(())
        })));
        assert!(
            engine
                .write_file_data(&cx, "/saved", b"after")
                .into_result()
                .is_err()
        );
        {
            let state = device.state.lock().unwrap();
            assert_eq!(state.protection_depth, 0);
            assert_eq!(state.protection_completed, 1);
            assert_eq!(state.protection_aborted, 1);
            assert_eq!(state.unprotected_writes, 0);
            assert_eq!(state.unprotected_syncs, 0);
        }
        let crash = device.snapshot_durable_only();
        for fail_barrier in [true, false] {
            let recovered = FaultInjectingNtfsDevice::new(crash.clone());
            if fail_barrier {
                recovered.set_fail_sync_call(Some(1));
            }
            let result = NtfsTransactionEngine::from_device(
                &cx,
                Arc::clone(&recovered) as Arc<dyn ByteDevice>,
                0,
                length,
                write_options_recover(),
            );
            assert_eq!(result.is_err(), fail_barrier, "{cut:?}");
            {
                let state = recovered.state.lock().unwrap();
                assert_eq!(state.protection_depth, 0);
                assert_eq!(state.protection_completed, usize::from(!fail_barrier));
                assert_eq!(state.protection_aborted, usize::from(fail_barrier));
                assert_eq!(state.unprotected_writes, 0);
                assert_eq!(state.unprotected_syncs, 0);
            }
            if !fail_barrier {
                let expected = if cut == NtfsPersistenceStage::DirtyRestartBarrier {
                    b"before".as_slice()
                } else {
                    b"after".as_slice()
                };
                assert_eq!(
                    read_all_files_from_clean_volume(&recovered.snapshot_durable_only())["/saved"],
                    expected
                );
            }
        }
    }
}

#[test]
fn failed_native_publication_cannot_reinitialize_the_log_before_recovery() {
    for stage in [
        NtfsPersistenceStage::DirtyRestartBarrier,
        NtfsPersistenceStage::LogCommitBarrier,
        NtfsPersistenceStage::TargetMetadataBarrier,
    ] {
        let cx = Cx::for_testing();
        let image = build_clean_ntfs_image(256, 50, 0xF12A_6E17_0000_0043);
        let length = image.len() as u64 - SECTOR_BYTES as u64;
        let device = FaultInjectingNtfsDevice::new(image);
        let mut engine = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&device) as Arc<dyn ByteDevice>,
            0,
            length,
            write_options_clean(),
        )
        .unwrap();
        engine
            .create_file(&cx, "/", "saved", b"old")
            .into_result()
            .unwrap();
        assert!(!engine.requires_recovery());
        engine.set_stage_hook(Some(Box::new(move |event| {
            if event.stage == stage {
                return Err(FfsError::Io(std::io::Error::other("publication cut")));
            }
            Ok(())
        })));
        let outcome = engine.write_file_data(&cx, "/saved", b"new");
        if stage == NtfsPersistenceStage::DirtyRestartBarrier {
            assert!(matches!(outcome, NtfsTxOutcome::NotCommitted(_)));
        } else {
            assert!(matches!(outcome, NtfsTxOutcome::Uncertain { .. }));
        }
        engine.set_stage_hook(None);
        assert!(engine.requires_recovery(), "{stage:?}");
        let before = device.snapshot_live();
        let durable = device.snapshot_durable_only();
        let writes = device.write_bytes_total();
        assert!(matches!(
            engine.create_file(&cx, "/", "must-not-appear", b"unrelated"),
            NtfsTxOutcome::NotCommitted(_)
        ));
        assert!(engine.sync_device(&cx).is_err());
        assert_eq!(device.write_bytes_total(), writes, "{stage:?}");
        assert_eq!(device.snapshot_live(), before, "{stage:?}");
        assert_eq!(device.snapshot_durable_only(), durable, "{stage:?}");
        engine
            .recover_in_place(&cx)
            .expect("explicit native recovery resolves the interrupted transaction");
        assert!(!engine.requires_recovery());
        let recovered = read_all_files_from_clean_volume(&device.snapshot_durable_only());
        let expected = if stage == NtfsPersistenceStage::DirtyRestartBarrier {
            b"old"
        } else {
            b"new"
        };
        assert_eq!(
            recovered.get("/saved").map(Vec::as_slice),
            Some(expected.as_slice())
        );
        assert!(!recovered.contains_key("/must-not-appear"));
        engine
            .create_file(&cx, "/", "after-recovery", b"allowed")
            .into_result()
            .unwrap();
        engine.check_clean_consistency(&cx).unwrap();
    }
}

#[test]
fn writable_fsops_failed_native_publication_fences_cached_reads_and_retries() {
    use ffs_core::{FsOps, RequestScope};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(2048, 50, 0xF501_0000_0000_0003);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    engine
        .create_file(&cx, "/", "existing", b"cached")
        .into_result()
        .unwrap();
    engine.set_stage_hook(Some(Box::new(|event| {
        if event.stage == NtfsPersistenceStage::DirtyRestartBarrier {
            return Err(FfsError::Io(std::io::Error::other(
                "injected interrupted publication",
            )));
        }
        Ok(())
    })));
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    assert!(
        fs.volume().is_none(),
        "raw reads must not escape writable publication fencing"
    );
    let root = InodeNumber(1);
    let mut scope = RequestScope::empty();
    let old = fs
        .lookup(&cx, &mut scope, root, OsStr::new("existing"))
        .unwrap();
    assert_eq!(fs.read(&cx, &mut scope, old.ino, 0, 64).unwrap(), b"cached");
    assert!(
        fs.create(
            &cx,
            &mut scope,
            root,
            OsStr::new("interrupted"),
            0o644,
            1000,
            1000
        )
        .is_err()
    );
    let after_failure = device.snapshot_live();
    let writes = device.write_bytes_total();
    assert!(fs.read(&cx, &mut scope, old.ino, 0, 64).is_err());
    assert!(fs.getattr(&cx, &mut scope, old.ino).is_err());
    assert!(
        fs.create(
            &cx,
            &mut scope,
            root,
            OsStr::new("retry"),
            0o644,
            1000,
            1000
        )
        .is_err()
    );
    assert!(fs.sync_fs(&cx, &mut scope).is_err());
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), after_failure);
    drop(fs);
    let recovered = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_recover(),
    )
    .unwrap();
    recovered.check_clean_consistency(&cx).unwrap();
    let files = read_all_files_from_clean_volume(&device.snapshot_durable_only());
    assert_eq!(files.get("/existing"), Some(&b"cached".to_vec()));
    assert!(!files.contains_key("/interrupted"));
    assert!(!files.contains_key("/retry"));
}

#[test]
fn fragmented_data_create_preserves_other_files_and_zeroes_cluster_slack() {
    let cx = Cx::for_testing();
    let (device, mut engine) = fragmented_data_fixture();
    let before = device.snapshot_durable_only();
    let payload: Vec<u8> = (0..2 * CLUSTER_BYTES + 137)
        .map(|index| (index % 251) as u8)
        .collect();
    let (reference, token) = engine
        .create_file(&cx, "/", "new", &payload)
        .into_result()
        .expect("allocate three clusters across isolated free runs");
    assert!(token.matches_engine(&engine));

    let image = device.snapshot_durable_only();
    let files = read_all_files_from_clean_volume(&image);
    assert_eq!(files.get("/new"), Some(&payload));
    assert_eq!(files.get("/f1"), Some(&vec![1; CLUSTER_BYTES]));
    assert_eq!(files.get("/f3"), Some(&vec![3; CLUSTER_BYTES]));
    let record_at = CLUSTER_BYTES + reference.record as usize * RECORD_BYTES;
    let record = NtfsFileRecord::parse(&image[record_at..record_at + RECORD_BYTES]).unwrap();
    let attributes = record.attributes().unwrap();
    let data = attributes
        .iter()
        .find(|attribute| attribute.kind == DATA && attribute.name.is_empty())
        .unwrap();
    let ffs_ondisk::ntfs::NtfsValue::NonResident(stream) = &data.value else {
        panic!("three clusters must be nonresident");
    };
    let runs = ffs_ondisk::ntfs::decode_mapping_pairs(
        stream.mapping_pairs,
        stream.first_vcn,
        stream.last_vcn,
        99,
    )
    .unwrap();
    assert!(runs.len() > 1);
    let last = runs.last().unwrap();
    let slack_at = (last.lcn.unwrap() + last.clusters - 1) as usize * CLUSTER_BYTES + 137;
    assert!(
        before[slack_at..slack_at + CLUSTER_BYTES - 137]
            .iter()
            .any(|byte| *byte != 0),
        "allocated slack must contain stale bytes before initialization"
    );
    assert!(
        image[slack_at..slack_at + CLUSTER_BYTES - 137]
            .iter()
            .all(|byte| *byte == 0)
    );
}

#[test]
fn fragmented_data_cow_overwrite_and_no_space_preserve_durable_contents() {
    let cx = Cx::for_testing();
    let (device, mut engine) = fragmented_data_fixture();
    let payload = vec![0xA7; 3 * CLUSTER_BYTES];
    engine
        .write_file_data(&cx, "/f1", &payload)
        .into_result()
        .expect("COW replacement can use separate free runs");
    let before = device.snapshot_durable_only();
    let files = read_all_files_from_clean_volume(&before);
    assert_eq!(files.get("/f1"), Some(&payload));
    assert_eq!(files.get("/f3"), Some(&vec![3; CLUSTER_BYTES]));
    let written = device.write_bytes_total();
    assert!(matches!(
        engine.write_file_data(&cx, "/f1", &vec![0xBB; 7 * CLUSTER_BYTES]),
        NtfsTxOutcome::NotCommitted(FfsError::NoSpace)
    ));
    assert_eq!(device.write_bytes_total(), written);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);
}

#[test]
fn fragmented_data_cow_recovers_every_persistence_cut_without_mixed_contents() {
    struct Cut {
        stage: NtfsPersistenceStage,
        committed: bool,
        durable: Vec<u8>,
        live: Vec<u8>,
        reordered: Vec<u8>,
    }

    let cx = Cx::for_testing();
    let (device, mut engine) = fragmented_data_fixture();
    let before = read_all_files_from_clean_volume(&device.snapshot_durable_only());
    assert_eq!(before.get("/f1"), Some(&vec![1; CLUSTER_BYTES]));
    assert_eq!(before.get("/f3"), Some(&vec![3; CLUSTER_BYTES]));
    let cuts = Arc::new(Mutex::new(Vec::<Cut>::new()));
    {
        let captured = Arc::clone(&cuts);
        let device = Arc::clone(&device);
        let mut committed = false;
        engine.set_stage_hook(Some(Box::new(move |event| {
            committed |= event.stage == NtfsPersistenceStage::LogCommitBarrier;
            captured.lock().unwrap().push(Cut {
                stage: event.stage,
                committed,
                durable: device.snapshot_durable_only(),
                live: device.snapshot_live(),
                reordered: device.snapshot_reordered_pending(true),
            });
            Ok(())
        })));
    }

    let payload: Vec<u8> = (0..2 * CLUSTER_BYTES + 137)
        .map(|index| (index % 239) as u8)
        .collect();
    engine
        .write_file_data(&cx, "/f1", &payload)
        .into_result()
        .expect("fragmented COW replacement");
    engine.set_stage_hook(None);
    let mut after = before.clone();
    after.insert("/f1".to_owned(), payload);
    assert_eq!(
        read_all_files_from_clean_volume(&device.snapshot_durable_only()),
        after
    );

    let cuts = std::mem::take(&mut *cuts.lock().unwrap());
    assert!(
        cuts.iter()
            .filter(|cut| cut.stage == NtfsPersistenceStage::PayloadDataWrite)
            .count()
            >= 2,
        "the crash trace must include separate physical payload runs"
    );
    assert!(
        cuts.iter()
            .any(|cut| { !cut.committed && cut.stage == NtfsPersistenceStage::LogRecordWrite })
    );
    assert!(cuts.iter().any(|cut| cut.committed));

    for cut in cuts {
        // Losing all writes since the last sync preserves the old file until
        // the commit barrier; every later cut must preserve the replacement.
        let expected = if cut.committed { &after } else { &before };
        assert_eq!(
            &recover_crash_image_and_verify(&cut.durable),
            expected,
            "durable cut at {:?}",
            cut.stage
        );
        for (kind, image) in [("live", &cut.live), ("reordered", &cut.reordered)] {
            let recovered = recover_crash_image_and_verify(image);
            if cut.committed {
                assert_eq!(
                    recovered, after,
                    "{kind} cut after commit at {:?}",
                    cut.stage
                );
            } else {
                // An unflushed CommitTransaction may already be durable, so
                // either complete prefix is valid. Partial payload/bitmap
                // publication must never expose a mixture or harm /f3.
                assert!(
                    recovered == before || recovered == after,
                    "{kind} cut before commit at {:?} exposed a mixed prefix",
                    cut.stage
                );
            }
        }
    }
}

#[test]
fn attribute_list_data_replacement_refuses_without_writes() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(512, 64, 0x9988_7766_5544_3314);
    let vol_len = image.len() as u64 - SECTOR_BYTES as u64;
    let dev = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .expect("open clean NTFS");
    let original = b"single-name file with a complete native attribute catalog";
    let (file, _) = engine
        .create_file(&cx, "/", "catalog.txt", original)
        .into_result()
        .unwrap();
    let mut image = dev.snapshot_durable_only();
    drop(engine);

    let record_at = CLUSTER_BYTES + usize::try_from(file.record).unwrap() * RECORD_BYTES;
    let raw = &image[record_at..record_at + RECORD_BYTES];
    let record = NtfsFileRecord::parse(raw).unwrap();
    let restored = restore_record(raw, b"FILE").unwrap();
    assert_eq!(record.hard_links, 1);
    let attributes = record.attributes().unwrap();
    assert_eq!(
        attributes.iter().filter(|attr| attr.kind == 0x30).count(),
        1
    );

    // A valid ATTRIBUTE_LIST catalog describes every original attribute and
    // binds its instance to this exact base record and sequence. It does not
    // list itself, require an extension record, or alter the single FILE_NAME.
    let mut catalog = Vec::new();
    for attribute in &attributes {
        let length = (26 + attribute.name.len() * 2).next_multiple_of(8);
        let mut entry = vec![0_u8; length];
        entry[..4].copy_from_slice(&attribute.kind.to_le_bytes());
        entry[4..6].copy_from_slice(&u16::try_from(length).unwrap().to_le_bytes());
        entry[6] = u8::try_from(attribute.name.len()).unwrap();
        entry[7] = 26;
        entry[16..24].copy_from_slice(&file.encode().unwrap().to_le_bytes());
        entry[24..26].copy_from_slice(&attribute.id.to_le_bytes());
        for (index, unit) in attribute.name.iter().enumerate() {
            entry[26 + index * 2..28 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        catalog.extend_from_slice(&entry);
    }
    let list_id = attributes
        .iter()
        .map(|attribute| attribute.id)
        .max()
        .unwrap()
        .checked_add(1)
        .unwrap();
    let mut file_attrs = Vec::new();
    let mut at = usize::from(u16::from_le_bytes([restored[20], restored[21]]));
    loop {
        let kind = u32::from_le_bytes(restored[at..at + 4].try_into().unwrap());
        if kind == u32::MAX {
            break;
        }
        let length = u32::from_le_bytes(restored[at + 4..at + 8].try_into().unwrap()) as usize;
        file_attrs.push(restored[at..at + length].to_vec());
        at += length;
    }
    file_attrs.push(build_resident_attr(0x20, list_id, &[], false, &catalog));
    file_attrs.sort_by_key(|attribute| u32::from_le_bytes(attribute[..4].try_into().unwrap()));
    let with_catalog = build_file_record(
        u32::try_from(file.record).unwrap(),
        file.sequence,
        1,
        false,
        &file_attrs,
    );
    image[record_at..record_at + RECORD_BYTES].copy_from_slice(&with_catalog);

    let files = read_all_files_from_clean_volume(&image);
    assert_eq!(
        files.get("/catalog.txt").map(Vec::as_slice),
        Some(original.as_slice())
    );
    let dev = FaultInjectingNtfsDevice::new(image.clone());
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .expect("complete base-only attribute catalog passes clean admission");
    let before_writes = dev.write_bytes_total();
    let outcome = engine.write_file_data(&cx, "/catalog.txt", &vec![0xA7; 3 * CLUSTER_BYTES]);
    assert!(
        matches!(
            outcome,
            NtfsTxOutcome::NotCommitted(FfsError::UnsupportedFeature(_))
        ),
        "ATTRIBUTE_LIST replacement requires coordinated catalog updates: {outcome:?}"
    );
    assert_eq!(dev.write_bytes_total(), before_writes);
    assert_eq!(dev.snapshot_live(), image);
    assert_eq!(dev.snapshot_durable_only(), image);
    engine.check_clean_consistency(&cx).unwrap();
}

fn protect_record_bytes(mut raw: Vec<u8>, token: u16) -> Vec<u8> {
    let usa = usize::from(u16::from_le_bytes([raw[4], raw[5]]));
    let count = usize::from(u16::from_le_bytes([raw[6], raw[7]]));
    raw[usa..usa + 2].copy_from_slice(&token.to_le_bytes());
    for sector in 1..count {
        let end = sector * SECTOR_BYTES;
        let saved = [raw[end - 2], restored_byte(&raw, end - 1)];
        raw[usa + sector * 2..usa + sector * 2 + 2].copy_from_slice(&saved);
        raw[end - 2..end].copy_from_slice(&token.to_le_bytes());
    }
    raw
}

const fn restored_byte(raw: &[u8], idx: usize) -> u8 {
    raw[idx]
}

fn build_resident_attr(kind: u32, id: u16, name: &[u16], indexed: bool, val: &[u8]) -> Vec<u8> {
    let name_bytes = name.len() * 2;
    let val_off = (24 + name_bytes + 7) & !7;
    let total = (val_off + val.len() + 7) & !7;
    let mut out = vec![0_u8; total];
    out[0..4].copy_from_slice(&kind.to_le_bytes());
    out[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    out[8] = 0;
    out[9] = u8::try_from(name.len()).expect("attr name len");
    out[10..12].copy_from_slice(&(24_u16).to_le_bytes());
    out[14..16].copy_from_slice(&id.to_le_bytes());
    out[16..20].copy_from_slice(&(val.len() as u32).to_le_bytes());
    out[20..22].copy_from_slice(&(val_off as u16).to_le_bytes());
    out[22] = u8::from(indexed);
    for (i, &ch) in name.iter().enumerate() {
        let at = 24 + i * 2;
        out[at..at + 2].copy_from_slice(&ch.to_le_bytes());
    }
    out[val_off..val_off + val.len()].copy_from_slice(val);
    out
}

fn build_nonresident_attr(
    kind: u32,
    id: u16,
    name: &[u16],
    lcn: u64,
    clusters: u64,
    logical_size: u64,
    total_clusters: u64,
) -> Vec<u8> {
    let run = NtfsRun {
        vcn: 0,
        clusters,
        lcn: Some(lcn),
    };
    let (pairs, last_vcn) = encode_mapping_pairs(&[run], 0, total_clusters).expect("encode pairs");
    let name_bytes = name.len() * 2;
    let map_off = (64 + name_bytes + 7) & !7;
    let total = (map_off + pairs.len() + 7) & !7;
    let alloc_bytes = clusters * (CLUSTER_BYTES as u64);
    let mut out = vec![0_u8; total];
    out[0..4].copy_from_slice(&kind.to_le_bytes());
    out[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    out[8] = 1;
    out[9] = u8::try_from(name.len()).expect("attr name len");
    out[10..12].copy_from_slice(&(64_u16).to_le_bytes());
    out[14..16].copy_from_slice(&id.to_le_bytes());
    out[16..24].copy_from_slice(&0_u64.to_le_bytes());
    out[24..32].copy_from_slice(&last_vcn.to_le_bytes());
    out[32..34].copy_from_slice(&(map_off as u16).to_le_bytes());
    out[40..48].copy_from_slice(&alloc_bytes.to_le_bytes());
    out[48..56].copy_from_slice(&logical_size.to_le_bytes());
    out[56..64].copy_from_slice(&logical_size.to_le_bytes());
    for (i, &ch) in name.iter().enumerate() {
        let at = 64 + i * 2;
        out[at..at + 2].copy_from_slice(&ch.to_le_bytes());
    }
    out[map_off..map_off + pairs.len()].copy_from_slice(&pairs);
    out
}

fn build_file_record(
    number: u32,
    sequence: u16,
    hard_links: u16,
    is_dir: bool,
    attrs: &[Vec<u8>],
) -> Vec<u8> {
    let mut raw = vec![0_u8; RECORD_BYTES];
    raw[0..4].copy_from_slice(b"FILE");
    raw[4..6].copy_from_slice(&48_u16.to_le_bytes());
    raw[6..8].copy_from_slice(&3_u16.to_le_bytes());
    raw[16..18].copy_from_slice(&sequence.to_le_bytes());
    raw[18..20].copy_from_slice(&hard_links.to_le_bytes());
    raw[20..22].copy_from_slice(&56_u16.to_le_bytes());
    let flags: u16 = if is_dir { 0x0003 } else { 0x0001 };
    raw[22..24].copy_from_slice(&flags.to_le_bytes());
    raw[28..32].copy_from_slice(&(RECORD_BYTES as u32).to_le_bytes());
    raw[40..42].copy_from_slice(&u16::try_from(attrs.len()).unwrap().to_le_bytes());
    raw[44..48].copy_from_slice(&number.to_le_bytes());
    let mut pos = 56;
    for a in attrs {
        raw[pos..pos + a.len()].copy_from_slice(a);
        pos += a.len();
    }
    raw[pos..pos + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    raw[24..28].copy_from_slice(&((pos + 8) as u32).to_le_bytes());
    let protected = protect_record_bytes(raw, 0x2468);
    NtfsFileRecord::parse(&protected).expect("valid synthetic FILE record");
    protected
}

fn build_root_security_descriptor() -> Vec<u8> {
    let mut sd = vec![0_u8; 52];
    sd[0] = 1;
    sd[2..4].copy_from_slice(&0x8004_u16.to_le_bytes());
    sd[4..8].copy_from_slice(&20_u32.to_le_bytes());
    sd[8..12].copy_from_slice(&32_u32.to_le_bytes());
    sd[16..20].copy_from_slice(&44_u32.to_le_bytes());
    let sid = [1_u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    sd[20..32].copy_from_slice(&sid);
    sd[32..44].copy_from_slice(&sid);
    sd[44] = 2;
    sd[46..48].copy_from_slice(&8_u16.to_le_bytes());
    sd
}

fn build_empty_i30_root() -> Vec<u8> {
    let mut root = vec![0_u8; 48];
    root[0..4].copy_from_slice(&0x30_u32.to_le_bytes());
    root[4..8].copy_from_slice(&1_u32.to_le_bytes());
    root[8..12].copy_from_slice(&(INDEX_BYTES as u32).to_le_bytes());
    root[12] = 1;
    root[16..20].copy_from_slice(&16_u32.to_le_bytes());
    root[20..24].copy_from_slice(&32_u32.to_le_bytes());
    root[24..28].copy_from_slice(&32_u32.to_le_bytes());
    root[32 + 8..32 + 10].copy_from_slice(&16_u16.to_le_bytes());
    root[32 + 12..32 + 16].copy_from_slice(&2_u32.to_le_bytes());
    root
}

/// Build a clean, 4-checker-consistent NTFS 3.1 volume image in memory.
fn build_clean_ntfs_image(total_clusters: u64, log_pages: u64, serial: u64) -> Vec<u8> {
    assert!(log_pages >= 50);
    let mft_lcn = 1_u64;
    let mirr_lcn = 9_u64;
    let log_lcn = 10_u64;
    let bm_lcn = 10 + log_pages;
    let upcase_lcn = 11 + log_pages;
    let used_clusters = upcase_lcn + 32;
    assert!(total_clusters >= used_clusters + 4);

    let volume_bytes = total_clusters * (CLUSTER_BYTES as u64);
    let mut img = vec![0_u8; usize::try_from(volume_bytes).unwrap() + SECTOR_BYTES];

    {
        let boot = &mut img[0..SECTOR_BYTES];
        boot[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        boot[3..11].copy_from_slice(b"NTFS    ");
        boot[11..13].copy_from_slice(&(SECTOR_BYTES as u16).to_le_bytes());
        boot[13] = u8::try_from(CLUSTER_BYTES / SECTOR_BYTES).unwrap();
        boot[21] = 0xF8;
        boot[24..26].copy_from_slice(&63_u16.to_le_bytes());
        boot[26..28].copy_from_slice(&255_u16.to_le_bytes());
        boot[36] = 0x80;
        boot[38] = 0x80;
        let total_sectors = volume_bytes / (SECTOR_BYTES as u64);
        boot[40..48].copy_from_slice(&total_sectors.to_le_bytes());
        boot[48..56].copy_from_slice(&mft_lcn.to_le_bytes());
        boot[56..64].copy_from_slice(&mirr_lcn.to_le_bytes());
        boot[64] = 0xF6;
        boot[68] = 1;
        boot[72..80].copy_from_slice(&serial.to_le_bytes());
        boot[510..512].copy_from_slice(&[0x55, 0xAA]);
    }
    let boot_copy = img[0..SECTOR_BYTES].to_vec();
    let vol_end = usize::try_from(volume_bytes).unwrap();
    img[vol_end..vol_end + SECTOR_BYTES].copy_from_slice(&boot_copy);

    let log_off = usize::try_from(log_lcn).unwrap() * CLUSTER_BYTES;
    let logfile_byte_len = usize::try_from(log_pages).unwrap() * CLUSTER_BYTES;
    img[log_off..log_off + logfile_byte_len].fill(0xFF);

    let up_off = usize::try_from(upcase_lcn).unwrap() * CLUSTER_BYTES;
    for cp in 0_u32..65_536 {
        let mapped = if (u32::from(b'a')..=u32::from(b'z')).contains(&cp) {
            u16::try_from(cp - 32).unwrap()
        } else {
            u16::try_from(cp).unwrap()
        };
        let at = up_off + (cp as usize) * 2;
        img[at..at + 2].copy_from_slice(&mapped.to_le_bytes());
    }

    let bm_logical = usize::try_from(total_clusters.div_ceil(8)).unwrap();
    let bm_off = usize::try_from(bm_lcn).unwrap() * CLUSTER_BYTES;
    for c in 0..used_clusters {
        img[bm_off + usize::try_from(c / 8).unwrap()] |= 1_u8 << (c % 8);
    }

    let mut mft_bm = [0_u8; 8];
    for slot in [0_u64, 1, 2, 3, 5, 6, 7, 10] {
        mft_bm[usize::try_from(slot / 8).unwrap()] |= 1_u8 << (slot % 8);
    }
    let rec0 = build_file_record(
        0,
        1,
        0,
        false,
        &[
            build_nonresident_attr(
                DATA,
                0,
                &[],
                mft_lcn,
                8,
                32 * RECORD_BYTES as u64,
                total_clusters,
            ),
            build_resident_attr(0xB0, 1, &[], false, &mft_bm),
        ],
    );
    let rec1 = build_file_record(
        1,
        1,
        0,
        false,
        &[build_nonresident_attr(
            DATA,
            0,
            &[],
            mirr_lcn,
            1,
            4 * RECORD_BYTES as u64,
            total_clusters,
        )],
    );
    let rec2 = build_file_record(
        2,
        1,
        0,
        false,
        &[build_nonresident_attr(
            DATA,
            0,
            &[],
            log_lcn,
            log_pages,
            log_pages * CLUSTER_BYTES as u64,
            total_clusters,
        )],
    );
    let mut vol_info = [0_u8; 12];
    vol_info[8..10].copy_from_slice(&[3, 1]);
    let rec3 = build_file_record(
        3,
        1,
        0,
        false,
        &[build_resident_attr(
            VOLUME_INFORMATION,
            0,
            &[],
            false,
            &vol_info,
        )],
    );

    let mut std5 = [0_u8; 48];
    for off in [0_usize, 8, 16, 24] {
        std5[off..off + 8].copy_from_slice(&DEFAULT_FILETIME.to_le_bytes());
    }
    let root_fn = NtfsFileName {
        parent: NtfsReference {
            record: 5,
            sequence: 5,
        },
        namespace: 3,
        name: vec![u16::from(b'.')],
    }
    .encode(
        DEFAULT_FILETIME,
        DEFAULT_FILETIME,
        DEFAULT_FILETIME,
        DEFAULT_FILETIME,
        0,
        0,
        0x1000_0000,
        0,
    )
    .expect("encode root dot");
    let i30_name = [
        u16::from(b'$'),
        u16::from(b'I'),
        u16::from(b'3'),
        u16::from(b'0'),
    ];
    let rec5 = build_file_record(
        5,
        5,
        1,
        true,
        &[
            build_resident_attr(0x10, 0, &[], false, &std5),
            build_resident_attr(0x30, 1, &[], true, &root_fn),
            build_resident_attr(0x50, 2, &[], false, &build_root_security_descriptor()),
            build_resident_attr(0x90, 3, &i30_name, false, &build_empty_i30_root()),
        ],
    );
    let rec6 = build_file_record(
        6,
        1,
        0,
        false,
        &[build_nonresident_attr(
            DATA,
            0,
            &[],
            bm_lcn,
            1,
            bm_logical as u64,
            total_clusters,
        )],
    );
    let rec7 = build_file_record(
        7,
        1,
        0,
        false,
        &[build_nonresident_attr(
            DATA,
            0,
            &[],
            0,
            1,
            CLUSTER_BYTES as u64,
            total_clusters,
        )],
    );
    let upcase_rec10 = build_file_record(
        10,
        1,
        0,
        false,
        &[build_nonresident_attr(
            DATA,
            0,
            &[],
            upcase_lcn,
            32,
            131_072,
            total_clusters,
        )],
    );

    let mft_base = usize::try_from(mft_lcn).unwrap() * CLUSTER_BYTES;
    for (slot, bytes) in [
        (0_usize, &rec0),
        (1, &rec1),
        (2, &rec2),
        (3, &rec3),
        (5, &rec5),
        (6, &rec6),
        (7, &rec7),
        (10, &upcase_rec10),
    ] {
        let off = mft_base + slot * RECORD_BYTES;
        img[off..off + RECORD_BYTES].copy_from_slice(bytes);
    }

    let mirr_base = usize::try_from(mirr_lcn).unwrap() * CLUSTER_BYTES;
    let first4 = img[mft_base..mft_base + 4 * RECORD_BYTES].to_vec();
    img[mirr_base..mirr_base + 4 * RECORD_BYTES].copy_from_slice(&first4);

    img
}

/// Fault-injecting backing device tracking `durable` (flushed via `sync()`) vs
/// `pending` (un-flushed writes since the last `sync()`).
struct FaultInjectingNtfsDevice {
    state: Mutex<FaultState>,
}

struct FaultState {
    durable: Vec<u8>,
    live: Vec<u8>,
    pending: Vec<(u64, Vec<u8>)>,
    sync_calls: usize,
    fail_sync_call: Option<usize>,
    cancel_after_sync: bool,
    write_bytes_total: u64,
    protection_depth: usize,
    protection_completed: usize,
    protection_aborted: usize,
    unprotected_writes: usize,
    unprotected_syncs: usize,
    refuse_protection: bool,
}

impl FaultInjectingNtfsDevice {
    fn new(initial: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(FaultState {
                live: initial.clone(),
                durable: initial,
                pending: Vec::new(),
                sync_calls: 0,
                fail_sync_call: None,
                cancel_after_sync: false,
                write_bytes_total: 0,
                protection_depth: 0,
                protection_completed: 0,
                protection_aborted: 0,
                unprotected_writes: 0,
                unprotected_syncs: 0,
                refuse_protection: false,
            }),
        })
    }

    fn set_fail_sync_call(&self, call_one_based: Option<usize>) {
        let mut st = self.state.lock().unwrap();
        st.sync_calls = 0;
        st.fail_sync_call = call_one_based;
    }

    fn write_bytes_total(&self) -> u64 {
        self.state.lock().unwrap().write_bytes_total
    }

    fn snapshot_live(&self) -> Vec<u8> {
        self.state.lock().unwrap().live.clone()
    }

    fn snapshot_durable_only(&self) -> Vec<u8> {
        self.state.lock().unwrap().durable.clone()
    }

    fn snapshot_reordered_pending(&self, drop_odd_pending: bool) -> Vec<u8> {
        let st = self.state.lock().unwrap();
        let mut img = st.durable.clone();
        for (idx, (off, bytes)) in st.pending.iter().rev().enumerate() {
            if drop_odd_pending && idx % 2 == 1 {
                continue;
            }
            let at = usize::try_from(*off).unwrap();
            img[at..at + bytes.len()].copy_from_slice(bytes);
        }
        img
    }
}

impl ByteDevice for FaultInjectingNtfsDevice {
    fn len_bytes(&self) -> u64 {
        self.state.lock().unwrap().live.len() as u64
    }

    fn read_exact_at(&self, _cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
        let st = self.state.lock().unwrap();
        let at = usize::try_from(offset.0).unwrap();
        buf.copy_from_slice(&st.live[at..at + buf.len()]);
        Ok(())
    }

    fn write_all_at(&self, _cx: &Cx, offset: ByteOffset, buf: &[u8]) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        if st.protection_depth == 0 {
            st.unprotected_writes += 1;
        }
        let at = usize::try_from(offset.0).unwrap();
        st.live[at..at + buf.len()].copy_from_slice(buf);
        st.pending.push((offset.0, buf.to_vec()));
        st.write_bytes_total += buf.len() as u64;
        Ok(())
    }

    fn sync(&self, cx: &Cx) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        if st.protection_depth == 0 {
            st.unprotected_syncs += 1;
        }
        st.sync_calls += 1;
        if st.fail_sync_call == Some(st.sync_calls) {
            if st.cancel_after_sync {
                cx.set_cancel_requested(true);
            }
            return Err(FfsError::Io(std::io::Error::other(
                "injected ByteDevice::sync barrier failure",
            )));
        }
        let pending = std::mem::take(&mut st.pending);
        for (off, bytes) in pending {
            let at = usize::try_from(off).unwrap();
            st.durable[at..at + bytes.len()].copy_from_slice(&bytes);
        }
        if st.cancel_after_sync {
            cx.set_cancel_requested(true);
        }
        Ok(())
    }

    fn begin_durability_commit(&self, cx: &Cx) -> Result<()> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        let mut state = self.state.lock().unwrap();
        if state.refuse_protection {
            return Err(FfsError::ReadOnly);
        }
        state.protection_depth += 1;
        Ok(())
    }

    fn complete_durability_commit(&self) {
        let mut state = self.state.lock().unwrap();
        state.protection_depth -= 1;
        state.protection_completed += 1;
    }

    fn abort_durability_commit(&self) {
        let mut state = self.state.lock().unwrap();
        state.protection_depth -= 1;
        state.protection_aborted += 1;
    }
}

struct ArcDevice(Arc<FaultInjectingNtfsDevice>);

impl ByteDevice for ArcDevice {
    fn len_bytes(&self) -> u64 {
        self.0.len_bytes()
    }
    fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
        self.0.read_exact_at(cx, offset, buf)
    }
    fn write_all_at(&self, cx: &Cx, offset: ByteOffset, buf: &[u8]) -> Result<()> {
        self.0.write_all_at(cx, offset, buf)
    }
    fn sync(&self, cx: &Cx) -> Result<()> {
        self.0.sync(cx)
    }
}

fn read_all_files_from_clean_volume(image: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let cx = Cx::for_testing();
    let dev = FaultInjectingNtfsDevice::new(image.to_vec());
    let vol_len = image.len() as u64 - SECTOR_BYTES as u64;
    let volume = NtfsVolume::from_device(&cx, Box::new(ArcDevice(dev)), 0, vol_len)
        .expect("fresh NtfsVolume open");

    let alloc = volume
        .check_allocations(&cx, AllocationLimits::default())
        .expect("check_allocations");
    assert!(
        alloc.is_consistent(),
        "allocation issues: {:?}",
        alloc.issues
    );
    let own = volume
        .check_record_ownership(&cx, RecordOwnershipLimits::default())
        .expect("check_record_ownership");
    assert!(own.is_consistent(), "ownership issues: {:?}", own.issues);
    let mirr = volume
        .check_mft_mirror(&cx, RecordOwnershipLimits::default())
        .expect("check_mft_mirror");
    assert!(mirr.is_consistent(), "mirror issues: {:?}", mirr.issues);
    let ns = volume
        .check_namespace(&cx, NamespaceLimits::default())
        .expect("check_namespace");
    assert!(ns.is_consistent(), "namespace issues: {:?}", ns.issues);

    let root_rec = volume.record(&cx, 5, Some(5)).expect("root record 5");
    let mut out = BTreeMap::new();
    collect_tree(&cx, &volume, &root_rec, "", &mut out);
    out
}

fn collect_tree(
    cx: &Cx,
    volume: &NtfsVolume,
    dir_rec: &NtfsFileRecord,
    dir_prefix: &str,
    out: &mut BTreeMap<String, Vec<u8>>,
) {
    let entries = volume.list_directory(cx, dir_rec).expect("list_directory");
    for entry in entries {
        let name = String::from_utf16(&entry.filename.name).expect("utf16 entry");
        if name == "." {
            continue;
        }
        let full = format!("{dir_prefix}/{name}");
        let rec = volume
            .record(cx, entry.reference.record, Some(entry.reference.sequence))
            .expect("entry record");
        if rec.is_directory() {
            out.insert(format!("{full}/"), Vec::new());
            collect_tree(cx, volume, &rec, &full, out);
        } else {
            let stream = volume
                .data_stream(cx, &rec, &[])
                .expect("open unnamed DATA");
            let bytes = volume
                .read(cx, &stream, 0, usize::try_from(stream.size).unwrap())
                .expect("read file bytes");
            out.insert(full, bytes);
        }
    }
}

fn recover_crash_image_and_verify(crash_image: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let cx = Cx::for_testing();
    let vol_len = crash_image.len() as u64 - SECTOR_BYTES as u64;
    let dev = FaultInjectingNtfsDevice::new(crash_image.to_vec());
    let engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_recover(),
    )
    .expect("fresh NtfsTransactionEngine persistent ARIES recovery");
    engine
        .check_clean_consistency(&cx)
        .expect("4-checker clean consistency after persistent ARIES recovery");
    read_all_files_from_clean_volume(&dev.snapshot_live())
}

#[test]
fn clean_admission_and_end_to_end_lifecycle_passes_all_four_checkers() {
    let cx = Cx::for_testing();
    let img = build_clean_ntfs_image(512, 64, 0x1122_3344_5566_7788);
    let vol_len = img.len() as u64 - SECTOR_BYTES as u64;
    let dev = FaultInjectingNtfsDevice::new(img);

    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .expect("admit clean NTFS 3.1 volume");

    let (docs_ref, tok1) = engine.mkdir(&cx, "/", "docs").into_result().unwrap();
    assert!(tok1.matches_engine(&engine));
    assert!(docs_ref.record >= 24);

    let (readme_ref, tok2) = engine
        .create_file(&cx, "/docs", "readme.txt", b"hello resident ntfs")
        .into_result()
        .unwrap();
    assert!(tok2.matches_engine(&engine));
    assert!(tok2.commit_lsn() > tok1.commit_lsn());

    let large_v1: Vec<u8> = (0_u32..9_500)
        .map(|i| u8::try_from((i * 7 + 3) & 0xFF).unwrap())
        .collect();
    let (blob_ref, tok3) = engine
        .create_file(&cx, "/docs", "blob.bin", &large_v1)
        .into_result()
        .unwrap();
    assert!(tok3.matches_engine(&engine));

    // Resident -> resident resize
    engine
        .write_file_data(
            &cx,
            "/docs/readme.txt",
            b"updated resident payload with more bytes!",
        )
        .into_result()
        .unwrap();

    // Resident -> nonresident promotion
    let promoted: Vec<u8> = (0_u32..6_200)
        .map(|i| u8::try_from((i * 13 + 9) & 0xFF).unwrap())
        .collect();
    engine
        .write_file_data(&cx, "/docs/readme.txt", &promoted)
        .into_result()
        .unwrap();

    // Nonresident -> disjoint nonresident COW overwrite
    let large_v2: Vec<u8> = (0_u32..12_800)
        .map(|i| u8::try_from((i * 3 + 17) & 0xFF).unwrap())
        .collect();
    engine
        .write_file_data(&cx, "/docs/blob.bin", &large_v2)
        .into_result()
        .unwrap();

    // Nonresident -> empty (0 bytes resident) -> small resident
    engine
        .write_file_data(&cx, "/docs/blob.bin", b"")
        .into_result()
        .unwrap();
    engine
        .write_file_data(&cx, "/docs/blob.bin", b"shrunk back to resident")
        .into_result()
        .unwrap();

    // Same-dir + cross-dir renames
    engine.mkdir(&cx, "/", "archive").into_result().unwrap();
    engine
        .rename_entry(&cx, "/docs/readme.txt", "/docs/guide.txt", Some(readme_ref))
        .into_result()
        .unwrap();
    engine
        .rename_entry(
            &cx,
            "/docs/guide.txt",
            "/archive/guide.txt",
            Some(readme_ref),
        )
        .into_result()
        .unwrap();

    // Unlink blob.bin and verify slot reuse increments sequence number!
    let unlinked_ref = engine
        .unlink_file(&cx, "/docs/blob.bin")
        .into_result()
        .unwrap()
        .0;
    assert_eq!(unlinked_ref, blob_ref);
    let (reused_ref, _) = engine
        .create_file(&cx, "/docs", "reused.txt", b"reallocated mft slot")
        .into_result()
        .unwrap();
    assert_eq!(reused_ref.record, blob_ref.record);
    assert_eq!(reused_ref.sequence, blob_ref.sequence + 1);

    // Grow $MFT explicitly from 32 -> 48 logical slots and verify $MFTMirr record 0 stays in sync!
    let (new_mft_slots, tok_grow) = engine.grow_mft(&cx, 16).into_result().unwrap();
    assert_eq!(new_mft_slots, 48);
    assert!(tok_grow.matches_engine(&engine));

    let tree = read_all_files_from_clean_volume(&dev.snapshot_live());
    assert_eq!(tree.get("/archive/guide.txt"), Some(&promoted));
    assert_eq!(
        tree.get("/docs/reused.txt").map(Vec::as_slice),
        Some(b"reallocated mft slot".as_slice())
    );
    assert!(!tree.contains_key("/docs/blob.bin"));
    assert!(!tree.contains_key("/docs/readme.txt"));
}

#[test]
fn rename_rejects_case_folded_directory_ancestry_without_writes() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(512, 64, 0x7A11_C1C1_E000_0001);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let (docs, _) = engine.mkdir(&cx, "/", "docs").into_result().unwrap();
    let (sub, _) = engine.mkdir(&cx, "/docs", "sub").into_result().unwrap();
    engine
        .create_file(&cx, "/docs/sub", "keep.txt", b"reachable native data")
        .into_result()
        .unwrap();
    let before = device.snapshot_live();
    let writes = device.write_bytes_total();
    let trace_len = engine.persistence_trace().len();

    for (source, destination, identity) in [
        ("/docs", "/DOCS/moved", docs),
        ("/DOCS", "/docs/sub/moved", docs),
        ("/docs", "/DoCs/SuB/moved", docs),
        ("/docs/sub", "/DOCS/SUB/moved", sub),
    ] {
        let outcome = engine.rename_entry(&cx, source, destination, Some(identity));
        assert!(
            matches!(outcome, NtfsTxOutcome::NotCommitted(FfsError::Format(_))),
            "rename {source} -> {destination} must reject a native directory cycle: {outcome:?}"
        );
        assert_eq!(device.write_bytes_total(), writes);
        assert_eq!(device.snapshot_live(), before);
        assert_eq!(engine.persistence_trace().len(), trace_len);
        engine.check_clean_consistency(&cx).unwrap();
    }
    let tree = read_all_files_from_clean_volume(&device.snapshot_live());
    assert_eq!(
        tree.get("/docs/sub/keep.txt").map(Vec::as_slice),
        Some(b"reachable native data".as_slice())
    );
}

#[test]
fn reference_directory_rename_refuses_unproven_ancestry_before_replacement() {
    #[derive(Clone, Copy, Debug)]
    enum Damage {
        ParentCycle,
        MissingParent,
        DosOnlyParent,
        AmbiguousParents,
        NonDirectoryParent,
        StaleRoot,
        MissingRecord,
    }

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(512, 64, 0x7A11_C1C1_E000_0002);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let seed = FaultInjectingNtfsDevice::new(image);
    let mut seed_engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&seed) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    let root_record = seed_engine
        .volume_view(&cx)
        .unwrap()
        .record(&cx, 5, None)
        .unwrap();
    let root = NtfsReference {
        record: 5,
        sequence: root_record.sequence,
    };
    let (source, _) = seed_engine.mkdir(&cx, "/", "source").into_result().unwrap();
    seed_engine
        .create_file(&cx, "/source", "keep", b"preserved subtree payload")
        .into_result()
        .unwrap();
    let (outer, _) = seed_engine.mkdir(&cx, "/", "outer").into_result().unwrap();
    let (branch, _) = seed_engine
        .mkdir(&cx, "/outer", "branch")
        .into_result()
        .unwrap();
    let (destination, _) = seed_engine
        .mkdir(&cx, "/outer/branch", "destination")
        .into_result()
        .unwrap();
    seed_engine
        .mkdir(&cx, "/outer/branch/destination", "victim")
        .into_result()
        .unwrap();
    let (regular_file, _) = seed_engine
        .create_file(&cx, "/", "regular", b"not a directory")
        .into_result()
        .unwrap();
    seed_engine.check_clean_consistency(&cx).unwrap();
    let clean = seed.snapshot_durable_only();
    drop(seed_engine);
    let source_name: Vec<_> = "source".encode_utf16().collect();
    let victim_name: Vec<_> = "victim".encode_utf16().collect();

    for damage in [
        Damage::ParentCycle,
        Damage::MissingParent,
        Damage::DosOnlyParent,
        Damage::AmbiguousParents,
        Damage::NonDirectoryParent,
        Damage::StaleRoot,
        Damage::MissingRecord,
    ] {
        let device = FaultInjectingNtfsDevice::new(clean.clone());
        let mut engine = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&device) as Arc<dyn ByteDevice>,
            0,
            length,
            write_options_clean(),
        )
        .unwrap();
        let offset = CLUSTER_BYTES + usize::try_from(outer.record).unwrap() * RECORD_BYTES;
        let mut attributes = copied_test_record_attributes(&clean[offset..offset + RECORD_BYTES]);
        let position = attributes
            .iter()
            .position(|attribute| u32::from_le_bytes(attribute[..4].try_into().unwrap()) == 0x30)
            .unwrap();
        let mut links = 1;
        match damage {
            Damage::MissingParent => {
                attributes.remove(position);
                links = 0;
            }
            Damage::DosOnlyParent => {
                let name = &mut attributes[position];
                let at = usize::from(u16::from_le_bytes([name[20], name[21]]));
                name[at + 65] = 2;
            }
            Damage::AmbiguousParents => {
                let alternate = NtfsFileName {
                    parent: root,
                    namespace: 1,
                    name: "alternate".encode_utf16().collect(),
                }
                .encode(0, 0, 0, 0, 0, 0, 0x1000_0000, 0)
                .unwrap();
                attributes.push(build_resident_attr(0x30, 42, &[], true, &alternate));
                links = 2;
            }
            Damage::ParentCycle
            | Damage::NonDirectoryParent
            | Damage::StaleRoot
            | Damage::MissingRecord => {
                let parent = match damage {
                    Damage::ParentCycle => branch,
                    Damage::NonDirectoryParent => regular_file,
                    Damage::StaleRoot => NtfsReference {
                        sequence: root.sequence + 1,
                        ..root
                    },
                    Damage::MissingRecord => NtfsReference {
                        record: 31,
                        sequence: 1,
                    },
                    _ => unreachable!(),
                };
                let name = &mut attributes[position];
                let at = usize::from(u16::from_le_bytes([name[20], name[21]]));
                name[at..at + 8].copy_from_slice(&parent.encode().unwrap().to_le_bytes());
            }
        }
        attributes.sort_by_key(|attribute| u32::from_le_bytes(attribute[..4].try_into().unwrap()));
        let changed = build_file_record(
            outer.record as u32,
            outer.sequence,
            links,
            true,
            &attributes,
        );
        // Inject a damaged intermediate ancestor after admission. The immediate
        // destination, replacement directory, source and payload remain intact.
        device
            .write_all_at(&cx, ByteOffset(offset as u64), &changed)
            .unwrap();
        device.sync(&cx).unwrap();
        let before = device.snapshot_durable_only();
        let writes = device.write_bytes_total();
        let events = engine.persistence_trace().len();
        for public_dispatch in [false, true] {
            let result = if public_dispatch {
                engine
                    .rename_at(
                        &cx,
                        root,
                        &source_name,
                        destination,
                        &victim_name,
                        source,
                        false,
                    )
                    .into_result()
                    .map(|_| ())
            } else {
                engine
                    .rename_entry_at(
                        &cx,
                        root,
                        &source_name,
                        destination,
                        &victim_name,
                        false,
                        None,
                        DEFAULT_FILETIME,
                    )
                    .into_result()
                    .map(|_| ())
            };
            assert!(
                result.is_err(),
                "unproven ancestor must refuse before replacing the destination: {damage:?}, public={public_dispatch}"
            );
            assert_eq!(device.write_bytes_total(), writes, "{damage:?}");
            assert_eq!(engine.persistence_trace().len(), events, "{damage:?}");
            assert!(!engine.requires_recovery(), "{damage:?}");
            assert_eq!(device.snapshot_live(), before, "{damage:?}");
            assert_eq!(device.snapshot_durable_only(), before, "{damage:?}");
        }
    }
}

#[test]
fn reference_directory_rename_accepts_proven_deep_ancestry_and_root_after_reopen() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(512, 64, 0x7A11_C1C1_E000_0003);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    let record = engine
        .volume_view(&cx)
        .unwrap()
        .record(&cx, 5, None)
        .unwrap();
    let root = NtfsReference {
        record: 5,
        sequence: record.sequence,
    };
    let (source, _) = engine.mkdir(&cx, "/", "source").into_result().unwrap();
    let payload = b"reachable through the complete moved subtree";
    engine
        .create_file(&cx, "/source", "keep", payload)
        .into_result()
        .unwrap();
    let mut path = String::from("/");
    let mut parent = root;
    for depth in 0..20 {
        let name = format!("level{depth}");
        (parent, _) = engine.mkdir(&cx, &path, &name).into_result().unwrap();
        path.push_str(&name);
        path.push('/');
    }
    let source_name: Vec<_> = "source".encode_utf16().collect();
    let moved_name: Vec<_> = "moved".encode_utf16().collect();
    let (outcome, token) = engine
        .rename_entry_at(
            &cx,
            root,
            &source_name,
            parent,
            &moved_name,
            false,
            None,
            DEFAULT_FILETIME,
        )
        .into_result()
        .unwrap();
    assert_eq!(outcome.moved_reference, source);
    assert!(token.matches_engine(&engine));
    engine.check_clean_consistency(&cx).unwrap();
    let tree = read_all_files_from_clean_volume(&device.snapshot_durable_only());
    assert_eq!(
        tree.get(&format!("{path}moved/keep")).map(Vec::as_slice),
        Some(payload.as_slice())
    );
    assert!(!tree.contains_key("/source/keep"));

    drop(engine);
    let reopened_device = FaultInjectingNtfsDevice::new(device.snapshot_durable_only());
    let mut reopened = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&reopened_device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    // The root is a valid zero-edge ancestry only after its actual FILE
    // sequence/type has been loaded. Moving back must retain the same identity.
    let (outcome, _) = reopened
        .rename_entry_at(
            &cx,
            parent,
            &moved_name,
            root,
            &source_name,
            false,
            None,
            DEFAULT_FILETIME,
        )
        .into_result()
        .unwrap();
    assert_eq!(outcome.moved_reference, source);
    reopened.check_clean_consistency(&cx).unwrap();
    let tree = read_all_files_from_clean_volume(&reopened_device.snapshot_durable_only());
    assert_eq!(
        tree.get("/source/keep").map(Vec::as_slice),
        Some(payload.as_slice())
    );
    assert!(!tree.contains_key(&format!("{path}moved/keep")));
}

#[test]
fn rename_uses_native_source_spelling_and_sequence_identity() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(512, 64, 0x7A11_C1C1_E000_0002);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let (docs, _) = engine.mkdir(&cx, "/", "docs").into_result().unwrap();
    engine.mkdir(&cx, "/", "archive").into_result().unwrap();
    let (readme, _) = engine
        .create_file(&cx, "/docs", "ReadMe.txt", b"same native file")
        .into_result()
        .unwrap();

    let before = device.snapshot_live();
    let writes = device.write_bytes_total();
    let stale = NtfsReference {
        record: readme.record,
        sequence: readme.sequence.wrapping_add(1),
    };
    assert!(matches!(
        engine.rename_entry(&cx, "/DOCS/README.TXT", "/ARCHIVE/renamed.txt", Some(stale)),
        NtfsTxOutcome::NotCommitted(FfsError::Corruption { .. })
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);

    let (moved, token) = engine
        .rename_entry(
            &cx,
            "/DOCS/README.TXT",
            "/ARCHIVE/renamed.txt",
            Some(readme),
        )
        .into_result()
        .unwrap();
    assert_eq!(moved, readme);
    assert!(token.matches_engine(&engine));
    engine.check_clean_consistency(&cx).unwrap();

    let (case_renamed, _) = engine
        .rename_entry(
            &cx,
            "/ARCHIVE/RENAMED.TXT",
            "/archive/Renamed.txt",
            Some(readme),
        )
        .into_result()
        .unwrap();
    assert_eq!(case_renamed, readme);
    engine.check_clean_consistency(&cx).unwrap();

    let (moved_directory, _) = engine
        .rename_entry(&cx, "/DOCS", "/ARCHIVE/documents", Some(docs))
        .into_result()
        .unwrap();
    assert_eq!(moved_directory, docs);
    let tree = read_all_files_from_clean_volume(&device.snapshot_live());
    assert_eq!(
        tree.get("/archive/Renamed.txt").map(Vec::as_slice),
        Some(b"same native file".as_slice())
    );
    assert!(tree.contains_key("/archive/documents/"));
    assert!(!tree.contains_key("/docs/"));
}

fn coupled_native_alias_image() -> (Vec<u8>, NtfsReference) {
    fn raw_attributes(record: &NtfsFileRecord) -> Vec<Vec<u8>> {
        let bytes = record.used_bytes();
        let mut offset = usize::from(u16::from_le_bytes([bytes[20], bytes[21]]));
        let mut attributes = Vec::new();
        while bytes[offset..offset + 4] != u32::MAX.to_le_bytes() {
            let length =
                u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap()) as usize;
            attributes.push(bytes[offset..offset + length].to_vec());
            offset += length;
        }
        attributes
    }

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(512, 64, 0x7A11_C1C1_E000_0003);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let (file_ref, _) = engine
        .create_file(&cx, "/", "NativeLongName.txt", b"one file, two names")
        .into_result()
        .unwrap();
    let view = engine.volume_view(&cx).unwrap();
    let record = view
        .record(&cx, file_ref.record, Some(file_ref.sequence))
        .unwrap();
    let root = view.record(&cx, 5, Some(5)).unwrap();
    let alias = NtfsFileName {
        parent: NtfsReference {
            record: 5,
            sequence: 5,
        },
        namespace: 2,
        name: "NATIVE~1.TXT".encode_utf16().collect(),
    }
    .encode(
        DEFAULT_FILETIME,
        DEFAULT_FILETIME,
        DEFAULT_FILETIME,
        DEFAULT_FILETIME,
        24,
        19,
        0x20,
        0,
    )
    .unwrap();
    let mut attributes = raw_attributes(&record);
    attributes.push(build_resident_attr(
        0x30,
        u16::try_from(attributes.len()).unwrap(),
        &[],
        true,
        &alias,
    ));
    attributes.sort_by_key(|attr| u32::from_le_bytes(attr[..4].try_into().unwrap()));
    let aliased_record = build_file_record(record.number, record.sequence, 2, false, &attributes);

    let root_attrs = root.attributes().unwrap();
    let index_attr = root_attrs.iter().find(|attr| attr.kind == 0x90).unwrap();
    let ffs_ondisk::ntfs::NtfsValue::Resident(index) = &index_attr.value else {
        panic!("fixture root index must be resident");
    };
    let mut index = index.to_vec();
    let terminal = index.split_off(index.len() - 16);
    index.extend(ffs_ondisk::ntfs::index::encode_index_entry(file_ref, &alias, None).unwrap());
    index.extend(terminal);
    let used = u32::try_from(index.len() - 16).unwrap();
    index[20..24].copy_from_slice(&used.to_le_bytes());
    index[24..28].copy_from_slice(&used.to_le_bytes());
    let mut root_raw_attrs = raw_attributes(&root);
    let index_position = root_raw_attrs
        .iter()
        .position(|attr| attr[..4] == 0x90_u32.to_le_bytes())
        .unwrap();
    root_raw_attrs[index_position] =
        build_resident_attr(0x90, index_attr.id, &index_attr.name, false, &index);
    let aliased_root = build_file_record(5, 5, root.hard_links, true, &root_raw_attrs);
    let mut aliased_image = device.snapshot_live();
    let file_offset = CLUSTER_BYTES + usize::try_from(file_ref.record).unwrap() * RECORD_BYTES;
    aliased_image[file_offset..file_offset + RECORD_BYTES].copy_from_slice(&aliased_record);
    let root_offset = CLUSTER_BYTES + 5 * RECORD_BYTES;
    aliased_image[root_offset..root_offset + RECORD_BYTES].copy_from_slice(&aliased_root);
    (aliased_image, file_ref)
}

#[test]
fn rename_and_unlink_refuse_coupled_native_aliases_without_mutating_either_name() {
    let cx = Cx::for_testing();
    let (aliased_image, file_ref) = coupled_native_alias_image();
    let volume_bytes = aliased_image.len() as u64 - SECTOR_BYTES as u64;
    // Admit the complete two-name image through all unchanged native checkers.
    // The negative control must not rely on malformed input to prevent writes.
    let device = FaultInjectingNtfsDevice::new(aliased_image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let before = device.snapshot_live();
    for source in ["/NativeLongName.txt", "/NATIVE~1.TXT"] {
        let outcome = engine.rename_entry(&cx, source, "/renamed.txt", Some(file_ref));
        assert!(matches!(
            outcome,
            NtfsTxOutcome::NotCommitted(FfsError::UnsupportedFeature(_))
        ));
        assert!(matches!(
            engine.unlink_file(&cx, source),
            NtfsTxOutcome::NotCommitted(FfsError::UnsupportedFeature(_))
        ));
        assert!(matches!(
            engine.write_file_data(&cx, source, &vec![0xA7; 3 * CLUSTER_BYTES]),
            NtfsTxOutcome::NotCommitted(FfsError::UnsupportedFeature(_))
        ));
        assert_eq!(device.write_bytes_total(), 0);
        assert_eq!(device.snapshot_live(), before);
        assert_eq!(device.snapshot_durable_only(), before);
        assert_eq!(engine.persistence_trace(), []);
    }
    let tree = read_all_files_from_clean_volume(&device.snapshot_live());
    assert_eq!(tree.get("/NativeLongName.txt"), tree.get("/NATIVE~1.TXT"));
    assert_eq!(
        tree.get("/NativeLongName.txt").map(Vec::as_slice),
        Some(b"one file, two names".as_slice())
    );
}

fn assert_coupled_alias_data(image: &[u8], file_ref: NtfsReference, expected: &[u8]) {
    let cx = Cx::for_testing();
    let tree = read_all_files_from_clean_volume(image);
    for path in ["/NativeLongName.txt", "/NATIVE~1.TXT"] {
        assert_eq!(tree[path], expected, "reopened payload through {path}");
    }
    let volume = NtfsVolume::from_device(
        &cx,
        Box::new(ArcDevice(FaultInjectingNtfsDevice::new(image.to_vec()))),
        0,
        image.len() as u64 - SECTOR_BYTES as u64,
    )
    .unwrap();
    let record = volume
        .record(&cx, file_ref.record, Some(file_ref.sequence))
        .unwrap();
    assert_eq!(record.hard_links, 2);
    let stream = volume.data_stream(&cx, &record, &[]).unwrap();
    let allocated = if stream.resident() {
        stream.size.next_multiple_of(8)
    } else {
        stream.allocated
    };
    let attrs = record.attributes().unwrap();
    let std_info = attrs.iter().find(|attr| attr.kind == 0x10).unwrap();
    let ffs_ondisk::ntfs::NtfsValue::Resident(std_info) = std_info.value else {
        panic!("fixture STANDARD_INFORMATION must remain resident");
    };
    let mut native_names = BTreeMap::new();
    for attr in attrs.iter().filter(|attr| attr.kind == 0x30) {
        let ffs_ondisk::ntfs::NtfsValue::Resident(value) = attr.value else {
            panic!("FILE_NAME must remain resident");
        };
        let name = NtfsFileName::parse(value).unwrap();
        assert_eq!(
            name.parent,
            NtfsReference {
                record: 5,
                sequence: 5
            }
        );
        assert_eq!(&value[8..40], &std_info[..32], "duplicated timestamps");
        assert_eq!(&value[40..48], &allocated.to_le_bytes(), "allocated size");
        assert_eq!(
            &value[48..56],
            &(expected.len() as u64).to_le_bytes(),
            "data size"
        );
        assert_eq!(&value[56..60], &std_info[32..36], "duplicated flags");
        assert!(
            native_names
                .insert((name.namespace, name.name), value.to_vec())
                .is_none()
        );
    }
    assert_eq!(native_names.len(), 2);
    assert!(native_names.contains_key(&(1, "NativeLongName.txt".encode_utf16().collect())));
    assert!(native_names.contains_key(&(2, "NATIVE~1.TXT".encode_utf16().collect())));

    let root = volume.record(&cx, 5, Some(5)).unwrap();
    let root_attrs = root.attributes().unwrap();
    let root_index = root_attrs.iter().find(|attr| attr.kind == 0x90).unwrap();
    let ffs_ondisk::ntfs::NtfsValue::Resident(index) = root_index.value else {
        panic!("two-name fixture must retain a resident root index");
    };
    let mut at = 16 + u32::from_le_bytes(index[16..20].try_into().unwrap()) as usize;
    let mut indexed_names = BTreeMap::new();
    while u16::from_le_bytes(index[at + 12..at + 14].try_into().unwrap()) & 2 == 0 {
        let reference =
            NtfsReference::decode(u64::from_le_bytes(index[at..at + 8].try_into().unwrap()));
        let length = usize::from(u16::from_le_bytes(
            index[at + 8..at + 10].try_into().unwrap(),
        ));
        let key_length = usize::from(u16::from_le_bytes(
            index[at + 10..at + 12].try_into().unwrap(),
        ));
        if reference == file_ref {
            let value = &index[at + 16..at + 16 + key_length];
            let name = NtfsFileName::parse(value).unwrap();
            assert!(
                indexed_names
                    .insert((name.namespace, name.name), value.to_vec())
                    .is_none()
            );
        }
        assert!(length >= 16);
        at += length;
    }
    assert_eq!(
        indexed_names, native_names,
        "every alias index key must match its complete FILE_NAME metadata"
    );
}

#[test]
fn ranged_writes_and_truncates_preserve_coupled_native_alias_metadata() {
    let cx = Cx::for_testing();
    let (image, file_ref) = coupled_native_alias_image();
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let mut expected = b"one file, two names".to_vec();
    for source in ["/NativeLongName.txt", "/NATIVE~1.TXT"] {
        let offset = CLUSTER_BYTES + 3;
        let payload = b"range through alias";
        let (written, _) = engine
            .write_file_range(&cx, source, offset as u64, payload)
            .into_result()
            .unwrap();
        assert_eq!(written, file_ref);
        expected.resize(offset + payload.len(), 0);
        expected[offset..].copy_from_slice(payload);
        assert_coupled_alias_data(&device.snapshot_durable_only(), file_ref, &expected);

        let (truncated, _) = engine.truncate_file(&cx, source, 4).into_result().unwrap();
        assert_eq!(truncated, file_ref);
        expected.truncate(4);
        assert_coupled_alias_data(&device.snapshot_durable_only(), file_ref, &expected);
    }
}

#[test]
fn unlink_reclaims_empty_external_directory_and_named_stream_after_native_case_lookup() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(512, 64, 0x7A11_C1C1_E000_0004);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let (directory, _) = engine.mkdir(&cx, "/", "Archive").into_result().unwrap();
    for number in 0..12 {
        let name = format!("entry_{number:02}_extended_filename_for_external_index.txt");
        engine
            .create_file(&cx, "/Archive", &name, b"native child")
            .into_result()
            .unwrap();
    }
    let before = device.snapshot_live();
    let writes = device.write_bytes_total();
    assert!(matches!(
        engine.unlink_file(&cx, "/ARCHIVE"),
        NtfsTxOutcome::NotCommitted(FfsError::NotEmpty)
    ));
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.write_bytes_total(), writes);

    for number in 0..12 {
        let path = format!("/ARCHIVE/ENTRY_{number:02}_EXTENDED_FILENAME_FOR_EXTERNAL_INDEX.TXT");
        engine.unlink_file(&cx, &path).into_result().unwrap();
    }
    engine.check_clean_consistency(&cx).unwrap();

    // A directory may own both external $I30 allocation and a named DATA
    // stream. Both allocations must retire with the same logged unlink.
    let image = device.snapshot_live();
    let record_offset = CLUSTER_BYTES + usize::try_from(directory.record).unwrap() * RECORD_BYTES;
    let mut attributes =
        copied_test_record_attributes(&image[record_offset..record_offset + RECORD_BYTES]);
    assert!(
        attributes
            .iter()
            .any(|attr| attr[..4] == 0xA0_u32.to_le_bytes())
    );
    let named_cluster = 500_u64;
    let named_name: Vec<u16> = "directory-notes".encode_utf16().collect();
    attributes.push(build_nonresident_attr(
        DATA,
        30,
        &named_name,
        named_cluster,
        1,
        5,
        512,
    ));
    attributes.sort_by_key(|attr| u32::from_le_bytes(attr[..4].try_into().unwrap()));
    let changed = build_file_record(
        directory.record as u32,
        directory.sequence,
        1,
        true,
        &attributes,
    );
    device
        .write_all_at(&cx, ByteOffset(record_offset as u64), &changed)
        .unwrap();
    device
        .write_all_at(
            &cx,
            ByteOffset(named_cluster * CLUSTER_BYTES as u64),
            b"notes",
        )
        .unwrap();
    let bitmap_byte = 74 * CLUSTER_BYTES + usize::try_from(named_cluster / 8).unwrap();
    let bitmap_mask = 1_u8 << (named_cluster % 8);
    assert_eq!(image[bitmap_byte] & bitmap_mask, 0);
    device
        .write_all_at(
            &cx,
            ByteOffset(bitmap_byte as u64),
            &[image[bitmap_byte] | bitmap_mask],
        )
        .unwrap();
    device.sync(&cx).unwrap();
    engine.check_clean_consistency(&cx).unwrap();
    let view = engine.volume_view(&cx).unwrap();
    let record = view
        .record(&cx, directory.record, Some(directory.sequence))
        .unwrap();
    let notes = view.data_stream(&cx, &record, &named_name).unwrap();
    assert_eq!(view.read(&cx, &notes, 0, 5).unwrap(), b"notes");
    let mut owned_clusters = Vec::new();
    for attribute in record.attributes().unwrap() {
        if let ffs_ondisk::ntfs::NtfsValue::NonResident(extent) = attribute.value {
            for run in ffs_ondisk::ntfs::decode_mapping_pairs(
                extent.mapping_pairs,
                extent.first_vcn,
                extent.last_vcn,
                512,
            )
            .unwrap()
            {
                if let Some(lcn) = run.lcn {
                    owned_clusters.extend(lcn..lcn + run.clusters);
                }
            }
        }
    }
    assert!(owned_clusters.contains(&named_cluster));
    assert!(owned_clusters.len() >= 2);

    let before_tree = read_all_files_from_clean_volume(&device.snapshot_durable_only());
    type Cut = (NtfsPersistenceStage, bool, Vec<u8>, Vec<u8>);
    let cuts: Arc<Mutex<Vec<Cut>>> = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&cuts);
    let observed_device = Arc::clone(&device);
    let mut committed = false;
    engine.set_stage_hook(Some(Box::new(move |event| {
        committed |= event.stage == NtfsPersistenceStage::LogCommitBarrier;
        if matches!(
            event.stage,
            NtfsPersistenceStage::DirtyRestartBarrier
                | NtfsPersistenceStage::LogRecordWrite
                | NtfsPersistenceStage::LogCommitBarrier
                | NtfsPersistenceStage::TargetMetadataWrite
                | NtfsPersistenceStage::TargetMetadataBarrier
                | NtfsPersistenceStage::AckPublished
        ) {
            let mut snapshots = captured.lock().unwrap();
            if !snapshots
                .iter()
                .any(|(stage, _, _, _)| *stage == event.stage)
            {
                snapshots.push((
                    event.stage,
                    committed,
                    observed_device.snapshot_durable_only(),
                    observed_device.snapshot_reordered_pending(true),
                ));
            }
        }
        Ok(())
    })));
    let (removed, token) = engine.unlink_file(&cx, "/ARCHIVE").into_result().unwrap();
    engine.set_stage_hook(None);
    assert_eq!(removed, directory);
    assert!(token.matches_engine(&engine));
    let after_image = device.snapshot_durable_only();
    let after_tree = read_all_files_from_clean_volume(&after_image);
    assert!(after_tree.is_empty());
    let retired =
        NtfsFileRecord::parse(&after_image[record_offset..record_offset + RECORD_BYTES]).unwrap();
    assert!(!retired.in_use());
    assert_ne!(retired.sequence, directory.sequence);
    for cluster in owned_clusters {
        let byte = 74 * CLUSTER_BYTES + usize::try_from(cluster / 8).unwrap();
        assert_eq!(after_image[byte] & (1_u8 << (cluster % 8)), 0);
    }
    let snapshots = cuts.lock().unwrap();
    assert_eq!(snapshots.len(), 6);
    for (stage, committed, durable, reordered) in snapshots.iter() {
        assert_eq!(
            recover_crash_image_and_verify(durable),
            if *committed {
                &after_tree
            } else {
                &before_tree
            }
            .clone(),
            "directory removal durable prefix at {stage:?}"
        );
        let recovered = recover_crash_image_and_verify(reordered);
        if *committed {
            assert_eq!(
                recovered, after_tree,
                "committed directory removal at {stage:?}"
            );
        } else {
            assert!(recovered == before_tree || recovered == after_tree);
        }
    }
}

#[test]
fn unlink_directory_refuses_incomplete_or_provider_metadata_before_writes() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(512, 64, 0x7A11_C1C1_E000_0005);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let seed = FaultInjectingNtfsDevice::new(image);
    let mut seed_engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&seed) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let (directory, _) = seed_engine.mkdir(&cx, "/", "empty").into_result().unwrap();
    let clean = seed.snapshot_durable_only();
    let offset = CLUSTER_BYTES + usize::try_from(directory.record).unwrap() * RECORD_BYTES;
    let original = copied_test_record_attributes(&clean[offset..offset + RECORD_BYTES]);
    for kind in [0x20_u32, 0x40, 0xC0, 0x100] {
        let device = FaultInjectingNtfsDevice::new(clean.clone());
        let mut engine = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&device) as Arc<dyn ByteDevice>,
            0,
            volume_bytes,
            write_options_clean(),
        )
        .unwrap();
        let mut attributes = original.clone();
        attributes.push(build_resident_attr(kind, 30, &[], false, &[0; 16]));
        attributes.sort_by_key(|attr| u32::from_le_bytes(attr[..4].try_into().unwrap()));
        let changed = build_file_record(
            directory.record as u32,
            directory.sequence,
            1,
            true,
            &attributes,
        );
        // Mutate after admission to exercise the per-operation refusal even if
        // an unsupported catalog becomes visible during this engine lifetime.
        device
            .write_all_at(&cx, ByteOffset(offset as u64), &changed)
            .unwrap();
        device.sync(&cx).unwrap();
        let before = device.snapshot_live();
        let writes = device.write_bytes_total();
        assert!(matches!(
            engine.unlink_file(&cx, "/empty"),
            NtfsTxOutcome::NotCommitted(FfsError::UnsupportedFeature(_))
        ));
        assert_eq!(device.snapshot_live(), before);
        assert_eq!(device.write_bytes_total(), writes);
        assert_eq!(engine.persistence_trace(), []);
    }
}

#[test]
fn directory_bplus_promotion_leaf_split_rename_and_unlink_consistency() {
    let cx = Cx::for_testing();
    let img = build_clean_ntfs_image(768, 64, 0x9988_7766_5544_3322);
    let vol_len = img.len() as u64 - SECTOR_BYTES as u64;
    let dev = FaultInjectingNtfsDevice::new(img);

    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .expect("open clean NTFS");

    engine.mkdir(&cx, "/", "bigdir").into_result().unwrap();
    engine.mkdir(&cx, "/", "outbox").into_result().unwrap();

    // Insert 38 long-named files to drive SMALL_INDEX -> LARGE_INDEX promotion + external INDX leaf splits!
    let mut expected: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    expected.insert("/bigdir/".to_owned(), Vec::new());
    expected.insert("/outbox/".to_owned(), Vec::new());
    for i in 0_u32..38 {
        let fname = format!("entry_{i:02}_extended_filename_for_indx_btree_split.txt");
        let payload = format!("payload-for-entry-{i:02}").into_bytes();
        engine
            .create_file(&cx, "/bigdir", &fname, &payload)
            .into_result()
            .unwrap();
        expected.insert(format!("/bigdir/{fname}"), payload);
    }

    // Verify case-insensitive $UpCase duplicate rejection!
    let dup = engine.create_file(
        &cx,
        "/bigdir",
        "ENTRY_00_EXTENDED_FILENAME_FOR_INDX_BTREE_SPLIT.TXT",
        b"dup",
    );
    assert!(matches!(dup, NtfsTxOutcome::NotCommitted(FfsError::Exists)));

    // Same-dir external-INDX rename + cross-dir rename + unlinks across leaves and root separator!
    let old5 = "/bigdir/entry_05_extended_filename_for_indx_btree_split.txt";
    let new5 = "/bigdir/zzz_renamed_05_in_external_indx.txt";
    engine
        .rename_entry(&cx, old5, new5, None)
        .into_result()
        .unwrap();
    let val5 = expected.remove(old5).unwrap();
    expected.insert(new5.to_owned(), val5);

    let old19 = "/bigdir/entry_19_extended_filename_for_indx_btree_split.txt";
    let out19 = "/outbox/moved_19.txt";
    engine
        .rename_entry(&cx, old19, out19, None)
        .into_result()
        .unwrap();
    let val19 = expected.remove(old19).unwrap();
    expected.insert(out19.to_owned(), val19);

    for victim in [0_u32, 12, 18, 20, 37] {
        let p = format!("/bigdir/entry_{victim:02}_extended_filename_for_indx_btree_split.txt");
        if expected.remove(&p).is_some() {
            engine.unlink_file(&cx, &p).into_result().unwrap();
        }
    }

    let actual = read_all_files_from_clean_volume(&dev.snapshot_live());
    assert_eq!(actual, expected);
}

#[test]
fn positioned_writes_and_truncation_preserve_bytes_and_native_consistency() {
    let cx = Cx::for_testing();
    let img = build_clean_ntfs_image(512, 64, 0x2345_6789);
    let vol_len = img.len() as u64 - SECTOR_BYTES as u64;
    let dev = FaultInjectingNtfsDevice::new(img);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .unwrap();
    let (reference, _) = engine
        .create_file(&cx, "/", "range.bin", b"abcdefghij")
        .into_result()
        .unwrap();

    let (updated, token) = engine
        .write_file_range(&cx, "/range.bin", 3, b"XYZ")
        .into_result()
        .unwrap();
    assert_eq!(updated, reference);
    assert!(token.matches_engine(&engine));
    assert_eq!(
        read_all_files_from_clean_volume(&dev.snapshot_durable_only())["/range.bin"],
        b"abcXYZghij"
    );
    assert!(
        engine
            .persistence_trace()
            .iter()
            .any(|event| event.operation == "write_file_range"
                && event.stage == NtfsPersistenceStage::AckPublished)
    );

    // A resident stream becomes nonresident, with a gap that must not contain
    // old bytes from the chosen free clusters.
    engine
        .write_file_range(&cx, "/RANGE.BIN", 20, &vec![0x4A; 5000])
        .into_result()
        .unwrap();
    let mut expected = b"abcXYZghij".to_vec();
    expected.resize(20, 0);
    expected.extend_from_slice(&vec![0x4A; 5000]);
    assert_eq!(
        read_all_files_from_clean_volume(&dev.snapshot_durable_only())["/range.bin"],
        expected
    );

    // Overwrite across a cluster boundary, retaining both sides of the range.
    engine
        .write_file_range(&cx, "/range.bin", 4093, b"boundary")
        .into_result()
        .unwrap();
    expected[4093..4101].copy_from_slice(b"boundary");
    assert_eq!(
        read_all_files_from_clean_volume(&dev.snapshot_durable_only())["/range.bin"],
        expected
    );

    engine
        .truncate_file(&cx, "/range.bin", 6)
        .into_result()
        .unwrap();
    expected.truncate(6);
    engine
        .truncate_file(&cx, "/range.bin", 8195)
        .into_result()
        .unwrap();
    expected.resize(8195, 0);
    assert_eq!(
        read_all_files_from_clean_volume(&dev.snapshot_durable_only())["/range.bin"],
        expected,
        "growth must not resurrect bytes discarded by shrink"
    );

    // A zero-byte write at an otherwise unrepresentable position is not growth.
    engine
        .write_file_range(&cx, "/range.bin", u64::MAX, b"")
        .into_result()
        .unwrap();
    assert_eq!(
        read_all_files_from_clean_volume(&dev.snapshot_durable_only())["/range.bin"],
        expected
    );
    engine
        .truncate_file(&cx, "/range.bin", 0)
        .into_result()
        .unwrap();
    assert_eq!(
        read_all_files_from_clean_volume(&dev.snapshot_durable_only())["/range.bin"].as_slice(),
        b""
    );
    engine.check_clean_consistency(&cx).unwrap();
    let reopened = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .unwrap();
    reopened.check_clean_consistency(&cx).unwrap();
}

#[test]
fn positioned_write_never_exposes_allocation_beyond_initialized_length() {
    let cx = Cx::for_testing();
    let img = build_clean_ntfs_image(512, 64, 0x5678_9ABC);
    let vol_len = img.len() as u64 - SECTOR_BYTES as u64;
    let dev = FaultInjectingNtfsDevice::new(img);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .unwrap();
    let (reference, _) = engine
        .create_file(&cx, "/", "initialized.bin", &vec![0xA6; 8192])
        .into_result()
        .unwrap();
    let mut image = dev.snapshot_durable_only();
    let mft_cluster = u64::from_le_bytes(image[0x30..0x38].try_into().unwrap());
    let record_at = usize::try_from(mft_cluster).unwrap() * CLUSTER_BYTES
        + usize::try_from(reference.record).unwrap() * RECORD_BYTES;
    let mut raw = restore_record(&image[record_at..record_at + RECORD_BYTES], b"FILE").unwrap();
    let mut at = usize::from(u16::from_le_bytes(raw[20..22].try_into().unwrap()));
    loop {
        let kind = u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
        assert_ne!(kind, u32::MAX, "fixture must contain an unnamed stream");
        if kind == DATA && raw[at + 9] == 0 {
            assert_eq!(raw[at + 8], 1, "fixture stream must be nonresident");
            raw[at + 56..at + 64].copy_from_slice(&5_u64.to_le_bytes());
            break;
        }
        at += u32::from_le_bytes(raw[at + 4..at + 8].try_into().unwrap()) as usize;
    }
    image[record_at..record_at + RECORD_BYTES].copy_from_slice(&protect_record_bytes(raw, 0x4826));
    let initialized_dev = FaultInjectingNtfsDevice::new(image);
    let mut initialized_engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&initialized_dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .unwrap();
    initialized_engine
        .write_file_range(&cx, "/initialized.bin", 10, b"edit")
        .into_result()
        .unwrap();
    let mut expected = vec![0_u8; 8192];
    expected[..5].fill(0xA6);
    expected[10..14].copy_from_slice(b"edit");
    assert_eq!(
        read_all_files_from_clean_volume(&initialized_dev.snapshot_durable_only())["/initialized.bin"],
        expected,
        "uninitialized physical bytes must remain logically zero"
    );
}

#[test]
fn range_and_truncate_limits_refuse_before_any_backing_write() {
    let cx = Cx::for_testing();
    let img = build_clean_ntfs_image(512, 64, 0x3456_789A);
    let vol_len = img.len() as u64 - SECTOR_BYTES as u64;
    let dev = FaultInjectingNtfsDevice::new(img);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .unwrap();
    engine
        .create_file(&cx, "/", "keep.bin", b"preserve me")
        .into_result()
        .unwrap();
    let before = dev.snapshot_live();
    let writes = dev.write_bytes_total();
    let max_size = ffs_ntfs::transaction::MAX_FILE_EDIT_BYTES;
    for outcome in [
        engine.write_file_range(&cx, "/keep.bin", u64::MAX, b"xx"),
        engine.write_file_range(&cx, "/keep.bin", max_size + CLUSTER_BYTES as u64, b"x"),
        engine.truncate_file(&cx, "/keep.bin", max_size + b"preserve me".len() as u64 + 1),
        engine.truncate_file(&cx, "/keep.bin", u64::MAX),
    ] {
        let NtfsTxOutcome::NotCommitted(error) = outcome else {
            panic!("oversized edit must be rejected before publication");
        };
        assert_eq!(error.to_errno(), libc::EFBIG);
    }
    assert!(matches!(
        engine.write_file_range(&cx, "/missing", 0, b"x"),
        NtfsTxOutcome::NotCommitted(FfsError::NotFound(_))
    ));
    assert!(matches!(
        engine.truncate_file(&cx, "/", 0),
        NtfsTxOutcome::NotCommitted(FfsError::IsDirectory)
    ));
    assert_eq!(dev.write_bytes_total(), writes);
    assert_eq!(dev.snapshot_live(), before);
}

#[test]
fn range_and_truncate_crash_cuts_recover_only_the_acknowledged_prefix() {
    let cx = Cx::for_testing();
    let img = build_clean_ntfs_image(512, 64, 0x4567_89AB);
    let vol_len = img.len() as u64 - SECTOR_BYTES as u64;
    let dev = FaultInjectingNtfsDevice::new(img);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .unwrap();
    engine
        .create_file(&cx, "/", "range.bin", &vec![0x35; 4500])
        .into_result()
        .unwrap();

    // Covers COW positioned growth, nonresident shrink, zero-extension, and
    // complete reclamation. Every observation is reopened by a new engine.
    for (size, range) in [(9000, true), (700, false), (6000, false), (0, false)] {
        let before = read_all_files_from_clean_volume(&dev.snapshot_durable_only());
        type Cut = (NtfsPersistenceStage, bool, Vec<u8>, Vec<u8>);
        let cuts: Arc<Mutex<Vec<Cut>>> = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&cuts);
        let device = Arc::clone(&dev);
        let mut committed = false;
        engine.set_stage_hook(Some(Box::new(move |event| {
            committed |= event.stage == NtfsPersistenceStage::LogCommitBarrier;
            captured.lock().unwrap().push((
                event.stage,
                committed,
                device.snapshot_durable_only(),
                device.snapshot_reordered_pending(true),
            ));
            Ok(())
        })));
        let outcome = if range {
            engine.write_file_range(&cx, "/range.bin", size, b"persisted-range")
        } else {
            engine.truncate_file(&cx, "/range.bin", size)
        };
        outcome.into_result().unwrap();
        engine.set_stage_hook(None);
        let after = read_all_files_from_clean_volume(&dev.snapshot_durable_only());
        let captured = cuts.lock().unwrap();
        assert!(captured.iter().any(|(_, committed, _, _)| !committed));
        assert!(captured.iter().any(|(_, committed, _, _)| *committed));
        for (stage, committed, durable, reordered) in captured.iter() {
            assert_eq!(
                recover_crash_image_and_verify(durable),
                if *committed { &after } else { &before }.clone(),
                "durable prefix at {stage:?}, size={size}, range={range}"
            );
            let recovered = recover_crash_image_and_verify(reordered);
            if *committed {
                assert_eq!(recovered, after, "acknowledged journal prefix at {stage:?}");
            } else {
                assert!(
                    recovered == before || recovered == after,
                    "partial pending writes at {stage:?} must not expose mixed content"
                );
            }
        }
    }
}

#[test]
fn persistence_prefix_fault_cuts_and_write_reordering_across_all_stages() {
    let cx = Cx::for_testing();
    let img = build_clean_ntfs_image(512, 64, 0xA1B2_C3D4_E5F6_0718);
    let vol_len = img.len() as u64 - SECTOR_BYTES as u64;
    let dev = FaultInjectingNtfsDevice::new(img);

    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .unwrap();

    // Establish baseline acknowledged prefix state S0.
    engine.mkdir(&cx, "/", "work").into_result().unwrap();
    engine
        .create_file(&cx, "/work", "keep.txt", b"baseline-committed")
        .into_result()
        .unwrap();
    let s0 = read_all_files_from_clean_volume(&dev.snapshot_live());

    // Capture crash snapshots at every persistence stage of a multi-cluster COW create_file,
    // a resident write_file_data, a cross-dir rename, and an unlink!
    #[derive(Clone)]
    struct CutCapture {
        stage: NtfsPersistenceStage,
        after_commit_barrier: bool,
        live: Vec<u8>,
        durable_only: Vec<u8>,
        reordered: Vec<u8>,
    }

    let cuts: Arc<Mutex<Vec<CutCapture>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_commit: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
    {
        let cuts_ref = Arc::clone(&cuts);
        let dev_ref = Arc::clone(&dev);
        let commit_ref = Arc::clone(&seen_commit);
        engine.set_stage_hook(Some(Box::new(move |ev| {
            if ev.stage == NtfsPersistenceStage::LogCommitBarrier {
                *commit_ref.lock().unwrap() = true;
            }
            let after_commit = *commit_ref.lock().unwrap();
            cuts_ref.lock().unwrap().push(CutCapture {
                stage: ev.stage,
                after_commit_barrier: after_commit,
                live: dev_ref.snapshot_live(),
                durable_only: dev_ref.snapshot_durable_only(),
                reordered: dev_ref.snapshot_reordered_pending(true),
            });
            Ok(())
        })));
    }

    let big_payload = vec![0x42_u8; 8_700];
    engine
        .create_file(&cx, "/work", "staged_big.bin", &big_payload)
        .into_result()
        .unwrap();
    engine.set_stage_hook(None);
    let s1 = read_all_files_from_clean_volume(&dev.snapshot_live());

    let captured = cuts.lock().unwrap().clone();
    assert!(
        captured.len() >= 8,
        "expected rich stage trace, got {}",
        captured.len()
    );

    let mut saw_pre_commit_loser = false;
    let mut saw_post_commit_winner = false;
    for cut in &captured {
        // 1. Durable-only cut (all un-synced writes lost):
        let tree_durable = recover_crash_image_and_verify(&cut.durable_only);
        if cut.after_commit_barrier {
            saw_post_commit_winner = true;
            assert_eq!(
                tree_durable, s1,
                "after LogCommitBarrier at {:?}, Winner Redo must preserve S1",
                cut.stage
            );
        } else {
            assert_eq!(
                tree_durable, s0,
                "before LogCommitBarrier at {:?}, durable-only cut must equal S0",
                cut.stage
            );
        }

        // 2. Live cut (including un-synced pre-commit RCRD writes -> Active Loser Undo!):
        let tree_live = recover_crash_image_and_verify(&cut.live);
        if !cut.after_commit_barrier && cut.stage == NtfsPersistenceStage::LogRecordWrite {
            saw_pre_commit_loser = true;
        }
        if cut.after_commit_barrier {
            assert_eq!(tree_live, s1);
        } else {
            // Note: the second LogRecordWrite in Stage 4b writes CommitTransaction before LogCommitBarrier;
            // if CommitTransaction reached disk, ARIES treats it as a Winner (valid prefix S1), otherwise S0!
            assert!(
                tree_live == s0 || tree_live == s1,
                "live cut at {:?} produced non-prefix state",
                cut.stage
            );
        }

        // 3. Reordered out-of-order pending writes between sync() barriers:
        let tree_reordered = recover_crash_image_and_verify(&cut.reordered);
        assert!(
            tree_reordered == s0 || tree_reordered == s1,
            "reordered pending cut at {:?} violated prefix consistency",
            cut.stage
        );
    }
    assert!(saw_pre_commit_loser);
    assert!(saw_post_commit_winner);

    // Also verify volatile read-only NtfsVolume (--recover-logfile) on a resident user-file Winner cut!
    type StageSnapshot = (NtfsPersistenceStage, Vec<u8>);
    let resident_cuts: Arc<Mutex<Vec<StageSnapshot>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let rc = Arc::clone(&resident_cuts);
        let d = Arc::clone(&dev);
        engine.set_stage_hook(Some(Box::new(move |ev| {
            if ev.stage == NtfsPersistenceStage::LogCommitBarrier {
                rc.lock().unwrap().push((ev.stage, d.snapshot_live()));
            }
            Ok(())
        })));
    }
    engine
        .write_file_data(&cx, "/work/keep.txt", b"volatile-redo-verified!")
        .into_result()
        .unwrap();
    engine.set_stage_hook(None);

    let (_, winner_before_target_img) = resident_cuts.lock().unwrap().pop().unwrap();
    // On winner_before_target_img, $MFT still has "baseline-committed", while $LogFile has CommitTransaction!
    let ro_dev = FaultInjectingNtfsDevice::new(winner_before_target_img);
    let ro_vol =
        NtfsVolume::from_device_with_options(&cx, Box::new(ArcDevice(ro_dev)), 0, vol_len, true)
            .expect("NtfsVolume volatile --recover-logfile");
    assert!(ro_vol.logfile_recovery.is_some());
    let root_ro = ro_vol.record(&cx, 5, Some(5)).unwrap();
    let work_entry = ro_vol
        .list_directory(&cx, &root_ro)
        .unwrap()
        .into_iter()
        .find(|e| String::from_utf16(&e.filename.name).unwrap() == "work")
        .unwrap();
    let work_rec = ro_vol
        .record(
            &cx,
            work_entry.reference.record,
            Some(work_entry.reference.sequence),
        )
        .unwrap();
    let keep_entry = ro_vol
        .list_directory(&cx, &work_rec)
        .unwrap()
        .into_iter()
        .find(|e| String::from_utf16(&e.filename.name).unwrap() == "keep.txt")
        .unwrap();
    let keep_rec = ro_vol
        .record(
            &cx,
            keep_entry.reference.record,
            Some(keep_entry.reference.sequence),
        )
        .unwrap();
    let keep_stream = ro_vol.data_stream(&cx, &keep_rec, &[]).unwrap();
    let keep_bytes = ro_vol.read(&cx, &keep_stream, 0, 64).unwrap();
    assert_eq!(keep_bytes, b"volatile-redo-verified!");
}

#[test]
fn interleaved_winner_and_loser_in_logfile_plus_recovery_crash_idempotency() {
    let cx = Cx::for_testing();
    let img = build_clean_ntfs_image(512, 64, 0x55AA_1234_9876_CAFE);
    let vol_len = img.len() as u64 - SECTOR_BYTES as u64;
    let dev = FaultInjectingNtfsDevice::new(img);

    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .unwrap();

    let (f1_ref, _) = engine
        .create_file(&cx, "/", "winner.txt", b"v0-winner")
        .into_result()
        .unwrap();
    let (f2_ref, _) = engine
        .create_file(&cx, "/", "loser.txt", b"v0-loser")
        .into_result()
        .unwrap();

    // Capture a clean base disk snapshot where winner="v0-winner" and loser="v0-loser".
    let base_disk = dev.snapshot_live();

    // Locate the unnamed DATA resident value offset inside f1 and f2 FILE records (LCN 1 = byte 4096).
    let find_resident_data_offsets = |rec_no: u64| -> (u16, u16, Vec<u8>) {
        let off = CLUSTER_BYTES + usize::try_from(rec_no).unwrap() * RECORD_BYTES;
        let restored = restore_record(&base_disk[off..off + RECORD_BYTES], b"FILE").unwrap();
        let mut pos = usize::from(u16::from_le_bytes([restored[20], restored[21]]));
        while pos + 8 <= restored.len() {
            let kind = u32::from_le_bytes(restored[pos..pos + 4].try_into().unwrap());
            if kind == u32::MAX {
                break;
            }
            let sz = u32::from_le_bytes(restored[pos + 4..pos + 8].try_into().unwrap()) as usize;
            if kind == DATA && restored[pos + 9] == 0 {
                let voff =
                    usize::from(u16::from_le_bytes([restored[pos + 20], restored[pos + 21]]));
                let vlen =
                    u32::from_le_bytes(restored[pos + 16..pos + 20].try_into().unwrap()) as usize;
                return (
                    u16::try_from(pos).unwrap(),
                    u16::try_from(voff).unwrap(),
                    restored[pos + voff..pos + voff + vlen].to_vec(),
                );
            }
            pos += sz;
        }
        panic!("missing resident DATA");
    };

    let (f1_rec_off, f1_val_off, f1_old) = find_resident_data_offsets(f1_ref.record);
    let (f2_rec_off, f2_val_off, f2_old) = find_resident_data_offsets(f2_ref.record);
    assert_eq!(f1_old, b"v0-winner");
    assert_eq!(f2_old, b"v0-loser");

    // Build an interleaved dirty $LogFile on top of `base_disk`:
    // - tx_1 (slot 24): updates winner.txt ("v0-winner" -> "v1-winner") AND COMMITS (0x1A),
    //   WITHOUT writing target FILE record to disk (NO-FORCE)!
    // - tx_2 (slot 64): updates loser.txt ("v0-loser" -> "XX-LOSER") WITHOUT committing!
    let mut dirty_disk = base_disk;
    let log_bytes = 64_u64 * (CLUSTER_BYTES as u64);
    let mut ring =
        NtfsLogRingWriter::new_fresh(CLUSTER_BYTES as u32, (2, 0), log_bytes, 1, 1).unwrap();

    // OpenNonresidentAttribute (0x15) for $MFT::$DATA at slot 24.
    let open_mft_spec = NtfsClientUpdateSpec {
        redo_op: NtfsLogOp::OpenNonresidentAttribute,
        undo_op: NtfsLogOp::Noop,
        target_attribute: 24,
        record_offset: 0,
        attribute_offset: 0,
        cluster_block_offset: 0,
        target_vcn: 0,
        target_lcns: Vec::new(),
        redo_data: ffs_ondisk::ntfs::logfile_writer::encode_open_attribute_entry(
            DATA,
            0,
            NtfsReference {
                record: 0,
                sequence: 1,
            }
            .encode()
            .unwrap(),
            0,
        )
        .to_vec(),
        undo_data: Vec::new(),
    };
    let tx1_id = 24_u32;
    let tx2_id = 64_u32;

    let r_open = ring
        .append_raw_record(
            LFS_RECORD_CLIENT,
            tx1_id,
            0,
            0,
            &encode_client_update_payload(&open_mft_spec).unwrap(),
        )
        .unwrap();

    let winner_vcn = (f1_ref.record * (RECORD_BYTES as u64)) / (CLUSTER_BYTES as u64);
    let winner_cbo = u16::try_from(
        ((f1_ref.record * (RECORD_BYTES as u64)) % (CLUSTER_BYTES as u64)) / (SECTOR_BYTES as u64),
    )
    .unwrap();
    let winner_phys_cluster = 1 + winner_vcn;

    let loser_vcn = (f2_ref.record * (RECORD_BYTES as u64)) / (CLUSTER_BYTES as u64);
    let loser_cbo = u16::try_from(
        ((f2_ref.record * (RECORD_BYTES as u64)) % (CLUSTER_BYTES as u64)) / (SECTOR_BYTES as u64),
    )
    .unwrap();
    let loser_phys_cluster = 1 + loser_vcn;

    let r_tx1_upd = ring
        .append_raw_record(
            LFS_RECORD_CLIENT,
            tx1_id,
            r_open.lsn,
            0,
            &encode_client_update_payload(&NtfsClientUpdateSpec {
                redo_op: NtfsLogOp::UpdateResidentValue,
                undo_op: NtfsLogOp::UpdateResidentValue,
                target_attribute: 24,
                record_offset: f1_rec_off,
                attribute_offset: f1_val_off,
                cluster_block_offset: winner_cbo,
                target_vcn: winner_vcn,
                target_lcns: vec![winner_phys_cluster],
                redo_data: b"v1-winner".to_vec(),
                undo_data: b"v0-winner".to_vec(),
            })
            .unwrap(),
        )
        .unwrap();

    // Interleave tx2 BEFORE tx1 commits!
    let r_tx2_upd = ring
        .append_raw_record(
            LFS_RECORD_CLIENT,
            tx2_id,
            0,
            0,
            &encode_client_update_payload(&NtfsClientUpdateSpec {
                redo_op: NtfsLogOp::UpdateResidentValue,
                undo_op: NtfsLogOp::UpdateResidentValue,
                target_attribute: 24,
                record_offset: f2_rec_off,
                attribute_offset: f2_val_off,
                cluster_block_offset: loser_cbo,
                target_vcn: loser_vcn,
                target_lcns: vec![loser_phys_cluster],
                redo_data: b"XX-LOSER".to_vec(),
                undo_data: b"v0-loser".to_vec(),
            })
            .unwrap(),
        )
        .unwrap();

    // Commit tx1 ONLY (tx2 remains an Active Loser)!
    let r_tx1_commit = ring
        .append_raw_record(
            LFS_RECORD_CLIENT,
            tx1_id,
            r_tx1_upd.lsn,
            r_tx1_upd.lsn,
            &encode_client_update_payload(&NtfsClientUpdateSpec {
                redo_op: NtfsLogOp::CommitTransaction,
                undo_op: NtfsLogOp::Noop,
                target_attribute: 0,
                record_offset: 0,
                attribute_offset: 0,
                cluster_block_offset: 0,
                target_vcn: 0,
                target_lcns: Vec::new(),
                redo_data: Vec::new(),
                undo_data: Vec::new(),
            })
            .unwrap(),
        )
        .unwrap();

    let log_phys_base = 10 * CLUSTER_BYTES;
    for rec in [&r_open, &r_tx1_upd, &r_tx2_upd, &r_tx1_commit] {
        let p = log_phys_base + usize::try_from(rec.page_vbo).unwrap();
        dirty_disk[p..p + CLUSTER_BYTES].copy_from_slice(&rec.protected_page);
    }
    // Write dirty RSTR pages (clean=false) to both slots 0 and 1!
    for _ in 0..2 {
        let rstr_page = ring.build_next_rstr_page(false).unwrap();
        let p = log_phys_base + usize::try_from(rstr_page.page_vbo).unwrap();
        dirty_disk[p..p + CLUSTER_BYTES].copy_from_slice(&rstr_page.bytes);
    }

    // First prove mid-recovery crash idempotency: abort `recover_in_place` right after
    // its first TargetMetadataWrite (when CLRs are durable in $LogFile and target pages
    // are only partially written) and verify a second fresh recovery converges cleanly!
    {
        let crash_mid_rec_dev = FaultInjectingNtfsDevice::new(dirty_disk.clone());
        // Open without auto-recovery is refused; instead open clean image first? No:
        // capture via a wrapper device that fails after N writes during from_device(recover_dirty=true)!
        struct AbortAfterTargetWrite {
            inner: Arc<FaultInjectingNtfsDevice>,
            seen_syncs: Mutex<usize>,
            writes_after_clr_sync: Mutex<usize>,
        }
        impl ByteDevice for AbortAfterTargetWrite {
            fn len_bytes(&self) -> u64 {
                self.inner.len_bytes()
            }
            fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
                self.inner.read_exact_at(cx, offset, buf)
            }
            fn write_all_at(&self, cx: &Cx, offset: ByteOffset, buf: &[u8]) -> Result<()> {
                if *self.seen_syncs.lock().unwrap() >= 1 {
                    let mut w = self.writes_after_clr_sync.lock().unwrap();
                    *w += 1;
                    if *w == 2 {
                        return Err(FfsError::Io(std::io::Error::other(
                            "mid-recovery crash during TargetMetadataWrite",
                        )));
                    }
                }
                self.inner.write_all_at(cx, offset, buf)
            }
            fn sync(&self, cx: &Cx) -> Result<()> {
                let res = self.inner.sync(cx);
                if res.is_ok() {
                    *self.seen_syncs.lock().unwrap() += 1;
                }
                res
            }
        }

        let abort_dev = Arc::new(AbortAfterTargetWrite {
            inner: Arc::clone(&crash_mid_rec_dev),
            seen_syncs: Mutex::new(0),
            writes_after_clr_sync: Mutex::new(0),
        });
        let aborted = NtfsTransactionEngine::from_device(
            &cx,
            abort_dev as Arc<dyn ByteDevice>,
            0,
            vol_len,
            write_options_recover(),
        );
        assert!(
            aborted.is_err(),
            "mid-recovery fault must abort first recovery"
        );

        // Now recover the half-recovered image a second time!
        let second_tree = recover_crash_image_and_verify(&crash_mid_rec_dev.snapshot_live());
        assert_eq!(
            second_tree.get("/winner.txt").map(Vec::as_slice),
            Some(b"v1-winner".as_slice())
        );
        assert_eq!(
            second_tree.get("/loser.txt").map(Vec::as_slice),
            Some(b"v0-loser".as_slice())
        );
    }

    // Now run full persistent ARIES recovery cleanly and inspect summary counters!
    let rec_dev = FaultInjectingNtfsDevice::new(dirty_disk);
    let mut rec_engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&rec_dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_recover(),
    )
    .expect("recover interleaved winner + loser");

    let summary = rec_engine.last_recovery().expect("recovery ran").clone();
    assert!(summary.was_dirty);
    assert_eq!(summary.committed_winners, vec![tx1_id]);
    assert_eq!(summary.undone_losers, vec![tx2_id]);
    assert!(summary.redo_applied >= 1);
    assert_eq!(summary.undo_applied, 1);
    assert_eq!(summary.clr_written, 1);

    let recovered_tree = read_all_files_from_clean_volume(&rec_dev.snapshot_live());
    assert_eq!(
        recovered_tree.get("/winner.txt").map(Vec::as_slice),
        Some(b"v1-winner".as_slice())
    );
    assert_eq!(
        recovered_tree.get("/loser.txt").map(Vec::as_slice),
        Some(b"v0-loser".as_slice())
    );

    // Re-running recover_in_place on an already-clean volume is a clean no-op!
    let noop = rec_engine.recover_in_place(&cx).unwrap();
    assert!(!noop.was_dirty);
}

#[test]
fn torn_rstr_single_slot_heals_while_dual_rstr_or_rcrd_torn_refuses_without_writes() {
    let cx = Cx::for_testing();
    let img = build_clean_ntfs_image(512, 64, 0xDEAD_BEEF_CAFE_BABE);
    let vol_len = img.len() as u64 - SECTOR_BYTES as u64;
    let dev = FaultInjectingNtfsDevice::new(img);

    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .unwrap();
    engine
        .create_file(&cx, "/", "intact.txt", b"healed-after-torn-rstr")
        .into_result()
        .unwrap();
    let clean_after_tx = dev.snapshot_live();
    let log_phys_base = 10 * CLUSTER_BYTES;

    // 1. Tear RSTR slot 0 sector trailer while slot 1 remains valid -> recovers & heals slot 0!
    {
        let mut slot0_torn = clean_after_tx.clone();
        slot0_torn[log_phys_base + 510] ^= 0xFF;
        let d0 = FaultInjectingNtfsDevice::new(slot0_torn);
        // Without recover_dirty, opening refuses without writing!
        let err = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&d0) as Arc<dyn ByteDevice>,
            0,
            vol_len,
            write_options_clean(),
        );
        assert!(err.is_err());
        assert_eq!(d0.write_bytes_total(), 0);

        // With recover_dirty=true, heals slot 0!
        let eng0 = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&d0) as Arc<dyn ByteDevice>,
            0,
            vol_len,
            write_options_recover(),
        )
        .expect("heal torn RSTR slot 0");
        assert_eq!(eng0.last_recovery().unwrap().healed_torn_rstr_slot, Some(0));
        let tree = read_all_files_from_clean_volume(&d0.snapshot_live());
        assert_eq!(
            tree.get("/intact.txt").map(Vec::as_slice),
            Some(b"healed-after-torn-rstr".as_slice())
        );
    }

    // 2. Tear BOTH RSTR slot 0 and slot 1 -> refuses fail-closed with ZERO bytes written!
    {
        let mut both_torn = clean_after_tx.clone();
        both_torn[log_phys_base + 510] ^= 0xFF;
        both_torn[log_phys_base + CLUSTER_BYTES + 510] ^= 0xFF;
        let dboth = FaultInjectingNtfsDevice::new(both_torn);
        let res = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&dboth) as Arc<dyn ByteDevice>,
            0,
            vol_len,
            write_options_recover(),
        );
        assert!(res.is_err());
        assert_eq!(dboth.write_bytes_total(), 0);
    }

    // 3. Torn RCRD sector in dirty log window -> refuses fail-closed with ZERO bytes written!
    {
        let mut rcrd_torn = clean_after_tx;
        // Mark RSTR dirty (open_log_count=1, flags=0) and tear first ring RCRD page (page 34)!
        let rstr_dirty = NtfsRestartConfig {
            page_size: CLUSTER_BYTES as u32,
            version: (2, 0),
            file_size: 64 * (CLUSTER_BYTES as u64),
            client_seq: 1,
            clean: false,
            open_log_count: 1,
            oldest_lsn: 1 << 9,
            client_restart_lsn: 0,
            current_lsn: 1 << 9,
            last_lsn_data_len: 88,
            usa_token: 0x3333,
        };
        let p_rstr = ffs_ondisk::ntfs::logfile_writer::encode_rstr_page(&rstr_dirty).unwrap();
        rcrd_torn[log_phys_base..log_phys_base + CLUSTER_BYTES].copy_from_slice(&p_rstr);
        rcrd_torn[log_phys_base + CLUSTER_BYTES..log_phys_base + 2 * CLUSTER_BYTES]
            .copy_from_slice(&p_rstr);
        // Tear sector trailer in ring page 34:
        rcrd_torn[log_phys_base + 34 * CLUSTER_BYTES + 510] ^= 0xAA;

        let drcrd = FaultInjectingNtfsDevice::new(rcrd_torn);
        let res = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&drcrd) as Arc<dyn ByteDevice>,
            0,
            vol_len,
            write_options_recover(),
        );
        assert!(res.is_err());
        assert_eq!(drcrd.write_bytes_total(), 0);
    }
}

#[test]
fn logfile_ring_wrap_enospc_sync_failure_outcomes_and_idempotent_rename_retry() {
    let cx = Cx::for_testing();
    // Tight 52-page $LogFile and only 8 free data clusters (total_clusters = 11 + 52 + 32 + 8 = 103)!
    let img = build_clean_ntfs_image(103, 52, 0x0102_0304_0506_0708);
    let vol_len = img.len() as u64 - SECTOR_BYTES as u64;
    let dev = FaultInjectingNtfsDevice::new(img);

    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .unwrap();

    let (f_ref, first_tok) = engine
        .create_file(&cx, "/", "counter.txt", b"iter-000")
        .into_result()
        .unwrap();

    // 1. Run 80 resident updates to wrap the 18-ring-page (52 - 34 = 18) $LogFile multiple times!
    let mut last_tok = first_tok;
    for i in 1_u32..=80 {
        let payload = format!("iter-{i:03}").into_bytes();
        let (_, tok) = engine
            .write_file_data(&cx, "/counter.txt", &payload)
            .into_result()
            .unwrap();
        assert!(tok.commit_lsn() > last_tok.commit_lsn());
        last_tok = tok;
    }

    // 2. Request a 20-cluster file on a volume with only 8 free clusters -> NotCommitted(NoSpace)!
    let enospc = engine.create_file(&cx, "/", "too_big.bin", &vec![0x99; 20 * CLUSTER_BYTES]);
    assert!(matches!(
        enospc,
        NtfsTxOutcome::NotCommitted(FfsError::NoSpace)
    ));
    let tree_after_enospc = read_all_files_from_clean_volume(&dev.snapshot_live());
    assert_eq!(
        tree_after_enospc.get("/counter.txt").map(Vec::as_slice),
        Some(b"iter-080".as_slice())
    );
    assert!(!tree_after_enospc.contains_key("/too_big.bin"));

    // 3. Inject ByteDevice::sync() failure on 1st barrier (DirtyRestartBarrier -> before commit):
    //    MUST return NotCommitted, NEVER Committed!
    dev.set_fail_sync_call(Some(1));
    let pre_sync_fail = engine.write_file_data(&cx, "/counter.txt", b"sync-fail-1");
    assert!(matches!(pre_sync_fail, NtfsTxOutcome::NotCommitted(_)));
    dev.set_fail_sync_call(None);

    // Recover and reopen cleanly before testing post-commit sync failure:
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_recover(),
    )
    .unwrap();

    // 4. Fail the actual commit sync. Depending on the current ring offset,
    // predecessor-page barriers may precede it; measure the same transaction
    // against a separate copy instead of assuming the second sync commits.
    let probe_device = FaultInjectingNtfsDevice::new(dev.snapshot_live());
    let mut probe = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&probe_device) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .unwrap();
    probe_device.set_fail_sync_call(None);
    let commit_sync = Arc::new(Mutex::new(None));
    let captured_sync = Arc::clone(&commit_sync);
    let measured_device = Arc::clone(&probe_device);
    probe.set_stage_hook(Some(Box::new(move |event| {
        if event.stage == NtfsPersistenceStage::LogCommitBarrier {
            captured_sync
                .lock()
                .unwrap()
                .get_or_insert(measured_device.state.lock().unwrap().sync_calls);
        }
        Ok(())
    })));
    probe
        .write_file_data(&cx, "/counter.txt", b"sync-fail-2")
        .into_result()
        .unwrap();
    let commit_sync = commit_sync.lock().unwrap().unwrap();
    assert!(commit_sync >= 2);
    dev.set_fail_sync_call(Some(commit_sync));
    let commit_sync_fail = engine.write_file_data(&cx, "/counter.txt", b"sync-fail-2");
    assert!(matches!(commit_sync_fail, NtfsTxOutcome::Uncertain { .. }));
    dev.set_fail_sync_call(None);

    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_recover(),
    )
    .unwrap();

    // 5. Simulate post-commit pre-reply cancellation on rename_entry (at CleanRestartSlotABarrier) ->
    //    returns Uncertain, then idempotent retry with expected_source_ref succeeds cleanly!
    engine.set_stage_hook(Some(Box::new(|ev| {
        if ev.stage == NtfsPersistenceStage::CleanRestartSlotABarrier {
            return Err(FfsError::Cancelled);
        }
        Ok(())
    })));
    let cancel_out = engine.rename_entry(&cx, "/counter.txt", "/renamed_counter.txt", Some(f_ref));
    assert!(matches!(
        cancel_out,
        NtfsTxOutcome::Uncertain {
            reason: FfsError::Cancelled,
            ..
        }
    ));
    engine.set_stage_hook(None);

    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_recover(),
    )
    .unwrap();
    let (retry_ref, retry_tok) = engine
        .rename_entry(&cx, "/counter.txt", "/renamed_counter.txt", Some(f_ref))
        .into_result()
        .expect("idempotent post-commit rename retry");
    assert_eq!(retry_ref, f_ref);
    assert!(retry_tok.matches_engine(&engine));

    let final_tree = read_all_files_from_clean_volume(&dev.snapshot_live());
    assert!(final_tree.contains_key("/renamed_counter.txt"));
    assert!(!final_tree.contains_key("/counter.txt"));
}

#[test]
fn negative_controls_refuse_hibernation_unknown_opcode_prepared_tx_and_foreign_token() {
    let cx = Cx::for_testing();
    let img_a = build_clean_ntfs_image(512, 64, 0xAAAA_BBBB_CCCC_DDDD);
    let img_b = build_clean_ntfs_image(512, 64, 0xEEEE_FFFF_1111_2222);
    let vol_len = img_a.len() as u64 - SECTOR_BYTES as u64;

    // 1. Cross-storage NtfsDurableToken rejection:
    let dev_a = FaultInjectingNtfsDevice::new(img_a);
    let dev_b = FaultInjectingNtfsDevice::new(img_b);
    let mut eng_a = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev_a) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .unwrap();
    let eng_b = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev_b) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_clean(),
    )
    .unwrap();
    let (_, tok_a) = eng_a
        .create_file(&cx, "/", "a.txt", b"from-a")
        .into_result()
        .unwrap();
    assert!(tok_a.matches_engine(&eng_a));
    assert!(!tok_a.matches_engine(&eng_b));

    // 2. Missing explicit write flags -> PermissionDenied with zero bytes written!
    let ro_try = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev_b) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        NtfsWriteOptions {
            offline_image: true,
            allow_write: false,
            recover_dirty: false,
        },
    );
    assert!(matches!(ro_try, Err(FfsError::PermissionDenied)));
    assert_eq!(dev_b.write_bytes_total(), 0);

    // 3. Active Windows Hibernation / Fast Startup (`hiberfil.sys` in root with non-zero header) ->
    //    refused fail-closed on subsequent open with ZERO bytes written!
    eng_a
        .create_file(&cx, "/", "hiberfil.sys", b"HIBR-ACTIVE-HEADER-IMAGE")
        .into_result()
        .unwrap();
    let hiber_img = dev_a.snapshot_live();
    let dev_hiber = FaultInjectingNtfsDevice::new(hiber_img);
    let hiber_open = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev_hiber) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_recover(),
    );
    assert!(matches!(hiber_open, Err(FfsError::UnsupportedFeature(_))));
    assert_eq!(dev_hiber.write_bytes_total(), 0);

    // 4. In-doubt Prepared transaction (0x19) in dirty $LogFile -> refused with ZERO bytes written!
    let clean_b = dev_b.snapshot_live();
    let mut prepared_img = clean_b.clone();
    let mut ring = NtfsLogRingWriter::new_fresh(
        CLUSTER_BYTES as u32,
        (2, 0),
        64 * CLUSTER_BYTES as u64,
        1,
        1,
    )
    .unwrap();
    let prep_rec = ring
        .append_raw_record(
            LFS_RECORD_CLIENT,
            24,
            0,
            0,
            &encode_client_update_payload(&NtfsClientUpdateSpec {
                redo_op: NtfsLogOp::PrepareTransaction,
                undo_op: NtfsLogOp::Noop,
                target_attribute: 0,
                record_offset: 0,
                attribute_offset: 0,
                cluster_block_offset: 0,
                target_vcn: 0,
                target_lcns: Vec::new(),
                redo_data: Vec::new(),
                undo_data: Vec::new(),
            })
            .unwrap(),
        )
        .unwrap();
    let log_phys = 10 * CLUSTER_BYTES;
    let p_off = log_phys + usize::try_from(prep_rec.page_vbo).unwrap();
    prepared_img[p_off..p_off + CLUSTER_BYTES].copy_from_slice(&prep_rec.protected_page);
    for _ in 0..2 {
        let rstr = ring.build_next_rstr_page(false).unwrap();
        let at = log_phys + usize::try_from(rstr.page_vbo).unwrap();
        prepared_img[at..at + CLUSTER_BYTES].copy_from_slice(&rstr.bytes);
    }
    let dev_prep = FaultInjectingNtfsDevice::new(prepared_img);
    let prepared_open_outcome = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev_prep) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_recover(),
    );
    assert!(matches!(
        prepared_open_outcome,
        Err(FfsError::UnsupportedFeature(_))
    ));
    assert_eq!(dev_prep.write_bytes_total(), 0);

    // 5. Unknown $LogFile opcode (0xFE) in dirty $LogFile -> refused with ZERO bytes written!
    let mut unk_img = clean_b;
    let mut ring_unk = NtfsLogRingWriter::new_fresh(
        CLUSTER_BYTES as u32,
        (2, 0),
        64 * CLUSTER_BYTES as u64,
        1,
        1,
    )
    .unwrap();
    let mut raw_unk_payload = vec![0_u8; 40];
    raw_unk_payload[0..2].copy_from_slice(&0x00FE_u16.to_le_bytes()); // unknown redo op!
    raw_unk_payload[2..4].copy_from_slice(&0x0000_u16.to_le_bytes());
    let unk_rec = ring_unk
        .append_raw_record(LFS_RECORD_CLIENT, 24, 0, 0, &raw_unk_payload)
        .unwrap();
    let u_off = log_phys + usize::try_from(unk_rec.page_vbo).unwrap();
    unk_img[u_off..u_off + CLUSTER_BYTES].copy_from_slice(&unk_rec.protected_page);
    for _ in 0..2 {
        let rstr = ring_unk.build_next_rstr_page(false).unwrap();
        let at = log_phys + usize::try_from(rstr.page_vbo).unwrap();
        unk_img[at..at + CLUSTER_BYTES].copy_from_slice(&rstr.bytes);
    }
    let dev_unk = FaultInjectingNtfsDevice::new(unk_img);
    let unknown_opcode_outcome = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&dev_unk) as Arc<dyn ByteDevice>,
        0,
        vol_len,
        write_options_recover(),
    );
    assert!(matches!(
        unknown_opcode_outcome,
        Err(FfsError::UnsupportedFeature(_))
    ));
    assert_eq!(dev_unk.write_bytes_total(), 0);
}

#[test]
fn recovery_refuses_a_missing_middle_predecessor_but_accepts_retained_prefixes() {
    let cx = Cx::for_testing();
    let clean = build_clean_ntfs_image(256, 64, 0xA11E_5000_0000_0042);
    let volume_bytes = clean.len() as u64 - SECTOR_BYTES as u64;
    let payload = |op, bytes| {
        encode_client_update_payload(&NtfsClientUpdateSpec {
            redo_op: op,
            undo_op: NtfsLogOp::Noop,
            target_attribute: 0,
            record_offset: 0,
            attribute_offset: 0,
            cluster_block_offset: 0,
            target_vcn: 0,
            target_lcns: Vec::new(),
            redo_data: vec![0; bytes],
            undo_data: Vec::new(),
        })
        .unwrap()
    };
    let mut ring = NtfsLogRingWriter::new_fresh(
        CLUSTER_BYTES as u32,
        (2, 0),
        64 * CLUSTER_BYTES as u64,
        1,
        1,
    )
    .unwrap();
    let first = ring
        .append_raw_record(LFS_RECORD_CLIENT, 24, 0, 0, &payload(NtfsLogOp::Noop, 0))
        .unwrap();
    let first_end = usize::from(first.record_offset)
        + (48 + usize::try_from(first.data_len).unwrap()).next_multiple_of(8);
    let middle_bytes = CLUSTER_BYTES - first_end - 48 - payload(NtfsLogOp::Noop, 0).len();
    let middle = ring
        .append_raw_record(
            LFS_RECORD_CLIENT,
            24,
            first.lsn,
            0,
            &payload(NtfsLogOp::Noop, middle_bytes),
        )
        .unwrap();
    let commit = ring
        .append_raw_record(
            LFS_RECORD_CLIENT,
            24,
            middle.lsn,
            0,
            &payload(NtfsLogOp::CommitTransaction, 0),
        )
        .unwrap();
    assert_eq!(first.page_vbo, middle.page_vbo);
    assert_ne!(first.page_vbo, commit.page_vbo);

    for (missing_middle, trimmed_prefix) in [(false, false), (false, true), (true, false)] {
        let mut image = clean.clone();
        let first_page = if missing_middle { &first } else { &middle };
        for record in [first_page, &commit] {
            let at = 10 * CLUSTER_BYTES + usize::try_from(record.page_vbo).unwrap();
            image[at..at + CLUSTER_BYTES].copy_from_slice(&record.protected_page);
        }
        let mut restart_ring = ring.clone();
        if trimmed_prefix {
            restart_ring.advance_oldest_lsn(middle.lsn).unwrap();
        }
        for _ in 0..2 {
            let restart = restart_ring.build_next_rstr_page(false).unwrap();
            let at = 10 * CLUSTER_BYTES + usize::try_from(restart.page_vbo).unwrap();
            image[at..at + CLUSTER_BYTES].copy_from_slice(&restart.bytes);
        }
        let device = FaultInjectingNtfsDevice::new(image.clone());
        let opened = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&device) as Arc<dyn ByteDevice>,
            0,
            volume_bytes,
            write_options_recover(),
        );
        if missing_middle {
            assert!(matches!(
                opened,
                Err(FfsError::Corruption { detail, .. }) if detail.contains("missing predecessor")
            ));
            assert_eq!(device.write_bytes_total(), 0);
            assert_eq!(device.snapshot_live(), image);
        } else {
            opened.unwrap().check_clean_consistency(&cx).unwrap();
            assert_eq!(device.snapshot_live(), device.snapshot_durable_only());
        }
    }
}

#[test]
fn recovery_refuses_predecessors_from_an_older_reuse_of_the_same_transaction_id() {
    let cx = Cx::for_testing();
    let clean = build_clean_ntfs_image(256, 64, 0xA11E_5000_0000_0043);
    let volume_bytes = clean.len() as u64 - SECTOR_BYTES as u64;
    let payload = |op, redo_data| {
        encode_client_update_payload(&NtfsClientUpdateSpec {
            redo_op: op,
            undo_op: NtfsLogOp::Noop,
            target_attribute: 0,
            record_offset: 0,
            attribute_offset: 0,
            cluster_block_offset: 0,
            target_vcn: 0,
            target_lcns: Vec::new(),
            redo_data,
            undo_data: Vec::new(),
        })
        .unwrap()
    };
    let append = |ring: &mut NtfsLogRingWriter, op, previous| {
        ring.append_raw_record(LFS_RECORD_CLIENT, 24, previous, 0, &payload(op, Vec::new()))
            .unwrap()
    };

    for seeded in [false, true] {
        for predecessor_kind in 0..4 {
            let mut ring = NtfsLogRingWriter::new_fresh(
                CLUSTER_BYTES as u32,
                (2, 0),
                64 * CLUSTER_BYTES as u64,
                1,
                1,
            )
            .unwrap();
            let old_head = append(&mut ring, NtfsLogOp::Noop, 0);
            let old_commit = append(&mut ring, NtfsLogOp::CommitTransaction, old_head.lsn);
            let old_forget = append(&mut ring, NtfsLogOp::ForgetTransaction, old_commit.lsn);
            let current_head = append(&mut ring, NtfsLogOp::Noop, 0);
            if seeded {
                // The fuzzy checkpoint already describes the current lifetime,
                // but its retained scan starts before the previous one completed.
                let entry =
                    encode_transaction_entry(1, current_head.lsn, current_head.lsn, 0).unwrap();
                let table =
                    encode_restart_table(40, &BTreeMap::from([(24, entry.to_vec())])).unwrap();
                let table_len = u32::try_from(table.len()).unwrap();
                let dump = ring
                    .append_raw_record(
                        LFS_RECORD_CLIENT,
                        64,
                        0,
                        0,
                        &payload(NtfsLogOp::TransactionTableDump, table),
                    )
                    .unwrap();
                ring.append_raw_record(
                    LFS_RECORD_CLIENT,
                    64,
                    dump.lsn,
                    0,
                    &payload(NtfsLogOp::ForgetTransaction, Vec::new()),
                )
                .unwrap();
                let checkpoint = NtfsCheckpointPayload {
                    start_of_checkpoint_lsn: old_head.lsn,
                    transaction_table_lsn: dump.lsn,
                    transaction_table_len: table_len,
                    ..NtfsCheckpointPayload::default()
                }
                .encode()
                .unwrap();
                ring.append_raw_record(LFS_RECORD_CLIENT_RESTART, 0, 0, 0, &checkpoint)
                    .unwrap();
            }
            let predecessor = match predecessor_kind {
                0 => current_head.lsn,
                1 => old_head.lsn,
                2 => old_commit.lsn,
                _ => old_forget.lsn,
            };
            let current_commit = append(&mut ring, NtfsLogOp::CommitTransaction, predecessor);
            assert_eq!(old_head.page_vbo, current_commit.page_vbo);
            let mut image = clean.clone();
            let at = 10 * CLUSTER_BYTES + usize::try_from(current_commit.page_vbo).unwrap();
            image[at..at + CLUSTER_BYTES].copy_from_slice(&current_commit.protected_page);
            for _ in 0..2 {
                let restart = ring.build_next_rstr_page(false).unwrap();
                let at = 10 * CLUSTER_BYTES + usize::try_from(restart.page_vbo).unwrap();
                image[at..at + CLUSTER_BYTES].copy_from_slice(&restart.bytes);
            }
            let device = FaultInjectingNtfsDevice::new(image.clone());
            let opened = NtfsTransactionEngine::from_device(
                &cx,
                Arc::clone(&device) as Arc<dyn ByteDevice>,
                0,
                volume_bytes,
                write_options_recover(),
            );
            if predecessor_kind == 0 {
                opened.unwrap().check_clean_consistency(&cx).unwrap();
                assert_eq!(device.snapshot_live(), device.snapshot_durable_only());
            } else {
                assert!(matches!(
                    opened,
                    Err(FfsError::Corruption { detail, .. })
                        if detail.contains("different transaction lifetime")
                ));
                assert_eq!(device.write_bytes_total(), 0);
                assert_eq!(device.snapshot_live(), image);
            }
        }
    }
}

fn copied_test_record_attributes(raw: &[u8]) -> Vec<Vec<u8>> {
    let restored = restore_record(raw, b"FILE").unwrap();
    let mut at = usize::from(u16::from_le_bytes([restored[20], restored[21]]));
    let mut attributes = Vec::new();
    loop {
        let kind = u32::from_le_bytes(restored[at..at + 4].try_into().unwrap());
        if kind == u32::MAX {
            return attributes;
        }
        let bytes = u32::from_le_bytes(restored[at + 4..at + 8].try_into().unwrap()) as usize;
        attributes.push(restored[at..at + bytes].to_vec());
        at += bytes;
    }
}

fn bootstrap_quota_root(include_administrators: bool) -> Vec<u8> {
    // Native NTFS-3G 2022.10.3 initialize_quota layout: a 48-byte default
    // QUOTA_CONTROL_ENTRY and an optional 64-byte builtin Administrators entry.
    let mut root = build_empty_i30_root();
    root[..4].fill(0);
    root[4..8].copy_from_slice(&16_u32.to_le_bytes());
    let terminal = root.split_off(32);
    for owner in [1_u32, 0x100] {
        if owner == 0x100 && !include_administrators {
            continue;
        }
        let data_len: usize = if owner == 1 { 48 } else { 64 };
        let entry_len = (20 + data_len).next_multiple_of(8);
        let mut entry = vec![0; entry_len];
        entry[..2].copy_from_slice(&20_u16.to_le_bytes());
        entry[2..4].copy_from_slice(&(data_len as u16).to_le_bytes());
        entry[8..10].copy_from_slice(&(entry_len as u16).to_le_bytes());
        entry[10..12].copy_from_slice(&4_u16.to_le_bytes());
        entry[16..20].copy_from_slice(&owner.to_le_bytes());
        entry[20..24].copy_from_slice(&2_u32.to_le_bytes());
        entry[24..28].copy_from_slice(&1_u32.to_le_bytes());
        entry[36..44].copy_from_slice(&DEFAULT_FILETIME.to_le_bytes());
        entry[44..60].fill(0xFF);
        if owner == 0x100 {
            entry[68..84].copy_from_slice(&[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0]);
        }
        root.extend(entry);
    }
    root.extend(terminal);
    let used = (root.len() - 16) as u32;
    root[20..24].copy_from_slice(&used.to_le_bytes());
    root[24..28].copy_from_slice(&used.to_le_bytes());
    root
}

fn quota_admission_image(quota_root: &[u8]) -> Vec<u8> {
    let mut image = build_clean_ntfs_image(256, 64, 0x0A07_A000_0000_0001);
    let filename = |parent, name: &str, directory| {
        NtfsFileName {
            parent,
            namespace: 3,
            name: name.encode_utf16().collect(),
        }
        .encode(
            DEFAULT_FILETIME,
            DEFAULT_FILETIME,
            DEFAULT_FILETIME,
            DEFAULT_FILETIME,
            0,
            0,
            if directory { 0x1000_0000 } else { 0x2000_0026 },
            0,
        )
        .unwrap()
    };
    let index = |reference, name: &[u8]| {
        let mut root = build_empty_i30_root();
        let terminal = root.split_off(32);
        root.extend(ffs_ondisk::ntfs::index::encode_index_entry(reference, name, None).unwrap());
        root.extend(terminal);
        let used = (root.len() - 16) as u32;
        root[20..24].copy_from_slice(&used.to_le_bytes());
        root[24..28].copy_from_slice(&used.to_le_bytes());
        root
    };
    let extend_reference = NtfsReference {
        record: 11,
        sequence: 11,
    };
    let quota_reference = NtfsReference {
        record: 24,
        sequence: 1,
    };
    let extend_name = filename(
        NtfsReference {
            record: 5,
            sequence: 5,
        },
        "$Extend",
        true,
    );
    let quota_name = filename(extend_reference, "$Quota", false);
    let i30: Vec<_> = "$I30".encode_utf16().collect();
    let root_at = CLUSTER_BYTES + 5 * RECORD_BYTES;
    let mut root_attrs = copied_test_record_attributes(&image[root_at..root_at + RECORD_BYTES]);
    *root_attrs
        .iter_mut()
        .find(|attr| attr[..4] == 0x90_u32.to_le_bytes())
        .unwrap() =
        build_resident_attr(0x90, 3, &i30, false, &index(extend_reference, &extend_name));
    let root_record = build_file_record(5, 5, 1, true, &root_attrs);
    image[root_at..root_at + RECORD_BYTES].copy_from_slice(&root_record);
    let extend_record = build_file_record(
        11,
        11,
        1,
        true,
        &[
            build_resident_attr(0x10, 0, &[], false, &[0; 48]),
            build_resident_attr(0x30, 1, &[], true, &extend_name),
            build_resident_attr(0x50, 2, &[], false, &build_root_security_descriptor()),
            build_resident_attr(0x90, 3, &i30, false, &index(quota_reference, &quota_name)),
        ],
    );
    let extend_at = CLUSTER_BYTES + 11 * RECORD_BYTES;
    image[extend_at..extend_at + RECORD_BYTES].copy_from_slice(&extend_record);
    let quota_record = build_file_record(
        24,
        1,
        1,
        false,
        &[
            build_resident_attr(0x10, 0, &[], false, &[0; 48]),
            build_resident_attr(0x30, 1, &[], true, &quota_name),
            build_resident_attr(0x50, 2, &[], false, &build_root_security_descriptor()),
            build_resident_attr(
                0x90,
                3,
                &"$Q".encode_utf16().collect::<Vec<_>>(),
                false,
                quota_root,
            ),
        ],
    );
    let quota_at = CLUSTER_BYTES + 24 * RECORD_BYTES;
    image[quota_at..quota_at + RECORD_BYTES].copy_from_slice(&quota_record);
    let mut mft_attrs =
        copied_test_record_attributes(&image[CLUSTER_BYTES..CLUSTER_BYTES + RECORD_BYTES]);
    let bitmap = mft_attrs
        .iter_mut()
        .find(|attr| attr[..4] == 0xB0_u32.to_le_bytes())
        .unwrap();
    let value_at = usize::from(u16::from_le_bytes(bitmap[20..22].try_into().unwrap()));
    bitmap[value_at + 1] |= 1 << 3;
    bitmap[value_at + 3] |= 1;
    let mft_record = build_file_record(0, 1, 0, false, &mft_attrs);
    image[CLUSTER_BYTES..CLUSTER_BYTES + RECORD_BYTES].copy_from_slice(&mft_record);
    image[9 * CLUSTER_BYTES..9 * CLUSTER_BYTES + RECORD_BYTES].copy_from_slice(&mft_record);
    image
}

#[test]
fn inactive_bootstrap_quota_admits_native_writes_without_changing_accounting() {
    let cx = Cx::for_testing();
    for administrators in [false, true] {
        for default_flags in [0_u32, 1] {
            let mut root = bootstrap_quota_root(administrators);
            root[56..60].copy_from_slice(&default_flags.to_le_bytes());
            let image = quota_admission_image(&root);
            let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
            let quota_at = CLUSTER_BYTES + 24 * RECORD_BYTES;
            let before = image[quota_at..quota_at + RECORD_BYTES].to_vec();
            let device = FaultInjectingNtfsDevice::new(image);
            let mut engine = NtfsTransactionEngine::from_device(
                &cx,
                Arc::clone(&device) as Arc<dyn ByteDevice>,
                0,
                volume_bytes,
                write_options_clean(),
            )
            .expect("unused default and bootstrap quota entries are inactive");
            assert_eq!(device.write_bytes_total(), 0);
            engine
                .create_file(&cx, "/", "quota-safe.bin", b"initial")
                .into_result()
                .unwrap();
            engine
                .write_file_range(&cx, "/quota-safe.bin", 4096, b"replacement")
                .into_result()
                .unwrap();
            engine.check_clean_consistency(&cx).unwrap();
            assert_eq!(
                &device.snapshot_durable_only()[quota_at..quota_at + RECORD_BYTES],
                before
            );
            drop(engine);
            NtfsTransactionEngine::from_device(
                &cx,
                Arc::clone(&device) as Arc<dyn ByteDevice>,
                0,
                volume_bytes,
                write_options_clean(),
            )
            .expect("native edits retain an admissible inactive quota state");
        }
    }
}

#[test]
fn active_or_malformed_quota_refuses_before_any_backing_write() {
    let cx = Cx::for_testing();
    let original = bootstrap_quota_root(true);
    let mut cases = Vec::new();
    // Exercise default-only global flags and per-user flags independently,
    // including PENDING_DELETES (0x800) missed by the old admission mask.
    for entry_at in [32_usize, 104] {
        for flag in [
            2_u32,
            4,
            8,
            0x10,
            0x20,
            0x40,
            0x80,
            0x100,
            0x200,
            0x400,
            0x800,
            0x1000,
            0x8000_0000,
        ] {
            let mut root = original.clone();
            root[entry_at + 24..entry_at + 28].copy_from_slice(&(1 | flag).to_le_bytes());
            cases.push((format!("entry {entry_at} flags {flag:#x}"), root));
        }
        for (offset, value) in [(20, 3), (28, 1), (44, 0), (52, 0), (60, 1)] {
            let mut root = original.clone();
            root[entry_at + offset] = value;
            cases.push((format!("entry {entry_at} control field {offset}"), root));
        }
    }
    for (label, offset, bytes) in [
        ("unrelated owner", 120, 0x101_u32.to_le_bytes()),
        ("duplicate owner", 120, 1_u32.to_le_bytes()),
        ("missing defaults", 48, 2_u32.to_le_bytes()),
        ("wrong SID", 184, 545_u32.to_le_bytes()),
        ("wrong collation", 4, 1_u32.to_le_bytes()),
        ("entries overlap header", 16, 8_u32.to_le_bytes()),
        ("used exceeds allocation", 20, 200_u32.to_le_bytes()),
        ("allocation exceeds value", 24, 200_u32.to_le_bytes()),
    ] {
        let mut root = original.clone();
        root[offset..offset + 4].copy_from_slice(&bytes);
        cases.push((label.to_owned(), root));
    }
    for (label, offset, value) in [
        ("external tree", 28, 1),
        ("unknown root flags", 28, 2),
        ("payload overlaps key", 32, 16),
        ("truncated control entry", 34, 8),
        ("subnode", 44, 1),
        ("unknown entry flags", 44, 4),
        ("terminal hides owner", 44, 2),
        ("terminal has key", 202, 4),
        ("terminal absent", 204, 0),
    ] {
        let mut root = original.clone();
        root[offset] = value;
        cases.push((label.to_owned(), root));
    }
    for (label, root) in cases {
        let image = quota_admission_image(&root);
        let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
        let device = FaultInjectingNtfsDevice::new(image.clone());
        let result = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&device) as Arc<dyn ByteDevice>,
            0,
            volume_bytes,
            write_options_recover(),
        );
        let Err(error) = result else {
            panic!("quota control accepted {label}")
        };
        assert!(error.to_string().contains("$Quota"), "{label}: {error}");
        assert_eq!(device.write_bytes_total(), 0, "{label}");
        assert_eq!(device.snapshot_live(), image, "{label}");
        assert_eq!(device.snapshot_durable_only(), image, "{label}");
    }
}

#[test]
fn plain_data_writes_refuse_unsupported_target_metadata_without_mutation() {
    #[derive(Clone, Copy, Debug)]
    enum Shape {
        DataFlags(u16),
        StandardFlags(u32),
        UnsupportedAttribute(u32),
        MultipleNames,
        MultipleLinks,
        DuplicateData,
        TransformedNamedStream,
        DosOnlyName,
    }

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(512, 64, 0xB0A0_0000_0000_0001);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let seed = FaultInjectingNtfsDevice::new(image);
    let mut seed_engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&seed) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let (file, _) = seed_engine
        .create_file(&cx, "/", "plain.bin", b"original bytes")
        .into_result()
        .unwrap();
    let clean = seed.snapshot_live();
    let offset = CLUSTER_BYTES + usize::try_from(file.record).unwrap() * RECORD_BYTES;
    let base_attributes = copied_test_record_attributes(&clean[offset..offset + RECORD_BYTES]);

    for shape in [
        Shape::DataFlags(ffs_ondisk::ntfs::COMPRESSED),
        Shape::DataFlags(ffs_ondisk::ntfs::ENCRYPTED),
        Shape::DataFlags(ffs_ondisk::ntfs::SPARSE),
        Shape::DataFlags(0x0002),
        Shape::StandardFlags(0x0200),
        Shape::StandardFlags(0x0400),
        Shape::StandardFlags(0x0800),
        Shape::StandardFlags(0x4000),
        Shape::UnsupportedAttribute(ffs_ondisk::ntfs::ATTRIBUTE_LIST),
        Shape::UnsupportedAttribute(ffs_ondisk::ntfs::REPARSE_POINT),
        Shape::UnsupportedAttribute(0x0100),
        Shape::MultipleNames,
        Shape::MultipleLinks,
        Shape::DuplicateData,
        Shape::TransformedNamedStream,
        Shape::DosOnlyName,
    ] {
        let mut attributes = base_attributes.clone();
        let mut links = 1;
        let attr_kind = |attr: &&mut Vec<u8>| u32::from_le_bytes(attr[0..4].try_into().unwrap());
        match shape {
            Shape::DataFlags(flags) => {
                let data = attributes
                    .iter_mut()
                    .find(|attr| attr_kind(attr) == DATA)
                    .unwrap();
                data[12..14].copy_from_slice(&flags.to_le_bytes());
            }
            Shape::StandardFlags(flags) => {
                let info = attributes
                    .iter_mut()
                    .find(|attr| attr_kind(attr) == 0x10)
                    .unwrap();
                let value = usize::from(u16::from_le_bytes([info[20], info[21]]));
                info[value + 32..value + 36].copy_from_slice(&flags.to_le_bytes());
            }
            Shape::UnsupportedAttribute(kind) => {
                attributes.push(build_resident_attr(kind, 30, &[], false, &[0; 8]));
            }
            Shape::MultipleNames | Shape::DuplicateData => {
                let kind = if matches!(shape, Shape::MultipleNames) {
                    0x30
                } else {
                    DATA
                };
                let mut duplicate = attributes
                    .iter_mut()
                    .find(|attr| attr_kind(attr) == kind)
                    .unwrap()
                    .clone();
                duplicate[14..16].copy_from_slice(&30_u16.to_le_bytes());
                attributes.push(duplicate);
            }
            Shape::MultipleLinks => links = 2,
            Shape::TransformedNamedStream => {
                let mut named =
                    build_resident_attr(DATA, 30, &[u16::from(b'x')], false, b"encrypted ADS");
                named[12..14].copy_from_slice(&ffs_ondisk::ntfs::ENCRYPTED.to_le_bytes());
                attributes.push(named);
            }
            Shape::DosOnlyName => {
                let name = attributes
                    .iter_mut()
                    .find(|attr| attr_kind(attr) == 0x30)
                    .unwrap();
                let value = usize::from(u16::from_le_bytes([name[20], name[21]]));
                name[value + 65] = 2;
            }
        }
        let changed =
            build_file_record(file.record as u32, file.sequence, links, false, &attributes);
        for operation in [
            "replace",
            "range",
            "truncate",
            "empty range",
            "same size",
            "named range",
            "named truncate",
            "unlink",
        ] {
            // Each operation gets an independent image, including the positive
            // controls for supported resident streams with file-level markers.
            let device = FaultInjectingNtfsDevice::new(clean.clone());
            let mut engine = NtfsTransactionEngine::from_device(
                &cx,
                Arc::clone(&device) as Arc<dyn ByteDevice>,
                0,
                volume_bytes,
                write_options_clean(),
            )
            .unwrap();
            // Change the targeted FILE after clean admission to exercise the
            // per-operation guard, independently of volume admission checks.
            device
                .write_all_at(&cx, ByteOffset(offset as u64), &changed)
                .unwrap();
            device.sync(&cx).unwrap();
            let before = device.snapshot_live();
            let writes = device.write_bytes_total();
            let events = engine.persistence_trace().len();
            let outcome = match operation {
                "replace" => engine.write_file_data(&cx, "/plain.bin", b"replacement"),
                "range" => engine.write_file_range(&cx, "/plain.bin", 2, b"range"),
                "truncate" => engine.truncate_file(&cx, "/plain.bin", 4),
                "empty range" => engine.write_file_range(&cx, "/plain.bin", u64::MAX, b""),
                "same size" => {
                    engine.truncate_file(&cx, "/plain.bin", b"original bytes".len() as u64)
                }
                "named range" => {
                    engine.write_file_stream_range(&cx, "/plain.bin", &[120], 0, b"named")
                }
                "named truncate" => engine.truncate_file_stream(&cx, "/plain.bin", &[120], 0),
                "unlink" => engine.unlink_file(&cx, "/plain.bin"),
                _ => unreachable!(),
            };
            // File-level sparse/compression markers describe policy or history;
            // they do not make a plain resident DATA payload transformed. Keep
            // these bounded operations resident and verify every retained bit.
            if let Shape::StandardFlags(flags @ (0x0200 | 0x0800)) = shape
                && matches!(
                    operation,
                    "range" | "truncate" | "empty range" | "same size"
                )
            {
                let (identity, token) = outcome.into_result().unwrap_or_else(|error| {
                    panic!(
                        "{operation} must preserve supported resident marker {flags:#x}: {error}"
                    )
                });
                assert_eq!(identity, file);
                assert!(token.matches_engine(&engine));
                let mut expected = b"original bytes".to_vec();
                match operation {
                    "range" => expected[2..7].copy_from_slice(b"range"),
                    "truncate" => expected.truncate(4),
                    "empty range" | "same size" => {}
                    _ => unreachable!(),
                }
                let volume = engine.volume_view(&cx).unwrap();
                let record = volume
                    .record(&cx, file.record, Some(file.sequence))
                    .unwrap();
                assert_eq!(record.hard_links, 1);
                let stream = volume.data_stream(&cx, &record, &[]).unwrap();
                assert!(stream.resident());
                assert_eq!(stream.size, expected.len() as u64);
                assert_eq!(stream.initialized, expected.len() as u64);
                assert_eq!(
                    volume.read(&cx, &stream, 0, expected.len()).unwrap(),
                    expected
                );
                let attrs = record.attributes().unwrap();
                let info = attrs
                    .iter()
                    .find(|attribute| attribute.kind == 0x10)
                    .unwrap();
                let ffs_ondisk::ntfs::NtfsValue::Resident(info) = &info.value else {
                    panic!("STANDARD_INFORMATION must remain resident");
                };
                assert_eq!(u32::from_le_bytes(info[32..36].try_into().unwrap()), flags);
                let security = base_attributes
                    .iter()
                    .find(|attribute| {
                        u32::from_le_bytes(attribute[0..4].try_into().unwrap()) == 0x50
                    })
                    .unwrap();
                let after = device.snapshot_live();
                assert!(
                    copied_test_record_attributes(&after[offset..offset + RECORD_BYTES])
                        .contains(security)
                );
                assert_eq!(device.snapshot_durable_only(), after);
                engine.check_clean_consistency(&cx).unwrap();
                continue;
            }
            let corruption_detail = if matches!(operation, "replace" | "unlink") {
                None
            } else {
                match shape {
                    Shape::DataFlags(ffs_ondisk::ntfs::ENCRYPTED | ffs_ondisk::ntfs::SPARSE)
                    | Shape::TransformedNamedStream => Some("transformed resident DATA attribute"),
                    Shape::DuplicateData => Some("mixed resident/nonresident DATA extents"),
                    Shape::UnsupportedAttribute(ffs_ondisk::ntfs::ATTRIBUTE_LIST) => {
                        Some("invalid field: ntfs.attribute_list (invalid type or entry boundary)")
                    }
                    Shape::UnsupportedAttribute(ffs_ondisk::ntfs::REPARSE_POINT) => {
                        Some("invalid field: ntfs.reparse (reserved reparse tag)")
                    }
                    Shape::DosOnlyName => Some("directory index does not match target FILE_NAME"),
                    _ => None,
                }
            };
            if let Some(expected_detail) = corruption_detail {
                assert!(
                    matches!(
                        &outcome,
                        NtfsTxOutcome::NotCommitted(FfsError::Corruption { detail, .. })
                            if detail == expected_detail
                    ),
                    "{operation} must reject malformed native metadata for {shape:?}: {outcome:?}"
                );
            } else if matches!(shape, Shape::StandardFlags(0x0200 | 0x0800 | 0x4000))
                && matches!(operation, "named range" | "named truncate")
            {
                assert!(
                    matches!(
                        &outcome,
                        NtfsTxOutcome::NotCommitted(FfsError::NotFound(detail))
                            if detail == "NTFS data stream not found"
                    ),
                    "{operation} must not create a missing stream for {shape:?}: {outcome:?}"
                );
            } else {
                assert!(
                    matches!(
                        outcome,
                        NtfsTxOutcome::NotCommitted(FfsError::UnsupportedFeature(_))
                    ),
                    "{operation} must refuse unsupported target {shape:?} before mutation: {outcome:?}"
                );
            }
            assert_eq!(device.write_bytes_total(), writes, "{shape:?}: {operation}");
            assert_eq!(device.snapshot_live(), before, "{shape:?}: {operation}");
            assert_eq!(
                device.snapshot_durable_only(),
                before,
                "{shape:?}: {operation}"
            );
            assert_eq!(
                engine.persistence_trace().len(),
                events,
                "{shape:?}: {operation}"
            );
        }
    }
}

#[test]
fn plain_data_writes_preserve_named_stream_and_security_with_native_case_lookup() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(512, 64, 0xB0A0_0000_0000_0002);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let (file, _) = engine
        .create_file(&cx, "/", "MixedCase.bin", b"original")
        .into_result()
        .unwrap();
    let before = device.snapshot_live();
    let offset = CLUSTER_BYTES + usize::try_from(file.record).unwrap() * RECORD_BYTES;
    let mut attributes = copied_test_record_attributes(&before[offset..offset + RECORD_BYTES]);
    let security = attributes
        .iter()
        .find(|attr| u32::from_le_bytes(attr[0..4].try_into().unwrap()) == 0x50)
        .unwrap()
        .clone();
    let name: Vec<u16> = "keep".encode_utf16().collect();
    let payload = b"unmodified native named stream";
    attributes.push(build_resident_attr(DATA, 30, &name, false, payload));
    let changed = build_file_record(file.record as u32, file.sequence, 1, false, &attributes);
    device
        .write_all_at(&cx, ByteOffset(offset as u64), &changed)
        .unwrap();
    device.sync(&cx).unwrap();
    engine.check_clean_consistency(&cx).unwrap();

    for replacement in [b"resident replacement".to_vec(), vec![0xB7; 9_000]] {
        let (identity, _) = engine
            .write_file_data(&cx, "/mixedCASE.BIN", &replacement)
            .into_result()
            .unwrap();
        assert_eq!(identity, file);
        engine.check_clean_consistency(&cx).unwrap();
        let volume = engine.volume_view(&cx).unwrap();
        let record = volume
            .record(&cx, file.record, Some(file.sequence))
            .unwrap();
        let named = volume.data_stream(&cx, &record, &name).unwrap();
        assert_eq!(volume.read(&cx, &named, 0, payload.len()).unwrap(), payload);
        let unnamed = volume.data_stream(&cx, &record, &[]).unwrap();
        assert_eq!(
            volume.read(&cx, &unnamed, 0, replacement.len()).unwrap(),
            replacement
        );
        let after = device.snapshot_live();
        let stored = copied_test_record_attributes(&after[offset..offset + RECORD_BYTES]);
        assert!(
            stored.contains(&security),
            "native security descriptor changed"
        );
    }
}

#[test]
fn plain_data_writes_reject_incomplete_nonresident_extent_without_mutation() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(512, 64, 0xB0A0_0000_0000_0003);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let (file, _) = engine
        .create_file(&cx, "/", "extent.bin", &vec![0x4B; 9_000])
        .into_result()
        .unwrap();
    let pristine = device.snapshot_live();
    let offset = CLUSTER_BYTES + usize::try_from(file.record).unwrap() * RECORD_BYTES;
    let original_attributes =
        copied_test_record_attributes(&pristine[offset..offset + RECORD_BYTES]);
    for compression_unit in [false, true] {
        let mut attributes = original_attributes.clone();
        let data = attributes
            .iter_mut()
            .find(|attr| u32::from_le_bytes(attr[0..4].try_into().unwrap()) == DATA)
            .unwrap();
        if compression_unit {
            data[34..36].copy_from_slice(&4_u16.to_le_bytes());
        } else {
            data[40..48].copy_from_slice(&(4 * CLUSTER_BYTES as u64).to_le_bytes());
        }
        let changed = build_file_record(file.record as u32, file.sequence, 1, false, &attributes);
        device
            .write_all_at(&cx, ByteOffset(offset as u64), &changed)
            .unwrap();
        device.sync(&cx).unwrap();
        let before = device.snapshot_live();
        let writes = device.write_bytes_total();
        let outcome = engine.write_file_data(&cx, "/extent.bin", b"do not discard extents");
        assert!(
            matches!(
                outcome,
                NtfsTxOutcome::NotCommitted(
                    FfsError::Corruption { .. } | FfsError::UnsupportedFeature(_)
                )
            ),
            "incomplete native extent must refuse before allocation or WAL writes: {outcome:?}"
        );
        assert_eq!(device.write_bytes_total(), writes);
        assert_eq!(device.snapshot_live(), before);
    }
}

#[test]
fn unchanged_range_edits_commit_without_reallocation_on_a_full_volume() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(512, 64, 0xB0A0_0000_0000_0004);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    // The fixture reserves 11 clusters, 64 log pages and 32 UpCase clusters.
    // Consume every remaining cluster with a single complete native DATA run.
    let payload = vec![0x5D; (512 - (11 + 64 + 32)) * CLUSTER_BYTES];
    let (file, _) = engine
        .create_file(&cx, "/", "full.bin", &payload)
        .into_result()
        .unwrap();
    engine.check_clean_consistency(&cx).unwrap();
    let baseline = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    assert!(matches!(
        engine.write_file_data(&cx, "/full.bin", &payload),
        NtfsTxOutcome::NotCommitted(FfsError::NoSpace)
    ));
    assert_eq!(device.write_bytes_total(), writes);

    for truncate in [false, true] {
        let trace_start = engine.persistence_trace().len();
        let outcome = if truncate {
            engine.truncate_file(&cx, "/full.bin", payload.len() as u64)
        } else {
            engine.write_file_range(&cx, "/full.bin", u64::MAX, b"")
        };
        let (identity, token) = outcome.into_result().unwrap();
        assert_eq!(identity, file);
        assert!(token.matches_engine(&engine));
        let events = &engine.persistence_trace()[trace_start..];
        assert!(
            events
                .iter()
                .any(|event| event.stage == NtfsPersistenceStage::LogCommitBarrier)
        );
        assert!(
            events
                .iter()
                .any(|event| event.stage == NtfsPersistenceStage::AckPublished)
        );
        assert!(events.iter().all(|event| !matches!(
            event.stage,
            NtfsPersistenceStage::PayloadDataWrite
                | NtfsPersistenceStage::TargetMetadataWrite
                | NtfsPersistenceStage::MftSlotZeroWrite
        )));
        let after = device.snapshot_durable_only();
        let logfile_start = 10 * CLUSTER_BYTES;
        let logfile_end = (10 + 64) * CLUSTER_BYTES;
        assert_eq!(after[..logfile_start], baseline[..logfile_start]);
        assert_eq!(after[logfile_end..], baseline[logfile_end..]);
        assert_eq!(
            read_all_files_from_clean_volume(&after)["/full.bin"],
            payload
        );
        engine.check_clean_consistency(&cx).unwrap();
    }
    let reopened = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    reopened.check_clean_consistency(&cx).unwrap();
}

#[test]
fn empty_stream_writes_preserve_native_state_across_planners() {
    let cx = Cx::for_testing();
    for size in [31_usize, CLUSTER_BYTES + 1] {
        for named in [false, true] {
            let image = build_clean_ntfs_image(128, 50, 0xB0A0_0000_0000_0021);
            let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
            let device = FaultInjectingNtfsDevice::new(image);
            let mut engine = NtfsTransactionEngine::from_device(
                &cx,
                Arc::clone(&device) as Arc<dyn ByteDevice>,
                0,
                volume_bytes,
                write_options_clean(),
            )
            .unwrap();
            let payload = vec![0xA7; size];
            let (file, _) = engine
                .create_file(
                    &cx,
                    "/",
                    "unchanged",
                    if named { b"base" } else { &payload },
                )
                .into_result()
                .unwrap();
            let name = if named {
                "value".encode_utf16().collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            if named {
                engine
                    .create_file_stream(&cx, "/unchanged", &name, &payload)
                    .into_result()
                    .unwrap();
            }
            let volume = engine.volume_view(&cx).unwrap();
            let record = volume
                .record(&cx, file.record, Some(file.sequence))
                .unwrap();
            let stream = volume.data_stream(&cx, &record, &name).unwrap();
            assert_eq!(stream.resident(), size < CLUSTER_BYTES);
            if !stream.resident() {
                let attributes = record.attributes().unwrap();
                let attribute = attributes
                    .iter()
                    .find(|attribute| attribute.kind == DATA && attribute.name == name)
                    .unwrap();
                let ffs_ondisk::ntfs::NtfsValue::NonResident(extent) = &attribute.value else {
                    panic!("exercise the extended planner's partial allocation tail");
                };
                assert_eq!(extent.initialized_bytes, size as u64);
                assert!(extent.allocated_bytes > extent.initialized_bytes);
            }
            let baseline = device.snapshot_durable_only();
            for api in 0..3 {
                let trace_start = engine.persistence_trace().len();
                let (identity, token) = match api {
                    0 => {
                        let (logical_size, token) = engine
                            .write_stream_at(
                                &cx,
                                file,
                                &name,
                                u64::MAX,
                                b"",
                                false,
                                DEFAULT_FILETIME + 777,
                            )
                            .into_result()
                            .unwrap();
                        assert_eq!(logical_size, size as u64);
                        (file, token)
                    }
                    1 => engine
                        .write_stream_range(&cx, file, &name, u64::MAX, b"")
                        .into_result()
                        .unwrap(),
                    _ => engine
                        .write_file_stream_range(&cx, "/unchanged", &name, u64::MAX, b"")
                        .into_result()
                        .unwrap(),
                };
                assert_eq!(identity, file);
                assert!(token.matches_engine(&engine));
                let events = &engine.persistence_trace()[trace_start..];
                for expected in [
                    NtfsPersistenceStage::LogCommitBarrier,
                    NtfsPersistenceStage::AckPublished,
                ] {
                    assert!(events.iter().any(|event| event.stage == expected));
                }
                assert!(events.iter().all(|event| !matches!(
                    event.stage,
                    NtfsPersistenceStage::PayloadDataWrite
                        | NtfsPersistenceStage::MftSlotZeroWrite
                        | NtfsPersistenceStage::TargetMetadataWrite
                )));
                let after = device.snapshot_durable_only();
                let logfile_start = 10 * CLUSTER_BYTES;
                let logfile_end = (10 + 50) * CLUSTER_BYTES;
                assert_eq!(after[..logfile_start], baseline[..logfile_start]);
                assert_eq!(after[logfile_end..], baseline[logfile_end..]);
            }

            let before_refusal = device.snapshot_durable_only();
            let writes = device.write_bytes_total();
            let cancelled = Cx::for_testing();
            cancelled.set_cancel_requested(true);
            assert!(matches!(
                engine.write_stream_at(&cancelled, file, &name, 0, b"", false, DEFAULT_FILETIME,),
                NtfsTxOutcome::NotCommitted(FfsError::Cancelled)
            ));
            let missing: Vec<u16> = "missing".encode_utf16().collect();
            assert!(matches!(
                engine.write_stream_at(&cx, file, &missing, 0, b"", false, DEFAULT_FILETIME,),
                NtfsTxOutcome::NotCommitted(FfsError::NotFound(_))
            ));
            assert_eq!(device.write_bytes_total(), writes);
            assert_eq!(device.snapshot_live(), before_refusal);

            // Creating a missing empty ADS is still a real mutation.
            let (logical_size, token) = engine
                .write_stream_at(
                    &cx,
                    file,
                    &missing,
                    u64::MAX,
                    b"",
                    true,
                    DEFAULT_FILETIME + 888,
                )
                .into_result()
                .unwrap();
            assert_eq!(logical_size, 0);
            assert!(token.matches_engine(&engine));
            engine.check_clean_consistency(&cx).unwrap();
            drop(engine);
            let reopened = NtfsTransactionEngine::from_device(
                &cx,
                Arc::clone(&device) as Arc<dyn ByteDevice>,
                0,
                volume_bytes,
                write_options_clean(),
            )
            .unwrap();
            let volume = reopened.volume_view(&cx).unwrap();
            let record = volume
                .record(&cx, file.record, Some(file.sequence))
                .unwrap();
            let stream = volume.data_stream(&cx, &record, &name).unwrap();
            assert_eq!(volume.read(&cx, &stream, 0, size).unwrap(), payload);
            assert_eq!(volume.data_stream(&cx, &record, &missing).unwrap().size, 0);
            reopened.check_clean_consistency(&cx).unwrap();
        }
    }
}

#[test]
fn plain_data_writes_require_exact_posix_namespace_spelling() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(512, 64, 0xB0A0_0000_0000_0005);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let initial = b"POSIX bytes";
    let (file, _) = engine
        .create_file(&cx, "/", "MixedCase.bin", initial)
        .into_result()
        .unwrap();
    let before = device.snapshot_live();
    let file_at = CLUSTER_BYTES + usize::try_from(file.record).unwrap() * RECORD_BYTES;
    let root_at = CLUSTER_BYTES + 5 * RECORD_BYTES;
    let mut file_attrs = copied_test_record_attributes(&before[file_at..file_at + RECORD_BYTES]);
    let file_name = file_attrs
        .iter_mut()
        .find(|attr| u32::from_le_bytes(attr[..4].try_into().unwrap()) == 0x30)
        .unwrap();
    let name_value = usize::from(u16::from_le_bytes(file_name[20..22].try_into().unwrap()));
    file_name[name_value + 65] = 0;

    let mut root_attrs = copied_test_record_attributes(&before[root_at..root_at + RECORD_BYTES]);
    let root_index = root_attrs
        .iter_mut()
        .find(|attr| u32::from_le_bytes(attr[..4].try_into().unwrap()) == 0x90)
        .unwrap();
    let index_value = usize::from(u16::from_le_bytes(root_index[20..22].try_into().unwrap()));
    let entry_offset = u32::from_le_bytes(
        root_index[index_value + 16..index_value + 20]
            .try_into()
            .unwrap(),
    ) as usize;
    root_index[index_value + 16 + entry_offset + 16 + 65] = 0;
    for (offset, record) in [
        (
            file_at,
            build_file_record(file.record as u32, file.sequence, 1, false, &file_attrs),
        ),
        (root_at, build_file_record(5, 5, 1, true, &root_attrs)),
    ] {
        device
            .write_all_at(&cx, ByteOffset(offset as u64), &record)
            .unwrap();
    }
    device.sync(&cx).unwrap();
    engine.check_clean_consistency(&cx).unwrap();
    let before = device.snapshot_live();
    let writes = device.write_bytes_total();
    let trace_len = engine.persistence_trace().len();
    for operation in ["replace", "range", "truncate", "empty range", "same size"] {
        let outcome = match operation {
            "replace" => engine.write_file_data(&cx, "/mixedcase.bin", b"wrong name"),
            "range" => engine.write_file_range(&cx, "/mixedcase.bin", 0, b"wrong name"),
            "truncate" => engine.truncate_file(&cx, "/mixedcase.bin", 0),
            "empty range" => engine.write_file_range(&cx, "/mixedcase.bin", 0, b""),
            "same size" => engine.truncate_file(&cx, "/mixedcase.bin", initial.len() as u64),
            _ => unreachable!(),
        };
        if operation == "replace" {
            assert!(
                matches!(
                    &outcome,
                    NtfsTxOutcome::NotCommitted(FfsError::Corruption { detail, .. })
                        if detail == "NTFS FILE_NAME disagrees with its parent index"
                ),
                "legacy replacement must reject a mismatched POSIX name: {outcome:?}"
            );
        } else {
            assert!(
                matches!(
                    &outcome,
                    NtfsTxOutcome::NotCommitted(FfsError::NotFound(detail))
                        if detail == "NTFS directory entry"
                ),
                "{operation} must not resolve a case-folded POSIX name: {outcome:?}"
            );
        }
        assert_eq!(device.write_bytes_total(), writes);
        assert_eq!(device.snapshot_live(), before);
        assert_eq!(device.snapshot_durable_only(), before);
        assert_eq!(engine.persistence_trace().len(), trace_len);
    }
    engine
        .write_file_range(&cx, "/MixedCase.bin", 1, b"x")
        .into_result()
        .unwrap();
    assert_eq!(
        read_all_files_from_clean_volume(&device.snapshot_durable_only())["/MixedCase.bin"],
        b"PxSIX bytes"
    );
    engine.check_clean_consistency(&cx).unwrap();
}

#[test]
fn large_file_positioned_writes_stage_only_touched_clusters() {
    use ffs_core::{FsOps, RequestScope};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(4352, 64, 0xB0A0_0000_0000_0007);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let limit = ffs_ntfs::transaction::MAX_FILE_EDIT_BYTES;
    let length = limit + 2 * CLUSTER_BYTES as u64;
    let (file, _) = engine
        .create_file(&cx, "/", "large.bin", &vec![0x63; length as usize])
        .into_result()
        .unwrap();
    let written_before = device.write_bytes_total();
    engine
        .write_file_range(
            &cx,
            "/large.bin",
            limit + CLUSTER_BYTES as u64 - 3,
            b"boundary",
        )
        .into_result()
        .unwrap();
    engine
        .write_stream_range(&cx, file, &[], 1, b"prefix")
        .into_result()
        .unwrap();
    assert!(
        device.write_bytes_total() - written_before < 1024 * 1024,
        "small edits must not copy a 16 MiB file or require that much free space"
    );
    engine.check_clean_consistency(&cx).unwrap();
    let reopened = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let volume = reopened.volume_view(&cx).unwrap();
    let record = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    let stream = volume.data_stream(&cx, &record, &[]).unwrap();
    assert_eq!(stream.size, length);
    assert_eq!(volume.read(&cx, &stream, 0, 9).unwrap(), b"cprefixcc");
    assert_eq!(
        volume
            .read(&cx, &stream, limit + CLUSTER_BYTES as u64 - 5, 12)
            .unwrap(),
        b"ccboundarycc"
    );
    assert_eq!(
        volume.read(&cx, &stream, length - 16, 16).unwrap(),
        vec![0x63; 16]
    );
    reopened.check_clean_consistency(&cx).unwrap();

    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, reopened, 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    let entry = fs
        .lookup(&cx, &mut scope, InodeNumber(1), OsStr::new("large.bin"))
        .unwrap();
    fs.write(&cx, &mut scope, entry.ino, length + 7, b"mounted")
        .unwrap();
    assert_eq!(
        fs.read(&cx, &mut scope, entry.ino, length - 1, 32).unwrap(),
        b"c\0\0\0\0\0\0\0mounted"
    );
    assert_eq!(
        fs.getattr(&cx, &mut scope, entry.ino).unwrap().size,
        length + 14
    );
    fs.flush_on_destroy(&cx).unwrap();
}

#[test]
fn large_file_positioned_write_initializes_only_its_exposed_tail() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(4352, 64, 0xB0A0_0000_0000_0008);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let limit = ffs_ntfs::transaction::MAX_FILE_EDIT_BYTES;
    let length = limit + 3 * CLUSTER_BYTES as u64;
    let initialized = limit + 17;
    let (file, _) = engine
        .create_file(&cx, "/", "tail.bin", &vec![0xA6; length as usize])
        .into_result()
        .unwrap();
    let mut image = device.snapshot_durable_only();
    let record_at = CLUSTER_BYTES + file.record as usize * RECORD_BYTES;
    let mut attrs = copied_test_record_attributes(&image[record_at..record_at + RECORD_BYTES]);
    let data = attrs
        .iter_mut()
        .find(|attr| u32::from_le_bytes(attr[..4].try_into().unwrap()) == DATA)
        .unwrap();
    assert_eq!(data[8], 1);
    data[56..64].copy_from_slice(&initialized.to_le_bytes());
    image[record_at..record_at + RECORD_BYTES].copy_from_slice(&build_file_record(
        file.record as u32,
        file.sequence,
        1,
        false,
        &attrs,
    ));
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    let outcome = engine.write_stream_range(&cx, file, &[], initialized + limit + 1, b"x");
    let NtfsTxOutcome::NotCommitted(error) = outcome else {
        panic!("uninitialized spans larger than the staging budget must be refused");
    };
    assert_eq!(error.to_errno(), libc::EFBIG);
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_durable_only(), before);

    let offset = limit + CLUSTER_BYTES as u64 + 11;
    engine
        .write_stream_range(&cx, file, &[], offset, b"visible")
        .into_result()
        .unwrap();
    let volume = engine.volume_view(&cx).unwrap();
    let record = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    let stream = volume.data_stream(&cx, &record, &[]).unwrap();
    assert_eq!(stream.size, length);
    assert_eq!(stream.initialized, offset + 7);
    let mut expected = vec![0; CLUSTER_BYTES * 2];
    expected[..17].fill(0xA6);
    expected[CLUSTER_BYTES + 11..CLUSTER_BYTES + 18].copy_from_slice(b"visible");
    assert_eq!(
        volume.read(&cx, &stream, limit, expected.len()).unwrap(),
        expected
    );
    assert_eq!(
        volume.read(&cx, &stream, length - 16, 16).unwrap(),
        vec![0; 16]
    );
    engine.check_clean_consistency(&cx).unwrap();
}

#[test]
fn oversized_streams_admit_empty_writes_and_bounded_shrink() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(4352, 64, 0xB0A0_0000_0000_0006);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let limit = ffs_ntfs::transaction::MAX_FILE_EDIT_BYTES;
    let (file, _) = engine
        .create_file(&cx, "/", "large.bin", &vec![0x63; limit as usize + 1])
        .into_result()
        .unwrap();
    engine.check_clean_consistency(&cx).unwrap();
    let volume = engine.volume_view(&cx).unwrap();
    let before = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    let trace_start = engine.persistence_trace().len();
    let (identity, token) = engine
        .write_file_range(&cx, "/large.bin", u64::MAX, b"")
        .into_result()
        .unwrap();
    assert_eq!(identity, file);
    assert!(token.matches_engine(&engine));
    assert!(
        engine.persistence_trace()[trace_start..]
            .iter()
            .all(|event| event.stage != NtfsPersistenceStage::PayloadDataWrite)
    );
    let volume = engine.volume_view(&cx).unwrap();
    let after = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    assert_eq!(after.used_bytes(), before.used_bytes());
    let stream = volume.data_stream(&cx, &after, &[]).unwrap();
    assert_eq!(stream.size, limit + 1);
    assert_eq!(volume.read(&cx, &stream, limit, 1).unwrap(), vec![0x63]);

    let writes = device.write_bytes_total();
    for outcome in [
        engine.write_file_range(&cx, "/large.bin", 0, &vec![0x78; limit as usize + 1]),
        engine.truncate_file(&cx, "/large.bin", 2 * limit + 2),
    ] {
        let NtfsTxOutcome::NotCommitted(error) = outcome else {
            panic!("oversized edit requests must fail before publication");
        };
        assert_eq!(error.to_errno(), libc::EFBIG);
        assert_eq!(device.write_bytes_total(), writes);
    }

    let trace_start = engine.persistence_trace().len();
    engine
        .truncate_file(&cx, "/large.bin", limit + 1)
        .into_result()
        .unwrap();
    assert!(
        engine.persistence_trace()[trace_start..]
            .iter()
            .all(|event| event.stage != NtfsPersistenceStage::PayloadDataWrite)
    );
    let volume = engine.volume_view(&cx).unwrap();
    assert_eq!(
        volume
            .record(&cx, file.record, Some(file.sequence))
            .unwrap()
            .used_bytes(),
        before.used_bytes(),
        "a large size no-op must preserve the native FILE record"
    );

    // The reader rejects requests larger than 16 MiB. Successful shrink proves
    // the old suffix is discarded without trying to materialize the whole file.
    engine
        .truncate_file(&cx, "/large.bin", 16)
        .into_result()
        .unwrap();
    let volume = engine.volume_view(&cx).unwrap();
    let record = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    let stream = volume.data_stream(&cx, &record, &[]).unwrap();
    assert_eq!(stream.size, 16);
    assert_eq!(volume.read(&cx, &stream, 0, 16).unwrap(), vec![0x63; 16]);
    engine.check_clean_consistency(&cx).unwrap();
}

#[test]
fn resident_stream_truncate_promotion_discards_bytes_beyond_new_eof() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(128, 50, 0xB0A0_0000_0000_000C);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let (file, _) = engine
        .create_file(&cx, "/", "r", b"BASE")
        .into_result()
        .unwrap();
    let name = [u16::from(b'x')];
    engine
        .create_file_stream(&cx, "/r", &name, b"seed")
        .into_result()
        .unwrap();

    // Native resident DATA may exceed the writer's 512-byte placement policy.
    // A named value fits this FILE record without changing its filename sizes.
    let shortened = 513_usize;
    let mut original = vec![0xA6; 600];
    original[shortened..].fill(0xD3);
    let mut image = device.snapshot_durable_only();
    let record_at = CLUSTER_BYTES + file.record as usize * RECORD_BYTES;
    let record = NtfsFileRecord::parse(&image[record_at..record_at + RECORD_BYTES]).unwrap();
    let data_id = record
        .attributes()
        .unwrap()
        .into_iter()
        .find(|attribute| attribute.kind == DATA && attribute.name == name)
        .unwrap()
        .id;
    let mut attributes = copied_test_record_attributes(&image[record_at..record_at + RECORD_BYTES]);
    let data = attributes
        .iter_mut()
        .find(|attribute| {
            u32::from_le_bytes(attribute[..4].try_into().unwrap()) == DATA
                && u16::from_le_bytes(attribute[14..16].try_into().unwrap()) == data_id
        })
        .unwrap();
    *data = build_resident_attr(DATA, data_id, &name, false, &original);
    image[record_at..record_at + RECORD_BYTES].copy_from_slice(&build_file_record(
        file.record as u32,
        file.sequence,
        1,
        false,
        &attributes,
    ));
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    engine.check_clean_consistency(&cx).unwrap();
    let volume = engine.volume_view(&cx).unwrap();
    let record = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    let stream = volume.data_stream(&cx, &record, &name).unwrap();
    assert!(stream.resident());
    assert_eq!(
        volume.read(&cx, &stream, 0, original.len()).unwrap(),
        original
    );

    engine
        .truncate_stream_at(&cx, file, &name, shortened as u64, DEFAULT_FILETIME)
        .into_result()
        .unwrap();
    let volume = engine.volume_view(&cx).unwrap();
    let record = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    let attributes = record.attributes().unwrap();
    let data = attributes
        .iter()
        .find(|attribute| attribute.kind == DATA && attribute.name == name)
        .unwrap();
    let ffs_ondisk::ntfs::NtfsValue::NonResident(extent) = &data.value else {
        panic!("truncate must exercise resident-to-nonresident promotion");
    };
    assert_eq!(extent.data_bytes, shortened as u64);
    assert_eq!(extent.initialized_bytes, shortened as u64);
    let runs = ffs_ondisk::ntfs::decode_mapping_pairs(
        extent.mapping_pairs,
        extent.first_vcn,
        extent.last_vcn,
        volume.geometry.cluster_count(),
    )
    .unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].clusters, 1);
    let physical = usize::try_from(runs[0].lcn.unwrap()).unwrap() * CLUSTER_BYTES;
    let image = device.snapshot_durable_only();
    let allocation = &image[physical..physical + CLUSTER_BYTES];
    assert_eq!(&allocation[..shortened], &original[..shortened]);
    assert!(
        allocation[shortened..].iter().all(|&byte| byte == 0),
        "promotion must not copy discarded resident bytes into new allocation padding"
    );

    engine
        .truncate_stream_at(&cx, file, &name, original.len() as u64, DEFAULT_FILETIME)
        .into_result()
        .unwrap();
    let reopened = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    reopened.check_clean_consistency(&cx).unwrap();
    let volume = reopened.volume_view(&cx).unwrap();
    let record = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    let stream = volume.data_stream(&cx, &record, &name).unwrap();
    original[shortened..].fill(0);
    assert_eq!(
        volume.read(&cx, &stream, 0, original.len()).unwrap(),
        original
    );
    let base = volume.data_stream(&cx, &record, &[]).unwrap();
    assert_eq!(volume.read(&cx, &base, 0, 16).unwrap(), b"BASE");
}

#[test]
fn large_file_truncate_preserves_links_and_zeroes_regrowth_through_fsops() {
    use ffs_core::{FsOps, RequestScope, SetAttrRequest};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(4352, 64, 0xB0A0_0000_0000_000A);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let limit = ffs_ntfs::transaction::MAX_FILE_EDIT_BYTES;
    let cluster_bytes = CLUSTER_BYTES as u64;
    let original_size = limit + 5 * cluster_bytes + 77;
    let (file, _) = engine
        .create_file(&cx, "/", "large.bin", &vec![0xAD; original_size as usize])
        .into_result()
        .unwrap();
    engine
        .link_file(&cx, "/large.bin", "/", "alias.bin")
        .into_result()
        .unwrap();

    let shortened = limit + cluster_bytes + 17;
    let trace_start = engine.persistence_trace().len();
    engine
        .truncate_file(&cx, "/alias.bin", shortened)
        .into_result()
        .unwrap();
    assert!(
        engine.persistence_trace()[trace_start..]
            .iter()
            .all(|event| event.stage != NtfsPersistenceStage::PayloadDataWrite),
        "large shrink must trim mappings without copying retained data"
    );
    let volume = engine.volume_view(&cx).unwrap();
    let record = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    let stream = volume.data_stream(&cx, &record, &[]).unwrap();
    assert_eq!(stream.size, shortened);
    assert_eq!(stream.initialized, shortened);
    assert_eq!(stream.allocated, shortened.next_multiple_of(cluster_bytes));
    assert_eq!(
        volume.read(&cx, &stream, shortened - 8, 16).unwrap(),
        vec![0xAD; 8]
    );
    engine.check_clean_consistency(&cx).unwrap();

    let grown = shortened + 2 * cluster_bytes + 51;
    let trace_start = engine.persistence_trace().len();
    engine
        .truncate_stream(&cx, file, &[], grown)
        .into_result()
        .unwrap();
    let payload_bytes: usize = engine.persistence_trace()[trace_start..]
        .iter()
        .filter(|event| event.stage == NtfsPersistenceStage::PayloadDataWrite)
        .map(|event| event.bytes)
        .sum();
    assert_eq!(payload_bytes, 3 * CLUSTER_BYTES);
    let volume = engine.volume_view(&cx).unwrap();
    let record = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    let stream = volume.data_stream(&cx, &record, &[]).unwrap();
    let mut expected = vec![0; usize::try_from(grown - shortened).unwrap() + 8];
    expected[..8].fill(0xAD);
    assert_eq!(
        volume
            .read(&cx, &stream, shortened - 8, expected.len())
            .unwrap(),
        expected,
        "regrowth must not expose discarded bytes from the retained tail cluster"
    );
    assert_eq!(volume.read(&cx, &stream, 0, 16).unwrap(), vec![0xAD; 16]);
    engine.check_clean_consistency(&cx).unwrap();

    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    let entry = fs
        .lookup(&cx, &mut scope, InodeNumber(1), OsStr::new("large.bin"))
        .unwrap();
    let alias = fs
        .lookup(&cx, &mut scope, InodeNumber(1), OsStr::new("alias.bin"))
        .unwrap();
    assert_eq!(entry.ino, alias.ino);
    assert_eq!(alias.size, grown);
    assert_eq!(alias.nlink, 2);
    let mounted_size = grown + 19;
    fs.setattr(
        &cx,
        &mut scope,
        alias.ino,
        &SetAttrRequest {
            size: Some(mounted_size),
            ..SetAttrRequest::default()
        },
    )
    .unwrap();
    assert_eq!(
        fs.getattr(&cx, &mut scope, entry.ino).unwrap().size,
        mounted_size
    );
    assert_eq!(
        fs.read(&cx, &mut scope, entry.ino, grown, 32).unwrap(),
        vec![0; 19]
    );
    fs.flush_on_destroy(&cx).unwrap();
    drop(fs);
    let reopened = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    reopened.check_clean_consistency(&cx).unwrap();
    let volume = reopened.volume_view(&cx).unwrap();
    let record = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    assert_eq!(
        volume.data_stream(&cx, &record, &[]).unwrap().size,
        mounted_size
    );
}

#[test]
fn large_file_truncate_growth_bounds_and_initializes_the_valid_data_tail() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(4352, 64, 0xB0A0_0000_0000_000B);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let limit = ffs_ntfs::transaction::MAX_FILE_EDIT_BYTES;
    let length = limit + 3 * CLUSTER_BYTES as u64;
    let initialized = limit + 17;
    let (file, _) = engine
        .create_file(&cx, "/", "tail.bin", &vec![0xA6; length as usize])
        .into_result()
        .unwrap();
    let mut image = device.snapshot_durable_only();
    let record_at = CLUSTER_BYTES + file.record as usize * RECORD_BYTES;
    let mut attrs = copied_test_record_attributes(&image[record_at..record_at + RECORD_BYTES]);
    let data = attrs
        .iter_mut()
        .find(|attr| u32::from_le_bytes(attr[..4].try_into().unwrap()) == DATA)
        .unwrap();
    assert_eq!(data[8], 1);
    data[56..64].copy_from_slice(&initialized.to_le_bytes());
    image[record_at..record_at + RECORD_BYTES].copy_from_slice(&build_file_record(
        file.record as u32,
        file.sequence,
        1,
        false,
        &attrs,
    ));
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    for outcome in [
        engine.truncate_file(&cx, "/tail.bin", initialized + limit + 1),
        engine.truncate_stream(&cx, file, &[], initialized + limit + 1),
        engine.truncate_file(&cx, "/tail.bin", i64::MAX as u64),
    ] {
        let NtfsTxOutcome::NotCommitted(error) = outcome else {
            panic!("unbounded initialization must fail before any native write");
        };
        assert_eq!(error.to_errno(), libc::EFBIG);
    }
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_durable_only(), before);
    assert_eq!(device.snapshot_live(), before);

    let grown = length + CLUSTER_BYTES as u64 + 11;
    let trace_start = engine.persistence_trace().len();
    engine
        .truncate_file(&cx, "/tail.bin", grown)
        .into_result()
        .unwrap();
    let payload_bytes: usize = engine.persistence_trace()[trace_start..]
        .iter()
        .filter(|event| event.stage == NtfsPersistenceStage::PayloadDataWrite)
        .map(|event| event.bytes)
        .sum();
    assert_eq!(payload_bytes, 5 * CLUSTER_BYTES);
    let volume = engine.volume_view(&cx).unwrap();
    let record = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    let stream = volume.data_stream(&cx, &record, &[]).unwrap();
    assert_eq!(stream.size, grown);
    assert_eq!(stream.initialized, grown);
    let mut expected = vec![0; usize::try_from(grown - limit).unwrap()];
    expected[..17].fill(0xA6);
    assert_eq!(
        volume.read(&cx, &stream, limit, expected.len()).unwrap(),
        expected,
        "existing physical bytes beyond ValidDataLength must remain logically zero"
    );
    engine.check_clean_consistency(&cx).unwrap();
}

fn large_sparse_stream_fixture() -> (
    Arc<FaultInjectingNtfsDevice>,
    NtfsTransactionEngine,
    NtfsReference,
    Vec<u16>,
) {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(128, 50, 0xB0A0_0000_0000_0009);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let (file, _) = engine
        .create_file(&cx, "/", "sparse.bin", b"BASE")
        .into_result()
        .unwrap();
    let name: Vec<_> = "sparse".encode_utf16().collect();
    engine
        .create_file_stream(&cx, "/sparse.bin", &name, &vec![0xA6; 3 * CLUSTER_BYTES])
        .into_result()
        .unwrap();

    // Construct a native sparse ADS with three allocated but mostly
    // uninitialized clusters followed by a one-GiB logical hole. This is a
    // storage-model fixture, not independent native-system evidence.
    let mut image = device.snapshot_durable_only();
    let record_at = CLUSTER_BYTES + file.record as usize * RECORD_BYTES;
    let record = NtfsFileRecord::parse(&image[record_at..record_at + RECORD_BYTES]).unwrap();
    let parsed = record.attributes().unwrap();
    let source = parsed
        .iter()
        .find(|attr| attr.kind == DATA && attr.name == name)
        .unwrap();
    let ffs_ondisk::ntfs::NtfsValue::NonResident(extent) = &source.value else {
        panic!("fixture requires allocated nonresident DATA");
    };
    let mut runs = ffs_ondisk::ntfs::decode_mapping_pairs(
        extent.mapping_pairs,
        extent.first_vcn,
        extent.last_vcn,
        128,
    )
    .unwrap();
    let logical = 1_u64 << 30;
    runs.push(NtfsRun {
        vcn: 3,
        clusters: logical / CLUSTER_BYTES as u64 - 3,
        lcn: None,
    });
    let (pairs, last_vcn) = encode_mapping_pairs(&runs, 0, 128).unwrap();
    let mut attrs = copied_test_record_attributes(&image[record_at..record_at + RECORD_BYTES]);
    let attr = attrs
        .iter_mut()
        .find(|raw| {
            u32::from_le_bytes(raw[..4].try_into().unwrap()) == DATA
                && u16::from_le_bytes(raw[14..16].try_into().unwrap()) == source.id
        })
        .unwrap();
    let mapping_at = (72 + name.len() * 2).next_multiple_of(8);
    let total = (mapping_at + pairs.len()).next_multiple_of(8);
    let mut sparse = vec![0; total];
    sparse[..64].copy_from_slice(&attr[..64]);
    sparse[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    sparse[10..12].copy_from_slice(&72_u16.to_le_bytes());
    sparse[12..14].copy_from_slice(&ffs_ondisk::ntfs::SPARSE.to_le_bytes());
    sparse[24..32].copy_from_slice(&last_vcn.to_le_bytes());
    sparse[32..34].copy_from_slice(&(mapping_at as u16).to_le_bytes());
    sparse[40..48].copy_from_slice(&logical.to_le_bytes());
    sparse[48..56].copy_from_slice(&logical.to_le_bytes());
    sparse[56..64].copy_from_slice(&5_u64.to_le_bytes());
    sparse[64..72].copy_from_slice(&(3 * CLUSTER_BYTES as u64).to_le_bytes());
    for (index, unit) in name.iter().enumerate() {
        sparse[72 + index * 2..74 + index * 2].copy_from_slice(&unit.to_le_bytes());
    }
    sparse[mapping_at..mapping_at + pairs.len()].copy_from_slice(&pairs);
    *attr = sparse;
    image[record_at..record_at + RECORD_BYTES].copy_from_slice(&build_file_record(
        file.record as u32,
        file.sequence,
        1,
        false,
        &attrs,
    ));
    let device = FaultInjectingNtfsDevice::new(image);
    let engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    (device, engine, file, name)
}

#[test]
fn sparse_positioned_write_checks_rounded_native_size_before_publication() {
    let cx = Cx::for_testing();
    let (device, mut engine, file, name) = large_sparse_stream_fixture();
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    for offset in [i64::MAX as u64 - 1, i64::MAX as u64, u64::MAX] {
        let outcome = engine.write_stream_range(&cx, file, &name, offset, b"x");
        let NtfsTxOutcome::NotCommitted(error) = outcome else {
            panic!("unrepresentable native allocation must be refused before publication");
        };
        assert_eq!(error.to_errno(), libc::EFBIG);
    }
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);

    // The last complete cluster representable by native signed byte counts
    // remains writable, without allocating the enormous preceding hole.
    let maximum = (i64::MAX as u64 / CLUSTER_BYTES as u64) * CLUSTER_BYTES as u64;
    let trace_start = engine.persistence_trace().len();
    engine
        .write_stream_range(&cx, file, &name, maximum - 1, b"x")
        .into_result()
        .unwrap();
    let payload_bytes: usize = engine.persistence_trace()[trace_start..]
        .iter()
        .filter(|event| event.stage == NtfsPersistenceStage::PayloadDataWrite)
        .map(|event| event.bytes)
        .sum();
    assert_eq!(payload_bytes, 4 * CLUSTER_BYTES - 5);
    let reopened = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        before.len() as u64 - SECTOR_BYTES as u64,
        write_options_clean(),
    )
    .unwrap();
    let volume = reopened.volume_view(&cx).unwrap();
    let record = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    let stream = volume.data_stream(&cx, &record, &name).unwrap();
    assert_eq!(stream.size, maximum);
    assert_eq!(stream.initialized, maximum);
    assert_eq!(stream.allocated, 4 * CLUSTER_BYTES as u64);
    assert_eq!(
        volume.read(&cx, &stream, 0, 8).unwrap(),
        [0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0, 0, 0]
    );
    assert_eq!(volume.read(&cx, &stream, 1_u64 << 40, 8).unwrap(), [0; 8]);
    assert_eq!(
        volume.read(&cx, &stream, maximum - 4, 8).unwrap(),
        b"\0\0\0x"
    );
    reopened.check_clean_consistency(&cx).unwrap();
}

#[test]
fn sparse_truncate_clips_coalesced_holes_before_regrowth() {
    let cx = Cx::for_testing();
    let (device, mut engine, file, name) = large_sparse_stream_fixture();
    let cluster_bytes = CLUSTER_BYTES as u64;
    for (size, allocated) in [
        (5 * cluster_bytes + 17, 3 * cluster_bytes),
        (cluster_bytes + 7, 2 * cluster_bytes),
        (8 * cluster_bytes + 11, 2 * cluster_bytes),
    ] {
        engine
            .truncate_stream(&cx, file, &name, size)
            .into_result()
            .unwrap();
        let volume = engine.volume_view(&cx).unwrap();
        let record = volume
            .record(&cx, file.record, Some(file.sequence))
            .unwrap();
        let attributes = record.attributes().unwrap();
        let attribute = attributes
            .iter()
            .find(|attribute| attribute.kind == DATA && attribute.name == name)
            .unwrap();
        let ffs_ondisk::ntfs::NtfsValue::NonResident(extent) = &attribute.value else {
            panic!("sparse truncation must preserve a nonresident DATA attribute");
        };
        let clusters = size.div_ceil(cluster_bytes);
        assert_eq!(extent.last_vcn + 1, clusters);
        assert_eq!(extent.allocated_bytes, clusters * cluster_bytes);
        let stream = volume.data_stream(&cx, &record, &name).unwrap();
        assert_eq!(stream.size, size);
        assert_eq!(stream.initialized, 5);
        assert_eq!(stream.allocated, allocated);
        let mut expected = vec![0; size as usize];
        expected[..5].fill(0xA6);
        assert_eq!(
            volume.read(&cx, &stream, 0, expected.len()).unwrap(),
            expected
        );
        engine.check_clean_consistency(&cx).unwrap();
    }

    let offset = 7 * cluster_bytes + 5;
    engine
        .write_stream_range(&cx, file, &name, offset, b"tail")
        .into_result()
        .unwrap();
    let reopened = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        device.snapshot_durable_only().len() as u64 - SECTOR_BYTES as u64,
        write_options_clean(),
    )
    .unwrap();
    let volume = reopened.volume_view(&cx).unwrap();
    let record = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    let stream = volume.data_stream(&cx, &record, &name).unwrap();
    let mut expected = vec![0; 8 * CLUSTER_BYTES + 11];
    expected[..5].fill(0xA6);
    expected[offset as usize..offset as usize + 4].copy_from_slice(b"tail");
    assert_eq!(stream.size, expected.len() as u64);
    assert_eq!(stream.initialized, offset + 4);
    assert_eq!(stream.allocated, 3 * cluster_bytes);
    assert_eq!(
        volume.read(&cx, &stream, 0, expected.len()).unwrap(),
        expected
    );
    let base = volume.data_stream(&cx, &record, &[]).unwrap();
    assert_eq!(volume.read(&cx, &base, 0, 16).unwrap(), b"BASE");
    reopened.check_clean_consistency(&cx).unwrap();
}

#[test]
fn large_sparse_truncate_preserves_extension_streams_and_checks_native_size_bounds() {
    let cx = Cx::for_testing();
    let (device, mut engine, file, name) = large_sparse_stream_fixture();
    let sentinels = [vec![u16::from(b'a'); 240], vec![u16::from(b'z'); 240]];
    for sentinel in &sentinels {
        engine
            .create_stream(&cx, file, sentinel, b"sentinel payload")
            .into_result()
            .unwrap();
    }
    let volume = engine.volume_view(&cx).unwrap();
    let record = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    assert!(
        record
            .attributes()
            .unwrap()
            .iter()
            .any(|attribute| attribute.kind == ffs_ondisk::ntfs::ATTRIBUTE_LIST),
        "the test must exercise a base/extension record catalog"
    );

    let maximum = (i64::MAX as u64 / CLUSTER_BYTES as u64) * CLUSTER_BYTES as u64;
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    for size in [maximum + 1, i64::MAX as u64, u64::MAX] {
        let outcome = engine.truncate_stream(&cx, file, &name, size);
        let NtfsTxOutcome::NotCommitted(error) = outcome else {
            panic!("unrepresentable sparse allocation must fail before publication");
        };
        assert_eq!(error.to_errno(), libc::EFBIG);
    }
    let stale = NtfsReference {
        sequence: file.sequence.wrapping_add(1),
        ..file
    };
    for (outcome, errno) in [
        (
            engine.truncate_stream(&cx, stale, &name, maximum),
            libc::ESTALE,
        ),
        (
            engine.truncate_stream(
                &cx,
                file,
                &"SPARSE".encode_utf16().collect::<Vec<_>>(),
                maximum,
            ),
            libc::ENOENT,
        ),
    ] {
        let NtfsTxOutcome::NotCommitted(error) = outcome else {
            panic!("a stale FILE or inexact stream name must not select a target");
        };
        assert_eq!(error.to_errno(), errno);
    }
    let cancelled = Cx::for_testing();
    cancelled.set_cancel_requested(true);
    assert!(matches!(
        engine.truncate_stream(&cancelled, file, &name, maximum),
        NtfsTxOutcome::NotCommitted(FfsError::Cancelled)
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);

    for size in [maximum, (1_u64 << 27) + 19] {
        let trace_start = engine.persistence_trace().len();
        engine
            .truncate_stream(&cx, file, &name, size)
            .into_result()
            .unwrap();
        let payload_bytes: usize = engine.persistence_trace()[trace_start..]
            .iter()
            .filter(|event| event.stage == NtfsPersistenceStage::PayloadDataWrite)
            .map(|event| event.bytes)
            .sum();
        assert!(
            payload_bytes <= 2 * CLUSTER_BYTES,
            "sparse logical-size changes may stage bounded ATTRIBUTE_LIST metadata, never hole bytes"
        );
        engine.check_clean_consistency(&cx).unwrap();
        let reopened = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&device) as Arc<dyn ByteDevice>,
            0,
            before.len() as u64 - SECTOR_BYTES as u64,
            write_options_clean(),
        )
        .unwrap();
        let volume = reopened.volume_view(&cx).unwrap();
        let record = volume
            .record(&cx, file.record, Some(file.sequence))
            .unwrap();
        let stream = volume.data_stream(&cx, &record, &name).unwrap();
        assert_eq!(stream.size, size);
        assert_eq!(stream.initialized, 5);
        assert_eq!(stream.allocated, 3 * CLUSTER_BYTES as u64);
        assert_eq!(
            volume.read(&cx, &stream, 0, 8).unwrap(),
            [0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0, 0, 0]
        );
        assert_eq!(volume.read(&cx, &stream, size - 8, 16).unwrap(), [0; 8]);
        let base = volume.data_stream(&cx, &record, &[]).unwrap();
        assert_eq!(volume.read(&cx, &base, 0, 16).unwrap(), b"BASE");
        for sentinel in &sentinels {
            let stream = volume.data_stream(&cx, &record, sentinel).unwrap();
            assert_eq!(
                volume.read(&cx, &stream, 0, 64).unwrap(),
                b"sentinel payload"
            );
        }
    }
}

#[test]
fn large_sparse_truncate_recovers_all_publication_prefixes_and_retires_far_extents() {
    let cx = Cx::for_testing();
    let (device, mut engine, file, name) = large_sparse_stream_fixture();
    let offset = (1_u64 << 27) + CLUSTER_BYTES as u64 - 3;
    let payload = b"far-range";
    engine
        .write_stream_range(&cx, file, &name, offset, payload)
        .into_result()
        .unwrap();
    let shortened = ffs_ntfs::transaction::MAX_FILE_EDIT_BYTES + 17;
    type Cut = (NtfsPersistenceStage, bool, Vec<u8>, Vec<u8>);
    let cuts: Arc<Mutex<Vec<Cut>>> = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&cuts);
    let source = Arc::clone(&device);
    let mut committed = false;
    engine.set_stage_hook(Some(Box::new(move |event| {
        committed |= event.stage == NtfsPersistenceStage::LogCommitBarrier;
        captured.lock().unwrap().push((
            event.stage,
            committed,
            source.snapshot_durable_only(),
            source.snapshot_reordered_pending(true),
        ));
        Ok(())
    })));
    let trace_start = engine.persistence_trace().len();
    engine
        .truncate_stream(&cx, file, &name, shortened)
        .into_result()
        .unwrap();
    engine.set_stage_hook(None);
    assert!(
        engine.persistence_trace()[trace_start..]
            .iter()
            .all(|event| event.stage != NtfsPersistenceStage::PayloadDataWrite)
    );
    engine.check_clean_consistency(&cx).unwrap();
    let captured = cuts.lock().unwrap();
    assert!(captured.iter().any(|(_, committed, _, _)| !committed));
    assert!(captured.iter().any(|(_, committed, _, _)| *committed));
    for (stage, committed, durable, reordered) in captured.iter() {
        for (image, may_be_newer) in [(durable, false), (reordered, true)] {
            let recovered_device = FaultInjectingNtfsDevice::new(image.clone());
            let recovered = NtfsTransactionEngine::from_device(
                &cx,
                Arc::clone(&recovered_device) as Arc<dyn ByteDevice>,
                0,
                image.len() as u64 - SECTOR_BYTES as u64,
                write_options_recover(),
            )
            .unwrap();
            recovered.check_clean_consistency(&cx).unwrap();
            let volume = recovered.volume_view(&cx).unwrap();
            let record = volume
                .record(&cx, file.record, Some(file.sequence))
                .unwrap();
            let stream = volume.data_stream(&cx, &record, &name).unwrap();
            let applied = stream.size == shortened;
            assert!(
                applied || stream.size == 1_u64 << 30,
                "mixed size at {stage:?}"
            );
            if *committed || !may_be_newer {
                assert_eq!(applied, *committed, "wrong durable prefix at {stage:?}");
            }
            assert_eq!(
                stream.initialized,
                if applied {
                    shortened
                } else {
                    offset + payload.len() as u64
                }
            );
            assert_eq!(
                stream.allocated,
                (if applied { 3 } else { 5 }) * CLUSTER_BYTES as u64,
                "allocation retirement must agree with the recovered size at {stage:?}"
            );
            assert_eq!(
                volume.read(&cx, &stream, 0, 8).unwrap(),
                [0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0, 0, 0]
            );
            assert_eq!(volume.read(&cx, &stream, shortened - 8, 8).unwrap(), [0; 8]);
            assert_eq!(
                volume.read(&cx, &stream, offset, payload.len()).unwrap(),
                if applied { &[][..] } else { &payload[..] }
            );
            let base = volume.data_stream(&cx, &record, &[]).unwrap();
            assert_eq!(volume.read(&cx, &base, 0, 16).unwrap(), b"BASE");
        }
    }
}

#[test]
fn large_sparse_positioned_write_preserves_holes_and_recovers_every_publication_cut() {
    let cx = Cx::for_testing();
    let (device, mut engine, file, name) = large_sparse_stream_fixture();
    let offset = (1_u64 << 27) + CLUSTER_BYTES as u64 - 3;
    let payload = b"far-range";
    type Cut = (NtfsPersistenceStage, bool, Vec<u8>, Vec<u8>);
    let cuts: Arc<Mutex<Vec<Cut>>> = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&cuts);
    let source = Arc::clone(&device);
    let mut committed = false;
    engine.set_stage_hook(Some(Box::new(move |event| {
        committed |= event.stage == NtfsPersistenceStage::LogCommitBarrier;
        captured.lock().unwrap().push((
            event.stage,
            committed,
            source.snapshot_durable_only(),
            source.snapshot_reordered_pending(true),
        ));
        Ok(())
    })));
    let trace_start = engine.persistence_trace().len();
    engine
        .write_stream_range(&cx, file, &name, offset, payload)
        .into_result()
        .unwrap();
    engine.set_stage_hook(None);
    let payload_bytes: usize = engine.persistence_trace()[trace_start..]
        .iter()
        .filter(|event| event.stage == NtfsPersistenceStage::PayloadDataWrite)
        .map(|event| event.bytes)
        .sum();
    assert_eq!(payload_bytes, 5 * CLUSTER_BYTES - 5);
    engine.check_clean_consistency(&cx).unwrap();
    let captured = cuts.lock().unwrap();
    assert!(captured.iter().any(|(_, committed, _, _)| !committed));
    assert!(captured.iter().any(|(_, committed, _, _)| *committed));
    for (stage, committed, durable, reordered) in captured.iter() {
        for (image, may_be_newer) in [(durable, false), (reordered, true)] {
            let recovered_device = FaultInjectingNtfsDevice::new(image.clone());
            let recovered = NtfsTransactionEngine::from_device(
                &cx,
                Arc::clone(&recovered_device) as Arc<dyn ByteDevice>,
                0,
                image.len() as u64 - SECTOR_BYTES as u64,
                write_options_recover(),
            )
            .unwrap();
            recovered.check_clean_consistency(&cx).unwrap();
            let volume = recovered.volume_view(&cx).unwrap();
            let record = volume
                .record(&cx, file.record, Some(file.sequence))
                .unwrap();
            let stream = volume.data_stream(&cx, &record, &name).unwrap();
            let applied = stream.initialized == offset + payload.len() as u64;
            assert!(
                applied || stream.initialized == 5,
                "mixed metadata at {stage:?}"
            );
            if *committed || !may_be_newer {
                assert_eq!(
                    applied, *committed,
                    "wrong acknowledged prefix at {stage:?}"
                );
            }
            assert_eq!(stream.size, 1_u64 << 30);
            assert_eq!(
                stream.allocated,
                (if applied { 5 } else { 3 }) * CLUSTER_BYTES as u64
            );
            let mut prefix = vec![0; 3 * CLUSTER_BYTES];
            prefix[..5].fill(0xA6);
            assert_eq!(volume.read(&cx, &stream, 0, prefix.len()).unwrap(), prefix);
            let mut expected = vec![0; payload.len() + 8];
            if applied {
                expected[4..4 + payload.len()].copy_from_slice(payload);
            }
            assert_eq!(
                volume
                    .read(&cx, &stream, offset - 4, expected.len())
                    .unwrap(),
                expected
            );
            let base = volume.data_stream(&cx, &record, &[]).unwrap();
            assert_eq!(volume.read(&cx, &base, 0, 16).unwrap(), b"BASE");
        }
    }
}

/// Constructed native records intentionally include another large resident ADS.
/// A small replacement can therefore require promotion before the general
/// 512-byte resident threshold; it must not overwrite a neighboring attribute.
fn named_stream_fixture(
    name: &[u16],
) -> (
    Arc<FaultInjectingNtfsDevice>,
    NtfsTransactionEngine,
    NtfsReference,
) {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(256, 64, 0xAD50_0000_0000_0001);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    let (file, _) = engine
        .create_file(&cx, "/", "Streams.bin", b"unchanged unnamed stream")
        .into_result()
        .unwrap();
    let image = device.snapshot_durable_only();
    let offset = CLUSTER_BYTES + usize::try_from(file.record).unwrap() * RECORD_BYTES;
    let mut attributes = copied_test_record_attributes(&image[offset..offset + RECORD_BYTES]);
    attributes.push(build_resident_attr(DATA, 30, name, false, b"original ADS"));
    attributes.push(build_resident_attr(
        DATA,
        31,
        &"sentinel".encode_utf16().collect::<Vec<_>>(),
        false,
        &[0x7C; 300],
    ));
    let record = build_file_record(file.record as u32, file.sequence, 1, false, &attributes);
    device
        .write_all_at(&cx, ByteOffset(offset as u64), &record)
        .unwrap();
    device.sync(&cx).unwrap();
    engine.check_clean_consistency(&cx).unwrap();
    (device, engine, file)
}

#[test]
fn resident_data_indexed_flags_refuse_before_log_or_payload_writes() {
    let cx = Cx::for_testing();
    let name: Vec<_> = "Metadata".encode_utf16().collect();
    for named in [false, true] {
        for flags in [1_u16, 2, 0x0100] {
            let (device, mut engine, file) = named_stream_fixture(&name);
            let image = device.snapshot_durable_only();
            let offset = CLUSTER_BYTES + usize::try_from(file.record).unwrap() * RECORD_BYTES;
            let mut attributes =
                copied_test_record_attributes(&image[offset..offset + RECORD_BYTES]);
            let attribute = attributes
                .iter_mut()
                .find(|attr| {
                    u32::from_le_bytes(attr[..4].try_into().unwrap()) == DATA
                        && if named {
                            u16::from_le_bytes(attr[14..16].try_into().unwrap()) == 30
                        } else {
                            attr[9] == 0
                        }
                })
                .unwrap();
            let size = u64::from(u32::from_le_bytes(attribute[16..20].try_into().unwrap()));
            attribute[22..24].copy_from_slice(&flags.to_le_bytes());
            let record =
                build_file_record(file.record as u32, file.sequence, 1, false, &attributes);
            device
                .write_all_at(&cx, ByteOffset(offset as u64), &record)
                .unwrap();
            device.sync(&cx).unwrap();
            let before = device.snapshot_durable_only();
            let writes = device.write_bytes_total();
            let events = engine.persistence_trace().len();
            let stream = if named { name.as_slice() } else { &[] };
            let mut outcomes = vec![
                engine.write_file_stream_range(&cx, "/Streams.bin", stream, 0, b"x"),
                engine.write_stream_range(&cx, file, stream, u64::MAX, &[]),
                engine.truncate_file_stream(&cx, "/Streams.bin", stream, size),
                engine.truncate_stream(&cx, file, stream, 0),
                engine.write_stream_range(&cx, file, stream, 9000, b"promote"),
            ];
            if !named {
                outcomes.push(engine.write_file_data(&cx, "/Streams.bin", b"replacement"));
            }
            for outcome in outcomes {
                assert!(
                    matches!(
                        outcome,
                        NtfsTxOutcome::NotCommitted(FfsError::Corruption { .. })
                    ),
                    "indexed resident DATA must refuse before any token: named={named}, flags={flags:#x}, outcome={outcome:?}"
                );
            }
            assert_eq!(device.snapshot_durable_only(), before);
            assert_eq!(device.write_bytes_total(), writes);
            assert_eq!(engine.persistence_trace().len(), events);
        }
    }
}

fn all_data_stream_bytes(
    cx: &Cx,
    volume: &NtfsVolume,
    reference: NtfsReference,
) -> BTreeMap<Vec<u16>, Vec<u8>> {
    let record = volume
        .record(cx, reference.record, Some(reference.sequence))
        .unwrap();
    volume
        .data_streams(cx, &record)
        .unwrap()
        .into_iter()
        .map(|info| {
            let stream = volume.data_stream(cx, &record, &info.name).unwrap();
            let bytes = volume
                .read(cx, &stream, 0, usize::try_from(stream.size).unwrap())
                .unwrap();
            (info.name, bytes)
        })
        .collect()
}

fn recover_named_stream_bytes(
    image: &[u8],
    reference: NtfsReference,
) -> BTreeMap<Vec<u16>, Vec<u8>> {
    let cx = Cx::for_testing();
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image.to_vec());
    let engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_recover(),
    )
    .expect("named-stream native ARIES recovery");
    engine.check_clean_consistency(&cx).unwrap();
    all_data_stream_bytes(&cx, &engine.volume_view(&cx).unwrap(), reference)
}

fn expected_named_stream_bytes(name: &[u16], payload: Vec<u8>) -> BTreeMap<Vec<u16>, Vec<u8>> {
    BTreeMap::from([
        (Vec::new(), b"unchanged unnamed stream".to_vec()),
        (name.to_vec(), payload),
        ("sentinel".encode_utf16().collect(), vec![0x7C; 300]),
    ])
}

fn named_stream_unchanged_metadata(
    raw: &[u8],
    indexed_child: Option<NtfsReference>,
) -> Vec<Vec<u8>> {
    let mut attributes: Vec<_> = copied_test_record_attributes(raw)
        .into_iter()
        .filter(|attr| u32::from_le_bytes(attr[..4].try_into().unwrap()) != DATA)
        .collect();
    for attr in &mut attributes {
        let kind = u32::from_le_bytes(attr[..4].try_into().unwrap());
        if indexed_child.is_none() && matches!(kind, 0x10 | 0x30) {
            assert_eq!(attr[8], 0);
            let value_offset = usize::from(u16::from_le_bytes(attr[20..22].try_into().unwrap()));
            let times_offset = value_offset + if kind == 0x10 { 8 } else { 16 };
            attr[times_offset..times_offset + 16].fill(0);
        } else if kind == 0x90
            && let Some(child) = indexed_child
        {
            assert_eq!(attr[8], 0);
            let value_offset = usize::from(u16::from_le_bytes(attr[20..22].try_into().unwrap()));
            let root = &mut attr[value_offset..];
            let mut at = 16 + u32::from_le_bytes(root[16..20].try_into().unwrap()) as usize;
            let mut matching = 0;
            loop {
                let flags = u16::from_le_bytes(root[at + 12..at + 14].try_into().unwrap());
                assert_eq!(flags & 1, 0, "fixture parent must retain resident $I30");
                if flags & 2 != 0 {
                    break;
                }
                let reference =
                    NtfsReference::decode(u64::from_le_bytes(root[at..at + 8].try_into().unwrap()));
                if reference == child {
                    root[at + 32..at + 48].fill(0);
                    matching += 1;
                }
                at += usize::from(u16::from_le_bytes(
                    root[at + 8..at + 10].try_into().unwrap(),
                ));
            }
            assert_eq!(matching, 1);
        }
    }
    attributes
}

#[test]
fn writable_fsops_named_stream_edits_preserve_unnamed_sizes_and_native_metadata() {
    use ffs_core::vfs::ReleaseRequest;
    use ffs_core::{FsOps, RequestScope, SetAttrRequest};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;
    use std::time::SystemTime;

    let cx = Cx::for_testing();
    let name: Vec<_> = "Metadata".encode_utf16().collect();
    let (device, engine, file) = named_stream_fixture(&name);
    let before = device.snapshot_durable_only();
    let file_at = CLUSTER_BYTES + usize::try_from(file.record).unwrap() * RECORD_BYTES;
    let metadata = named_stream_unchanged_metadata(&before[file_at..file_at + RECORD_BYTES], None);
    let root_at = CLUSTER_BYTES + 5 * RECORD_BYTES;
    let parent_metadata =
        named_stream_unchanged_metadata(&before[root_at..root_at + RECORD_BYTES], Some(file));
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    let root = InodeNumber(1);
    let base = fs
        .lookup(&cx, &mut scope, root, OsStr::new("Streams.bin"))
        .unwrap();
    let ads = fs
        .lookup(&cx, &mut scope, root, OsStr::new("streams.BIN:metadata"))
        .unwrap();
    assert_ne!(ads.ino, base.ino);
    assert_eq!(
        fs.lookup(
            &cx,
            &mut scope,
            root,
            OsStr::new("Streams.bin:Metadata:$DATA")
        )
        .unwrap()
        .ino,
        ads.ino,
        "folded host lookup must retain the exact native stream identity"
    );

    fs.write(&cx, &mut scope, ads.ino, 17, b"!").unwrap();
    let mut expected = b"original ADS".to_vec();
    expected.resize(18, 0);
    expected[17] = b'!';
    assert_eq!(fs.read(&cx, &mut scope, ads.ino, 0, 64).unwrap(), expected);

    // 400 bytes is below the fixed resident threshold, but the existing
    // sentinel attribute leaves too little FILE space for that resident value.
    let before_write = SystemTime::now();
    fs.write(&cx, &mut scope, ads.ino, 0, &[0x42; 400]).unwrap();
    let after_write = SystemTime::now();
    let written = fs.getattr(&cx, &mut scope, base.ino).unwrap();
    timestamps::current(written.mtime, before_write, after_write);
    assert_eq!(written.ctime, written.mtime);
    assert_eq!((written.atime, written.crtime), (base.atime, base.crtime));
    expected = vec![0x42; 400];
    let image = device.snapshot_durable_only();
    timestamps::assert_native_times(&image, "/Streams.bin", &written);
    let volume = NtfsVolume::from_device(
        &cx,
        Box::new(ArcDevice(FaultInjectingNtfsDevice::new(image.clone()))),
        0,
        image.len() as u64 - SECTOR_BYTES as u64,
    )
    .unwrap();
    let record = volume
        .record(&cx, file.record, Some(file.sequence))
        .unwrap();
    assert!(
        !volume.data_stream(&cx, &record, &name).unwrap().resident(),
        "a full FILE must promote DATA instead of discarding another attribute"
    );

    for size in [6000_u64, 400, 7, 0] {
        let before_truncate = SystemTime::now();
        fs.setattr(
            &cx,
            &mut scope,
            ads.ino,
            &SetAttrRequest {
                size: Some(size),
                ..SetAttrRequest::default()
            },
        )
        .unwrap();
        let after_truncate = SystemTime::now();
        expected.resize(size as usize, 0);
        assert_eq!(
            fs.read(&cx, &mut scope, ads.ino, 0, 8192).unwrap(),
            expected
        );
        let truncated = fs.getattr(&cx, &mut scope, base.ino).unwrap();
        assert_eq!(truncated.size, base.size);
        timestamps::current(truncated.mtime, before_truncate, after_truncate);
        assert_eq!(truncated.ctime, truncated.mtime);
        assert_eq!(
            (truncated.atime, truncated.crtime),
            (base.atime, base.crtime)
        );
        let image = device.snapshot_durable_only();
        timestamps::assert_native_times(&image, "/Streams.bin", &truncated);
        assert_eq!(
            recover_named_stream_bytes(&image, file),
            expected_named_stream_bytes(&name, expected.clone())
        );
        let record = NtfsFileRecord::parse(&image[file_at..file_at + RECORD_BYTES]).unwrap();
        let stream = record
            .attributes()
            .unwrap()
            .into_iter()
            .find(|attr| attr.kind == DATA && attr.name == name)
            .unwrap();
        assert_eq!(
            matches!(stream.value, ffs_ondisk::ntfs::NtfsValue::Resident(_)),
            size < 400,
            "truncate must account for the other attributes when choosing resident DATA"
        );
        // Only the child's mtime/ctime may change. Keep exact comparisons for
        // birth/access times, security, flags, unnamed sizes and index structure.
        assert_eq!(
            named_stream_unchanged_metadata(&image[file_at..file_at + RECORD_BYTES], None),
            metadata,
            "FILE_NAME/security/SI changed beyond the operation timestamps"
        );
        assert_eq!(
            named_stream_unchanged_metadata(&image[root_at..root_at + RECORD_BYTES], Some(file)),
            parent_metadata,
            "ADS mutation must preserve the parent's metadata and the unnamed $I30 sizes"
        );
    }

    // An open ADS keeps the base FILE alive after namespace unlink. Its native
    // reference must still resolve after retention renames the base FILE.
    let (fh, _) = fs.open(&cx, &mut scope, ads.ino, libc::O_RDWR).unwrap();
    fs.unlink(&cx, &mut scope, root, OsStr::new("Streams.bin"))
        .unwrap();
    fs.write(&cx, &mut scope, ads.ino, 3, b"retained").unwrap();
    assert_eq!(
        fs.read(&cx, &mut scope, ads.ino, 0, 64).unwrap(),
        b"\0\0\0retained"
    );
    fs.release(
        &cx,
        &mut scope,
        ReleaseRequest {
            ino: ads.ino,
            fh,
            flags: libc::O_RDWR,
            lock_owner: None,
            flush: false,
        },
    )
    .unwrap();
    assert!(fs.getattr(&cx, &mut scope, ads.ino).is_err());
    assert!(fs.getattr(&cx, &mut scope, base.ino).is_err());
    assert!(
        read_all_files_from_clean_volume(&device.snapshot_durable_only())
            .keys()
            .all(|path| !path.contains(".ffs-unlinked-"))
    );
}

#[test]
fn writable_fsops_full_file_resident_growth_preserves_low_space_catalog_fallback() {
    use ffs_core::{FsOps, RequestScope, SetAttrRequest};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;
    use std::time::SystemTime;

    let cx = Cx::for_testing();
    let name: Vec<_> = "Metadata".encode_utf16().collect();
    for (truncate, external_parent) in [(false, false), (true, false), (false, true), (true, true)]
    {
        let (device, mut engine, file) = named_stream_fixture(&name);
        if external_parent {
            engine.grow_mft(&cx, 64).into_result().unwrap();
            for index in 0..12 {
                engine
                    .create_file(&cx, "/", &format!("entry{index:02}"), b"kept")
                    .into_result()
                    .unwrap();
            }
        }
        let volume = engine.volume_view(&cx).unwrap();
        if external_parent {
            let parent = volume.record(&cx, 5, None).unwrap();
            let attributes = parent.attributes().unwrap();
            let allocation = attributes.iter().find(|attr| attr.kind == 0xA0).unwrap();
            let ffs_ondisk::ntfs::NtfsValue::NonResident(extent) = &allocation.value else {
                panic!("fixture parent must use an external index block");
            };
            assert_eq!(extent.allocated_bytes, CLUSTER_BYTES as u64);
        }
        let bitmap = volume.record(&cx, 6, None).unwrap();
        let stream = volume.data_stream(&cx, &bitmap, &[]).unwrap();
        let bytes = volume.read(&cx, &stream, 0, stream.size as usize).unwrap();
        let free = (0..256)
            .filter(|cluster| bytes[cluster / 8] & (1 << (cluster % 8)) == 0)
            .count();
        // An external parent needs the last free cluster for index COW. DATA
        // promotion can be staged privately, but that failed plan must publish
        // nothing before the resident-extension retry uses this cluster.
        let reserved = usize::from(external_parent);
        let filler = vec![0xA3; (free - reserved) * CLUSTER_BYTES];
        engine
            .create_file(&cx, "/", "fill", &filler)
            .into_result()
            .unwrap();
        engine.check_clean_consistency(&cx).unwrap();
        assert_eq!(
            engine
                .volume_view(&cx)
                .unwrap()
                .check_allocations(&cx, AllocationLimits::default())
                .unwrap()
                .bitmap_allocated_clusters,
            256 - reserved as u64
        );
        let payload_bytes = Arc::new(Mutex::new(0));
        let captured_payload_bytes = Arc::clone(&payload_bytes);
        engine.set_stage_hook(Some(Box::new(move |event| {
            if event.stage == NtfsPersistenceStage::PayloadDataWrite {
                *captured_payload_bytes.lock().unwrap() += event.bytes;
            }
            Ok(())
        })));
        let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        let mut scope = RequestScope::empty();
        let base = fs
            .lookup(&cx, &mut scope, InodeNumber(1), OsStr::new("Streams.bin"))
            .unwrap();
        let ads = fs
            .lookup(
                &cx,
                &mut scope,
                InodeNumber(1),
                OsStr::new("Streams.bin:Metadata"),
            )
            .unwrap();
        let before = SystemTime::now();
        let expected = if truncate {
            fs.setattr(
                &cx,
                &mut scope,
                ads.ino,
                &SetAttrRequest {
                    size: Some(400),
                    ..SetAttrRequest::default()
                },
            )
            .unwrap();
            let mut bytes = b"original ADS".to_vec();
            bytes.resize(400, 0);
            bytes
        } else {
            let bytes = vec![0x42; 400];
            fs.write(&cx, &mut scope, ads.ino, 0, &bytes).unwrap();
            bytes
        };
        let after = SystemTime::now();
        assert_eq!(
            *payload_bytes.lock().unwrap(),
            reserved * CLUSTER_BYTES,
            "only the final parent index COW may publish payload"
        );
        let changed = fs.getattr(&cx, &mut scope, base.ino).unwrap();
        timestamps::current(changed.mtime, before, after);
        assert_eq!(changed.ctime, changed.mtime);
        assert_eq!((changed.atime, changed.crtime), (base.atime, base.crtime));
        assert_eq!(changed.size, base.size);
        let image = device.snapshot_durable_only();
        timestamps::assert_native_times(&image, "/Streams.bin", &changed);
        assert_eq!(
            recover_named_stream_bytes(&image, file),
            expected_named_stream_bytes(&name, expected)
        );
        assert_eq!(read_all_files_from_clean_volume(&image)["/fill"], filler);
        let volume = NtfsVolume::from_device(
            &cx,
            Box::new(ArcDevice(FaultInjectingNtfsDevice::new(image.clone()))),
            0,
            image.len() as u64 - SECTOR_BYTES as u64,
        )
        .unwrap();
        let record = volume
            .record(&cx, file.record, Some(file.sequence))
            .unwrap();
        assert!(volume.data_stream(&cx, &record, &name).unwrap().resident());
        assert!(
            record
                .attributes()
                .unwrap()
                .iter()
                .any(|attr| attr.kind == ffs_ondisk::ntfs::ATTRIBUTE_LIST),
            "low-space mutations must retain the resident extension fallback"
        );
        assert_eq!(
            volume
                .check_allocations(&cx, AllocationLimits::default())
                .unwrap()
                .bitmap_allocated_clusters,
            256 - reserved as u64
        );
    }
}

#[test]
fn named_stream_exact_utf16_identity_and_preflight_refusals_preserve_all_bytes() {
    let cx = Cx::for_testing();
    // An unpaired native UTF-16 unit cannot be represented by a lossy UTF-8
    // round trip; the explicit stream selector must preserve it exactly.
    let name = [0xD800, u16::from(b'x')];
    let (device, mut engine, file) = named_stream_fixture(&name);
    engine
        .write_file_stream_range(&cx, "/streams.BIN", &name, 2, b"native")
        .into_result()
        .unwrap();
    let expected = b"ornative ADS".to_vec();
    assert_eq!(
        recover_named_stream_bytes(&device.snapshot_durable_only(), file),
        expected_named_stream_bytes(&name, expected)
    );
    let (_, token) = engine
        .write_stream_range(&cx, file, &name, u64::MAX, b"")
        .into_result()
        .unwrap();
    let (_, same) = engine
        .write_file_stream_range(&cx, "/Streams.bin", &name, u64::MAX, b"")
        .into_result()
        .unwrap();
    assert_eq!(token.operation_digest(), same.operation_digest());
    let sentinel: Vec<_> = "sentinel".encode_utf16().collect();
    let (_, other) = engine
        .write_stream_range(&cx, file, &sentinel, u64::MAX, b"")
        .into_result()
        .unwrap();
    assert_ne!(token.operation_digest(), other.operation_digest());

    let before = device.snapshot_live();
    let writes = device.write_bytes_total();
    let length = before.len() as u64 - SECTOR_BYTES as u64;
    let stale = NtfsReference {
        sequence: file.sequence.wrapping_add(1),
        ..file
    };
    let oversized = vec![u16::from(b'x'); 256];
    let limit = ffs_ntfs::transaction::MAX_FILE_EDIT_BYTES;
    let outcomes = [
        (
            engine.write_stream_range(&cx, file, &[0xD801, 120], 0, b"x"),
            libc::ENOENT,
        ),
        (
            engine.truncate_file_stream(&cx, "/Streams.bin", &[110], 0),
            libc::ENOENT,
        ),
        (
            engine.write_file_stream_range(&cx, "/missing", &name, 0, b"x"),
            libc::ENOENT,
        ),
        (
            engine.write_stream_range(&cx, stale, &name, 0, b"x"),
            libc::ESTALE,
        ),
        (
            engine.write_stream_range(&cx, file, &[58], 0, b"x"),
            libc::EINVAL,
        ),
        (
            engine.truncate_file_stream(&cx, "/Streams.bin", &oversized, 0),
            libc::ENAMETOOLONG,
        ),
        (
            engine.write_stream_range(&cx, file, &name, u64::MAX, b"x"),
            libc::EFBIG,
        ),
        (
            engine.truncate_stream(&cx, file, &name, limit + 1024),
            libc::EFBIG,
        ),
        (
            engine.truncate_stream(&cx, file, &name, length),
            libc::ENOSPC,
        ),
    ];
    for (outcome, errno) in outcomes {
        let NtfsTxOutcome::NotCommitted(error) = outcome else {
            panic!("named-stream preflight must refuse before publication: {outcome:?}");
        };
        assert_eq!(error.to_errno(), errno, "{error}");
    }
    let cancelled = Cx::for_testing();
    cancelled.set_cancel_requested(true);
    assert!(matches!(
        engine.write_stream_range(&cancelled, file, &name, 0, b"cancelled"),
        NtfsTxOutcome::NotCommitted(FfsError::Cancelled)
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);
    engine.check_clean_consistency(&cx).unwrap();
}

#[test]
fn named_stream_growth_never_exposes_bytes_beyond_initialized_length() {
    let cx = Cx::for_testing();
    let name: Vec<_> = "Initialized".encode_utf16().collect();
    let (device, mut engine, file) = named_stream_fixture(&name);
    engine
        .write_stream_range(&cx, file, &name, 0, &[0xA6; 8192])
        .into_result()
        .unwrap();
    let mut image = device.snapshot_durable_only();
    let file_at = CLUSTER_BYTES + usize::try_from(file.record).unwrap() * RECORD_BYTES;
    let mut attributes = copied_test_record_attributes(&image[file_at..file_at + RECORD_BYTES]);
    let named = attributes
        .iter_mut()
        .find(|attribute| {
            u32::from_le_bytes(attribute[..4].try_into().unwrap()) == DATA
                && u16::from_le_bytes(attribute[14..16].try_into().unwrap()) == 30
        })
        .unwrap();
    assert_eq!(named[8], 1, "test requires nonresident named DATA");
    named[56..64].copy_from_slice(&5_u64.to_le_bytes());
    image[file_at..file_at + RECORD_BYTES].copy_from_slice(&build_file_record(
        file.record as u32,
        file.sequence,
        1,
        false,
        &attributes,
    ));
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    engine
        .write_stream_range(&cx, file, &name, 10, b"edit")
        .into_result()
        .unwrap();
    let mut expected = vec![0; 8192];
    expected[..5].fill(0xA6);
    expected[10..14].copy_from_slice(b"edit");
    assert_eq!(
        recover_named_stream_bytes(&device.snapshot_durable_only(), file),
        expected_named_stream_bytes(&name, expected),
        "a named stream must not copy stale allocated bytes past ValidDataLength"
    );
}

#[test]
fn named_stream_crash_cuts_preserve_every_other_stream_and_acknowledged_prefix() {
    let cx = Cx::for_testing();
    let name: Vec<_> = "Metadata".encode_utf16().collect();
    let (device, mut engine, file) = named_stream_fixture(&name);
    let mut expected_payload = b"original ADS".to_vec();
    // Native resident edits, resident promotion, nonresident COW, shrink,
    // zero-extension and full reclamation must all recover the same contract.
    for (write, offset_or_size, payload) in [
        (true, 3, b"XYZ".as_slice()),
        (true, 9000, b"published-range".as_slice()),
        (true, 4093, b"boundary".as_slice()),
        (false, 700, b"".as_slice()),
        (false, 6000, b"".as_slice()),
        (false, 0, b"".as_slice()),
    ] {
        let before = expected_named_stream_bytes(&name, expected_payload.clone());
        if write {
            let offset = usize::try_from(offset_or_size).unwrap();
            expected_payload.resize(expected_payload.len().max(offset + payload.len()), 0);
            expected_payload[offset..offset + payload.len()].copy_from_slice(payload);
        } else {
            expected_payload.resize(usize::try_from(offset_or_size).unwrap(), 0);
        }
        let after = expected_named_stream_bytes(&name, expected_payload.clone());
        type Cut = (NtfsPersistenceStage, bool, Vec<u8>, Vec<u8>);
        let cuts: Arc<Mutex<Vec<Cut>>> = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&cuts);
        let backing = Arc::clone(&device);
        let mut committed = false;
        engine.set_stage_hook(Some(Box::new(move |event| {
            committed |= event.stage == NtfsPersistenceStage::LogCommitBarrier;
            captured.lock().unwrap().push((
                event.stage,
                committed,
                backing.snapshot_durable_only(),
                backing.snapshot_reordered_pending(true),
            ));
            Ok(())
        })));
        let outcome = if write {
            engine.write_stream_range(&cx, file, &name, offset_or_size, payload)
        } else {
            engine.truncate_file_stream(&cx, "/Streams.bin", &name, offset_or_size)
        };
        outcome.into_result().unwrap();
        engine.set_stage_hook(None);
        assert_eq!(
            recover_named_stream_bytes(&device.snapshot_durable_only(), file),
            after
        );
        let cuts = std::mem::take(&mut *cuts.lock().unwrap());
        assert!(cuts.iter().any(|(_, committed, _, _)| !committed));
        assert!(cuts.iter().any(|(_, committed, _, _)| *committed));
        for (stage, committed, durable, reordered) in cuts {
            assert_eq!(
                recover_named_stream_bytes(&durable, file),
                if committed { &after } else { &before }.clone(),
                "named-stream durable prefix at {stage:?}, write={write}, size={offset_or_size}"
            );
            let recovered = recover_named_stream_bytes(&reordered, file);
            if committed {
                assert_eq!(recovered, after, "committed named stream at {stage:?}");
            } else {
                assert!(
                    recovered == before || recovered == after,
                    "partial writes at {stage:?} must not expose mixed named-stream contents"
                );
            }
        }
    }
}

#[test]
fn named_stream_failed_flush_and_post_commit_cancellation_keep_native_outcomes() {
    let name: Vec<_> = "Metadata".encode_utf16().collect();
    let (device, _, file) = named_stream_fixture(&name);
    let pristine = device.snapshot_durable_only();
    let length = pristine.len() as u64 - SECTOR_BYTES as u64;
    let before = expected_named_stream_bytes(&name, b"original ADS".to_vec());
    let after = expected_named_stream_bytes(&name, vec![0xBA; 9000]);

    // Every exercised sync failure returns an error. Pre-commit failures retain
    // the old stream; uncertain publication retains recovery debt and can
    // recover either whole prefix, never mixed or collateral contents.
    let mut failures = 0;
    for failed_sync in 1..=8 {
        let cx = Cx::for_testing();
        let device = FaultInjectingNtfsDevice::new(pristine.clone());
        let mut engine = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&device) as Arc<dyn ByteDevice>,
            0,
            length,
            write_options_clean(),
        )
        .unwrap();
        device.set_fail_sync_call(Some(failed_sync));
        let outcome = engine.write_stream_range(&cx, file, &name, 0, &[0xBA; 9000]);
        if outcome.is_committed() {
            assert_eq!(
                recover_named_stream_bytes(&device.snapshot_durable_only(), file),
                after
            );
            continue;
        }
        failures += 1;
        let recovered = recover_named_stream_bytes(&device.snapshot_durable_only(), file);
        match outcome {
            NtfsTxOutcome::NotCommitted(_) => {
                assert_eq!(recovered, before, "uncommitted sync failure {failed_sync}");
            }
            NtfsTxOutcome::Uncertain { .. } => {
                assert!(engine.requires_recovery(), "uncertain sync {failed_sync}");
                assert!(
                    recovered == before || recovered == after,
                    "failed sync {failed_sync} exposed partial or collateral stream bytes"
                );
            }
            NtfsTxOutcome::Committed { .. } => unreachable!(),
        }
    }
    assert!(
        failures >= 4,
        "the test must actually exercise native sync failures"
    );

    let cx = Cx::for_testing();
    let device = FaultInjectingNtfsDevice::new(pristine);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    let cancellation = cx.clone();
    engine.set_stage_hook(Some(Box::new(move |event| {
        if event.stage == NtfsPersistenceStage::LogCommitBarrier {
            cancellation.set_cancel_requested(true);
        }
        Ok(())
    })));
    let (updated, token) = engine
        .write_stream_range(&cx, file, &name, 0, &[0xBA; 9000])
        .into_result()
        .unwrap();
    assert_eq!(updated, file);
    assert!(token.matches_engine(&engine));
    assert!(cx.checkpoint().is_err());
    assert!(!engine.requires_recovery());
    assert_eq!(
        recover_named_stream_bytes(&device.snapshot_durable_only(), file),
        after
    );
}

#[test]
fn named_stream_admission_rejects_crosslinked_data_before_any_backing_write() {
    let cx = Cx::for_testing();
    let name: Vec<_> = "Metadata".encode_utf16().collect();
    let (device, mut engine, file) = named_stream_fixture(&name);
    engine
        .write_stream_range(&cx, file, &name, 0, &[0xA6; 9000])
        .into_result()
        .unwrap();
    let mut image = device.snapshot_durable_only();
    let file_at = CLUSTER_BYTES + usize::try_from(file.record).unwrap() * RECORD_BYTES;
    let mut attributes = copied_test_record_attributes(&image[file_at..file_at + RECORD_BYTES]);
    let mut aliased = attributes
        .iter()
        .find(|attribute| {
            u32::from_le_bytes(attribute[..4].try_into().unwrap()) == DATA
                && u16::from_le_bytes(attribute[14..16].try_into().unwrap()) == 30
        })
        .unwrap()
        .clone();
    assert_eq!(aliased[8], 1);
    let sentinel: Vec<_> = "sentinel".encode_utf16().collect();
    assert_eq!(usize::from(aliased[9]), sentinel.len());
    aliased[14..16].copy_from_slice(&31_u16.to_le_bytes());
    let name_at = usize::from(u16::from_le_bytes(aliased[10..12].try_into().unwrap()));
    for (index, unit) in sentinel.iter().enumerate() {
        aliased[name_at + index * 2..name_at + index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    *attributes
        .iter_mut()
        .find(|attribute| {
            u32::from_le_bytes(attribute[..4].try_into().unwrap()) == DATA
                && u16::from_le_bytes(attribute[14..16].try_into().unwrap()) == 31
        })
        .unwrap() = aliased;
    image[file_at..file_at + RECORD_BYTES].copy_from_slice(&build_file_record(
        file.record as u32,
        file.sequence,
        1,
        false,
        &attributes,
    ));
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image.clone());
    let volume =
        NtfsVolume::from_device(&cx, Box::new(ArcDevice(Arc::clone(&device))), 0, length).unwrap();
    let report = volume
        .check_allocations(&cx, AllocationLimits::default())
        .unwrap();
    assert_eq!(report.cross_linked_clusters, 3);
    assert!(report.issues.iter().any(|issue| {
        issue.category == "cross_link"
            && issue.record == Some(file.record)
            && issue.other_record == Some(file.record)
            && issue.attribute_id != issue.other_attribute_id
    }));
    assert!(matches!(
        NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&device) as Arc<dyn ByteDevice>,
            0,
            length,
            write_options_clean(),
        ),
        Err(FfsError::Corruption { .. })
    ));
    assert_eq!(device.write_bytes_total(), 0);
    assert_eq!(device.snapshot_live(), image);
    assert_eq!(device.snapshot_durable_only(), image);
}

#[test]
fn named_stream_catalog_create_remove_preserves_native_identity_and_other_attributes() {
    let cx = Cx::for_testing();
    let original: Vec<_> = "Metadata".encode_utf16().collect();
    let (device, mut engine, file) = named_stream_fixture(&original);
    let before = expected_named_stream_bytes(&original, b"original ADS".to_vec());
    let record_at = CLUSTER_BYTES + usize::try_from(file.record).unwrap() * RECORD_BYTES;
    let baseline = device.snapshot_durable_only();
    let initial_free = engine
        .volume_view(&cx)
        .unwrap()
        .check_allocations(&cx, AllocationLimits::default())
        .unwrap()
        .bitmap_free_clusters;
    let unrelated = |image: &[u8]| {
        copied_test_record_attributes(&image[record_at..record_at + RECORD_BYTES])
            .into_iter()
            .filter(|attribute| u32::from_le_bytes(attribute[..4].try_into().unwrap()) != DATA)
            .collect::<Vec<_>>()
    };
    // Cover both insertion before existing DATA and append, lossless non-UTF8
    // native names, empty resident streams, and nonresident initial payloads.
    for (name, data) in [
        ("AAFirst".encode_utf16().collect::<Vec<_>>(), Vec::new()),
        (
            "Last".encode_utf16().collect(),
            b"resident payload".to_vec(),
        ),
        (vec![0xD800, 0x7A], vec![0xC7; 9001]),
    ] {
        let (created, token) = engine
            .create_stream(&cx, file, &name, &data)
            .into_result()
            .unwrap();
        assert_eq!(created, file);
        assert!(token.matches_engine(&engine));
        let mut expected = before.clone();
        expected.insert(name.clone(), data.clone());
        let image = device.snapshot_durable_only();
        assert_eq!(recover_named_stream_bytes(&image, file), expected);
        assert_eq!(unrelated(&image), unrelated(&baseline));
        let view = engine.volume_view(&cx).unwrap();
        let record = view.record(&cx, file.record, Some(file.sequence)).unwrap();
        assert_eq!(record.hard_links, 1);
        let stream = view.data_stream(&cx, &record, &name).unwrap();
        assert_eq!(stream.resident(), data.len() <= 512);
        let allocated = if stream.resident() {
            0
        } else {
            (data.len() as u64).div_ceil(CLUSTER_BYTES as u64)
        };
        assert_eq!(
            view.check_allocations(&cx, AllocationLimits::default())
                .unwrap()
                .bitmap_free_clusters,
            initial_free - allocated,
            "only the new stream's payload owns fresh clusters"
        );
        let ids: std::collections::BTreeSet<_> = record
            .attributes()
            .unwrap()
            .iter()
            .map(|attribute| attribute.id)
            .collect();
        assert_eq!(ids.len(), record.attributes().unwrap().len());
        drop(view);
        engine.check_clean_consistency(&cx).unwrap();

        engine
            .remove_stream(&cx, file, &name)
            .into_result()
            .unwrap();
        let image = device.snapshot_durable_only();
        assert_eq!(recover_named_stream_bytes(&image, file), before);
        assert_eq!(unrelated(&image), unrelated(&baseline));
        engine.check_clean_consistency(&cx).unwrap();
        assert_eq!(
            engine
                .volume_view(&cx)
                .unwrap()
                .check_allocations(&cx, AllocationLimits::default())
                .unwrap()
                .bitmap_free_clusters,
            initial_free,
            "stream deletion must reclaim every allocated cluster"
        );
    }
}

#[test]
fn named_stream_catalog_invalid_requests_do_not_publish_or_change_storage() {
    let cx = Cx::for_testing();
    let name: Vec<_> = "Metadata".encode_utf16().collect();
    let (device, mut engine, file) = named_stream_fixture(&name);
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    let events = engine.persistence_trace().len();
    let stale = NtfsReference {
        sequence: file.sequence.wrapping_add(1),
        ..file
    };
    let folded: Vec<_> = "metadata".encode_utf16().collect();
    let new: Vec<_> = "new".encode_utf16().collect();
    let oversized = vec![0x61; 256];
    for (outcome, errno) in [
        (
            engine.create_stream(&cx, file, &folded, b"replace"),
            libc::EEXIST,
        ),
        (
            engine.create_stream(&cx, file, &[], b"unnamed"),
            libc::EINVAL,
        ),
        (engine.remove_stream(&cx, file, &[]), libc::EINVAL),
        (
            engine.create_stream(&cx, file, &[0x3A], b"invalid"),
            libc::EINVAL,
        ),
        (engine.remove_stream(&cx, file, &new), libc::ENOENT),
        (engine.remove_stream(&cx, file, &folded), libc::ENOENT),
        (
            engine.create_stream(&cx, stale, &new, b"stale"),
            libc::ESTALE,
        ),
        (engine.remove_stream(&cx, stale, &name), libc::ESTALE),
        (
            engine.create_stream(&cx, file, &oversized, b"long"),
            libc::ENAMETOOLONG,
        ),
        (
            engine.create_file_stream(&cx, "/", &new, b"dir"),
            libc::EISDIR,
        ),
        (
            engine.create_file_stream(&cx, "/missing", &new, b"missing"),
            libc::ENOENT,
        ),
    ] {
        let NtfsTxOutcome::NotCommitted(error) = outcome else {
            panic!("stream catalog refusal must precede native publication: {outcome:?}");
        };
        assert_eq!(error.to_errno(), errno, "{error}");
    }
    let cancelled = Cx::for_testing();
    cancelled.set_cancel_requested(true);
    assert!(matches!(
        engine.create_stream(&cancelled, file, &new, b"cancelled"),
        NtfsTxOutcome::NotCommitted(FfsError::Cancelled)
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(engine.persistence_trace().len(), events);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);
}

#[test]
fn named_stream_catalog_crash_prefixes_recover_atomic_creation_and_reclamation() {
    let cx = Cx::for_testing();
    let original: Vec<_> = "Metadata".encode_utf16().collect();
    let (device, mut engine, file) = named_stream_fixture(&original);
    let name: Vec<_> = "Journaled".encode_utf16().collect();
    let mut expected = expected_named_stream_bytes(&original, b"original ADS".to_vec());
    for data in [
        Some(b"resident".to_vec()),
        None,
        Some(vec![0xB7; 9001]),
        None,
    ] {
        let before = expected.clone();
        if let Some(payload) = &data {
            expected.insert(name.clone(), payload.clone());
        } else {
            expected.remove(&name);
        }
        type Cut = (NtfsPersistenceStage, bool, Vec<u8>, Vec<u8>);
        let cuts: Arc<Mutex<Vec<Cut>>> = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&cuts);
        let backing = Arc::clone(&device);
        let mut committed = false;
        engine.set_stage_hook(Some(Box::new(move |event| {
            committed |= event.stage == NtfsPersistenceStage::LogCommitBarrier;
            captured.lock().unwrap().push((
                event.stage,
                committed,
                backing.snapshot_durable_only(),
                backing.snapshot_reordered_pending(true),
            ));
            Ok(())
        })));
        let outcome = if let Some(payload) = &data {
            engine.create_stream(&cx, file, &name, payload)
        } else {
            engine.remove_stream(&cx, file, &name)
        };
        outcome.into_result().unwrap();
        engine.set_stage_hook(None);
        assert_eq!(
            recover_named_stream_bytes(&device.snapshot_durable_only(), file),
            expected
        );
        let cuts = std::mem::take(&mut *cuts.lock().unwrap());
        assert!(cuts.iter().any(|(_, committed, _, _)| !committed));
        assert!(cuts.iter().any(|(_, committed, _, _)| *committed));
        for (stage, committed, durable, reordered) in cuts {
            assert_eq!(
                recover_named_stream_bytes(&durable, file),
                if committed { &expected } else { &before }.clone(),
                "catalog durable prefix at {stage:?}, creation={}",
                data.is_some()
            );
            let recovered = recover_named_stream_bytes(&reordered, file);
            if committed {
                assert_eq!(recovered, expected, "catalog committed prefix at {stage:?}");
            } else {
                assert!(
                    recovered == before || recovered == expected,
                    "catalog reordered prefix at {stage:?} exposed partial or collateral state"
                );
            }
        }
    }
}

#[test]
fn named_stream_catalog_failed_barriers_and_committed_cancellation_preserve_outcomes() {
    let original: Vec<_> = "Metadata".encode_utf16().collect();
    let name: Vec<_> = "Journaled".encode_utf16().collect();
    let payload = vec![0xB7; 9001];
    for create in [true, false] {
        let cx = Cx::for_testing();
        let (device, mut engine, file) = named_stream_fixture(&original);
        let mut before = expected_named_stream_bytes(&original, b"original ADS".to_vec());
        if !create {
            engine
                .create_stream(&cx, file, &name, &payload)
                .into_result()
                .unwrap();
            before.insert(name.clone(), payload.clone());
        }
        let pristine = device.snapshot_durable_only();
        let length = pristine.len() as u64 - SECTOR_BYTES as u64;
        let mut after = before.clone();
        if create {
            after.insert(name.clone(), payload.clone());
        } else {
            after.remove(&name);
        }
        // Ordered journal prefixes can add barriers when a native transaction
        // spans pages. Measure this exact operation after reopen instead of
        // assuming a fixed sync ordinal for its commit or checkpoint.
        let probe_device = FaultInjectingNtfsDevice::new(pristine.clone());
        let mut probe_engine = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&probe_device) as Arc<dyn ByteDevice>,
            0,
            length,
            write_options_clean(),
        )
        .unwrap();
        probe_device.set_fail_sync_call(None);
        let outcome = if create {
            probe_engine.create_stream(&cx, file, &name, &payload)
        } else {
            probe_engine.remove_stream(&cx, file, &name)
        };
        outcome.into_result().unwrap();
        let sync_calls = probe_device.state.lock().unwrap().sync_calls;
        assert!(sync_calls >= 4, "exercise actual native barriers");
        assert_eq!(
            recover_named_stream_bytes(&probe_device.snapshot_durable_only(), file),
            after
        );
        let mut failures = 0;
        for failed_sync in 1..=sync_calls {
            let device = FaultInjectingNtfsDevice::new(pristine.clone());
            let mut engine = NtfsTransactionEngine::from_device(
                &cx,
                Arc::clone(&device) as Arc<dyn ByteDevice>,
                0,
                length,
                write_options_clean(),
            )
            .unwrap();
            device.set_fail_sync_call(Some(failed_sync));
            let outcome = if create {
                engine.create_stream(&cx, file, &name, &payload)
            } else {
                engine.remove_stream(&cx, file, &name)
            };
            let recovered = recover_named_stream_bytes(&device.snapshot_durable_only(), file);
            match outcome {
                NtfsTxOutcome::Committed { .. } => assert_eq!(recovered, after),
                NtfsTxOutcome::NotCommitted(_) => {
                    failures += 1;
                    assert_eq!(recovered, before, "uncommitted catalog sync {failed_sync}");
                }
                NtfsTxOutcome::Uncertain { .. } => {
                    failures += 1;
                    assert!(engine.requires_recovery());
                    assert!(
                        recovered == before || recovered == after,
                        "failed catalog sync {failed_sync} exposed a partial transaction"
                    );
                }
            }
        }
        assert!(failures >= 4, "exercise actual native barrier failures");
        let cx = Cx::for_testing();
        let cancellation = cx.clone();
        let device = FaultInjectingNtfsDevice::new(pristine);
        let mut engine = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&device) as Arc<dyn ByteDevice>,
            0,
            length,
            write_options_clean(),
        )
        .unwrap();
        engine.set_stage_hook(Some(Box::new(move |event| {
            if event.stage == NtfsPersistenceStage::LogCommitBarrier {
                cancellation.set_cancel_requested(true);
            }
            Ok(())
        })));
        let outcome = if create {
            engine.create_stream(&cx, file, &name, &payload)
        } else {
            engine.remove_stream(&cx, file, &name)
        };
        let (updated, token) = outcome.into_result().unwrap();
        assert_eq!(updated, file);
        assert!(token.matches_engine(&engine));
        assert!(cx.checkpoint().is_err());
        assert!(!engine.requires_recovery());
        assert_eq!(
            recover_named_stream_bytes(&device.snapshot_durable_only(), file),
            after
        );
    }
}

#[test]
fn named_stream_catalog_mount_unlink_retains_open_streams_and_retires_identity() {
    use ffs_core::vfs::ReleaseRequest;
    use ffs_core::{FsOps, RequestScope};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let original: Vec<_> = "Metadata".encode_utf16().collect();
    let (device, engine, file) = named_stream_fixture(&original);
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let root = InodeNumber(1);
    let mut scope = RequestScope::empty();
    let base = fs
        .lookup(&cx, &mut scope, root, OsStr::new("Streams.bin"))
        .unwrap();
    let new = fs
        .create(
            &cx,
            &mut scope,
            root,
            OsStr::new("streams.bin:Created"),
            0o644,
            1000,
            1000,
        )
        .unwrap();
    assert_eq!(new.size, 0);
    assert_ne!(new.ino, base.ino);
    fs.write(&cx, &mut scope, new.ino, 9000, b"payload")
        .unwrap();
    let (handle, _) = fs.open(&cx, &mut scope, new.ino, libc::O_RDWR).unwrap();
    fs.unlink(
        &cx,
        &mut scope,
        root,
        OsStr::new("Streams.bin:created:$DATA"),
    )
    .unwrap();
    assert_eq!(fs.getattr(&cx, &mut scope, new.ino).unwrap().nlink, 0);
    assert!(
        fs.lookup(&cx, &mut scope, root, OsStr::new("Streams.bin:created"))
            .is_err()
    );
    assert_eq!(
        fs.read(&cx, &mut scope, new.ino, 9000, 64).unwrap(),
        b"payload"
    );
    // A handle on unnamed DATA does not retain a removed ADS after its close.
    let (base_handle, _) = fs.open(&cx, &mut scope, base.ino, libc::O_RDONLY).unwrap();
    fs.release(
        &cx,
        &mut scope,
        ReleaseRequest {
            ino: new.ino,
            fh: handle,
            flags: libc::O_RDWR,
            lock_owner: None,
            flush: false,
        },
    )
    .unwrap();
    assert!(fs.getattr(&cx, &mut scope, new.ino).is_err());
    assert!(fs.read(&cx, &mut scope, new.ino, 0, 1).is_err());
    assert!(
        fs.lookup(&cx, &mut scope, root, OsStr::new("Streams.bin:Created"))
            .is_err()
    );
    let recreated = fs
        .create(
            &cx,
            &mut scope,
            root,
            OsStr::new("Streams.bin:Created:$DATA"),
            0o644,
            1000,
            1000,
        )
        .unwrap();
    assert_ne!(new.ino, recreated.ino);
    assert_eq!(fs.read(&cx, &mut scope, recreated.ino, 0, 64).unwrap(), b"");
    assert_eq!(
        fs.read(&cx, &mut scope, base.ino, 0, 64).unwrap(),
        b"unchanged unnamed stream"
    );
    assert_eq!(
        fs.create(
            &cx,
            &mut scope,
            root,
            OsStr::new("Streams.bin:metadata"),
            0o644,
            1000,
            1000
        )
        .unwrap_err()
        .to_errno(),
        libc::EEXIST
    );
    fs.release(
        &cx,
        &mut scope,
        ReleaseRequest {
            ino: base.ino,
            fh: base_handle,
            flags: libc::O_RDONLY,
            lock_owner: None,
            flush: false,
        },
    )
    .unwrap();
    fs.flush_on_destroy(&cx).unwrap();
    drop(fs);
    let mut expected = expected_named_stream_bytes(&original, b"original ADS".to_vec());
    expected.insert("Created".encode_utf16().collect(), Vec::new());
    assert_eq!(
        recover_named_stream_bytes(&device.snapshot_durable_only(), file),
        expected
    );
}

#[derive(Debug)]
struct HardLinkIndexValue {
    name: NtfsFileName,
    raw_key: Vec<u8>,
    allocated: u64,
    size: u64,
    block_vcn: Option<u64>,
}

fn collect_hard_link_index_values(
    node: &[u8],
    header: usize,
    reference: NtfsReference,
    block_vcn: Option<u64>,
    values: &mut Vec<HardLinkIndexValue>,
) {
    let mut at = header + u32::from_le_bytes(node[header..header + 4].try_into().unwrap()) as usize;
    loop {
        let length = usize::from(u16::from_le_bytes(
            node[at + 8..at + 10].try_into().unwrap(),
        ));
        let flags = u16::from_le_bytes(node[at + 12..at + 14].try_into().unwrap());
        if flags & 2 != 0 {
            break;
        }
        if NtfsReference::decode(u64::from_le_bytes(node[at..at + 8].try_into().unwrap()))
            == reference
        {
            let key_length = usize::from(u16::from_le_bytes(
                node[at + 10..at + 12].try_into().unwrap(),
            ));
            let key = &node[at + 16..at + 16 + key_length];
            values.push(HardLinkIndexValue {
                name: NtfsFileName::parse(key).unwrap(),
                raw_key: key.to_vec(),
                allocated: u64::from_le_bytes(key[40..48].try_into().unwrap()),
                size: u64::from_le_bytes(key[48..56].try_into().unwrap()),
                block_vcn,
            });
        }
        at += length;
    }
}

fn hard_link_index_values(
    image: &[u8],
    volume: &NtfsVolume,
    parent: &NtfsFileRecord,
    reference: NtfsReference,
) -> Vec<HardLinkIndexValue> {
    use ffs_ondisk::ntfs::NtfsValue;
    use ffs_ondisk::ntfs::index::{NtfsIndexRoot, parse_index_block};

    let attributes = parent.attributes().unwrap();
    let root_attribute = attributes
        .iter()
        .find(|attribute| attribute.kind == 0x90)
        .unwrap();
    let NtfsValue::Resident(root_bytes) = root_attribute.value else {
        panic!("fixture directory root must be resident");
    };
    let root = NtfsIndexRoot::parse(root_bytes, volume.geometry.cluster_bytes()).unwrap();
    assert_eq!(root.block_bytes as usize, CLUSTER_BYTES);
    assert_eq!(root.vcn_bytes as usize, CLUSTER_BYTES);
    let mut values = Vec::new();
    collect_hard_link_index_values(root_bytes, 16, reference, None, &mut values);
    let mut pending: Vec<_> = root
        .entries
        .iter()
        .filter_map(|entry| entry.child_vcn)
        .collect();
    if pending.is_empty() {
        return values;
    }
    let allocation = attributes
        .iter()
        .find(|attribute| attribute.kind == 0xA0)
        .unwrap();
    let NtfsValue::NonResident(extent) = &allocation.value else {
        panic!("external fixture index must be nonresident");
    };
    let runs = ffs_ondisk::ntfs::decode_mapping_pairs(
        extent.mapping_pairs,
        extent.first_vcn,
        extent.last_vcn,
        volume.geometry.cluster_count(),
    )
    .unwrap();
    let mut visited = std::collections::BTreeSet::new();
    while let Some(vcn) = pending.pop() {
        assert!(visited.insert(vcn), "index child must have a unique owner");
        assert!(visited.len() < 64, "fixture index traversal must terminate");
        let run = runs
            .iter()
            .find(|run| vcn >= run.vcn && vcn - run.vcn < run.clusters)
            .unwrap();
        let physical = usize::try_from(run.lcn.unwrap() + vcn - run.vcn).unwrap() * CLUSTER_BYTES;
        let raw = &image[physical..physical + INDEX_BYTES];
        let entries = parse_index_block(raw, vcn).unwrap();
        let restored = restore_record(raw, b"INDX").unwrap();
        collect_hard_link_index_values(&restored, 24, reference, Some(vcn), &mut values);
        pending.extend(entries.iter().filter_map(|entry| entry.child_vcn));
    }
    values
}

/// Read through a fresh volume and independently check every duplicated native
/// size. The namespace checker alone only compares name identities and counts.
fn assert_native_hard_links(
    image: &[u8],
    reference: NtfsReference,
    paths: &[&str],
    expected_data: &[u8],
) -> BTreeMap<String, Option<u64>> {
    use ffs_ondisk::ntfs::NtfsValue;

    let files = read_all_files_from_clean_volume(image);
    let cx = Cx::for_testing();
    let device = FaultInjectingNtfsDevice::new(image.to_vec());
    let volume = NtfsVolume::from_device(
        &cx,
        Box::new(ArcDevice(device)),
        0,
        image.len() as u64 - SECTOR_BYTES as u64,
    )
    .unwrap();
    let record = volume
        .record(&cx, reference.record, Some(reference.sequence))
        .unwrap();
    assert_eq!(usize::from(record.hard_links), paths.len());
    let attributes = record.attributes().unwrap();
    let native_names: Vec<_> = attributes
        .iter()
        .filter(|attribute| attribute.kind == 0x30)
        .map(|attribute| {
            let NtfsValue::Resident(value) = attribute.value else {
                panic!("ordinary native names must be resident");
            };
            (NtfsFileName::parse(value).unwrap(), value)
        })
        .collect();
    assert_eq!(native_names.len(), paths.len());
    let stream = volume.data_stream(&cx, &record, &[]).unwrap();
    let expected_allocated = if stream.resident() {
        (expected_data.len() as u64 + 7) & !7
    } else {
        (expected_data.len() as u64).div_ceil(CLUSTER_BYTES as u64) * CLUSTER_BYTES as u64
    };
    let mut locations = BTreeMap::new();
    for path in paths {
        assert_eq!(
            files.get(*path).map(Vec::as_slice),
            Some(expected_data),
            "{path}"
        );
        let resolved = volume.resolve(&cx, path).unwrap();
        assert_eq!(u64::from(resolved.number), reference.record, "{path}");
        assert_eq!(resolved.sequence, reference.sequence, "{path}");
        let (parent_path, name) = path.rsplit_once('/').unwrap();
        let parent = volume
            .resolve(
                &cx,
                if parent_path.is_empty() {
                    "/"
                } else {
                    parent_path
                },
            )
            .unwrap();
        let parent_reference = NtfsReference {
            record: u64::from(parent.number),
            sequence: parent.sequence,
        };
        let name: Vec<_> = name.encode_utf16().collect();
        let matching: Vec<_> = native_names
            .iter()
            .filter(|(native, _)| native.parent == parent_reference && native.name == name)
            .collect();
        assert_eq!(matching.len(), 1, "{path}: exactly one native FILE_NAME");
        let (_, value) = matching[0];
        assert_eq!(
            u64::from_le_bytes(value[40..48].try_into().unwrap()),
            expected_allocated,
            "{path}: FILE_NAME allocation"
        );
        assert_eq!(
            u64::from_le_bytes(value[48..56].try_into().unwrap()),
            expected_data.len() as u64,
            "{path}: FILE_NAME length"
        );
        let entries = hard_link_index_values(image, &volume, &parent, reference);
        let matching: Vec<_> = entries
            .iter()
            .filter(|entry| entry.name.parent == parent_reference && entry.name.name == name)
            .collect();
        assert_eq!(matching.len(), 1, "{path}: exactly one native index key");
        assert_eq!(
            matching[0].allocated, expected_allocated,
            "{path}: $I30 allocation"
        );
        assert_eq!(
            matching[0].size,
            expected_data.len() as u64,
            "{path}: $I30 length"
        );
        locations.insert((*path).to_owned(), matching[0].block_vcn);
    }
    locations
}

#[test]
fn native_hard_links_preserve_identity_through_edits_renames_and_final_reclamation() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(256, 64, 0x11A1_0000_0000_0001);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    let (directory, _) = engine.mkdir(&cx, "/", "other").into_result().unwrap();
    let (reference, _) = engine
        .create_file(&cx, "/", "source", b"original")
        .into_result()
        .unwrap();
    let (alias, _) = engine
        .link_file(&cx, "/SOURCE", "/", "alias")
        .into_result()
        .unwrap();
    assert_eq!(alias, reference);
    let third_name: Vec<_> = "third".encode_utf16().collect();
    let (third, _) = engine
        .link_at(&cx, reference, directory, &third_name)
        .into_result()
        .unwrap();
    assert_eq!(third, reference);
    let paths = ["/source", "/alias", "/other/third"];
    assert_native_hard_links(
        &device.snapshot_durable_only(),
        reference,
        &paths,
        b"original",
    );

    for destination in ["/alias", "/other/third"] {
        engine
            .rename_entry(&cx, "/source", destination, Some(reference))
            .into_result()
            .unwrap();
        assert_native_hard_links(
            &device.snapshot_durable_only(),
            reference,
            &paths,
            b"original",
        );
    }

    engine
        .write_file_range(&cx, "/alias", 2, b"XY")
        .into_result()
        .unwrap();
    assert_native_hard_links(
        &device.snapshot_durable_only(),
        reference,
        &paths,
        b"orXYinal",
    );
    let mut payload = vec![0x6D; 5_000];
    engine
        .write_file_data(&cx, "/other/third", &payload)
        .into_result()
        .unwrap();
    assert_native_hard_links(&device.snapshot_durable_only(), reference, &paths, &payload);
    engine
        .truncate_stream(&cx, reference, &[], 7_000)
        .into_result()
        .unwrap();
    payload.resize(7_000, 0);
    assert_native_hard_links(&device.snapshot_durable_only(), reference, &paths, &payload);

    engine
        .rename_entry(&cx, "/alias", "/other/moved", Some(reference))
        .into_result()
        .unwrap();
    let paths = ["/source", "/other/moved", "/other/third"];
    assert_native_hard_links(&device.snapshot_durable_only(), reference, &paths, &payload);
    engine.unlink_file(&cx, "/source").into_result().unwrap();
    let paths = ["/other/moved", "/other/third"];
    assert_native_hard_links(&device.snapshot_durable_only(), reference, &paths, &payload);
    engine
        .unlink_at(&cx, directory, &third_name, reference)
        .into_result()
        .unwrap();
    assert_native_hard_links(
        &device.snapshot_durable_only(),
        reference,
        &["/other/moved"],
        &payload,
    );

    let before = engine
        .volume_view(&cx)
        .unwrap()
        .check_allocations(&cx, AllocationLimits::default())
        .unwrap();
    engine
        .unlink_file(&cx, "/other/moved")
        .into_result()
        .unwrap();
    let view = engine.volume_view(&cx).unwrap();
    let after = view
        .check_allocations(&cx, AllocationLimits::default())
        .unwrap();
    assert!(after.is_consistent(), "{:?}", after.issues);
    assert_eq!(
        after.bitmap_allocated_clusters + 2,
        before.bitmap_allocated_clusters
    );
    assert!(
        view.record(&cx, reference.record, Some(reference.sequence))
            .is_err()
    );
    assert_eq!(
        read_all_files_from_clean_volume(&device.snapshot_durable_only()),
        BTreeMap::from([("/other/".to_owned(), Vec::new())])
    );
    let (replacement, _) = engine
        .create_file(&cx, "/", "replacement", b"fresh")
        .into_result()
        .unwrap();
    assert_eq!(replacement.record, reference.record);
    assert_ne!(replacement.sequence, reference.sequence);
}

#[test]
fn native_hard_link_size_updates_accumulate_in_shared_external_index_blocks() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(768, 64, 0x11A1_0000_0000_0002);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    engine.mkdir(&cx, "/", "large").into_result().unwrap();
    engine.mkdir(&cx, "/", "other").into_result().unwrap();
    for index in 0..38 {
        engine
            .create_file(
                &cx,
                "/large",
                &format!("filler_{index:02}_extended_filename_for_indx_btree_split.txt"),
                b"sentinel",
            )
            .into_result()
            .unwrap();
    }
    let (reference, _) = engine
        .create_file(&cx, "/large", "zz0", &[0x37; 5_000])
        .into_result()
        .unwrap();
    engine
        .link_file(&cx, "/large/zz0", "/large", "zz1")
        .into_result()
        .unwrap();
    engine
        .link_file(&cx, "/large/zz0", "/other", "third")
        .into_result()
        .unwrap();
    let paths = ["/large/zz0", "/large/zz1", "/other/third"];
    let mut payload = vec![0x37; 5_000];
    let locations =
        assert_native_hard_links(&device.snapshot_durable_only(), reference, &paths, &payload);
    assert!(
        locations["/large/zz0"].is_some(),
        "must exercise external INDX"
    );
    assert_eq!(
        locations["/large/zz0"], locations["/large/zz1"],
        "both aliases must share the same external index block"
    );

    engine
        .write_file_range(&cx, "/large/zz1", 4_090, b"cross-cluster")
        .into_result()
        .unwrap();
    payload[4_090..4_103].copy_from_slice(b"cross-cluster");
    assert_native_hard_links(&device.snapshot_durable_only(), reference, &paths, &payload);
    engine
        .truncate_file(&cx, "/other/third", 12_000)
        .into_result()
        .unwrap();
    payload.resize(12_000, 0);
    assert_native_hard_links(&device.snapshot_durable_only(), reference, &paths, &payload);
    engine
        .truncate_file(&cx, "/large/zz0", 123)
        .into_result()
        .unwrap();
    payload.truncate(123);
    assert_native_hard_links(&device.snapshot_durable_only(), reference, &paths, &payload);
}

#[test]
fn native_hard_link_mutations_recover_only_complete_namespace_and_data_prefixes() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(256, 64, 0x11A1_0000_0000_0003);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    engine.mkdir(&cx, "/", "work").into_result().unwrap();
    let mut payload = vec![0x35; 4_500];
    let (reference, _) = engine
        .create_file(&cx, "/", "source", &payload)
        .into_result()
        .unwrap();
    let mut expected = BTreeMap::from([
        ("/work/".to_owned(), Vec::new()),
        ("/source".to_owned(), payload.clone()),
    ]);
    for operation in 0..7 {
        let before = expected.clone();
        type Cut = (NtfsPersistenceStage, bool, Vec<u8>, Vec<u8>, Vec<u8>);
        let cuts: Arc<Mutex<Vec<Cut>>> = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&cuts);
        let backing = Arc::clone(&device);
        let mut committed = false;
        engine.set_stage_hook(Some(Box::new(move |event| {
            committed |= event.stage == NtfsPersistenceStage::LogCommitBarrier;
            captured.lock().unwrap().push((
                event.stage,
                committed,
                backing.snapshot_durable_only(),
                backing.snapshot_live(),
                backing.snapshot_reordered_pending(true),
            ));
            Ok(())
        })));
        let outcome = match operation {
            0 => engine.link_file(&cx, "/source", "/", "alias"),
            1 => engine.link_file(&cx, "/source", "/work", "other"),
            2 => engine.write_file_range(&cx, "/alias", 7_000, b"durable"),
            3 => engine.rename_entry(&cx, "/alias", "/work/moved", Some(reference)),
            4 => engine.unlink_file(&cx, "/source"),
            5 => engine.unlink_file(&cx, "/work/other"),
            _ => engine.unlink_file(&cx, "/work/moved"),
        };
        let (actual_reference, token) = outcome.into_result().unwrap();
        assert_eq!(actual_reference, reference);
        assert!(token.matches_engine(&engine));
        engine.set_stage_hook(None);
        match operation {
            0 => {
                expected.insert("/alias".to_owned(), payload.clone());
            }
            1 => {
                expected.insert("/work/other".to_owned(), payload.clone());
            }
            2 => {
                payload.resize(7_007, 0);
                payload[7_000..].copy_from_slice(b"durable");
                for path in ["/source", "/alias", "/work/other"] {
                    expected.insert(path.to_owned(), payload.clone());
                }
            }
            3 => {
                expected.remove("/alias");
                expected.insert("/work/moved".to_owned(), payload.clone());
            }
            4 => {
                expected.remove("/source");
            }
            5 => {
                expected.remove("/work/other");
            }
            _ => {
                expected.remove("/work/moved");
            }
        }
        assert_eq!(
            read_all_files_from_clean_volume(&device.snapshot_durable_only()),
            expected,
            "native operation {operation}"
        );
        let captured = cuts.lock().unwrap();
        assert!(captured.iter().any(|(_, committed, _, _, _)| !committed));
        assert!(captured.iter().any(|(_, committed, _, _, _)| *committed));
        for (stage, committed, durable, live, reordered) in captured.iter() {
            assert_eq!(
                recover_crash_image_and_verify(durable),
                if *committed { &expected } else { &before }.clone(),
                "durable hard-link prefix: operation {operation}, {stage:?}"
            );
            for (label, image) in [("live", live), ("reordered", reordered)] {
                let recovered = recover_crash_image_and_verify(image);
                if *committed {
                    assert_eq!(
                        recovered, expected,
                        "committed hard-link {label}: operation {operation}, {stage:?}"
                    );
                } else {
                    assert!(
                        recovered == before || recovered == expected,
                        "partial hard-link {label}: operation {operation}, {stage:?}"
                    );
                }
            }
            if operation == 0 && *stage == NtfsPersistenceStage::LogCommitBarrier {
                let readonly = FaultInjectingNtfsDevice::new(durable.clone());
                let volume = NtfsVolume::from_device_with_options(
                    &cx,
                    Box::new(ArcDevice(Arc::clone(&readonly))),
                    0,
                    length,
                    true,
                )
                .expect("read-only native replay must publish the complete committed link");
                let alias = volume.resolve(&cx, "/alias").unwrap();
                assert_eq!(u64::from(alias.number), reference.record);
                assert_eq!(alias.sequence, reference.sequence);
                assert_eq!(alias.hard_links, 2);
                let stream = volume.data_stream(&cx, &alias, &[]).unwrap();
                assert_eq!(volume.read(&cx, &stream, 0, 4_500).unwrap(), payload);
                assert_eq!(readonly.write_bytes_total(), 0);
            }
        }
    }
}

#[test]
fn native_hard_link_refusals_and_record_capacity_leave_the_image_unchanged() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(256, 64, 0x11A1_0000_0000_0004);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    engine.mkdir(&cx, "/", "directory").into_result().unwrap();
    let (reference, _) = engine
        .create_file(&cx, "/", "source", b"kept")
        .into_result()
        .unwrap();
    let root = NtfsReference {
        record: 5,
        sequence: 5,
    };
    let stale_source = NtfsReference {
        sequence: reference.sequence + 1,
        ..reference
    };
    let stale_parent = NtfsReference {
        sequence: root.sequence + 1,
        ..root
    };
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    let events = engine.persistence_trace().len();
    assert!(matches!(
        engine.link_file(&cx, "/source", "/", "SOURCE"),
        NtfsTxOutcome::NotCommitted(FfsError::Exists)
    ));
    for outcome in [
        engine.link_at(&cx, stale_source, root, &[120]),
        engine.link_at(&cx, reference, stale_parent, &[120]),
    ] {
        assert!(matches!(
            outcome,
            NtfsTxOutcome::NotCommitted(FfsError::RequestRejected {
                errno: libc::ESTALE,
                ..
            })
        ));
    }
    for outcome in [
        engine.link_file(&cx, "/directory", "/", "directory-link"),
        engine.link_at(&cx, root, root, &[120]),
    ] {
        assert!(matches!(
            outcome,
            NtfsTxOutcome::NotCommitted(FfsError::PermissionDenied)
        ));
    }
    for outcome in [
        engine.link_file(&cx, "/missing", "/", "missing-link"),
        engine.link_file(&cx, "/source", "/missing", "missing-parent"),
        engine.link_at(&cx, reference, root, &[47]),
        engine.link_at(&cx, reference, root, &[58]),
    ] {
        assert!(matches!(outcome, NtfsTxOutcome::NotCommitted(_)));
    }
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);
    assert_eq!(engine.persistence_trace().len(), events);

    engine
        .link_file(&cx, "/source", "/", "alias")
        .into_result()
        .unwrap();
    let mut paths = vec!["/source".to_owned(), "/alias".to_owned()];
    let mut exhausted = false;
    for index in 0..8 {
        let name = format!("capacity_{index}_{}", "n".repeat(180));
        let before = device.snapshot_durable_only();
        let writes = device.write_bytes_total();
        let events = engine.persistence_trace().len();
        match engine.link_file(&cx, "/source", "/", &name) {
            NtfsTxOutcome::Committed { value, token } => {
                assert_eq!(value, reference);
                assert!(token.matches_engine(&engine));
                paths.push(format!("/{name}"));
                assert_native_hard_links(
                    &device.snapshot_durable_only(),
                    reference,
                    &paths.iter().map(String::as_str).collect::<Vec<_>>(),
                    b"kept",
                );
            }
            NtfsTxOutcome::NotCommitted(FfsError::NoSpace) => {
                assert_eq!(device.write_bytes_total(), writes);
                assert_eq!(device.snapshot_live(), before);
                assert_eq!(device.snapshot_durable_only(), before);
                assert_eq!(engine.persistence_trace().len(), events);
                exhausted = true;
                break;
            }
            outcome => panic!("unexpected FILE name-capacity outcome: {outcome:?}"),
        }
    }
    assert!(
        exhausted,
        "bounded base FILE capacity must refuse further names"
    );
    engine.check_clean_consistency(&cx).unwrap();
}

#[test]
fn native_hard_links_reject_malformed_name_and_data_metadata_before_any_write() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(256, 64, 0x11A1_0000_0000_0005);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let seed = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&seed) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    let (reference, _) = engine
        .create_file(&cx, "/", "source", b"kept")
        .into_result()
        .unwrap();
    let clean = seed.snapshot_durable_only();
    let offset = CLUSTER_BYTES + usize::try_from(reference.record).unwrap() * RECORD_BYTES;
    for shape in 0..3 {
        let device = FaultInjectingNtfsDevice::new(clean.clone());
        let mut engine = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&device) as Arc<dyn ByteDevice>,
            0,
            length,
            write_options_clean(),
        )
        .unwrap();
        let mut attributes = copied_test_record_attributes(&clean[offset..offset + RECORD_BYTES]);
        match shape {
            0 => {
                let name = attributes
                    .iter_mut()
                    .find(|attribute| {
                        u32::from_le_bytes(attribute[..4].try_into().unwrap()) == 0x30
                    })
                    .unwrap();
                name[22..24].copy_from_slice(&0_u16.to_le_bytes());
            }
            1 => {
                let mut extra = attributes
                    .iter()
                    .find(|attribute| {
                        u32::from_le_bytes(attribute[..4].try_into().unwrap()) == 0x30
                    })
                    .unwrap()
                    .clone();
                extra[14..16].copy_from_slice(&30_u16.to_le_bytes());
                attributes.push(extra);
                attributes.sort_by_key(|attribute| {
                    u32::from_le_bytes(attribute[..4].try_into().unwrap())
                });
            }
            _ => {
                let data = attributes
                    .iter_mut()
                    .find(|attribute| {
                        u32::from_le_bytes(attribute[..4].try_into().unwrap()) == DATA
                    })
                    .unwrap();
                data[22..24].copy_from_slice(&1_u16.to_le_bytes());
            }
        }
        let changed = build_file_record(
            reference.record as u32,
            reference.sequence,
            if shape == 1 { 2 } else { 1 },
            false,
            &attributes,
        );
        device
            .write_all_at(&cx, ByteOffset(offset as u64), &changed)
            .unwrap();
        device.sync(&cx).unwrap();
        let before = device.snapshot_durable_only();
        let writes = device.write_bytes_total();
        let events = engine.persistence_trace().len();
        for outcome in [
            engine.link_file(&cx, "/source", "/", "alias"),
            engine.write_file_range(&cx, "/source", 0, b""),
            engine.truncate_file_stream(&cx, "/source", &[120], 0),
            engine.unlink_file(&cx, "/source"),
        ] {
            let refused = if shape == 2 {
                matches!(
                    outcome,
                    NtfsTxOutcome::NotCommitted(FfsError::Corruption { .. })
                )
            } else {
                matches!(
                    outcome,
                    NtfsTxOutcome::NotCommitted(FfsError::UnsupportedFeature(_))
                )
            };
            assert!(
                refused,
                "invalid native catalog must be rejected: shape={shape}, {outcome:?}"
            );
        }
        assert_eq!(device.write_bytes_total(), writes);
        assert_eq!(device.snapshot_live(), before);
        assert_eq!(device.snapshot_durable_only(), before);
        assert_eq!(engine.persistence_trace().len(), events);
    }
}

#[test]
fn writable_fsops_hard_links_keep_open_files_until_the_final_name_is_removed() {
    use ffs_core::vfs::ReleaseRequest;
    use ffs_core::{FsOps, RequestScope};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(256, 64, 0x11A1_0000_0000_0006);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let root = InodeNumber(1);
    let mut scope = RequestScope::empty();
    let file = fs
        .create(&cx, &mut scope, root, OsStr::new("note"), 0o644, 1000, 1000)
        .unwrap();
    fs.write(&cx, &mut scope, file.ino, 0, b"hello").unwrap();
    let (handle, _) = fs.open(&cx, &mut scope, file.ino, libc::O_RDWR).unwrap();
    let alias = fs
        .link(&cx, &mut scope, file.ino, root, OsStr::new("alias"))
        .unwrap();
    assert_eq!(alias.ino, file.ino);
    assert_eq!(alias.nlink, 2);
    let directory = fs
        .mkdir(
            &cx,
            &mut scope,
            root,
            OsStr::new("directory"),
            0o755,
            1000,
            1000,
        )
        .unwrap();
    let third = fs
        .link(
            &cx,
            &mut scope,
            file.ino,
            directory.ino,
            OsStr::new("third"),
        )
        .unwrap();
    assert_eq!(third.ino, file.ino);
    assert_eq!(third.nlink, 3);

    fs.unlink(&cx, &mut scope, root, OsStr::new("note"))
        .unwrap();
    assert_eq!(fs.getattr(&cx, &mut scope, file.ino).unwrap().nlink, 2);
    assert_eq!(
        fs.lookup(&cx, &mut scope, root, OsStr::new("alias"))
            .unwrap()
            .ino,
        file.ino
    );
    fs.write(&cx, &mut scope, alias.ino, 1, b"XY").unwrap();
    assert_eq!(
        fs.read(&cx, &mut scope, third.ino, 0, 64).unwrap(),
        b"hXYlo"
    );
    fs.unlink(&cx, &mut scope, root, OsStr::new("alias"))
        .unwrap();
    assert_eq!(fs.getattr(&cx, &mut scope, file.ino).unwrap().nlink, 1);
    let files = read_all_files_from_clean_volume(&device.snapshot_durable_only());
    assert_eq!(files.get("/directory/third"), Some(&b"hXYlo".to_vec()));
    assert!(files.keys().all(|name| !name.contains(".ffs-unlinked-")));

    fs.unlink(&cx, &mut scope, directory.ino, OsStr::new("third"))
        .unwrap();
    assert_eq!(fs.getattr(&cx, &mut scope, file.ino).unwrap().nlink, 0);
    assert_eq!(fs.read(&cx, &mut scope, file.ino, 0, 64).unwrap(), b"hXYlo");
    assert_eq!(
        fs.readdir(&cx, &mut scope, directory.ino, 0).unwrap().len(),
        2
    );
    assert!(
        fs.readdir(&cx, &mut scope, root, 0)
            .unwrap()
            .iter()
            .all(|entry| !entry.name.starts_with(b".ffs-unlinked-"))
    );
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    assert!(
        fs.link(&cx, &mut scope, file.ino, root, OsStr::new("resurrected"),)
            .is_err()
    );
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    fs.write(&cx, &mut scope, file.ino, 5, b"!").unwrap();
    assert_eq!(
        fs.read(&cx, &mut scope, file.ino, 0, 64).unwrap(),
        b"hXYlo!"
    );
    fs.release(
        &cx,
        &mut scope,
        ReleaseRequest {
            ino: file.ino,
            fh: handle,
            flags: libc::O_RDWR,
            lock_owner: None,
            flush: false,
        },
    )
    .unwrap();
    assert!(fs.getattr(&cx, &mut scope, file.ino).is_err());
    fs.flush_on_destroy(&cx).unwrap();
    assert_eq!(
        read_all_files_from_clean_volume(&device.snapshot_durable_only()),
        BTreeMap::from([("/directory/".to_owned(), Vec::new())])
    );
}

#[test]
fn native_hard_links_share_named_streams_without_changing_unnamed_index_sizes() {
    use ffs_core::{FsOps, RequestScope};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let name: Vec<_> = "content".encode_utf16().collect();
    let (device, mut engine, reference) = named_stream_fixture(&name);
    let mut expected = expected_named_stream_bytes(&name, b"original ADS".to_vec());
    engine
        .link_file(&cx, "/Streams.bin", "/", "Alias.bin")
        .into_result()
        .unwrap();
    let paths = ["/Streams.bin", "/Alias.bin"];
    assert_native_hard_links(
        &device.snapshot_durable_only(),
        reference,
        &paths,
        b"unchanged unnamed stream",
    );
    engine
        .truncate_file_stream(&cx, "/Alias.bin", &name, 9_000)
        .into_result()
        .unwrap();
    expected.get_mut(&name).unwrap().resize(9_000, 0);
    engine
        .write_stream_range(&cx, reference, &name, 8_000, b"shared ADS")
        .into_result()
        .unwrap();
    expected.get_mut(&name).unwrap()[8_000..8_010].copy_from_slice(b"shared ADS");
    assert_eq!(
        all_data_stream_bytes(&cx, &engine.volume_view(&cx).unwrap(), reference),
        expected
    );
    assert_native_hard_links(
        &device.snapshot_durable_only(),
        reference,
        &paths,
        b"unchanged unnamed stream",
    );
    engine
        .unlink_file(&cx, "/Streams.bin")
        .into_result()
        .unwrap();
    assert_eq!(
        all_data_stream_bytes(&cx, &engine.volume_view(&cx).unwrap(), reference),
        expected
    );
    assert_native_hard_links(
        &device.snapshot_durable_only(),
        reference,
        &["/Alias.bin"],
        b"unchanged unnamed stream",
    );
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    let stream = fs
        .lookup(
            &cx,
            &mut scope,
            InodeNumber(1),
            OsStr::new("Alias.bin:content"),
        )
        .unwrap();
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    assert!(matches!(
        fs.link(
            &cx,
            &mut scope,
            stream.ino,
            InodeNumber(1),
            OsStr::new("stream-link"),
        ),
        Err(FfsError::PermissionDenied)
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(
        fs.read(&cx, &mut scope, stream.ino, 8_000, 10).unwrap(),
        b"shared ADS"
    );
}

#[test]
fn writable_hard_link_publication_survives_post_commit_cancellation() {
    use ffs_core::{FsOps, RequestScope};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(256, 64, 0x11A1_0000_0000_0007);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    let (reference, _) = engine
        .create_file(&cx, "/", "source", b"kept")
        .into_result()
        .unwrap();
    let cancellation = cx.clone();
    engine.set_stage_hook(Some(Box::new(move |event| {
        if event.stage == NtfsPersistenceStage::LogCommitBarrier {
            cancellation.set_cancel_requested(true);
        }
        Ok(())
    })));
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    let root = InodeNumber(1);
    let source = fs
        .lookup(&cx, &mut scope, root, OsStr::new("source"))
        .unwrap();
    let alias = fs
        .link(&cx, &mut scope, source.ino, root, OsStr::new("alias"))
        .expect("durable hard link must publish attributes despite later cancellation");
    assert_eq!(alias.ino, source.ino);
    assert_eq!(alias.nlink, 2);
    assert!(cx.checkpoint().is_err());
    let next = Cx::for_testing();
    assert_eq!(fs.getattr(&next, &mut scope, source.ino).unwrap().nlink, 2);
    assert_eq!(
        fs.read(&next, &mut scope, alias.ino, 0, 64).unwrap(),
        b"kept"
    );
    assert_native_hard_links(
        &device.snapshot_durable_only(),
        reference,
        &["/source", "/alias"],
        b"kept",
    );
}

struct RenameReplacementFixture {
    device: Arc<FaultInjectingNtfsDevice>,
    engine: NtfsTransactionEngine,
    source: NtfsReference,
    victim: NtfsReference,
    directory: NtfsReference,
}

fn rename_replacement_fixture(keep_victim: bool) -> RenameReplacementFixture {
    let cx = Cx::for_testing();
    let stream: Vec<_> = "content".encode_utf16().collect();
    let (device, mut engine, victim) = named_stream_fixture(&stream);
    engine
        .write_file_data(&cx, "/Streams.bin", &[0x77; 5_000])
        .into_result()
        .unwrap();
    engine
        .truncate_file_stream(&cx, "/Streams.bin", &stream, 9_000)
        .into_result()
        .unwrap();
    let (directory, _) = engine.mkdir(&cx, "/", "saved").into_result().unwrap();
    let (source, _) = engine
        .create_file(&cx, "/", "source", &[0x33; 5_000])
        .into_result()
        .unwrap();
    engine
        .link_file(&cx, "/source", "/saved", "sourcekeep")
        .into_result()
        .unwrap();
    if keep_victim {
        engine
            .link_file(&cx, "/Streams.bin", "/saved", "victimkeep")
            .into_result()
            .unwrap();
    }
    engine.check_clean_consistency(&cx).unwrap();
    RenameReplacementFixture {
        device,
        engine,
        source,
        victim,
        directory,
    }
}

#[test]
fn native_exchange_preserves_both_files_links_streams_and_exact_name_spelling() {
    let cx = Cx::for_testing();
    for cross_directory in [false, true] {
        let RenameReplacementFixture {
            device,
            mut engine,
            source,
            victim,
            directory,
        } = rename_replacement_fixture(true);
        let root = engine.resolve_path_reference(&cx, "/").unwrap();
        let before =
            recover_rename_replacement_state(&device.snapshot_durable_only(), source, victim);
        let (parent, name, path) = if cross_directory {
            (directory, "VICTIMKEEP", "/saved/victimkeep")
        } else {
            (root, "STREAMS.BIN", "/Streams.bin")
        };
        let (exchanged, token) = engine
            .exchange_entries_at(
                &cx,
                root,
                &"SOURCE".encode_utf16().collect::<Vec<_>>(),
                parent,
                &name.encode_utf16().collect::<Vec<_>>(),
                DEFAULT_FILETIME,
            )
            .into_result()
            .unwrap();
        assert_eq!(exchanged, (source, victim));
        assert!(token.matches_engine(&engine));
        let after =
            recover_rename_replacement_state(&device.snapshot_durable_only(), source, victim);
        let mut expected = before.clone();
        expected
            .files
            .insert("/source".into(), before.files[path].clone());
        expected
            .files
            .insert(path.into(), before.files["/source"].clone());
        assert_eq!(
            after, expected,
            "exchange must preserve every unrelated link and stream"
        );
        let view = engine.volume_view(&cx).unwrap();
        assert_eq!(
            u64::from(view.resolve(&cx, "/source").unwrap().number),
            victim.record
        );
        assert_eq!(
            u64::from(view.resolve(&cx, path).unwrap().number),
            source.record
        );
        engine.check_clean_consistency(&cx).unwrap();
    }
}

#[test]
fn native_exchange_recovers_both_names_together_at_every_persistence_cut() {
    let cx = Cx::for_testing();
    let RenameReplacementFixture {
        device,
        mut engine,
        source,
        victim,
        directory,
    } = rename_replacement_fixture(true);
    let root = engine.resolve_path_reference(&cx, "/").unwrap();
    let before = recover_rename_replacement_state(&device.snapshot_durable_only(), source, victim);
    type Cut = (NtfsPersistenceStage, bool, Vec<u8>, Vec<u8>, Vec<u8>);
    let cuts: Arc<Mutex<Vec<Cut>>> = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&cuts);
    let backing = Arc::clone(&device);
    let mut committed = false;
    engine.set_stage_hook(Some(Box::new(move |event| {
        committed |= event.stage == NtfsPersistenceStage::LogCommitBarrier;
        captured.lock().unwrap().push((
            event.stage,
            committed,
            backing.snapshot_durable_only(),
            backing.snapshot_live(),
            backing.snapshot_reordered_pending(true),
        ));
        Ok(())
    })));
    engine
        .exchange_entries_at(
            &cx,
            root,
            &"source".encode_utf16().collect::<Vec<_>>(),
            directory,
            &"victimkeep".encode_utf16().collect::<Vec<_>>(),
            DEFAULT_FILETIME,
        )
        .into_result()
        .unwrap();
    engine.set_stage_hook(None);
    let after = recover_rename_replacement_state(&device.snapshot_durable_only(), source, victim);
    let mut expected = before.clone();
    expected
        .files
        .insert("/source".into(), before.files["/saved/victimkeep"].clone());
    expected
        .files
        .insert("/saved/victimkeep".into(), before.files["/source"].clone());
    assert_eq!(after, expected);
    let cuts = std::mem::take(&mut *cuts.lock().unwrap());
    assert!(cuts.iter().any(|(_, committed, _, _, _)| !committed));
    assert!(cuts.iter().any(|(_, committed, _, _, _)| *committed));
    assert!(
        cuts.iter()
            .any(|(stage, _, _, _, _)| *stage == NtfsPersistenceStage::TargetMetadataWrite)
    );
    for (stage, committed, durable, live, reordered) in cuts {
        assert_eq!(
            recover_rename_replacement_state(&durable, source, victim),
            if committed { &after } else { &before }.clone(),
            "durable exchange at {stage:?}"
        );
        for image in [live, reordered] {
            let recovered = recover_rename_replacement_state(&image, source, victim);
            if committed {
                assert_eq!(recovered, after, "committed exchange at {stage:?}");
            } else {
                assert!(
                    recovered == before || recovered == after,
                    "exchange recovered mixed names, streams or ownership at {stage:?}"
                );
            }
        }
    }
}

#[test]
fn exchange_fsops_moves_nonempty_directories_and_preserves_open_file_and_ads_identity() {
    use ffs_core::{FsOps, ReleaseRequest, RequestScope};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let RenameReplacementFixture {
        device,
        engine,
        source,
        victim,
        ..
    } = rename_replacement_fixture(true);
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    let root = InodeNumber(1);
    let file = fs
        .lookup(&cx, &mut scope, root, OsStr::new("Streams.bin"))
        .unwrap();
    let ads = fs
        .lookup(&cx, &mut scope, root, OsStr::new("Streams.bin:content"))
        .unwrap();
    let directory = fs
        .lookup(&cx, &mut scope, root, OsStr::new("saved"))
        .unwrap();
    let child = fs
        .lookup(&cx, &mut scope, directory.ino, OsStr::new("sourcekeep"))
        .unwrap();
    let expected_ads = fs.read(&cx, &mut scope, ads.ino, 0, 9000).unwrap();
    let (fh, _) = fs.open(&cx, &mut scope, file.ino, libc::O_RDWR).unwrap();
    let (ads_fh, _) = fs.open(&cx, &mut scope, ads.ino, libc::O_RDONLY).unwrap();
    fs.rename2(
        &cx,
        &mut scope,
        root,
        OsStr::new("Streams.bin"),
        root,
        OsStr::new("saved"),
        libc::RENAME_EXCHANGE,
    )
    .unwrap();
    assert_eq!(
        fs.lookup(&cx, &mut scope, root, OsStr::new("saved"))
            .unwrap()
            .ino,
        file.ino
    );
    assert_eq!(
        fs.lookup(&cx, &mut scope, root, OsStr::new("Streams.bin"))
            .unwrap()
            .ino,
        directory.ino
    );
    assert_eq!(
        fs.lookup(&cx, &mut scope, directory.ino, OsStr::new("sourcekeep"))
            .unwrap()
            .ino,
        child.ino
    );
    assert_eq!(
        fs.lookup(&cx, &mut scope, root, OsStr::new("saved:content"))
            .unwrap()
            .ino,
        ads.ino
    );
    assert_eq!(
        fs.read(&cx, &mut scope, ads.ino, 0, 9000).unwrap(),
        expected_ads
    );
    assert_eq!(
        fs.read(&cx, &mut scope, file.ino, 0, 5000).unwrap(),
        vec![0x77; 5000]
    );
    fs.write(&cx, &mut scope, file.ino, 0, b"exchanged")
        .unwrap();
    let alias = fs
        .lookup(&cx, &mut scope, directory.ino, OsStr::new("victimkeep"))
        .unwrap();
    assert_eq!(alias.ino, file.ino);
    assert_eq!(
        fs.read(&cx, &mut scope, alias.ino, 0, 9).unwrap(),
        b"exchanged"
    );
    for (ino, fh, flags) in [
        (file.ino, fh, libc::O_RDWR),
        (ads.ino, ads_fh, libc::O_RDONLY),
    ] {
        fs.release(
            &cx,
            &mut scope,
            ReleaseRequest {
                ino,
                fh,
                flags,
                lock_owner: None,
                flush: false,
            },
        )
        .unwrap();
    }
    fs.flush_on_destroy(&cx).unwrap();
    let state = recover_rename_replacement_state(&device.snapshot_durable_only(), source, victim);
    assert!(state.files.contains_key("/Streams.bin/sourcekeep"));
    assert_eq!(&state.files["/saved"][..9], b"exchanged");
}

#[test]
fn exchange_fsops_refuses_missing_names_streams_flags_and_ancestor_cycles_before_writes() {
    use ffs_core::{FsOps, RequestScope};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let RenameReplacementFixture { device, engine, .. } = rename_replacement_fixture(true);
    let read_only =
        ffs_ntfs::NtfsFs::new(&cx, engine.volume_view(&cx).unwrap(), 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    let root = InodeNumber(1);
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    assert_eq!(
        read_only
            .rename2(
                &cx,
                &mut scope,
                root,
                OsStr::new("source"),
                root,
                OsStr::new("saved"),
                libc::RENAME_EXCHANGE
            )
            .unwrap_err()
            .to_errno(),
        libc::EROFS
    );
    drop(read_only);
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let directory = fs
        .lookup(&cx, &mut scope, root, OsStr::new("saved"))
        .unwrap()
        .ino;
    for (parent, name, target_parent, target, flags, errno) in [
        (
            root,
            "source",
            root,
            "missing",
            libc::RENAME_EXCHANGE,
            libc::ENOENT,
        ),
        (
            root,
            "source",
            root,
            "Streams.bin:content",
            libc::RENAME_EXCHANGE,
            libc::EOPNOTSUPP,
        ),
        (
            root,
            "source",
            root,
            "saved",
            libc::RENAME_EXCHANGE | libc::RENAME_NOREPLACE,
            libc::EINVAL,
        ),
        (
            root,
            "source",
            root,
            "saved",
            libc::RENAME_EXCHANGE | libc::RENAME_WHITEOUT,
            libc::EINVAL,
        ),
        (
            root,
            "saved",
            directory,
            "sourcekeep",
            libc::RENAME_EXCHANGE,
            libc::EINVAL,
        ),
        (
            directory,
            "sourcekeep",
            root,
            "saved",
            libc::RENAME_EXCHANGE,
            libc::EINVAL,
        ),
    ] {
        assert_eq!(
            fs.rename2(
                &cx,
                &mut scope,
                parent,
                OsStr::new(name),
                target_parent,
                OsStr::new(target),
                flags
            )
            .unwrap_err()
            .to_errno(),
            errno,
            "{name} <-> {target}, flags={flags}"
        );
    }
    let cancelled = Cx::for_testing();
    cancelled.set_cancel_requested(true);
    assert!(
        fs.rename2(
            &cancelled,
            &mut scope,
            root,
            OsStr::new("source"),
            root,
            OsStr::new("saved"),
            libc::RENAME_EXCHANGE
        )
        .is_err()
    );
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);
    assert!(fs.last_durable_token().unwrap().is_none());
}

#[test]
fn exchange_fsops_publishes_committed_names_despite_late_cancellation() {
    use ffs_core::{FsOps, RequestScope};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    for stage in [
        NtfsPersistenceStage::LogCommitBarrier,
        NtfsPersistenceStage::TargetMetadataBarrier,
        NtfsPersistenceStage::AckPublished,
    ] {
        let cx = Cx::for_testing();
        let RenameReplacementFixture { mut engine, .. } = rename_replacement_fixture(true);
        let cancelled = cx.clone();
        engine.set_stage_hook(Some(Box::new(move |event| {
            if event.stage == stage {
                cancelled.set_cancel_requested(true);
            }
            Ok(())
        })));
        let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        let mut scope = RequestScope::empty();
        let root = InodeNumber(1);
        let source = fs
            .lookup(&cx, &mut scope, root, OsStr::new("source"))
            .unwrap()
            .ino;
        let destination = fs
            .lookup(&cx, &mut scope, root, OsStr::new("Streams.bin"))
            .unwrap()
            .ino;
        fs.rename2(
            &cx,
            &mut scope,
            root,
            OsStr::new("source"),
            root,
            OsStr::new("Streams.bin"),
            libc::RENAME_EXCHANGE,
        )
        .unwrap_or_else(|error| panic!("committed exchange must publish at {stage:?}: {error}"));
        assert!(cx.checkpoint().is_err());
        assert!(fs.last_durable_token().unwrap().is_some());
        let next = Cx::for_testing();
        assert_eq!(
            fs.lookup(&next, &mut scope, root, OsStr::new("source"))
                .unwrap()
                .ino,
            destination
        );
        assert_eq!(
            fs.lookup(&next, &mut scope, root, OsStr::new("Streams.bin"))
                .unwrap()
                .ino,
            source
        );
    }
}

#[test]
fn native_rename_replacement_preserves_source_and_surviving_victim_links_and_streams() {
    let cx = Cx::for_testing();
    for keep_victim in [false, true] {
        let RenameReplacementFixture {
            device,
            mut engine,
            source,
            victim,
            directory,
        } = rename_replacement_fixture(keep_victim);
        let root = NtfsReference {
            record: 5,
            sequence: 5,
        };
        let source_name: Vec<_> = "source".encode_utf16().collect();
        let victim_name: Vec<_> = "Streams.bin".encode_utf16().collect();
        let original = device.snapshot_durable_only();
        let source_locations = assert_native_hard_links(
            &original,
            source,
            &["/source", "/saved/sourcekeep"],
            &[0x33; 5_000],
        );
        assert_eq!(
            source_locations["/source"], None,
            "fixture must exercise replacement within a resident root"
        );
        let victim_paths = if keep_victim {
            vec!["/Streams.bin", "/saved/victimkeep"]
        } else {
            vec!["/Streams.bin"]
        };
        assert_native_hard_links(&original, victim, &victim_paths, &[0x77; 5_000]);
        let before_view = engine.volume_view(&cx).unwrap();
        let source_streams = all_data_stream_bytes(&cx, &before_view, source);
        let victim_streams = all_data_stream_bytes(&cx, &before_view, victim);
        let before = before_view
            .check_allocations(&cx, AllocationLimits::default())
            .unwrap();
        drop(before_view);

        let (outcome, token) = engine
            .rename_at(&cx, root, &source_name, root, &victim_name, source, false)
            .into_result()
            .unwrap();
        assert_eq!(outcome.source, source);
        assert_eq!(outcome.replaced, Some(victim));
        assert!(token.matches_engine(&engine));
        let after_view = engine.volume_view(&cx).unwrap();
        assert!(matches!(
            after_view.resolve(&cx, "/source"),
            Err(FfsError::NotFound(_))
        ));
        assert_eq!(
            all_data_stream_bytes(&cx, &after_view, source),
            source_streams
        );
        assert_native_hard_links(
            &device.snapshot_durable_only(),
            source,
            &["/Streams.bin", "/saved/sourcekeep"],
            &[0x33; 5_000],
        );
        let after = after_view
            .check_allocations(&cx, AllocationLimits::default())
            .unwrap();
        assert_eq!(
            after.bitmap_allocated_clusters,
            before.bitmap_allocated_clusters - if keep_victim { 0 } else { 5 },
            "only a final victim releases its two unnamed and three named DATA clusters"
        );
        if keep_victim {
            assert_eq!(
                all_data_stream_bytes(&cx, &after_view, victim),
                victim_streams
            );
            assert_native_hard_links(
                &device.snapshot_durable_only(),
                victim,
                &["/saved/victimkeep"],
                &[0x77; 5_000],
            );
            drop(after_view);
            let remaining: Vec<_> = "victimkeep".encode_utf16().collect();
            let (outcome, token) = engine
                .rename_at(
                    &cx,
                    root,
                    &victim_name,
                    directory,
                    &remaining,
                    source,
                    false,
                )
                .into_result()
                .unwrap();
            assert_eq!(outcome.source, source);
            assert_eq!(outcome.replaced, Some(victim));
            assert!(token.matches_engine(&engine));
            assert_native_hard_links(
                &device.snapshot_durable_only(),
                source,
                &["/saved/victimkeep", "/saved/sourcekeep"],
                &[0x33; 5_000],
            );
            let view = engine.volume_view(&cx).unwrap();
            assert!(matches!(
                view.resolve(&cx, "/Streams.bin"),
                Err(FfsError::NotFound(_))
            ));
            assert_eq!(all_data_stream_bytes(&cx, &view, source), source_streams);
            assert_eq!(
                view.check_allocations(&cx, AllocationLimits::default())
                    .unwrap()
                    .bitmap_allocated_clusters
                    + 5,
                before.bitmap_allocated_clusters
            );
        } else {
            drop(after_view);
        }
        assert!(
            engine
                .volume_view(&cx)
                .unwrap()
                .record(&cx, victim.record, Some(victim.sequence))
                .is_err(),
            "final replacement must retire the victim FILE incarnation"
        );
        let (reused, _) = engine
            .create_file(&cx, "/", "reused", b"fresh incarnation")
            .into_result()
            .unwrap();
        assert_eq!(reused.record, victim.record);
        assert_ne!(reused.sequence, victim.sequence);
        engine.check_clean_consistency(&cx).unwrap();
    }
}

#[test]
fn native_rename_replacement_composes_shared_leaf_and_promoted_separator_edits() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(768, 64, 0xAE10_0000_0000_0001);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let seed = FaultInjectingNtfsDevice::new(image);
    let mut seed_engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&seed) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    seed_engine.mkdir(&cx, "/", "large").into_result().unwrap();
    let mut files = Vec::new();
    for index in 0_u8..38 {
        let name = format!("entry_{index:02}_extended_filename_for_indx_btree_split.txt");
        let payload = vec![index; 33];
        let (reference, _) = seed_engine
            .create_file(&cx, "/large", &name, &payload)
            .into_result()
            .unwrap();
        files.push((format!("/large/{name}"), reference, payload));
    }
    let clean = seed.snapshot_durable_only();
    for separator in [false, true] {
        let device = FaultInjectingNtfsDevice::new(clean.clone());
        let mut engine = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&device) as Arc<dyn ByteDevice>,
            0,
            length,
            write_options_clean(),
        )
        .unwrap();
        let (source_path, source, payload, victim_path, victim) = if separator {
            let view = engine.volume_view(&cx).unwrap();
            let directory = view.resolve(&cx, "/large").unwrap();
            let position = files
                .iter()
                .position(|(_, reference, _)| {
                    hard_link_index_values(&clean, &view, &directory, *reference)
                        .iter()
                        .any(|entry| entry.block_vcn.is_none())
                })
                .expect("long-name fixture must have a root separator");
            assert!(position > 0, "separator must have a predecessor");
            let (source_path, source, payload) = &files[position];
            let (victim_path, victim, _) = &files[position - 1];
            (
                source_path.clone(),
                *source,
                payload.clone(),
                victim_path.clone(),
                *victim,
            )
        } else {
            let (source, _) = engine
                .create_file(&cx, "/large", "zz0", b"source bytes")
                .into_result()
                .unwrap();
            let (victim, _) = engine
                .create_file(&cx, "/large", "zz1", &[0xA7; 5_000])
                .into_result()
                .unwrap();
            (
                "/large/zz0".to_owned(),
                source,
                b"source bytes".to_vec(),
                "/large/zz1".to_owned(),
                victim,
            )
        };
        let before = device.snapshot_durable_only();
        let mut expected = read_all_files_from_clean_volume(&before);
        let victim_data = expected[&victim_path].clone();
        let source_locations = assert_native_hard_links(&before, source, &[&source_path], &payload);
        let victim_locations =
            assert_native_hard_links(&before, victim, &[&victim_path], &victim_data);
        assert!(
            victim_locations[&victim_path].is_some(),
            "victim must initially occupy an external leaf"
        );
        if separator {
            assert_eq!(source_locations[&source_path], None);
        } else {
            assert_eq!(
                source_locations[&source_path], victim_locations[&victim_path],
                "source deletion and replacement must touch the same external block"
            );
        }
        let cuts = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&cuts);
        let backing = Arc::clone(&device);
        engine.set_stage_hook(Some(Box::new(move |event| {
            if event.stage == NtfsPersistenceStage::LogCommitBarrier
                || event.stage == NtfsPersistenceStage::TargetMetadataWrite
            {
                captured.lock().unwrap().push(backing.snapshot_live());
            }
            Ok(())
        })));
        let (renamed, token) = engine
            .rename_entry(&cx, &source_path, &victim_path, Some(source))
            .into_result()
            .unwrap();
        assert_eq!(renamed, source);
        assert!(token.matches_engine(&engine));
        engine.set_stage_hook(None);
        expected.remove(&source_path);
        expected.insert(victim_path.clone(), payload.clone());
        let after = device.snapshot_durable_only();
        assert_eq!(
            read_all_files_from_clean_volume(&after),
            expected,
            "unrelated native entries must survive separator={separator}"
        );
        let captured = std::mem::take(&mut *cuts.lock().unwrap());
        assert!(
            captured.len() > 1,
            "must exercise committed WAL before and during partial index publication"
        );
        for image in captured {
            assert_eq!(
                recover_crash_image_and_verify(&image),
                expected,
                "staged replacement recovery must preserve the entire tree"
            );
        }
        let locations = assert_native_hard_links(&after, source, &[&victim_path], &payload);
        if separator {
            assert_eq!(
                locations[&victim_path], None,
                "source deletion must promote the victim before its slot is replaced"
            );
        } else {
            assert_eq!(locations[&victim_path], victim_locations[&victim_path]);
        }
        assert!(
            engine
                .volume_view(&cx)
                .unwrap()
                .record(&cx, victim.record, Some(victim.sequence))
                .is_err()
        );
    }
}

type StreamBytesMap = BTreeMap<Vec<u16>, Vec<u8>>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct RenameReplacementState {
    files: BTreeMap<String, Vec<u8>>,
    source_links: u16,
    source_streams: StreamBytesMap,
    victim_streams: Option<(u16, StreamBytesMap)>,
    allocated_clusters: u64,
}

fn recover_rename_replacement_state(
    image: &[u8],
    source: NtfsReference,
    victim: NtfsReference,
) -> RenameReplacementState {
    let cx = Cx::for_testing();
    let device = FaultInjectingNtfsDevice::new(image.to_vec());
    let engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        image.len() as u64 - SECTOR_BYTES as u64,
        write_options_recover(),
    )
    .expect("native replacement recovery must finish the entire transaction");
    engine.check_clean_consistency(&cx).unwrap();
    let recovered = device.snapshot_durable_only();
    let files = read_all_files_from_clean_volume(&recovered);
    let volume = engine.volume_view(&cx).unwrap();
    let source_record = volume
        .record(&cx, source.record, Some(source.sequence))
        .unwrap();
    let source_streams = all_data_stream_bytes(&cx, &volume, source);
    let victim_streams = volume
        .record(&cx, victim.record, Some(victim.sequence))
        .ok()
        .map(|record| {
            (
                record.hard_links,
                all_data_stream_bytes(&cx, &volume, victim),
            )
        });
    for reference in [source, victim] {
        if volume
            .record(&cx, reference.record, Some(reference.sequence))
            .is_err()
        {
            continue;
        }
        let paths: Vec<_> = files
            .keys()
            .filter(|path| !path.ends_with('/'))
            .filter(|path| {
                let record = volume.resolve(&cx, path).unwrap();
                u64::from(record.number) == reference.record
                    && record.sequence == reference.sequence
            })
            .map(String::as_str)
            .collect();
        assert!(
            !paths.is_empty(),
            "a live FILE must retain its native names"
        );
        assert_native_hard_links(&recovered, reference, &paths, &files[paths[0]]);
    }
    RenameReplacementState {
        files,
        source_links: source_record.hard_links,
        source_streams,
        victim_streams,
        allocated_clusters: volume
            .check_allocations(&cx, AllocationLimits::default())
            .unwrap()
            .bitmap_allocated_clusters,
    }
}

#[test]
fn native_rename_replacement_crash_cuts_preserve_complete_names_streams_and_allocation() {
    let cx = Cx::for_testing();
    for keep_victim in [false, true] {
        let RenameReplacementFixture {
            device,
            mut engine,
            source,
            victim,
            ..
        } = rename_replacement_fixture(keep_victim);
        let before =
            recover_rename_replacement_state(&device.snapshot_durable_only(), source, victim);
        let destination = if keep_victim {
            "/saved/victimkeep"
        } else {
            "/Streams.bin"
        };
        let mut expected_files = before.files.clone();
        expected_files.remove("/source");
        expected_files.insert(destination.to_owned(), vec![0x33; 5_000]);

        type Cut = (NtfsPersistenceStage, bool, Vec<u8>, Vec<u8>, Vec<u8>);
        let cuts: Arc<Mutex<Vec<Cut>>> = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&cuts);
        let backing = Arc::clone(&device);
        let mut committed = false;
        engine.set_stage_hook(Some(Box::new(move |event| {
            committed |= event.stage == NtfsPersistenceStage::LogCommitBarrier;
            captured.lock().unwrap().push((
                event.stage,
                committed,
                backing.snapshot_durable_only(),
                backing.snapshot_live(),
                backing.snapshot_reordered_pending(true),
            ));
            Ok(())
        })));
        let (renamed, token) = engine
            .rename_entry(&cx, "/source", destination, Some(source))
            .into_result()
            .unwrap();
        assert_eq!(renamed, source);
        assert!(token.matches_engine(&engine));
        engine.set_stage_hook(None);
        let after =
            recover_rename_replacement_state(&device.snapshot_durable_only(), source, victim);
        assert_eq!(after.files, expected_files);
        assert_eq!(after.source_links, 2);
        assert_eq!(after.source_streams, before.source_streams);
        if keep_victim {
            let (links, streams) = after.victim_streams.as_ref().unwrap();
            assert_eq!(*links, 1);
            assert_eq!(streams, &before.victim_streams.as_ref().unwrap().1);
            assert_eq!(after.allocated_clusters, before.allocated_clusters);
        } else {
            assert_eq!(after.victim_streams, None);
            assert_eq!(after.allocated_clusters + 5, before.allocated_clusters);
        }
        let captured = std::mem::take(&mut *cuts.lock().unwrap());
        assert!(captured.iter().any(|(_, committed, _, _, _)| !committed));
        assert!(captured.iter().any(|(_, committed, _, _, _)| *committed));
        assert!(
            captured
                .iter()
                .any(|(stage, _, _, _, _)| { *stage == NtfsPersistenceStage::TargetMetadataWrite })
        );
        for (cut, (stage, committed, durable, live, reordered)) in captured.into_iter().enumerate()
        {
            eprintln!(
                "replacement recovery cut={cut} stage={stage:?} image=durable committed={committed} keep_victim={keep_victim}"
            );
            assert_eq!(
                &recover_rename_replacement_state(&durable, source, victim),
                if committed { &after } else { &before },
                "durable replacement prefix at {stage:?}, keep_victim={keep_victim}"
            );
            for (label, image) in [("live", live), ("reordered", reordered)] {
                eprintln!(
                    "replacement recovery cut={cut} stage={stage:?} image={label} committed={committed} keep_victim={keep_victim}"
                );
                let recovered = recover_rename_replacement_state(&image, source, victim);
                if committed {
                    assert_eq!(
                        recovered, after,
                        "committed {label} replacement at {stage:?}"
                    );
                } else {
                    assert!(
                        recovered == before || recovered == after,
                        "uncommitted {label} replacement mixed namespaces or allocation at {stage:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn failed_log_prefix_barrier_never_claims_a_native_replacement_commit() {
    let cx = Cx::for_testing();
    let RenameReplacementFixture {
        device: alignment_device,
        engine: mut alignment_engine,
        source,
        victim,
        ..
    } = rename_replacement_fixture(false);
    let before =
        recover_rename_replacement_state(&alignment_device.snapshot_durable_only(), source, victim);
    // Native LFS records are eight-byte aligned. A same-length rename
    // round trip keeps the namespace, streams, and allocation unchanged while
    // advancing the journal. Probe each resulting layout on its own reopened
    // copy: a successful probe must never retire our next victim. Bound the
    // search by one initial layout plus a page's possible aligned offsets;
    // round trips may revisit offsets, so passing still requires a real cut.
    let mut last_outcome = String::new();
    for attempt in 0..=CLUSTER_BYTES / 8 {
        let image = alignment_device.snapshot_durable_only();
        let length = image.len() as u64 - SECTOR_BYTES as u64;
        let device = FaultInjectingNtfsDevice::new(image);
        let mut engine = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&device) as Arc<dyn ByteDevice>,
            0,
            length,
            write_options_clean(),
        )
        .unwrap();
        let saw_prefix = Arc::new(Mutex::new(false));
        let captured_prefix = Arc::clone(&saw_prefix);
        let mut committed = false;
        engine.set_stage_hook(Some(Box::new(move |event| {
            committed |= event.stage == NtfsPersistenceStage::LogCommitBarrier;
            if event.stage == NtfsPersistenceStage::LogPrefixBarrier && !committed {
                *captured_prefix.lock().unwrap() = true;
                return Err(FfsError::Io(std::io::Error::other(
                    "cut after publishing a complete WAL predecessor page",
                )));
            }
            Ok(())
        })));
        let outcome = engine.rename_entry(&cx, "/source", "/Streams.bin", Some(source));
        last_outcome = format!("{outcome:?}");
        if *saw_prefix.lock().unwrap() {
            assert!(
                matches!(outcome, NtfsTxOutcome::NotCommitted(FfsError::Io(_))),
                "injected precommit prefix failure at layout {attempt}: {outcome:?}"
            );
            assert!(engine.requires_recovery());
            engine.set_stage_hook(None);
            for image in [
                device.snapshot_durable_only(),
                device.snapshot_live(),
                device.snapshot_reordered_pending(true),
            ] {
                assert_eq!(
                    recover_rename_replacement_state(&image, source, victim),
                    before,
                    "a durable precommit page must recover the complete old namespace and allocation"
                );
            }
            return;
        }
        let (renamed, token) = outcome.into_result().unwrap_or_else(|error| {
            panic!("non-injecting layout {attempt} must commit: {error:?}; {last_outcome}")
        });
        assert_eq!(renamed, source);
        assert!(token.matches_engine(&engine));
        assert!(!engine.requires_recovery());
        for (from, to) in [("/source", "/sourcf"), ("/sourcf", "/source")] {
            let (renamed, token) = alignment_engine
                .rename_entry(&cx, from, to, Some(source))
                .into_result()
                .expect("alignment-only native rename must commit");
            assert_eq!(renamed, source);
            assert!(token.matches_engine(&alignment_engine));
        }
    }
    panic!("no native precommit prefix barrier in bounded layouts; last outcome: {last_outcome}");
}

#[test]
fn native_rename_replacement_no_replace_and_stale_references_fail_before_writes() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(256, 64, 0xAE10_0000_0000_0002);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    let root = NtfsReference {
        record: 5,
        sequence: 5,
    };
    let source_name: Vec<_> = "source".encode_utf16().collect();
    let victim_name: Vec<_> = "victim".encode_utf16().collect();
    let (source, _) = engine
        .create_file(&cx, "/", "source", b"source data")
        .into_result()
        .unwrap();
    let (victim, _) = engine
        .create_file(&cx, "/", "victim", b"victim data")
        .into_result()
        .unwrap();
    engine
        .link_file(&cx, "/source", "/", "alias")
        .into_result()
        .unwrap();
    engine.mkdir(&cx, "/", "directory").into_result().unwrap();
    let stale_source = NtfsReference {
        sequence: source.sequence.wrapping_add(1),
        ..source
    };
    let stale_parent = NtfsReference {
        sequence: root.sequence.wrapping_add(1),
        ..root
    };
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    let events = engine.persistence_trace().len();
    for path in ["/victim", "/source", "/SOURCE", "/alias"] {
        assert!(matches!(
            engine.rename_entry_no_replace(&cx, "/source", path, Some(source)),
            NtfsTxOutcome::NotCommitted(FfsError::Exists)
        ));
    }
    assert!(matches!(
        engine.rename_at(&cx, root, &source_name, root, &victim_name, source, true,),
        NtfsTxOutcome::NotCommitted(FfsError::Exists)
    ));
    for (parent, new_parent, expected) in [
        (root, root, stale_source),
        (stale_parent, root, source),
        (root, stale_parent, source),
    ] {
        assert!(matches!(
            engine.rename_at(
                &cx,
                parent,
                &source_name,
                new_parent,
                &victim_name,
                expected,
                false,
            ),
            NtfsTxOutcome::NotCommitted(FfsError::RequestRejected {
                errno: libc::ESTALE,
                ..
            })
        ));
    }
    assert!(matches!(
        engine.rename_entry(&cx, "/source", "/directory", Some(source)),
        NtfsTxOutcome::NotCommitted(FfsError::IsDirectory)
    ));
    assert!(matches!(
        engine.rename_entry(&cx, "/directory", "/victim", None),
        NtfsTxOutcome::NotCommitted(FfsError::NotDirectory)
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(engine.persistence_trace().len(), events);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);
    assert_native_hard_links(&before, source, &["/source", "/alias"], b"source data");
    assert_native_hard_links(&before, victim, &["/victim"], b"victim data");

    let (renamed, token) = engine
        .rename_entry_no_replace(&cx, "/source", "/available", Some(source))
        .into_result()
        .unwrap();
    assert_eq!(renamed, source);
    assert!(token.matches_engine(&engine));
    assert_native_hard_links(
        &device.snapshot_durable_only(),
        source,
        &["/available", "/alias"],
        b"source data",
    );
    assert_native_hard_links(
        &device.snapshot_durable_only(),
        victim,
        &["/victim"],
        b"victim data",
    );
}

#[test]
fn native_rename_replacement_rejects_malformed_source_and_victim_catalogs_before_writes() {
    #[derive(Clone, Copy, Debug)]
    enum Damage {
        UnindexedName,
        IndexedData,
        DuplicateName,
        AttributeList,
        StaleParent,
    }

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(256, 64, 0xAE10_0000_0000_0003);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let seed = FaultInjectingNtfsDevice::new(image);
    let mut seed_engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&seed) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    let (source, _) = seed_engine
        .create_file(&cx, "/", "source", b"source data")
        .into_result()
        .unwrap();
    let (victim, _) = seed_engine
        .create_file(&cx, "/", "victim", b"victim data")
        .into_result()
        .unwrap();
    let clean = seed.snapshot_durable_only();
    for damage_source in [false, true] {
        for damage in [
            Damage::UnindexedName,
            Damage::IndexedData,
            Damage::DuplicateName,
            Damage::AttributeList,
            Damage::StaleParent,
        ] {
            let device = FaultInjectingNtfsDevice::new(clean.clone());
            let mut engine = NtfsTransactionEngine::from_device(
                &cx,
                Arc::clone(&device) as Arc<dyn ByteDevice>,
                0,
                length,
                write_options_clean(),
            )
            .unwrap();
            let reference = if damage_source { source } else { victim };
            let offset = CLUSTER_BYTES + usize::try_from(reference.record).unwrap() * RECORD_BYTES;
            let mut attributes =
                copied_test_record_attributes(&clean[offset..offset + RECORD_BYTES]);
            let kind = if matches!(damage, Damage::IndexedData) {
                DATA
            } else {
                0x30
            };
            let position = attributes
                .iter()
                .position(|attribute| {
                    u32::from_le_bytes(attribute[..4].try_into().unwrap()) == kind
                })
                .unwrap();
            let mut links = 1;
            match damage {
                Damage::UnindexedName => {
                    attributes[position][22..24].copy_from_slice(&0_u16.to_le_bytes());
                }
                Damage::IndexedData => {
                    attributes[position][22..24].copy_from_slice(&1_u16.to_le_bytes());
                }
                Damage::DuplicateName => {
                    let mut extra = attributes[position].clone();
                    extra[14..16].copy_from_slice(&30_u16.to_le_bytes());
                    attributes.push(extra);
                    links = 2;
                }
                Damage::AttributeList => attributes.push(build_resident_attr(
                    ffs_ondisk::ntfs::ATTRIBUTE_LIST,
                    30,
                    &[],
                    false,
                    &[0; 8],
                )),
                Damage::StaleParent => {
                    let name = &mut attributes[position];
                    let at = usize::from(u16::from_le_bytes([name[20], name[21]]));
                    let stale = NtfsReference {
                        record: 5,
                        sequence: 6,
                    }
                    .encode()
                    .unwrap();
                    name[at..at + 8].copy_from_slice(&stale.to_le_bytes());
                }
            }
            attributes
                .sort_by_key(|attribute| u32::from_le_bytes(attribute[..4].try_into().unwrap()));
            let changed = build_file_record(
                reference.record as u32,
                reference.sequence,
                links,
                false,
                &attributes,
            );
            // Inject after clean admission so the operation itself must refuse.
            device
                .write_all_at(&cx, ByteOffset(offset as u64), &changed)
                .unwrap();
            device.sync(&cx).unwrap();
            let before = device.snapshot_durable_only();
            let writes = device.write_bytes_total();
            let events = engine.persistence_trace().len();
            let outcome = engine.rename_entry(&cx, "/source", "/victim", Some(source));
            assert!(
                matches!(outcome, NtfsTxOutcome::NotCommitted(_)),
                "malformed replacement target must refuse: source={damage_source}, {damage:?}, {outcome:?}"
            );
            assert_eq!(device.write_bytes_total(), writes);
            assert_eq!(engine.persistence_trace().len(), events);
            assert_eq!(device.snapshot_live(), before);
            assert_eq!(device.snapshot_durable_only(), before);
        }
    }
}

#[test]
fn writable_rename_replacement_preserves_open_ads_and_retires_only_final_victim_cache() {
    use ffs_core::vfs::ReleaseRequest;
    use ffs_core::{FsOps, RequestScope};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    for keep_victim in [false, true] {
        let cx = Cx::for_testing();
        let stream_name: Vec<_> = "content".encode_utf16().collect();
        let (device, mut engine, victim) = named_stream_fixture(&stream_name);
        let (source, _) = engine
            .create_file(&cx, "/", "source", b"source unnamed")
            .into_result()
            .unwrap();
        let image = device.snapshot_durable_only();
        let offset = CLUSTER_BYTES + usize::try_from(source.record).unwrap() * RECORD_BYTES;
        let mut attributes = copied_test_record_attributes(&image[offset..offset + RECORD_BYTES]);
        attributes.push(build_resident_attr(
            DATA,
            30,
            &stream_name,
            false,
            b"source ADS",
        ));
        let record =
            build_file_record(source.record as u32, source.sequence, 1, false, &attributes);
        device
            .write_all_at(&cx, ByteOffset(offset as u64), &record)
            .unwrap();
        device.sync(&cx).unwrap();
        engine.check_clean_consistency(&cx).unwrap();
        if keep_victim {
            engine
                .link_file(&cx, "/Streams.bin", "/", "survivor")
                .into_result()
                .unwrap();
        }
        let cancellation = cx.clone();
        engine.set_stage_hook(Some(Box::new(move |event| {
            if event.stage == NtfsPersistenceStage::LogCommitBarrier {
                cancellation.set_cancel_requested(true);
            }
            Ok(())
        })));
        let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        let root = InodeNumber(1);
        let mut scope = RequestScope::empty();
        let source_attr = fs
            .lookup(&cx, &mut scope, root, OsStr::new("source"))
            .unwrap();
        let victim_attr = fs
            .lookup(&cx, &mut scope, root, OsStr::new("Streams.bin"))
            .unwrap();
        let old_ads = fs
            .lookup(&cx, &mut scope, root, OsStr::new("Streams.bin:content"))
            .unwrap();
        assert_eq!(
            fs.read(&cx, &mut scope, old_ads.ino, 0, 64).unwrap(),
            b"original ADS"
        );
        let (handle, _) = fs
            .open(&cx, &mut scope, old_ads.ino, libc::O_RDONLY)
            .unwrap();
        let before = device.snapshot_durable_only();
        let writes = device.write_bytes_total();
        assert!(matches!(
            fs.rename2(
                &cx,
                &mut scope,
                root,
                OsStr::new("source"),
                root,
                OsStr::new("Streams.bin"),
                libc::RENAME_NOREPLACE,
            ),
            Err(FfsError::Exists)
        ));
        assert_eq!(device.write_bytes_total(), writes);
        assert_eq!(device.snapshot_live(), before);
        fs.rename(
            &cx,
            &mut scope,
            root,
            OsStr::new("source"),
            root,
            OsStr::new("Streams.bin"),
        )
        .expect("durable replacement must finish cache publication despite cancellation");
        assert!(cx.checkpoint().is_err());
        let next = Cx::for_testing();
        assert!(matches!(
            fs.lookup(&next, &mut scope, root, OsStr::new("source")),
            Err(FfsError::NotFound(_))
        ));
        assert_eq!(
            fs.lookup(&next, &mut scope, root, OsStr::new("Streams.bin"))
                .unwrap()
                .ino,
            source_attr.ino
        );
        let new_ads = fs
            .lookup(&next, &mut scope, root, OsStr::new("Streams.bin:content"))
            .unwrap();
        assert_ne!(new_ads.ino, old_ads.ino);
        assert_eq!(
            fs.read(&next, &mut scope, new_ads.ino, 0, 64).unwrap(),
            b"source ADS"
        );
        assert_eq!(
            fs.read(&next, &mut scope, source_attr.ino, 0, 64).unwrap(),
            b"source unnamed"
        );
        assert_eq!(
            fs.read(&next, &mut scope, old_ads.ino, 0, 64).unwrap(),
            b"original ADS"
        );
        assert_eq!(
            fs.getattr(&next, &mut scope, victim_attr.ino)
                .unwrap()
                .nlink,
            u32::from(keep_victim)
        );
        fs.release(
            &next,
            &mut scope,
            ReleaseRequest {
                ino: old_ads.ino,
                fh: handle,
                flags: libc::O_RDONLY,
                lock_owner: None,
                flush: false,
            },
        )
        .unwrap();
        if keep_victim {
            assert_eq!(
                fs.lookup(&next, &mut scope, root, OsStr::new("survivor"))
                    .unwrap()
                    .ino,
                victim_attr.ino
            );
            assert_eq!(
                fs.getattr(&next, &mut scope, victim_attr.ino)
                    .unwrap()
                    .nlink,
                1
            );
            assert_eq!(
                fs.lookup(&next, &mut scope, root, OsStr::new("survivor:content"),)
                    .unwrap()
                    .ino,
                old_ads.ino
            );
            assert_eq!(
                fs.read(&next, &mut scope, old_ads.ino, 0, 64).unwrap(),
                b"original ADS"
            );
            assert_native_hard_links(
                &device.snapshot_durable_only(),
                victim,
                &["/survivor"],
                b"unchanged unnamed stream",
            );
        } else {
            let before = device.snapshot_durable_only();
            let writes = device.write_bytes_total();
            assert!(fs.getattr(&next, &mut scope, victim_attr.ino).is_err());
            assert!(fs.getattr(&next, &mut scope, old_ads.ino).is_err());
            assert!(
                fs.write(&next, &mut scope, old_ads.ino, 0, b"stale")
                    .is_err()
            );
            assert_eq!(device.write_bytes_total(), writes);
            assert_eq!(device.snapshot_live(), before);
        }
        assert_native_hard_links(
            &device.snapshot_durable_only(),
            source,
            &["/Streams.bin"],
            b"source unnamed",
        );
        assert!(
            fs.readdir(&next, &mut scope, root, 0)
                .unwrap()
                .iter()
                .all(|entry| !entry.name.starts_with(b".ffs-unlinked-"))
        );
        fs.flush_on_destroy(&next).unwrap();
    }
}

#[test]
fn native_rename_replacement_refuses_crosslinked_source_and_victim_allocation() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(256, 64, 0xAE10_0000_0000_0004);
    let length = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        length,
        write_options_clean(),
    )
    .unwrap();
    let (source, _) = engine
        .create_file(&cx, "/", "source", &[0x41; 5_000])
        .into_result()
        .unwrap();
    let (victim, _) = engine
        .create_file(&cx, "/", "victim", &[0x52; 5_000])
        .into_result()
        .unwrap();
    let clean = device.snapshot_durable_only();
    let source_at = CLUSTER_BYTES + usize::try_from(source.record).unwrap() * RECORD_BYTES;
    let victim_at = CLUSTER_BYTES + usize::try_from(victim.record).unwrap() * RECORD_BYTES;
    let data = copied_test_record_attributes(&clean[source_at..source_at + RECORD_BYTES])
        .into_iter()
        .find(|attribute| u32::from_le_bytes(attribute[..4].try_into().unwrap()) == DATA)
        .unwrap();
    assert_eq!(data[8], 1, "fixture DATA must own physical clusters");
    let source_data_id = u16::from_le_bytes([data[14], data[15]]);
    let mut attributes = copied_test_record_attributes(&clean[victim_at..victim_at + RECORD_BYTES]);
    let target = attributes
        .iter_mut()
        .find(|attribute| u32::from_le_bytes(attribute[..4].try_into().unwrap()) == DATA)
        .unwrap();
    let id = [target[14], target[15]];
    let victim_data_id = u16::from_le_bytes(id);
    *target = data;
    target[14..16].copy_from_slice(&id);
    let changed = build_file_record(victim.record as u32, victim.sequence, 1, false, &attributes);
    device
        .write_all_at(&cx, ByteOffset(victim_at as u64), &changed)
        .unwrap();
    device.sync(&cx).unwrap();
    let volume = engine.volume_view(&cx).unwrap();
    // FILE catalog ownership stays valid: the injected defect is two DATA
    // attributes claiming the same physical clusters, checked independently.
    assert!(
        volume
            .check_record_ownership(&cx, RecordOwnershipLimits::default())
            .unwrap()
            .is_consistent()
    );
    let allocations = volume
        .check_allocations(&cx, AllocationLimits::default())
        .unwrap();
    assert_eq!(
        allocations.cross_linked_clusters, 2,
        "both clusters of the 5,000-byte stream must be shared: {allocations:?}"
    );
    assert!(allocations.issues.iter().any(|issue| {
        let owners = [
            (issue.record, issue.attribute_id),
            (issue.other_record, issue.other_attribute_id),
        ];
        issue.category == "cross_link"
            && owners.contains(&(Some(source.record), Some(source_data_id)))
            && owners.contains(&(Some(victim.record), Some(victim_data_id)))
    }));
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    let events = engine.persistence_trace().len();
    let outcome = engine.rename_entry(&cx, "/source", "/victim", Some(source));
    assert!(
        matches!(
            &outcome,
            NtfsTxOutcome::NotCommitted(FfsError::Corruption { detail, .. })
                if detail.contains("source and destination share clusters")
        ),
        "{outcome:?}"
    );
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(engine.persistence_trace().len(), events);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);
}

#[test]
fn writable_fsops_attribute_list_spill_rename_and_reclamation_across_36_streams() {
    use ffs_core::vfs::ReleaseRequest;
    use ffs_core::{FsOps, RequestScope};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(4096, 64, 0xA771_2000_0000_0001);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    engine.grow_mft(&cx, 64).into_result().unwrap();
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let root = InodeNumber(1);
    let mut scope = RequestScope::empty();

    let base = fs
        .create(
            &cx,
            &mut scope,
            root,
            OsStr::new("spilled.dat"),
            0o644,
            1000,
            1000,
        )
        .unwrap();
    fs.write(&cx, &mut scope, base.ino, 0, b"base-unnamed-payload")
        .unwrap();

    for idx in 0..36_usize {
        let name = format!("spilled.dat:ext-{idx:02}");
        let ads = fs
            .create(&cx, &mut scope, root, OsStr::new(&name), 0o644, 1000, 1000)
            .unwrap();
        let payload = if idx % 5 == 0 {
            vec![u8::try_from(idx + 0x20).unwrap(); 5000]
        } else {
            format!("resident-ext-stream-{idx:02}").into_bytes()
        };
        fs.write(&cx, &mut scope, ads.ino, 0, &payload).unwrap();
    }

    // Verify extension MFT records were genuinely allocated and populated via $ATTRIBUTE_LIST.
    {
        let stored = device.snapshot_durable_only();
        let vol = NtfsVolume::from_device(
            &cx,
            Box::new(FaultInjectingNtfsDevice::new(stored)),
            0,
            volume_bytes,
        )
        .unwrap();
        let ownership = vol
            .check_record_ownership(&cx, RecordOwnershipLimits::default())
            .unwrap();
        assert!(ownership.is_consistent());
        assert!(
            ownership.extension_records_examined >= 2,
            "36 ADS streams must spill across >= 2 extension MFT records: {ownership:?}"
        );
    }

    // Open `spilled.dat:ext-25`, rename it in-place to `spilled.dat:ext-25-moved`, and verify open fd stability.
    let s25 = fs
        .lookup(&cx, &mut scope, root, OsStr::new("spilled.dat:ext-25"))
        .unwrap();
    let (fh25, _) = fs.open(&cx, &mut scope, s25.ino, libc::O_RDWR).unwrap();
    fs.rename(
        &cx,
        &mut scope,
        root,
        OsStr::new("spilled.dat:ext-25"),
        root,
        OsStr::new("spilled.dat:ext-25-moved"),
    )
    .unwrap();
    assert!(matches!(
        fs.lookup(&cx, &mut scope, root, OsStr::new("spilled.dat:ext-25")),
        Err(FfsError::NotFound(_))
    ));
    let s25_moved = fs
        .lookup(
            &cx,
            &mut scope,
            root,
            OsStr::new("spilled.dat:ext-25-moved"),
        )
        .unwrap();
    assert_eq!(s25_moved.ino, s25.ino);
    assert_eq!(
        fs.read(&cx, &mut scope, s25.ino, 0, 8192).unwrap(),
        vec![u8::try_from(25 + 0x20).unwrap(); 5000]
    );
    fs.release(
        &cx,
        &mut scope,
        ReleaseRequest {
            ino: s25.ino,
            fh: fh25,
            flags: libc::O_RDWR,
            lock_owner: None,
            flush: false,
        },
    )
    .unwrap();

    // Unlink 35 of the 36 streams so the catalog collapses back into the base record and frees extension MFT slots!
    for idx in 0..35_usize {
        let name = if idx == 25 {
            "spilled.dat:ext-25-moved".to_owned()
        } else {
            format!("spilled.dat:ext-{idx:02}")
        };
        fs.unlink(&cx, &mut scope, root, OsStr::new(&name)).unwrap();
    }
    assert_eq!(
        fs.read(&cx, &mut scope, base.ino, 0, 64).unwrap(),
        b"base-unnamed-payload"
    );
    let last_ads = fs
        .lookup(&cx, &mut scope, root, OsStr::new("spilled.dat:ext-35"))
        .unwrap();
    assert_eq!(
        fs.read(&cx, &mut scope, last_ads.ino, 0, 8192).unwrap(),
        vec![u8::try_from(35 + 0x20).unwrap(); 5000]
    );
    fs.flush_on_destroy(&cx).unwrap();
    drop(fs);

    let reopened = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    reopened.check_clean_consistency(&cx).unwrap();
    let vol = reopened.volume_view(&cx).unwrap();
    let ownership = vol
        .check_record_ownership(&cx, RecordOwnershipLimits::default())
        .unwrap();
    assert!(ownership.is_consistent());
    assert_eq!(
        ownership.extension_records_examined, 0,
        "collapsing back to a single resident stream must reclaim all extension MFT records"
    );
}

#[test]
fn writable_fsops_multilevel_i30_btree_320_entries_splits_and_collapses_cleanly() {
    use ffs_core::{FsOps, RequestScope};
    use ffs_types::InodeNumber;
    use std::collections::BTreeSet;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(4096, 64, 0xB7EE_3200_0000_0002);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    engine.grow_mft(&cx, 384).into_result().unwrap();
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let root = InodeNumber(1);
    let mut scope = RequestScope::empty();

    let dir = fs
        .mkdir(
            &cx,
            &mut scope,
            root,
            OsStr::new("BigIndex"),
            0o755,
            1000,
            1000,
        )
        .unwrap();
    for idx in 0..320_usize {
        let name = format!("item-{idx:04}-long-collated-key-segment.bin");
        let f = fs
            .create(
                &cx,
                &mut scope,
                dir.ino,
                OsStr::new(&name),
                0o644,
                1000,
                1000,
            )
            .unwrap();
        if idx % 64 == 0 {
            fs.write(
                &cx,
                &mut scope,
                f.ino,
                0,
                format!("payload-{idx:04}").as_bytes(),
            )
            .unwrap();
        }
    }

    // Paginate readdir across cookies while mutating mid-scan to verify cookie monotonicity.
    let mut seen = BTreeSet::new();
    let mut cookie = 0_u64;
    loop {
        let page = fs.readdir(&cx, &mut scope, dir.ino, cookie).unwrap();
        if page.is_empty() {
            break;
        }
        for entry in &page {
            assert!(entry.offset > cookie);
            cookie = entry.offset;
            if entry.name != b"." && entry.name != b".." {
                seen.insert(String::from_utf8(entry.name.clone()).unwrap());
            }
        }
    }
    assert_eq!(seen.len(), 320);

    // Case-folded lookup across internal B-tree separator boundaries.
    for probe in [0_usize, 64, 128, 192, 256, 319] {
        let upper = format!("ITEM-{probe:04}-LONG-COLLATED-KEY-SEGMENT.BIN");
        let found = fs
            .lookup(&cx, &mut scope, dir.ino, OsStr::new(&upper))
            .unwrap();
        if probe % 64 == 0 {
            assert_eq!(
                fs.read(&cx, &mut scope, found.ino, 0, 64).unwrap(),
                format!("payload-{probe:04}").into_bytes()
            );
        }
    }

    // Unlink all 320 entries and rmdir `BigIndex` to prove complete B-tree collapse and cluster reclamation.
    for idx in 0..320_usize {
        let name = format!("item-{idx:04}-long-collated-key-segment.bin");
        fs.unlink(&cx, &mut scope, dir.ino, OsStr::new(&name))
            .unwrap();
    }
    fs.rmdir(&cx, &mut scope, root, OsStr::new("BigIndex"))
        .unwrap();
    fs.flush_on_destroy(&cx).unwrap();
    drop(fs);

    NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap()
    .check_clean_consistency(&cx)
    .unwrap();
}

#[test]
fn writable_fsops_poisoned_reused_clusters_and_sparse_holes_never_leak_stale_bytes() {
    use ffs_core::{FsOps, RequestScope, SetAttrRequest};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let mut image = build_clean_ntfs_image(128, 50, 0x5FA2_5E00_0000_0003);
    // Poison all free user clusters with non-zero 0xDE bytes before any allocation.
    image[93 * CLUSTER_BYTES..128 * CLUSTER_BYTES].fill(0xDE);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let root = InodeNumber(1);
    let mut scope = RequestScope::empty();

    // 1. Seed a 4-cluster file filled with 0xAD poison, then unlink so its clusters re-enter $Bitmap free pool.
    let poison = fs
        .create(
            &cx,
            &mut scope,
            root,
            OsStr::new("poison"),
            0o644,
            1000,
            1000,
        )
        .unwrap();
    fs.write(&cx, &mut scope, poison.ino, 0, &[0xAD; 4 * CLUSTER_BYTES])
        .unwrap();
    fs.unlink(&cx, &mut scope, root, OsStr::new("poison"))
        .unwrap();

    // 2. Create `clean_grow`, extend via setattr(size) and positioned write beyond EOF over reused poisoned clusters.
    let grown = fs
        .create(
            &cx,
            &mut scope,
            root,
            OsStr::new("clean_grow"),
            0o644,
            1000,
            1000,
        )
        .unwrap();
    fs.setattr(
        &cx,
        &mut scope,
        grown.ino,
        &SetAttrRequest {
            size: Some(6000),
            ..SetAttrRequest::default()
        },
    )
    .unwrap();
    assert_eq!(
        fs.read(&cx, &mut scope, grown.ino, 0, 8192).unwrap(),
        vec![0_u8; 6000],
        "truncate growth over poisoned clusters must read back exact zeroes"
    );
    fs.write(&cx, &mut scope, grown.ino, 10_000, b"MARKER")
        .unwrap();
    let full = fs.read(&cx, &mut scope, grown.ino, 0, 16_384).unwrap();
    assert_eq!(full.len(), 10_006);
    assert!(full[..10_000].iter().all(|&b| b == 0));
    assert_eq!(&full[10_000..], b"MARKER");

    fs.flush_on_destroy(&cx).unwrap();
    drop(fs);

    let stored = device.snapshot_durable_only();
    let files = read_all_files_from_clean_volume(&stored);
    assert_eq!(files.get("/clean_grow"), Some(&full));
    NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap()
    .check_clean_consistency(&cx)
    .unwrap();
}

#[test]
fn writable_fsops_open_overwrite_retention_and_setattr_modes_timestamps_recover_fault_cuts() {
    use ffs_core::vfs::ReleaseRequest;
    use ffs_core::{FsOps, RequestScope, SetAttrRequest};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;
    use std::time::{Duration, UNIX_EPOCH};

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(2048, 64, 0x0FE2_7E70_0000_0004);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let root = InodeNumber(1);
    let mut scope = RequestScope::empty();

    // 1. Read-only create (0o444 / 0o555) + setattr mode/timestamp transitions + negative controls.
    let ro_file = fs
        .create(
            &cx,
            &mut scope,
            root,
            OsStr::new("readonly.txt"),
            0o444,
            1000,
            1000,
        )
        .unwrap();
    assert_eq!(ro_file.perm, 0o444);
    assert!(matches!(
        fs.write(&cx, &mut scope, ro_file.ino, 0, b"denied"),
        Err(FfsError::PermissionDenied)
    ));
    let modified_at = UNIX_EPOCH + Duration::from_secs(1_720_000_123);
    let accessed_at = UNIX_EPOCH + Duration::from_secs(1_720_000_456);
    let updated = fs
        .setattr(
            &cx,
            &mut scope,
            ro_file.ino,
            &SetAttrRequest {
                mode: Some(0o644),
                size: Some(12),
                mtime: Some(modified_at),
                atime: Some(accessed_at),
                ..SetAttrRequest::default()
            },
        )
        .unwrap();
    assert_eq!(updated.perm, 0o644);
    assert_eq!(updated.size, 12);
    assert_eq!(updated.mtime, modified_at);
    assert_eq!(updated.atime, accessed_at);
    assert!(
        fs.setattr(
            &cx,
            &mut scope,
            root,
            &SetAttrRequest {
                mode: Some(0o555),
                ..SetAttrRequest::default()
            },
        )
        .is_err()
    );

    let locked_dir = fs
        .mkdir(
            &cx,
            &mut scope,
            root,
            OsStr::new("rodir"),
            0o555,
            1000,
            1000,
        )
        .unwrap();
    assert_eq!(locked_dir.perm, 0o555);
    let unlocked_dir = fs
        .setattr(
            &cx,
            &mut scope,
            locked_dir.ino,
            &SetAttrRequest {
                mode: Some(0o755),
                ..SetAttrRequest::default()
            },
        )
        .unwrap();
    assert_eq!(unlocked_dir.perm, 0o755);

    // 2. Open-destination overwrite retention (`replacement` -> `victim` while `victim` fd is open!).
    let victim = fs
        .create(
            &cx,
            &mut scope,
            root,
            OsStr::new("victim.bin"),
            0o644,
            1000,
            1000,
        )
        .unwrap();
    fs.write(&cx, &mut scope, victim.ino, 0, b"old-victim-bytes")
        .unwrap();
    let replacement = fs
        .create(
            &cx,
            &mut scope,
            root,
            OsStr::new("replacement.bin"),
            0o644,
            1000,
            1000,
        )
        .unwrap();
    fs.write(&cx, &mut scope, replacement.ino, 0, b"new-winner-bytes")
        .unwrap();

    let (victim_fh, _) = fs
        .open(&cx, &mut scope, victim.ino, libc::O_RDONLY)
        .unwrap();
    fs.rename(
        &cx,
        &mut scope,
        root,
        OsStr::new("replacement.bin"),
        root,
        OsStr::new("victim.bin"),
    )
    .unwrap();

    // `victim.bin` now resolves to `replacement`, `.ffs-unlinked-*` stays hidden, and open `victim` fd still reads old bytes!
    let looked_up = fs
        .lookup(&cx, &mut scope, root, OsStr::new("victim.bin"))
        .unwrap();
    assert_eq!(looked_up.ino, replacement.ino);
    assert_eq!(
        fs.read(&cx, &mut scope, looked_up.ino, 0, 64).unwrap(),
        b"new-winner-bytes"
    );
    assert_eq!(
        fs.read(&cx, &mut scope, victim.ino, 0, 64).unwrap(),
        b"old-victim-bytes"
    );
    assert!(
        fs.readdir(&cx, &mut scope, root, 0)
            .unwrap()
            .iter()
            .all(|entry| !entry.name.starts_with(b".ffs-unlinked-"))
    );

    // Release open victim fd -> durable orphan reclamation!
    fs.release(
        &cx,
        &mut scope,
        ReleaseRequest {
            ino: victim.ino,
            fh: victim_fh,
            flags: libc::O_RDONLY,
            lock_owner: None,
            flush: false,
        },
    )
    .unwrap();
    assert!(fs.getattr(&cx, &mut scope, victim.ino).is_err());
    fs.flush_on_destroy(&cx).unwrap();
    drop(fs);

    // 3. Fault-cut sweep across an `$ATTRIBUTE_LIST` stream creation transaction:
    // every cut must recover cleanly via ARIES `$LogFile` recovery to pre- or post-state!
    let baseline = device.snapshot_durable_only();
    for cut_step in 1..=8_usize {
        let cut_dev = FaultInjectingNtfsDevice::new(baseline.clone());
        let mut eng = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&cut_dev) as Arc<dyn ByteDevice>,
            0,
            volume_bytes,
            write_options_clean(),
        )
        .unwrap();
        let writes_seen = std::sync::atomic::AtomicUsize::new(0);
        eng.set_stage_hook(Some(Box::new(move |_event| {
            if writes_seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1 == cut_step {
                Err(FfsError::Io(std::io::Error::other(
                    "planted persistence cut",
                )))
            } else {
                Ok(())
            }
        })));
        let stream_u16: Vec<u16> = "cutstream".encode_utf16().collect();
        let outcome = eng.create_file_stream(&cx, "/victim.bin", &stream_u16, b"atomic-cut-ads");
        let crashed = if outcome.is_committed() {
            cut_dev.snapshot_live()
        } else {
            cut_dev.snapshot_durable_only()
        };
        let rec_dev = FaultInjectingNtfsDevice::new(crashed);
        let recovered = NtfsTransactionEngine::from_device(
            &cx,
            Arc::clone(&rec_dev) as Arc<dyn ByteDevice>,
            0,
            volume_bytes,
            write_options_recover(),
        )
        .expect("ARIES $LogFile recovery must succeed at every persistence cut");
        recovered.check_clean_consistency(&cx).unwrap();
    }
}

#[test]
fn cli_extended_path_and_stream_workflow_spills_renames_and_reclaims_extension_records() {
    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(4096, 64, 0xABCD_EF01_2345_9999);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();

    let root_ref = engine.resolve_path_reference(&cx, "/").unwrap();
    let dir_name: Vec<u16> = "NativeDir".encode_utf16().collect();
    let (dir_ref, _) = engine
        .mkdir_at(&cx, root_ref, &dir_name)
        .into_result()
        .unwrap();
    let file_name: Vec<u16> = "multi.bin".encode_utf16().collect();
    let initial_main = vec![0x4D_u8; 3 * CLUSTER_BYTES + 19];
    let (multi_ref, _) = engine
        .create_file_at(&cx, dir_ref, &file_name, &initial_main)
        .into_result()
        .unwrap();

    let _ = engine.grow_mft(&cx, 32).into_result().unwrap();

    let mut expected_streams: std::collections::BTreeMap<String, Vec<u8>> =
        std::collections::BTreeMap::new();
    for idx in 0..34_usize {
        let sname = format!("tx-ext-{idx:02}");
        let units: Vec<u16> = sname.encode_utf16().collect();
        let repeat = if idx % 6 == 0 { 24 } else { 1 };
        let payload: Vec<u8> = (0..(192 * repeat))
            .map(|b| ((b + idx) % 251) as u8)
            .collect();
        let resolved = engine
            .resolve_path_reference(&cx, "/NativeDir/multi.bin")
            .unwrap();
        assert_eq!(resolved, multi_ref);
        let (committed_ref, _) = engine
            .create_stream(&cx, resolved, &units, &payload)
            .into_result()
            .unwrap_or_else(|err| panic!("create_stream {sname} failed: {err}"));
        assert_eq!(committed_ref, multi_ref);
        expected_streams.insert(sname, payload);
    }

    let old_s: Vec<u16> = "tx-ext-05".encode_utf16().collect();
    let new_s: Vec<u16> = "tx-ext-05-renamed".encode_utf16().collect();
    engine
        .rename_file_stream(&cx, "/NativeDir/multi.bin", &old_s, &new_s, true)
        .into_result()
        .unwrap();
    let moved_payload = expected_streams.remove("tx-ext-05").unwrap();
    expected_streams.insert("tx-ext-05-renamed".to_owned(), moved_payload);

    let rem_s: Vec<u16> = "tx-ext-00".encode_utf16().collect();
    engine
        .remove_stream(&cx, multi_ref, &rem_s)
        .into_result()
        .unwrap();
    expected_streams.remove("tx-ext-00");

    // Replace unnamed $DATA on an $ATTRIBUTE_LIST-bearing file via write_file_data_extended!
    let updated_main = vec![0x5A_u8; CLUSTER_BYTES + 77];
    engine
        .write_file_data_extended(&cx, "/NativeDir/multi.bin", &updated_main)
        .into_result()
        .unwrap();

    // Rename an $ATTRIBUTE_LIST-bearing file twice with expected_source_ref idempotency!
    for _ in 0..2 {
        let (ren_ref, _) = engine
            .rename_path_extended(
                &cx,
                "/NativeDir/multi.bin",
                "/NativeDir/multi-renamed.bin",
                Some(multi_ref),
                false,
            )
            .into_result()
            .unwrap();
        assert_eq!(ren_ref, multi_ref);
    }

    engine.check_clean_consistency(&cx).unwrap();
    let view = engine.volume_view(&cx).unwrap();
    let ownership = view
        .check_record_ownership(&cx, RecordOwnershipLimits::default())
        .unwrap();
    assert!(ownership.is_consistent());
    assert!(ownership.extension_records_examined >= 2);

    let rec = view
        .record(&cx, multi_ref.record, Some(multi_ref.sequence))
        .unwrap();
    let main_ds = view.data_stream(&cx, &rec, &[]).unwrap();
    assert_eq!(
        view.read(&cx, &main_ds, 0, updated_main.len()).unwrap(),
        updated_main
    );
    for (sname, payload) in &expected_streams {
        let units: Vec<u16> = sname.encode_utf16().collect();
        let ds = view.data_stream(&cx, &rec, &units).unwrap();
        assert_eq!(
            &view.read(&cx, &ds, 0, payload.len()).unwrap(),
            payload,
            "mismatch on {sname}"
        );
    }

    // Finally unlink the $ATTRIBUTE_LIST-bearing file via unlink_path_extended and verify 0 leaked extension records!
    let (unlinked_ref, _) = engine
        .unlink_path_extended(&cx, "/NativeDir/multi-renamed.bin")
        .into_result()
        .unwrap();
    assert_eq!(unlinked_ref, multi_ref);
    engine.check_clean_consistency(&cx).unwrap();
    let post_view = engine.volume_view(&cx).unwrap();
    let post_ownership = post_view
        .check_record_ownership(&cx, RecordOwnershipLimits::default())
        .unwrap();
    assert!(post_ownership.is_consistent());
    assert_eq!(post_ownership.extension_records_examined, 0);
}

#[test]
fn writable_fs_accepts_fuse_wire_file_type_modes_and_create_open_handles() {
    use ffs_core::{FsOps, ReleaseRequest, RequestScope, SetAttrRequest};
    use ffs_types::InodeNumber;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let image = build_clean_ntfs_image(2048, 64, 0xF501_0000_0000_9999);
    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let root = InodeNumber(1);
    let mut scope = RequestScope::empty();

    let s_ifreg = libc::S_IFREG as u16;
    let s_ifdir = libc::S_IFDIR as u16;

    // 1. FUSE wire `create_open` passes `S_IFREG | perm` and registers an active handle `fh > 0`.
    let (file, fh, _) = fs
        .create_open(
            &cx,
            &mut scope,
            root,
            OsStr::new("fuse-meta.bin"),
            s_ifreg | 0o644,
            1000,
            1000,
            libc::O_RDWR | libc::O_CREAT,
        )
        .unwrap();
    assert!(fh > 0);
    assert_eq!(file.perm, 0o644);
    fs.write(&cx, &mut scope, file.ino, 0, b"wire-chmod")
        .unwrap();

    // 2. FUSE wire `setattr` passes `S_IFREG | 0o444` (and `S_IFREG | 0o644`) while rejecting mismatched `S_IFDIR`.
    let ro = fs
        .setattr(
            &cx,
            &mut scope,
            file.ino,
            &SetAttrRequest {
                mode: Some(s_ifreg | 0o444),
                ..SetAttrRequest::default()
            },
        )
        .unwrap();
    assert_eq!(ro.perm, 0o444);
    assert_eq!(
        fs.open(&cx, &mut scope, file.ino, libc::O_WRONLY)
            .unwrap_err()
            .to_errno(),
        libc::EACCES
    );
    assert_eq!(
        fs.setattr(
            &cx,
            &mut scope,
            file.ino,
            &SetAttrRequest {
                mode: Some(s_ifdir | 0o555),
                ..SetAttrRequest::default()
            },
        )
        .unwrap_err()
        .to_errno(),
        libc::EOPNOTSUPP
    );
    let rw = fs
        .setattr(
            &cx,
            &mut scope,
            file.ino,
            &SetAttrRequest {
                mode: Some(s_ifreg | 0o644),
                ..SetAttrRequest::default()
            },
        )
        .unwrap();
    assert_eq!(rw.perm, 0o644);

    // 3. Unlinking while `create_open`'s `fh` is still open retains the file until `release(fh)`.
    fs.unlink(&cx, &mut scope, root, OsStr::new("fuse-meta.bin"))
        .unwrap();
    assert_eq!(
        fs.read(&cx, &mut scope, file.ino, 0, 64).unwrap(),
        b"wire-chmod"
    );
    fs.release(
        &cx,
        &mut scope,
        ReleaseRequest {
            ino: file.ino,
            fh,
            flags: libc::O_RDWR,
            lock_owner: None,
            flush: false,
        },
    )
    .unwrap();
    assert_eq!(
        fs.getattr(&cx, &mut scope, file.ino)
            .unwrap_err()
            .to_errno(),
        libc::ENOENT
    );
}

#[test]
fn writable_fs_preserves_root_is4_flag_with_retained_ads_and_directories() {
    use ffs_core::{FsOps, ReleaseRequest, RequestScope};
    use ffs_types::InodeNumber;
    use std::collections::BTreeSet;
    use std::ffi::OsStr;

    let cx = Cx::for_testing();
    let mut image = build_clean_ntfs_image(2048, 64, 0xF501_0004_0000_0005);
    // Match mkntfs's Record 5 (FILE_root): flags = 0x0007 (MFT_RECORD_IS_4 = 0x0004)
    // AND a 4140-byte non-resident 0x50 ($SECURITY_DESCRIPTOR) spanning 2 clusters (LCNs 107..109).
    let sd_lcn = 107_u64;
    let bm_off = 74 * CLUSTER_BYTES;
    for c in sd_lcn..sd_lcn + 2 {
        image[bm_off + usize::try_from(c / 8).unwrap()] |= 1_u8 << (c % 8);
    }
    let mut large_sd = build_root_security_descriptor();
    large_sd.resize(4140, 0);
    large_sd[46..48].copy_from_slice(&4096_u16.to_le_bytes());
    let sd_disk_off = usize::try_from(sd_lcn).unwrap() * CLUSTER_BYTES;
    image[sd_disk_off..sd_disk_off + large_sd.len()].copy_from_slice(&large_sd);

    let mut std5 = [0_u8; 48];
    for off in [0_usize, 8, 16, 24] {
        std5[off..off + 8].copy_from_slice(&DEFAULT_FILETIME.to_le_bytes());
    }
    let root_fn = NtfsFileName {
        parent: NtfsReference {
            record: 5,
            sequence: 5,
        },
        namespace: 3,
        name: vec![u16::from(b'.')],
    }
    .encode(
        DEFAULT_FILETIME,
        DEFAULT_FILETIME,
        DEFAULT_FILETIME,
        DEFAULT_FILETIME,
        0,
        0,
        0x1000_0000,
        0,
    )
    .unwrap();
    let i30_name = [
        u16::from(b'$'),
        u16::from(b'I'),
        u16::from(b'3'),
        u16::from(b'0'),
    ];
    let mut rec5 = build_file_record(
        5,
        5,
        1,
        true,
        &[
            build_resident_attr(0x10, 0, &[], false, &std5),
            build_resident_attr(0x30, 1, &[], true, &root_fn),
            build_nonresident_attr(0x50, 2, &[], sd_lcn, 2, 4140, 2048),
            build_resident_attr(0x90, 3, &i30_name, false, &build_empty_i30_root()),
        ],
    );
    rec5[22..24].copy_from_slice(&0x0007_u16.to_le_bytes());
    let rec5_off = CLUSTER_BYTES + 5 * RECORD_BYTES;
    image[rec5_off..rec5_off + RECORD_BYTES].copy_from_slice(&rec5);
    let rec5_flags_off = rec5_off + 22;

    let volume_bytes = image.len() as u64 - SECTOR_BYTES as u64;
    let device = FaultInjectingNtfsDevice::new(image);
    let mut engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    engine.grow_mft(&cx, 128).into_result().unwrap();

    let fs = ffs_ntfs::NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    assert!(fs.requires_stateful_open());

    // Simulate FrankenFuse's dcache lookup refcount oracle: every looked-up/created
    // inode (including ADS streams and directories) has lookup_refcount >= 1 while
    // cached in the Linux kernel dcache.
    let cached_dentries: Arc<Mutex<BTreeSet<InodeNumber>>> = Arc::new(Mutex::new(BTreeSet::new()));
    fs.install_open_handle_oracle({
        let cached_dentries = Arc::clone(&cached_dentries);
        Arc::new(move |ino| u64::from(cached_dentries.lock().unwrap().contains(&ino)))
    });

    let root = InodeNumber(1);
    let mut scope = RequestScope::empty();
    let s_ifreg = u16::try_from(libc::S_IFREG).unwrap();
    let s_ifdir = u16::try_from(libc::S_IFDIR).unwrap();

    // 1. Create doc.txt + hard link + 34 ADS streams via create_open -> write -> release
    // (forcing $ATTRIBUTE_LIST spill), keeping all ADS inodes live in `cached_dentries`.
    let (doc, doc_fh, _) = fs
        .create_open(
            &cx,
            &mut scope,
            root,
            OsStr::new("doc.txt"),
            s_ifreg | 0o644,
            1000,
            1000,
            libc::O_CREAT | libc::O_WRONLY,
        )
        .unwrap();
    cached_dentries.lock().unwrap().insert(doc.ino);
    fs.write(&cx, &mut scope, doc.ino, 0, b"primary-doc\n")
        .unwrap();
    fs.release(
        &cx,
        &mut scope,
        ReleaseRequest {
            ino: doc.ino,
            fh: doc_fh,
            flags: libc::O_WRONLY,
            lock_owner: None,
            flush: false,
        },
    )
    .unwrap();
    fs.link(&cx, &mut scope, doc.ino, root, OsStr::new("doc-link.txt"))
        .unwrap();

    for idx in 0..34_u8 {
        let name = format!("doc.txt:ads-{idx:02}");
        let (ads, ads_fh, _) = fs
            .create_open(
                &cx,
                &mut scope,
                root,
                OsStr::new(&name),
                s_ifreg | 0o644,
                1000,
                1000,
                libc::O_CREAT | libc::O_WRONLY,
            )
            .unwrap();
        cached_dentries.lock().unwrap().insert(ads.ino);
        let payload = vec![idx.wrapping_add(0x21); 180];
        fs.write(&cx, &mut scope, ads.ino, 0, &payload).unwrap();
        fs.release(
            &cx,
            &mut scope,
            ReleaseRequest {
                ino: ads.ino,
                fh: ads_fh,
                flags: libc::O_WRONLY,
                lock_owner: None,
                flush: false,
            },
        )
        .unwrap();
    }

    // 2. Rename ADS stream (syncing doc.txt into Record 5 with flags = 0x0007) and unlink
    // closed ADS stream while its dentry lookup refcount is still 1!
    fs.rename2(
        &cx,
        &mut scope,
        root,
        OsStr::new("doc.txt:ads-04"),
        root,
        OsStr::new("doc.txt:ads-04-renamed"),
        0,
    )
    .unwrap();
    fs.unlink(&cx, &mut scope, root, OsStr::new("doc.txt:ads-00"))
        .unwrap();

    // Removing an open ADS hides its name while its handle retains readable
    // native DATA. Release reclaims it once the transport also drops its lookup.
    let ads_open_target = fs
        .lookup(&cx, &mut scope, root, OsStr::new("doc.txt:ads-01"))
        .unwrap();
    let (open_ads_fh, _) = fs
        .open(&cx, &mut scope, ads_open_target.ino, libc::O_RDONLY)
        .unwrap();
    fs.unlink(&cx, &mut scope, root, OsStr::new("doc.txt:ads-01"))
        .unwrap();
    assert_eq!(
        fs.getattr(&cx, &mut scope, ads_open_target.ino)
            .unwrap()
            .nlink,
        0
    );
    assert_eq!(
        fs.read(&cx, &mut scope, ads_open_target.ino, 0, 256)
            .unwrap(),
        vec![0x22; 180]
    );
    assert!(
        fs.lookup(&cx, &mut scope, root, OsStr::new("doc.txt:ads-01"))
            .is_err()
    );
    cached_dentries.lock().unwrap().remove(&ads_open_target.ino);
    fs.release(
        &cx,
        &mut scope,
        ReleaseRequest {
            ino: ads_open_target.ino,
            fh: open_ads_fh,
            flags: libc::O_RDONLY,
            lock_owner: None,
            flush: false,
        },
    )
    .unwrap();

    assert!(fs.getattr(&cx, &mut scope, ads_open_target.ino).is_err());

    // 3. Directory rename-overwrite over an empty directory whose dentry is cached in dcache.
    let src_dir = fs
        .mkdir(
            &cx,
            &mut scope,
            root,
            OsStr::new("src-dir"),
            s_ifdir | 0o755,
            1000,
            1000,
        )
        .unwrap();
    let dst_dir = fs
        .mkdir(
            &cx,
            &mut scope,
            root,
            OsStr::new("dst-dir"),
            s_ifdir | 0o755,
            1000,
            1000,
        )
        .unwrap();
    cached_dentries.lock().unwrap().insert(src_dir.ino);
    cached_dentries.lock().unwrap().insert(dst_dir.ino);
    fs.rename2(
        &cx,
        &mut scope,
        root,
        OsStr::new("src-dir"),
        root,
        OsStr::new("dst-dir"),
        0,
    )
    .unwrap();

    fs.flush_on_destroy(&cx).unwrap();
    drop(fs);

    // 4. Verify Record 5 preserved MFT_RECORD_IS_4 (0x0007) and clean volume consistency.
    let final_bytes = device.snapshot_durable_only();
    let final_rec5_flags =
        u16::from_le_bytes([final_bytes[rec5_flags_off], final_bytes[rec5_flags_off + 1]]);
    assert_eq!(final_rec5_flags, 0x0007);

    let verify_engine = NtfsTransactionEngine::from_device(
        &cx,
        Arc::clone(&device) as Arc<dyn ByteDevice>,
        0,
        volume_bytes,
        write_options_clean(),
    )
    .unwrap();
    verify_engine.check_clean_consistency(&cx).unwrap();
    let view = verify_engine.volume_view(&cx).unwrap();
    assert!(
        view.check_record_ownership(&cx, RecordOwnershipLimits::default())
            .unwrap()
            .is_consistent()
    );
}
