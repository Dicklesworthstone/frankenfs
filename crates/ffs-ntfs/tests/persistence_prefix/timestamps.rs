//! Mounted timestamp propagation, native duplicates, USN and crash recovery.

use super::{
    Arc, ByteDevice, CLUSTER_BYTES, Cx, DEFAULT_FILETIME, FaultInjectingNtfsDevice, FfsError,
    Mutex, NtfsFileRecord, NtfsPersistenceStage, NtfsReference, NtfsTransactionEngine,
    SECTOR_BYTES, build_clean_ntfs_image, hard_link_index_values, write_options_recover,
};
use ffs_core::vfs::ReleaseRequest;
use ffs_core::{FsOps, InodeAttr, RequestScope, SetAttrRequest};
use ffs_ntfs::NtfsFs;
use ffs_ondisk::ntfs::NtfsValue;
use ffs_ondisk::ntfs::usn::{USN_REASON_STREAM_CHANGE, UsnRecordV2, parse_usn_journal_slice};
use ffs_types::InodeNumber;
use std::ffi::OsStr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const ROOT: InodeNumber = InodeNumber(1);
const UNIX_FILETIME: u64 = 116_444_736_000_000_000;

fn ticks(time: SystemTime) -> u64 {
    let duration = time.duration_since(UNIX_EPOCH).unwrap();
    UNIX_FILETIME + duration.as_secs() * 10_000_000 + u64::from(duration.subsec_nanos() / 100)
}

pub(super) fn current(time: SystemTime, before: SystemTime, after: SystemTime) {
    assert!(
        ticks(time) >= ticks(before) && ticks(time) <= ticks(after),
        "timestamp {time:?} outside operation [{before:?}, {after:?}]"
    );
}

fn open(image: Vec<u8>) -> (Arc<FaultInjectingNtfsDevice>, NtfsTransactionEngine) {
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
    (device, engine)
}

fn fixture() -> (Arc<FaultInjectingNtfsDevice>, NtfsFs) {
    let (device, engine) = open(build_clean_ntfs_image(512, 64, 0x71AE_0000_0000_0001));
    let fs = NtfsFs::from_engine(&Cx::for_testing(), engine, 1000, 1000).unwrap();
    (device, fs)
}

fn standard_times(record: &NtfsFileRecord) -> [u64; 4] {
    let attrs = record.attributes().unwrap();
    let standard = attrs.iter().find(|attr| attr.kind == 0x10).unwrap();
    let NtfsValue::Resident(value) = standard.value else {
        panic!("STANDARD_INFORMATION must remain resident");
    };
    std::array::from_fn(|index| {
        u64::from_le_bytes(value[index * 8..index * 8 + 8].try_into().unwrap())
    })
}

pub(super) fn assert_native_times(image: &[u8], path: &str, expected: &InodeAttr) {
    let cx = Cx::for_testing();
    let (_, engine) = open(image.to_vec());
    engine.check_clean_consistency(&cx).unwrap();
    let volume = engine.volume_view(&cx).unwrap();
    let record = volume.resolve_indexed_no_follow(&cx, path).unwrap();
    let expected = [
        expected.crtime,
        expected.mtime,
        expected.ctime,
        expected.atime,
    ]
    .map(ticks);
    assert_eq!(
        standard_times(&record),
        expected,
        "{path}: STANDARD_INFORMATION"
    );
    let reference = NtfsReference {
        record: u64::from(record.number),
        sequence: record.sequence,
    };
    for attribute in volume.attributes(&cx, &record).unwrap().all().unwrap() {
        if attribute.kind != 0x30 {
            continue;
        }
        let NtfsValue::Resident(value) = attribute.value else {
            panic!("FILE_NAME must remain resident");
        };
        let name = ffs_ondisk::ntfs::index::NtfsFileName::parse(value).unwrap();
        let times: [u64; 4] = std::array::from_fn(|index| {
            u64::from_le_bytes(value[8 + index * 8..16 + index * 8].try_into().unwrap())
        });
        assert_eq!(times, expected, "{path}: FILE_NAME");
        let parent = volume
            .record(&cx, name.parent.record, Some(name.parent.sequence))
            .unwrap();
        let indexed = hard_link_index_values(image, &volume, &parent, reference);
        let matching = indexed.iter().find(|entry| entry.name == name).unwrap();
        assert_eq!(matching.raw_key, value, "{path}: parent $I30");
    }
}

fn journal_events(image: &[u8]) -> Vec<UsnRecordV2> {
    let cx = Cx::for_testing();
    let (_, reopened) = open(image.to_vec());
    let volume = reopened.volume_view(&cx).unwrap();
    let summary = volume.usn_summary(&cx).unwrap().unwrap();
    let journal = volume.record(&cx, u64::from(summary.record), None).unwrap();
    let stream = volume
        .data_stream(&cx, &journal, &"$J".encode_utf16().collect::<Vec<_>>())
        .unwrap();
    let bytes = volume
        .read(
            &cx,
            &stream,
            summary.lowest_valid_usn,
            usize::try_from(summary.next_usn - summary.lowest_valid_usn).unwrap(),
        )
        .unwrap();
    parse_usn_journal_slice(summary.lowest_valid_usn, &bytes).unwrap()
}

#[test]
fn mounted_data_and_explicit_times_use_the_operation_clock_and_survive_reopen() {
    let cx = Cx::for_testing();
    let (device, fs) = fixture();
    let mut scope = RequestScope::empty();
    let before = SystemTime::now();
    let file = fs
        .create(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("clock"),
            0o644,
            1000,
            1000,
        )
        .unwrap();
    current(file.crtime, before, SystemTime::now());
    assert_eq!(
        (file.atime, file.mtime, file.ctime),
        (file.crtime, file.crtime, file.crtime)
    );
    assert_native_times(&device.snapshot_durable_only(), "/clock", &file);

    for payload in [b"resident".to_vec(), vec![0x7B; 2 * CLUSTER_BYTES + 37]] {
        let before = SystemTime::now();
        fs.write(&cx, &mut scope, file.ino, 0, &payload).unwrap();
        let written = fs.getattr(&cx, &mut scope, file.ino).unwrap();
        current(written.mtime, before, SystemTime::now());
        assert_eq!(written.ctime, written.mtime);
        assert_eq!(written.crtime, file.crtime);
        assert_native_times(&device.snapshot_durable_only(), "/clock", &written);
    }

    let before = SystemTime::now();
    let ads = fs
        .create(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("clock:audit"),
            0o644,
            1000,
            1000,
        )
        .unwrap();
    current(ads.ctime, before, SystemTime::now());
    for truncate in [false, true] {
        let before = SystemTime::now();
        if truncate {
            fs.setattr(
                &cx,
                &mut scope,
                ads.ino,
                &SetAttrRequest {
                    size: Some(3),
                    ..SetAttrRequest::default()
                },
            )
            .unwrap();
        } else {
            fs.write(&cx, &mut scope, ads.ino, 0, b"audit record")
                .unwrap();
        }
        let changed = fs.getattr(&cx, &mut scope, file.ino).unwrap();
        current(changed.ctime, before, SystemTime::now());
        assert_eq!(changed.mtime, changed.ctime);
        assert_eq!(
            changed.size,
            (2 * CLUSTER_BYTES + 37) as u64,
            "ADS must not replace unnamed size"
        );
        assert_native_times(&device.snapshot_durable_only(), "/clock", &changed);
    }

    let historic = UNIX_EPOCH + Duration::new(946_684_800, 123_456_700);
    for _ in 0..2 {
        // Repeating the exact request must still update ctime, including when
        // both requested values already equal the persisted timestamps.
        let before = SystemTime::now();
        let changed = fs
            .setattr(
                &cx,
                &mut scope,
                file.ino,
                &SetAttrRequest {
                    atime: Some(historic),
                    mtime: Some(historic),
                    ..SetAttrRequest::default()
                },
            )
            .unwrap();
        assert_eq!((changed.atime, changed.mtime), (historic, historic));
        current(changed.ctime, before, SystemTime::now());
        assert_eq!(changed.crtime, file.crtime);
        assert_native_times(&device.snapshot_durable_only(), "/clock", &changed);
    }
    let unchanged = fs.getattr(&cx, &mut scope, file.ino).unwrap();
    for ino in [file.ino, ads.ino] {
        assert_eq!(fs.write(&cx, &mut scope, ino, u64::MAX, b"").unwrap(), 0);
    }
    let after = fs.getattr(&cx, &mut scope, file.ino).unwrap();
    assert_eq!(
        (after.atime, after.mtime, after.ctime, after.crtime),
        (
            unchanged.atime,
            unchanged.mtime,
            unchanged.ctime,
            unchanged.crtime
        )
    );
    assert_native_times(&device.snapshot_durable_only(), "/clock", &after);

    // A live ADS handle keeps its data after unlink. The retention transaction
    // still changes the shared FILE clock and publishes matching name copies.
    let (handle, _) = fs.open(&cx, &mut scope, ads.ino, libc::O_RDONLY).unwrap();
    let before = SystemTime::now();
    fs.unlink(&cx, &mut scope, ROOT, OsStr::new("clock:audit"))
        .unwrap();
    let retained = fs.getattr(&cx, &mut scope, file.ino).unwrap();
    current(retained.ctime, before, SystemTime::now());
    assert_eq!(fs.read(&cx, &mut scope, ads.ino, 0, 32).unwrap(), b"aud");
    assert_native_times(&device.snapshot_durable_only(), "/clock", &retained);
    fs.release(
        &cx,
        &mut scope,
        ReleaseRequest {
            ino: ads.ino,
            fh: handle,
            flags: libc::O_RDONLY,
            lock_owner: None,
            flush: false,
        },
    )
    .unwrap();
}

#[test]
fn mounted_namespace_changes_share_their_clock_with_parents_and_usn() {
    let cx = Cx::for_testing();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("timestamp-journal.img");
    let mut options = ffs_ntfs::NtfsFormatOptions::new_image(path.clone(), 16);
    options.cluster_bytes = Some(CLUSTER_BYTES as u32);
    options.logfile_bytes = Some(256 * 1024);
    ffs_ntfs::format_image_file(&cx, &options, None).unwrap();
    let (device, mut engine) = open(std::fs::read(path).unwrap());
    engine
        .enable_usn_journal(&cx, 65_536, 4096, DEFAULT_FILETIME)
        .into_result()
        .unwrap();
    let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    let before = SystemTime::now();
    let directory = fs
        .mkdir(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("directory"),
            0o755,
            1000,
            1000,
        )
        .unwrap();
    current(directory.crtime, before, SystemTime::now());
    let root = fs.getattr(&cx, &mut scope, ROOT).unwrap();
    assert_eq!(
        (root.mtime, root.ctime),
        (directory.crtime, directory.crtime)
    );
    assert_native_times(&device.snapshot_durable_only(), "/directory", &directory);
    let file = fs
        .create(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("source"),
            0o644,
            1000,
            1000,
        )
        .unwrap();
    let before = SystemTime::now();
    fs.write(&cx, &mut scope, file.ino, 0, b"journaled data")
        .unwrap();
    let written = fs.getattr(&cx, &mut scope, file.ino).unwrap();
    current(written.mtime, before, SystemTime::now());
    assert_eq!(written.mtime, written.ctime);
    assert_native_times(&device.snapshot_durable_only(), "/source", &written);
    let before = SystemTime::now();
    let linked = fs
        .link(
            &cx,
            &mut scope,
            file.ino,
            directory.ino,
            OsStr::new("alias"),
        )
        .unwrap();
    current(linked.ctime, before, SystemTime::now());
    assert_eq!(linked.mtime, written.mtime);
    assert_eq!(
        fs.getattr(&cx, &mut scope, directory.ino).unwrap().mtime,
        linked.ctime
    );
    assert_native_times(&device.snapshot_durable_only(), "/directory/alias", &linked);
    let before = SystemTime::now();
    fs.rename(
        &cx,
        &mut scope,
        ROOT,
        OsStr::new("source"),
        directory.ino,
        OsStr::new("moved"),
    )
    .unwrap();
    let moved = fs.getattr(&cx, &mut scope, file.ino).unwrap();
    current(moved.ctime, before, SystemTime::now());
    assert_eq!(moved.mtime, written.mtime);
    for parent in [ROOT, directory.ino] {
        let attr = fs.getattr(&cx, &mut scope, parent).unwrap();
        assert_eq!((attr.mtime, attr.ctime), (moved.ctime, moved.ctime));
    }
    assert_native_times(&device.snapshot_durable_only(), "/directory/moved", &moved);
    let before = SystemTime::now();
    fs.unlink(&cx, &mut scope, directory.ino, OsStr::new("alias"))
        .unwrap();
    let unlinked = fs.getattr(&cx, &mut scope, file.ino).unwrap();
    current(unlinked.ctime, before, SystemTime::now());
    assert_eq!(unlinked.mtime, written.mtime);
    assert_native_times(
        &device.snapshot_durable_only(),
        "/directory/moved",
        &unlinked,
    );
    let before = SystemTime::now();
    let symlink = fs
        .symlink(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("shortcut"),
            Path::new("directory/moved"),
            1000,
            1000,
        )
        .unwrap();
    current(symlink.crtime, before, SystemTime::now());
    assert_native_times(&device.snapshot_durable_only(), "/shortcut", &symlink);

    let ads = fs
        .create(
            &cx,
            &mut scope,
            directory.ino,
            OsStr::new("moved:audit"),
            0o644,
            1000,
            1000,
        )
        .unwrap();
    let (handle, _) = fs.open(&cx, &mut scope, ads.ino, libc::O_RDONLY).unwrap();
    fs.unlink(&cx, &mut scope, directory.ino, OsStr::new("moved:audit"))
        .unwrap();
    let retained_snapshot = device.snapshot_durable_only();
    let release_before = ticks(SystemTime::now());
    fs.release(
        &cx,
        &mut scope,
        ReleaseRequest {
            ino: ads.ino,
            fh: handle,
            flags: libc::O_RDONLY,
            lock_owner: None,
            flush: false,
        },
    )
    .unwrap();
    let release_after = ticks(SystemTime::now());
    let events = journal_events(&device.snapshot_durable_only());
    let cleanup = events.last().unwrap();
    assert_ne!(cleanup.reason & USN_REASON_STREAM_CHANGE, 0);
    assert!(
        cleanup.timestamp >= release_before && cleanup.timestamp <= release_after,
        "retained ADS release must journal the release clock"
    );

    // Recover the same still-owned stream as a new writable mount would after
    // a crash. Its cleanup event must carry this mount's clock, too.
    let (recovery_device, recovery_engine) = open(retained_snapshot);
    let recovery_before = ticks(SystemTime::now());
    let recovered_fs = NtfsFs::from_engine(&cx, recovery_engine, 1000, 1000).unwrap();
    let recovery_after = ticks(SystemTime::now());
    assert!(
        recovered_fs
            .lookup(&cx, &mut scope, directory.ino, OsStr::new("moved:audit"))
            .is_err()
    );
    let recovery_events = journal_events(&recovery_device.snapshot_durable_only());
    let cleanup = recovery_events.last().unwrap();
    assert_ne!(cleanup.reason & USN_REASON_STREAM_CHANGE, 0);
    assert!(
        cleanup.timestamp >= recovery_before && cleanup.timestamp <= recovery_after,
        "retained ADS recovery must journal the adopting mount's clock"
    );
    for (name, time) in [
        ("source", file.ctime),
        ("source", written.ctime),
        ("alias", linked.ctime),
        ("moved", moved.ctime),
        ("alias", unlinked.ctime),
        ("shortcut", symlink.crtime),
    ] {
        let name: Vec<_> = name.encode_utf16().collect();
        assert!(
            events
                .iter()
                .any(|event| event.name == name && event.timestamp == ticks(time)),
            "missing USN event with the exact mounted operation clock: {name:?} {time:?}"
        );
    }
}

#[test]
fn retained_open_files_keep_operation_times_through_unlink_and_replacement() {
    let cx = Cx::for_testing();
    for replacement in [false, true] {
        let (device, fs) = fixture();
        let mut scope = RequestScope::empty();
        let victim = fs
            .create(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("victim"),
                0o644,
                1000,
                1000,
            )
            .unwrap();
        fs.write(&cx, &mut scope, victim.ino, 0, b"open victim")
            .unwrap();
        let original = fs.getattr(&cx, &mut scope, victim.ino).unwrap();
        let source = fs
            .create(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("source"),
                0o644,
                1000,
                1000,
            )
            .unwrap();
        let (_, seed) = open(device.snapshot_durable_only());
        let reference = seed.resolve_path_reference(&cx, "/victim").unwrap();
        let (handle, _) = fs
            .open(&cx, &mut scope, victim.ino, libc::O_RDONLY)
            .unwrap();
        let before = SystemTime::now();
        if replacement {
            fs.rename(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("source"),
                ROOT,
                OsStr::new("victim"),
            )
            .unwrap();
        } else {
            fs.unlink(&cx, &mut scope, ROOT, OsStr::new("victim"))
                .unwrap();
        }
        let retained = fs.getattr(&cx, &mut scope, victim.ino).unwrap();
        current(retained.ctime, before, SystemTime::now());
        assert_eq!(retained.nlink, 0);
        assert_eq!(retained.mtime, original.mtime);
        assert_eq!(
            fs.read(&cx, &mut scope, victim.ino, 0, 32).unwrap(),
            b"open victim"
        );
        let parent = fs.getattr(&cx, &mut scope, ROOT).unwrap();
        assert_eq!(
            (parent.mtime, parent.ctime),
            (retained.ctime, retained.ctime)
        );
        if replacement {
            let moved = fs.getattr(&cx, &mut scope, source.ino).unwrap();
            assert_eq!(moved.ctime, retained.ctime);
            assert_eq!(moved.mtime, source.mtime);
            assert_native_times(&device.snapshot_durable_only(), "/victim", &moved);
        }

        // Inspect the real retained FILE through a fresh native reader without
        // mounting a writer (which would reclaim it as a previous-mount orphan).
        let snapshot = device.snapshot_durable_only();
        let (_, reopened) = open(snapshot.clone());
        let volume = reopened.volume_view(&cx).unwrap();
        let record = volume
            .record(&cx, reference.record, Some(reference.sequence))
            .unwrap();
        let attributes = record.attributes().unwrap();
        let name = attributes.iter().find(|attr| attr.kind == 0x30).unwrap();
        let NtfsValue::Resident(value) = name.value else {
            panic!("retained filename must remain resident");
        };
        let name = ffs_ondisk::ntfs::index::NtfsFileName::parse(value).unwrap();
        let path = format!("/{}", String::from_utf16(&name.name).unwrap());
        assert_native_times(&snapshot, &path, &retained);
        let (recovery_device, recovery_engine) = open(snapshot);
        let recovery_before = SystemTime::now();
        let recovered_fs = NtfsFs::from_engine(&cx, recovery_engine, 1000, 1000).unwrap();
        current(
            recovered_fs.getattr(&cx, &mut scope, ROOT).unwrap().mtime,
            recovery_before,
            SystemTime::now(),
        );
        let (_, checked) = open(recovery_device.snapshot_durable_only());
        assert!(
            checked
                .volume_view(&cx)
                .unwrap()
                .resolve_indexed_no_follow(&cx, &path)
                .is_err()
        );
        let before = SystemTime::now();
        fs.release(
            &cx,
            &mut scope,
            ReleaseRequest {
                ino: victim.ino,
                fh: handle,
                flags: libc::O_RDONLY,
                lock_owner: None,
                flush: false,
            },
        )
        .unwrap();
        assert!(fs.getattr(&cx, &mut scope, victim.ino).is_err());
        current(
            fs.getattr(&cx, &mut scope, ROOT).unwrap().mtime,
            before,
            SystemTime::now(),
        );
        let (_, reopened) = open(device.snapshot_durable_only());
        reopened.check_clean_consistency(&cx).unwrap();
    }
}

#[test]
fn mounted_write_recovers_payload_and_timestamps_at_the_same_commit_boundary() {
    let cx = Cx::for_testing();
    let (seed, mut engine) = open(build_clean_ntfs_image(256, 64, 0x71AE_0000_0000_0002));
    engine
        .create_file(&cx, "/", "data", &vec![0x19; CLUSTER_BYTES + 37])
        .into_result()
        .unwrap();
    let baseline = seed.snapshot_durable_only();
    for stage in [
        NtfsPersistenceStage::PayloadBarrier,
        NtfsPersistenceStage::LogPrefixBarrier,
        NtfsPersistenceStage::LogCommitBarrier,
        NtfsPersistenceStage::TargetMetadataWrite,
        NtfsPersistenceStage::TargetMetadataBarrier,
        NtfsPersistenceStage::CleanRestartSlotABarrier,
    ] {
        let (device, mut engine) = open(baseline.clone());
        let reached = Arc::new(Mutex::new(false));
        let fired = Arc::clone(&reached);
        engine.set_stage_hook(Some(Box::new(move |event| {
            if event.stage == stage {
                *fired.lock().unwrap() = true;
                return Err(FfsError::Io(std::io::Error::other("timestamp fault cut")));
            }
            Ok(())
        })));
        let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        let mut scope = RequestScope::empty();
        let file = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("data"))
            .unwrap();
        let before = SystemTime::now();
        assert!(
            fs.write(
                &cx,
                &mut scope,
                file.ino,
                0,
                &vec![0x93; CLUSTER_BYTES + 37]
            )
            .is_err()
        );
        let after = SystemTime::now();
        assert!(
            *reached.lock().unwrap(),
            "fault stage was not reached: {stage:?}"
        );
        let (recovered_device, recovered) = open(device.snapshot_durable_only());
        recovered.check_clean_consistency(&cx).unwrap();
        let volume = recovered.volume_view(&cx).unwrap();
        let record = volume.resolve(&cx, "/data").unwrap();
        let stream = volume.data_stream(&cx, &record, &[]).unwrap();
        let bytes = volume.read(&cx, &stream, 0, CLUSTER_BYTES + 37).unwrap();
        let times = standard_times(&record);
        if bytes == vec![0x19; CLUSTER_BYTES + 37] {
            assert_eq!(
                times, [DEFAULT_FILETIME; 4],
                "old data must retain old timestamps at {stage:?}"
            );
        } else {
            assert_eq!(
                bytes,
                vec![0x93; CLUSTER_BYTES + 37],
                "partial write at {stage:?}"
            );
            assert!(times[1] >= ticks(before) && times[1] <= ticks(after));
            assert_eq!(times[1], times[2]);
            assert_eq!((times[0], times[3]), (DEFAULT_FILETIME, DEFAULT_FILETIME));
        }
        if !matches!(
            stage,
            NtfsPersistenceStage::PayloadBarrier | NtfsPersistenceStage::LogPrefixBarrier
        ) {
            assert_eq!(
                bytes,
                vec![0x93; CLUSTER_BYTES + 37],
                "durable commit must replay at {stage:?}"
            );
        }
        let fs = NtfsFs::from_engine(&cx, recovered, 1000, 1000).unwrap();
        let attr = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("data"))
            .unwrap();
        assert_native_times(&recovered_device.snapshot_durable_only(), "/data", &attr);
    }
}

#[test]
fn full_volume_unlink_logs_parent_times_without_allocating_clusters() {
    let cx = Cx::for_testing();
    let (device, mut engine) = open(build_clean_ntfs_image(512, 64, 0x71AE_0000_0000_0003));
    engine.mkdir(&cx, "/", "directory").into_result().unwrap();
    for index in 0..12 {
        engine
            .create_file(&cx, "/directory", &format!("entry{index:02}"), b"kept")
            .into_result()
            .unwrap();
    }
    let volume = engine.volume_view(&cx).unwrap();
    let parent = volume.resolve(&cx, "/directory").unwrap();
    assert!(
        parent
            .attributes()
            .unwrap()
            .iter()
            .any(|attr| attr.kind == 0xA0),
        "fixture must use external $I30"
    );
    let bitmap = volume.record(&cx, 6, None).unwrap();
    let stream = volume.data_stream(&cx, &bitmap, &[]).unwrap();
    let bytes = volume.read(&cx, &stream, 0, stream.size as usize).unwrap();
    let free = (0..512)
        .filter(|cluster| bytes[cluster / 8] & (1 << (cluster % 8)) == 0)
        .count();
    engine
        .create_file(&cx, "/", "fill", &vec![0xA3; free * CLUSTER_BYTES])
        .into_result()
        .unwrap();

    type Cut = (NtfsPersistenceStage, bool, Vec<u8>);
    let cuts: Arc<Mutex<Vec<Cut>>> = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&cuts);
    let backing = Arc::clone(&device);
    let mut committed = false;
    engine.set_stage_hook(Some(Box::new(move |event| {
        assert_ne!(
            event.stage,
            NtfsPersistenceStage::PayloadDataWrite,
            "full-volume unlink must not allocate COW payload"
        );
        committed |= event.stage == NtfsPersistenceStage::LogCommitBarrier;
        if matches!(
            event.stage,
            NtfsPersistenceStage::DirtyRestartBarrier
                | NtfsPersistenceStage::LogPrefixBarrier
                | NtfsPersistenceStage::LogCommitBarrier
                | NtfsPersistenceStage::TargetMetadataWrite
                | NtfsPersistenceStage::TargetMetadataBarrier
                | NtfsPersistenceStage::CleanRestartSlotABarrier
        ) {
            captured.lock().unwrap().push((
                event.stage,
                committed,
                backing.snapshot_durable_only(),
            ));
        }
        Ok(())
    })));
    let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    assert_eq!(fs.statfs(&cx, &mut scope, ROOT).unwrap().blocks_free, 0);
    let directory = fs
        .lookup(&cx, &mut scope, ROOT, OsStr::new("directory"))
        .unwrap();
    let before = SystemTime::now();
    fs.unlink(&cx, &mut scope, directory.ino, OsStr::new("entry00"))
        .unwrap();
    let changed = fs.getattr(&cx, &mut scope, directory.ino).unwrap();
    current(changed.mtime, before, SystemTime::now());
    assert_eq!(changed.ctime, changed.mtime);
    assert_eq!(
        (changed.atime, changed.crtime),
        (directory.atime, directory.crtime)
    );
    let cuts = std::mem::take(&mut *cuts.lock().unwrap());
    assert!(cuts.iter().any(|(_, committed, _)| !committed));
    assert!(cuts.iter().any(|(_, committed, _)| *committed));
    for (stage, committed, image) in cuts {
        let (_, recovered) = open(image);
        recovered.check_clean_consistency(&cx).unwrap();
        let volume = recovered.volume_view(&cx).unwrap();
        let removed = matches!(
            volume.resolve(&cx, "/directory/entry00"),
            Err(FfsError::NotFound(_))
        );
        assert_eq!(removed, committed, "wrong deletion prefix at {stage:?}");
        let times = standard_times(&volume.resolve(&cx, "/directory").unwrap());
        let expected = if committed { &changed } else { &directory };
        assert_eq!(
            times,
            [
                expected.crtime,
                expected.mtime,
                expected.ctime,
                expected.atime
            ]
            .map(ticks),
            "parent times and namespace must recover together at {stage:?}"
        );
    }
    let (_, recovered) = open(device.snapshot_durable_only());
    recovered.check_clean_consistency(&cx).unwrap();
}
