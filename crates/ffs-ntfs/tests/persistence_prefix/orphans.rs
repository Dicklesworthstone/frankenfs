//! Durable final-unlink ownership, native journal crash recovery, and refusal
//! controls for names or streams that do not authorize automatic deletion.

#[path = "orphans/streams.rs"]
mod streams;

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::sync::{Arc, Mutex};

use asupersync::Cx;
use ffs_block::ByteDevice;
use ffs_core::vfs::{FileType, ReleaseRequest};
use ffs_core::{FsOps, RequestScope, SetAttrRequest};
use ffs_error::FfsError;
use ffs_ntfs::formatter::{NtfsFormatOptions, NtfsFormatVersion, format_image_file};
use ffs_ntfs::reader::allocation::AllocationLimits;
use ffs_ntfs::transaction::{
    DEFAULT_NTFS_FILETIME, NtfsPersistenceStage, NtfsTransactionEngine, NtfsTxOutcome,
};
use ffs_ntfs::{NtfsFs, NtfsVolume};
use ffs_ondisk::ntfs::NtfsReference;
use ffs_types::InodeNumber;

use super::{
    FaultInjectingNtfsDevice, SECTOR_BYTES, build_clean_ntfs_image, write_options_recover,
};

const ROOT: InodeNumber = InodeNumber(1);
const MARKER: &str = "$FrankenFS.Orphan";
const PREFIX: &str = ".ffs-unlinked-";

fn utf16(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn engine_for(cx: &Cx, device: &Arc<FaultInjectingNtfsDevice>) -> NtfsTransactionEngine {
    NtfsTransactionEngine::from_device(
        cx,
        Arc::clone(device) as Arc<dyn ByteDevice>,
        0,
        device.len_bytes() - SECTOR_BYTES as u64,
        write_options_recover(),
    )
    .unwrap()
}

fn synthetic_device() -> Arc<FaultInjectingNtfsDevice> {
    FaultInjectingNtfsDevice::new(build_clean_ntfs_image(512, 64, 0x0F12_0000_0000_0001))
}

fn native_stream(cx: &Cx, volume: &NtfsVolume, target: NtfsReference, stream: &str) -> Vec<u8> {
    let record = volume
        .record(cx, target.record, Some(target.sequence))
        .unwrap();
    let data = volume.data_stream(cx, &record, &utf16(stream)).unwrap();
    volume
        .read(cx, &data, 0, usize::try_from(data.size).unwrap())
        .unwrap()
}

fn owned_files(cx: &Cx, engine: &NtfsTransactionEngine) -> Vec<(NtfsReference, Vec<u16>)> {
    let volume = engine.volume_view(cx).unwrap();
    let root = volume.record(cx, 5, None).unwrap();
    volume
        .list_directory(cx, &root)
        .unwrap()
        .into_iter()
        .filter_map(|entry| {
            if !entry.filename.name.starts_with(&utf16(PREFIX)) {
                return None;
            }
            let record = volume
                .record(cx, entry.reference.record, Some(entry.reference.sequence))
                .unwrap();
            match volume.data_stream(cx, &record, &utf16(MARKER)) {
                Ok(stream) => {
                    assert!(stream.resident());
                    let bytes = volume.read(cx, &stream, 0, 256).unwrap();
                    assert_eq!(bytes.len(), 144);
                    assert_eq!(&bytes[..16], b"FFS_NTFS_ORPHAN\0");
                    assert_eq!(&bytes[16..24], &1_u64.to_le_bytes());
                    assert_eq!(
                        &bytes[24..32],
                        &engine.storage_identity().volume_serial.to_le_bytes()
                    );
                    assert_eq!(&bytes[32..64], &engine.storage_identity().boot_blake3);
                    assert_eq!(
                        &bytes[64..72],
                        &entry.reference.encode().unwrap().to_le_bytes()
                    );
                    let root_ref = NtfsReference {
                        record: 5,
                        sequence: root.sequence,
                    };
                    assert_eq!(&bytes[72..80], &root_ref.encode().unwrap().to_le_bytes());
                    let name_bytes: Vec<_> = entry
                        .filename
                        .name
                        .iter()
                        .flat_map(|unit| unit.to_le_bytes())
                        .collect();
                    assert_eq!(&bytes[80..112], blake3::hash(&name_bytes).as_bytes());
                    assert_eq!(&bytes[112..], blake3::hash(&bytes[..112]).as_bytes());
                    Some((entry.reference, entry.filename.name))
                }
                Err(FfsError::NotFound(_)) => None,
                Err(error) => panic!("cannot inspect retained native stream: {error:?}"),
            }
        })
        .collect()
}

fn release(fs: &NtfsFs, cx: &Cx, scope: &mut RequestScope, ino: InodeNumber, handle: u64) {
    fs.release(
        cx,
        scope,
        ReleaseRequest {
            ino,
            fh: handle,
            flags: libc::O_RDWR,
            lock_owner: None,
            flush: false,
        },
    )
    .unwrap();
}

fn install_lookup_pins(fs: &NtfsFs) -> Arc<Mutex<BTreeSet<InodeNumber>>> {
    // The FUSE transport retains directory inodes through LOOKUP references;
    // its directory handles do not call the regular-file FsOps::open method.
    let pins = Arc::new(Mutex::new(BTreeSet::new()));
    let held = Arc::clone(&pins);
    fs.install_open_handle_oracle(Arc::new(move |ino| {
        u64::from(held.lock().unwrap().contains(&ino))
    }));
    pins
}

fn assert_removed_directory(
    fs: &NtfsFs,
    cx: &Cx,
    scope: &mut RequestScope,
    ino: InodeNumber,
    parent: InodeNumber,
) {
    let attr = fs.getattr(cx, scope, ino).unwrap();
    assert_eq!(attr.kind, FileType::Directory);
    assert_eq!(attr.nlink, 0);
    assert_eq!(fs.lookup(cx, scope, ino, OsStr::new(".")).unwrap().ino, ino);
    assert_eq!(
        fs.lookup(cx, scope, ino, OsStr::new("..")).unwrap().ino,
        parent
    );
    let entries = fs.readdir(cx, scope, ino, 0).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name, b".");
    assert_eq!(entries[0].ino, ino);
    assert_eq!(entries[1].name, b"..");
    assert_eq!(entries[1].ino, parent);
    assert_eq!(
        fs.readdir(cx, scope, ino, entries[1].offset)
            .unwrap()
            .as_slice(),
        [] as [ffs_core::vfs::DirEntry; 0]
    );
}

fn retain_directories(
    cx: &Cx,
    device: &Arc<FaultInjectingNtfsDevice>,
    count: usize,
) -> Vec<NtfsReference> {
    let mut engine = engine_for(cx, device);
    let root = engine.resolve_path_reference(cx, "/").unwrap();
    let mut references = Vec::new();
    for index in 0..count {
        references.push(
            engine
                .mkdir_at(cx, root, &utf16(&format!("directory{index}")))
                .into_result()
                .unwrap()
                .0,
        );
    }
    let fs = NtfsFs::from_engine(cx, engine, 1000, 1000).unwrap();
    let pins = install_lookup_pins(&fs);
    let mut scope = RequestScope::empty();
    for index in 0..count {
        let name = format!("directory{index}");
        let directory = fs.lookup(cx, &mut scope, ROOT, OsStr::new(&name)).unwrap();
        pins.lock().unwrap().insert(directory.ino);
        fs.rmdir(cx, &mut scope, ROOT, OsStr::new(&name)).unwrap();
        assert_removed_directory(&fs, cx, &mut scope, directory.ino, ROOT);
    }
    drop(fs);
    references
}

fn retain_files(
    cx: &Cx,
    device: &Arc<FaultInjectingNtfsDevice>,
    count: usize,
) -> Vec<NtfsReference> {
    let mut engine = engine_for(cx, device);
    let mut references = Vec::new();
    for index in 0..count {
        references.push(
            engine
                .create_file(cx, "/", &format!("victim{index}"), &[0x61; 9000])
                .into_result()
                .unwrap()
                .0,
        );
    }
    let fs = NtfsFs::from_engine(cx, engine, 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    for index in 0..count {
        let name = format!("victim{index}");
        let file = fs.lookup(cx, &mut scope, ROOT, OsStr::new(&name)).unwrap();
        fs.open(cx, &mut scope, file.ino, libc::O_RDWR).unwrap();
        fs.unlink(cx, &mut scope, ROOT, OsStr::new(&name)).unwrap();
    }
    // Lose the mount's in-memory handle table without a normal destroy flush.
    drop(fs);
    references
}

fn assert_mount_name_refusal_preserves_orphans(name: &[u16], expected_errno: i32) {
    let cx = Cx::for_testing();
    let device = synthetic_device();
    let retained = retain_files(&cx, &device, 1)[0];
    let mut engine = engine_for(&cx, &device);
    let root = engine.resolve_path_reference(&cx, "/").unwrap();
    let ordinary = engine
        .create_entry_at(
            &cx,
            root,
            name,
            false,
            false,
            b"ordinary data",
            DEFAULT_NTFS_FILETIME,
        )
        .into_result()
        .unwrap()
        .0;
    engine.check_clean_consistency(&cx).unwrap();
    let ownership = owned_files(&cx, &engine);
    assert_eq!(ownership.len(), 1);
    assert_eq!(ownership[0].0, retained);
    let retained_name = String::from_utf16(&ownership[0].1).unwrap();
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();

    // This namespace is valid NTFS, but its exact native name cannot pass the
    // mounted host projection. Refusal must precede all orphan-recovery writes.
    let Err(error) = NtfsFs::from_engine(&cx, engine, 1000, 1000) else {
        panic!("unrepresentable native name was admitted for mounting");
    };
    assert_eq!(error.to_errno(), expected_errno);
    assert_eq!(
        device.write_bytes_total(),
        writes,
        "rejected mount reclaimed a file before validating its namespace"
    );
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);

    let mut engine = engine_for(&cx, &device);
    engine.check_clean_consistency(&cx).unwrap();
    assert_eq!(owned_files(&cx, &engine), ownership);
    let volume = engine.volume_view(&cx).unwrap();
    assert_eq!(native_stream(&cx, &volume, retained, ""), [0x61; 9000]);
    assert_eq!(native_stream(&cx, &volume, ordinary, ""), b"ordinary data");

    // A native rename removes the host-projection blocker. Admission can then
    // reap the orphan and must expose a fresh, writable view of the survivor.
    engine
        .rename_at(&cx, root, name, root, &utf16("ordinary"), ordinary, true)
        .into_result()
        .unwrap();
    let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    assert!(fs.last_durable_token().unwrap().is_some());
    let mut scope = RequestScope::empty();
    assert!(matches!(
        fs.lookup(&cx, &mut scope, ROOT, OsStr::new(&retained_name)),
        Err(FfsError::NotFound(_))
    ));
    let survivor = fs
        .lookup(&cx, &mut scope, ROOT, OsStr::new("ordinary"))
        .unwrap();
    assert_eq!(survivor.perm, 0o644);
    assert_eq!(
        fs.read(&cx, &mut scope, survivor.ino, 0, 32).unwrap(),
        b"ordinary data"
    );
    assert_eq!(
        fs.write(&cx, &mut scope, survivor.ino, 0, b"updated")
            .unwrap(),
        7
    );
    drop(fs);
    let reopened = engine_for(&cx, &device);
    reopened.check_clean_consistency(&cx).unwrap();
    assert_eq!(
        owned_files(&cx, &reopened),
        [] as [(NtfsReference, Vec<u16>); 0]
    );
    assert_eq!(
        native_stream(&cx, &reopened.volume_view(&cx).unwrap(), ordinary, ""),
        b"updatedy data"
    );
}

#[test]
fn ntfs_mount_utf8_name_length_refusal_preserves_retained_files() {
    // 128 UTF-16 code units are native-valid, but their 256 UTF-8 bytes exceed
    // the mounted name limit. Do not shorten or normalize the native name.
    assert_mount_name_refusal_preserves_orphans(&[0x00E9; 128], libc::ENAMETOOLONG);
}

#[test]
fn ntfs_mount_unpaired_utf16_refusal_preserves_retained_files() {
    assert_mount_name_refusal_preserves_orphans(&[0xD800], libc::EOPNOTSUPP);
}

#[test]
fn ntfs_mount_finishes_recovery_after_committed_cancellation() {
    for stage in [
        NtfsPersistenceStage::LogCommitBarrier,
        NtfsPersistenceStage::TargetMetadataBarrier,
        NtfsPersistenceStage::AckPublished,
    ] {
        let cx = Cx::for_testing();
        let device = synthetic_device();
        retain_files(&cx, &device, 1);
        let mut engine = engine_for(&cx, &device);
        let retained_name = String::from_utf16(&owned_files(&cx, &engine)[0].1).unwrap();
        let cancellation = cx.clone();
        engine.set_stage_hook(Some(Box::new(move |event| {
            if event.stage == stage {
                cancellation.set_cancel_requested(true);
            }
            Ok(())
        })));
        let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap_or_else(|error| {
            panic!("committed cleanup must finish admission at {stage:?}: {error}")
        });
        assert!(cx.checkpoint().is_err(), "cancellation remains requested");
        assert!(fs.last_durable_token().unwrap().is_some());

        let next = Cx::for_testing();
        let mut scope = RequestScope::empty();
        assert!(matches!(
            fs.lookup(&next, &mut scope, ROOT, OsStr::new(&retained_name)),
            Err(FfsError::NotFound(_))
        ));
        let created = fs
            .create(
                &next,
                &mut scope,
                ROOT,
                OsStr::new("after-recovery"),
                0o644,
                1000,
                1000,
            )
            .unwrap();
        assert_eq!(
            fs.write(&next, &mut scope, created.ino, 0, b"live")
                .unwrap(),
            4
        );
        assert_eq!(
            fs.read(&next, &mut scope, created.ino, 0, 16).unwrap(),
            b"live"
        );
        drop(fs);
        let reopened = engine_for(&next, &device);
        reopened.check_clean_consistency(&next).unwrap();
        assert_eq!(
            owned_files(&next, &reopened),
            [] as [(NtfsReference, Vec<u16>); 0]
        );
    }
}

#[test]
fn ntfs_orphan_open_handles_survive_and_writable_reopen_reaps() {
    for version in [NtfsFormatVersion::V3_0, NtfsFormatVersion::V3_1] {
        let cx = Cx::for_testing();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("orphan.img");
        let mut options = NtfsFormatOptions::new_image(path.clone(), 16);
        options.version = version;
        options.cluster_bytes = Some(4096);
        options.logfile_bytes = Some(256 * 1024);
        let report = format_image_file(&cx, &options, None).unwrap();
        assert!(report.boot_published && report.check_clean);
        let device = FaultInjectingNtfsDevice::new(std::fs::read(path).unwrap());
        let mut engine = engine_for(&cx, &device);
        let target = engine
            .create_file(&cx, "/", "open", &[0x61; 9000])
            .into_result()
            .unwrap()
            .0;
        engine
            .create_stream_at(
                &cx,
                target,
                &utf16("content"),
                b"stream",
                DEFAULT_NTFS_FILETIME,
            )
            .into_result()
            .unwrap();
        engine
            .create_file(&cx, "/", ".ffs-unlinked-user", b"keep user file")
            .into_result()
            .unwrap();
        let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        let mut scope = RequestScope::empty();
        let base = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("open"))
            .unwrap();
        let ads = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("open:content"))
            .unwrap();
        let first = fs.open(&cx, &mut scope, base.ino, libc::O_RDWR).unwrap().0;
        let second = fs.open(&cx, &mut scope, base.ino, libc::O_RDWR).unwrap().0;
        let stream_handle = fs.open(&cx, &mut scope, ads.ino, libc::O_RDWR).unwrap().0;
        fs.unlink(&cx, &mut scope, ROOT, OsStr::new("open"))
            .unwrap();
        assert!(matches!(
            fs.lookup(&cx, &mut scope, ROOT, OsStr::new("open")),
            Err(FfsError::NotFound(_))
        ));
        assert_eq!(fs.getattr(&cx, &mut scope, base.ino).unwrap().nlink, 0);
        release(&fs, &cx, &mut scope, base.ino, first);
        fs.write(&cx, &mut scope, base.ino, 0, b"kept").unwrap();
        release(&fs, &cx, &mut scope, base.ino, second);
        fs.write(&cx, &mut scope, ads.ino, 0, b"alive!").unwrap();
        assert_eq!(fs.read(&cx, &mut scope, ads.ino, 0, 32).unwrap(), b"alive!");
        assert_eq!(fs.read(&cx, &mut scope, base.ino, 0, 4).unwrap(), b"kept");
        assert_eq!(
            fs.readdir(&cx, &mut scope, ROOT, 0)
                .unwrap()
                .iter()
                .filter(|entry| entry.name.starts_with(PREFIX.as_bytes()))
                .count(),
            1,
            "only the user's unrelated prefix name may be visible"
        );
        fs.fsync(&cx, &mut scope, ads.ino, 0, false).unwrap();
        let before = device.snapshot_durable_only();
        let free_before_close = fs.statfs(&cx, &mut scope, ROOT).unwrap().blocks_free;
        release(&fs, &cx, &mut scope, ads.ino, stream_handle);
        assert!(fs.getattr(&cx, &mut scope, base.ino).is_err());
        assert!(fs.getattr(&cx, &mut scope, ads.ino).is_err());
        assert!(fs.statfs(&cx, &mut scope, ROOT).unwrap().blocks_free >= free_before_close + 3);
        drop(fs);
        let closed = engine_for(&cx, &device);
        closed.check_clean_consistency(&cx).unwrap();
        assert_eq!(
            closed
                .volume_view(&cx)
                .unwrap()
                .check_allocations(&cx, AllocationLimits::default())
                .unwrap()
                .allocated_without_reference,
            Some(0),
            "final close must free DATA and catalog allocations without leaks"
        );
        assert_eq!(
            owned_files(&cx, &closed),
            [] as [(ffs_ondisk::ntfs::NtfsReference, Vec<u16>); 0]
        );
        drop(closed);

        // Reopen the earlier durable prefix as if the process died before its
        // final ADS close, losing all mount-local handle ownership.
        let crashed = FaultInjectingNtfsDevice::new(before.clone());
        let engine = engine_for(&cx, &crashed);
        engine.check_clean_consistency(&cx).unwrap();
        let retained = owned_files(&cx, &engine);
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].0, target);
        let retained_name = String::from_utf16(&retained[0].1).unwrap();
        let read_only = NtfsFs::new(&cx, engine.volume_view(&cx).unwrap(), 1000, 1000).unwrap();
        let visible = read_only
            .lookup(&cx, &mut scope, ROOT, OsStr::new(&retained_name))
            .unwrap();
        assert_eq!(
            read_only.read(&cx, &mut scope, visible.ino, 0, 4).unwrap(),
            b"kept"
        );
        read_only.flush_on_destroy(&cx).unwrap();
        drop(read_only);
        assert_eq!(crashed.write_bytes_total(), 0);
        assert_eq!(crashed.snapshot_live(), before);

        let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        let cleanup_token = fs.last_durable_token().unwrap().unwrap();
        assert_eq!(
            cleanup_token.storage(),
            &fs.writable_storage_identity().unwrap().unwrap(),
            "writable admission must expose its native cleanup commit"
        );
        assert!(matches!(
            fs.lookup(&cx, &mut scope, ROOT, OsStr::new(&retained_name)),
            Err(FfsError::NotFound(_))
        ));
        let user = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new(".ffs-unlinked-user"))
            .unwrap();
        assert_eq!(
            fs.read(&cx, &mut scope, user.ino, 0, 64).unwrap(),
            b"keep user file"
        );
        drop(fs);
        let engine = engine_for(&cx, &crashed);
        engine.check_clean_consistency(&cx).unwrap();
        assert!(
            engine
                .volume_view(&cx)
                .unwrap()
                .record(&cx, target.record, Some(target.sequence))
                .is_err()
        );
        assert_eq!(
            owned_files(&cx, &engine),
            [] as [(ffs_ondisk::ntfs::NtfsReference, Vec<u16>); 0]
        );
        let after = crashed.snapshot_durable_only();
        let writes = crashed.write_bytes_total();
        let unchanged = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        assert!(unchanged.last_durable_token().unwrap().is_none());
        drop(unchanged);
        assert_eq!(
            crashed.write_bytes_total(),
            writes,
            "second mount must not repeat cleanup"
        );
        assert_eq!(crashed.snapshot_durable_only(), after);
    }
}

#[test]
fn ntfs_orphan_retention_and_replacement_recover_at_native_barriers() {
    for (replace, pin_stream) in [(false, false), (false, true), (true, false), (true, true)] {
        let cx = Cx::for_testing();
        let device = synthetic_device();
        let mut engine = engine_for(&cx, &device);
        let victim = engine
            .create_file(&cx, "/", "victim", b"old payload")
            .into_result()
            .unwrap()
            .0;
        engine
            .create_stream_at(
                &cx,
                victim,
                &utf16("content"),
                b"old stream",
                DEFAULT_NTFS_FILETIME,
            )
            .into_result()
            .unwrap();
        let source = engine
            .create_file(&cx, "/", "source", b"new payload")
            .into_result()
            .unwrap()
            .0;
        let cuts = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&cuts);
        let backing = Arc::clone(&device);
        engine.set_stage_hook(Some(Box::new(move |event| {
            if matches!(
                event.stage,
                NtfsPersistenceStage::DirtyRestartBarrier
                    | NtfsPersistenceStage::LogCommitBarrier
                    | NtfsPersistenceStage::TargetMetadataBarrier
                    | NtfsPersistenceStage::AckPublished
            ) {
                captured
                    .lock()
                    .unwrap()
                    .push((event.stage, backing.snapshot_durable_only()));
            }
            Ok(())
        })));
        let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        let mut scope = RequestScope::empty();
        let old = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("victim"))
            .unwrap();
        let ads = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("victim:content"))
            .unwrap();
        let pin = if pin_stream { ads.ino } else { old.ino };
        fs.open(&cx, &mut scope, pin, libc::O_RDWR).unwrap();
        if replace {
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
        assert_eq!(
            fs.read(&cx, &mut scope, old.ino, 0, 64).unwrap(),
            b"old payload"
        );
        assert_eq!(
            fs.read(&cx, &mut scope, ads.ino, 0, 64).unwrap(),
            b"old stream"
        );
        assert_eq!(fs.getattr(&cx, &mut scope, old.ino).unwrap().nlink, 0);
        drop(fs);
        let cuts = std::mem::take(&mut *cuts.lock().unwrap());
        assert!(
            cuts.len() >= 4
                && [
                    NtfsPersistenceStage::DirtyRestartBarrier,
                    NtfsPersistenceStage::LogCommitBarrier,
                    NtfsPersistenceStage::TargetMetadataBarrier,
                    NtfsPersistenceStage::AckPublished,
                ]
                .iter()
                .all(|expected| cuts.iter().any(|(stage, _)| stage == expected)),
            "expected all 4 barrier stages in cuts, got {:?}",
            cuts.iter().map(|(s, _)| *s).collect::<Vec<_>>()
        );
        for (stage, image) in cuts {
            let committed = stage != NtfsPersistenceStage::DirtyRestartBarrier;
            let crashed = FaultInjectingNtfsDevice::new(image);
            let engine = engine_for(&cx, &crashed);
            engine.check_clean_consistency(&cx).unwrap();
            assert_eq!(
                owned_files(&cx, &engine).len(),
                usize::from(committed),
                "{stage:?}"
            );
            let volume = engine.volume_view(&cx).unwrap();
            assert_eq!(native_stream(&cx, &volume, victim, ""), b"old payload");
            assert_eq!(native_stream(&cx, &volume, source, ""), b"new payload");
            assert_eq!(
                native_stream(&cx, &volume, victim, "content"),
                b"old stream"
            );
            let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
            let destination = fs.lookup(&cx, &mut scope, ROOT, OsStr::new("victim"));
            if committed && !replace {
                assert!(matches!(destination, Err(FfsError::NotFound(_))));
            } else {
                let expected: &[u8] = if committed {
                    b"new payload"
                } else {
                    b"old payload"
                };
                assert_eq!(
                    fs.read(&cx, &mut scope, destination.unwrap().ino, 0, 64)
                        .unwrap(),
                    expected
                );
            }
            let source_path = fs.lookup(&cx, &mut scope, ROOT, OsStr::new("source"));
            assert_eq!(source_path.is_err(), committed && replace);
            drop(fs);
            let reopened = engine_for(&cx, &crashed);
            reopened.check_clean_consistency(&cx).unwrap();
            assert_eq!(
                owned_files(&cx, &reopened),
                [] as [(ffs_ondisk::ntfs::NtfsReference, Vec<u16>); 0]
            );
            let before = crashed.snapshot_durable_only();
            let writes = crashed.write_bytes_total();
            drop(NtfsFs::from_engine(&cx, reopened, 1000, 1000).unwrap());
            assert_eq!(crashed.write_bytes_total(), writes);
            assert_eq!(crashed.snapshot_durable_only(), before);
        }
    }
}

#[test]
fn ntfs_orphan_cleanup_recovers_at_native_barriers_and_sync_failures() {
    let cx = Cx::for_testing();
    let seed = synthetic_device();
    let target = retain_files(&cx, &seed, 1)[0];
    let retained_image = seed.snapshot_durable_only();
    let device = FaultInjectingNtfsDevice::new(retained_image.clone());
    let mut engine = engine_for(&cx, &device);
    let cuts = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&cuts);
    let backing = Arc::clone(&device);
    engine.set_stage_hook(Some(Box::new(move |event| {
        if matches!(
            event.stage,
            NtfsPersistenceStage::DirtyRestartBarrier
                | NtfsPersistenceStage::LogCommitBarrier
                | NtfsPersistenceStage::TargetMetadataBarrier
                | NtfsPersistenceStage::AckPublished
        ) {
            captured
                .lock()
                .unwrap()
                .push((event.stage, backing.snapshot_durable_only()));
        }
        Ok(())
    })));
    drop(NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap());
    let sync_count = device.state.lock().unwrap().sync_calls;
    let stage_cuts = std::mem::take(&mut *cuts.lock().unwrap());
    assert!(
        stage_cuts.len() >= 4
            && [
                NtfsPersistenceStage::DirtyRestartBarrier,
                NtfsPersistenceStage::LogCommitBarrier,
                NtfsPersistenceStage::TargetMetadataBarrier,
                NtfsPersistenceStage::AckPublished,
            ]
            .iter()
            .all(|expected| stage_cuts.iter().any(|(stage, _)| stage == expected)),
        "expected all 4 barrier stages in cleanup cuts, got {:?}",
        stage_cuts.iter().map(|(s, _)| *s).collect::<Vec<_>>()
    );
    let mut cuts: Vec<Vec<u8>> = stage_cuts.into_iter().map(|(_, image)| image).collect();
    assert!(sync_count > 0);
    for fail_at in 1..=sync_count {
        let device = FaultInjectingNtfsDevice::new(retained_image.clone());
        let engine = engine_for(&cx, &device);
        device.set_fail_sync_call(Some(fail_at));
        let _ = NtfsFs::from_engine(&cx, engine, 1000, 1000);
        cuts.push(device.snapshot_durable_only());
    }
    for image in cuts {
        let crashed = FaultInjectingNtfsDevice::new(image);
        drop(NtfsFs::from_engine(&cx, engine_for(&cx, &crashed), 1000, 1000).unwrap());
        let engine = engine_for(&cx, &crashed);
        engine.check_clean_consistency(&cx).unwrap();
        assert_eq!(
            owned_files(&cx, &engine),
            [] as [(ffs_ondisk::ntfs::NtfsReference, Vec<u16>); 0]
        );
        assert!(
            engine
                .volume_view(&cx)
                .unwrap()
                .record(&cx, target.record, Some(target.sequence))
                .is_err()
        );
        let before = crashed.snapshot_durable_only();
        let writes = crashed.write_bytes_total();
        drop(NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap());
        assert_eq!(crashed.write_bytes_total(), writes);
        assert_eq!(crashed.snapshot_durable_only(), before);
    }
}

#[test]
fn ntfs_orphan_recovery_validates_all_identities_before_any_delete() {
    let cx = Cx::for_testing();
    let seed = synthetic_device();
    retain_files(&cx, &seed, 2);
    let clean = seed.snapshot_durable_only();
    let inventory = owned_files(&cx, &engine_for(&cx, &seed));
    assert_eq!(inventory.len(), 2);
    let target = inventory[1].0;
    // Change magic, version, volume, boot identity, FILE record and sequence,
    // root record and sequence, exact name, then checksum. Recalculate a valid
    // checksum for every foreign identity: integrity alone is not ownership.
    for offset in [0, 16, 24, 32, 64, 70, 72, 78, 80, 112] {
        let device = FaultInjectingNtfsDevice::new(clean.clone());
        let mut engine = engine_for(&cx, &device);
        let mut marker = native_stream(&cx, &engine.volume_view(&cx).unwrap(), target, MARKER);
        marker[offset] ^= 1;
        if offset != 112 {
            let checksum = blake3::hash(&marker[..112]);
            marker[112..].copy_from_slice(checksum.as_bytes());
        }
        engine
            .write_stream_at(
                &cx,
                target,
                &utf16(MARKER),
                0,
                &marker,
                false,
                DEFAULT_NTFS_FILETIME,
            )
            .into_result()
            .unwrap();
        engine.check_clean_consistency(&cx).unwrap();
        let before = device.snapshot_durable_only();
        let writes = device.write_bytes_total();
        assert!(
            matches!(
                NtfsFs::from_engine(&cx, engine, 1000, 1000),
                Err(FfsError::Corruption { .. })
            ),
            "offset {offset}"
        );
        assert_eq!(
            device.write_bytes_total(),
            writes,
            "earlier valid orphan was consumed at offset {offset}"
        );
        assert_eq!(device.snapshot_live(), before);
        assert_eq!(device.snapshot_durable_only(), before);
    }
    for extra_link in [false, true] {
        let device = FaultInjectingNtfsDevice::new(clean.clone());
        let mut engine = engine_for(&cx, &device);
        if extra_link {
            let root = engine.resolve_path_reference(&cx, "/").unwrap();
            engine
                .link_at(&cx, target, root, &utf16("rescued-by-native-tool"))
                .into_result()
                .unwrap();
        } else {
            engine
                .write_stream_at(
                    &cx,
                    target,
                    &utf16(MARKER),
                    0,
                    &[0x5A; 5000],
                    false,
                    DEFAULT_NTFS_FILETIME,
                )
                .into_result()
                .unwrap();
        }
        engine.check_clean_consistency(&cx).unwrap();
        let before = device.snapshot_durable_only();
        let writes = device.write_bytes_total();
        assert!(matches!(
            NtfsFs::from_engine(&cx, engine, 1000, 1000),
            Err(FfsError::Corruption { .. })
        ));
        assert_eq!(device.write_bytes_total(), writes);
        assert_eq!(device.snapshot_live(), before);
        assert_eq!(device.snapshot_durable_only(), before);
    }
}

#[test]
fn ntfs_orphan_prefix_and_stream_collisions_are_preserved() {
    let cx = Cx::for_testing();
    let device = synthetic_device();
    let mut engine = engine_for(&cx, &device);
    let victim = engine
        .create_file(&cx, "/", "victim", b"original")
        .into_result()
        .unwrap()
        .0;
    engine
        .create_stream_at(
            &cx,
            victim,
            &utf16(MARKER),
            b"user-owned stream",
            DEFAULT_NTFS_FILETIME,
        )
        .into_result()
        .unwrap();
    engine
        .create_file(&cx, "/", "source", b"replacement")
        .into_result()
        .unwrap();
    engine
        .create_file(&cx, "/", ".ffs-unlinked-collision", b"user-owned name")
        .into_result()
        .unwrap();
    let root = engine.resolve_path_reference(&cx, "/").unwrap();
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    assert!(matches!(
        engine.rename_entry_at(
            &cx,
            root,
            &utf16("source"),
            root,
            &utf16("victim"),
            false,
            Some(&utf16(".ffs-unlinked-collision")),
            DEFAULT_NTFS_FILETIME
        ),
        NtfsTxOutcome::NotCommitted(FfsError::Exists)
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    assert_eq!(
        device.write_bytes_total(),
        writes,
        "legacy prefix-only names must remain untouched"
    );
    let mut scope = RequestScope::empty();
    let old = fs
        .lookup(&cx, &mut scope, ROOT, OsStr::new("victim"))
        .unwrap();
    fs.open(&cx, &mut scope, old.ino, libc::O_RDWR).unwrap();
    assert!(matches!(
        fs.unlink(&cx, &mut scope, ROOT, OsStr::new("victim")),
        Err(FfsError::UnsupportedFeature(_))
    ));
    assert!(matches!(
        fs.rename(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("source"),
            ROOT,
            OsStr::new("victim")
        ),
        Err(FfsError::UnsupportedFeature(_))
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);
    assert_eq!(
        fs.read(&cx, &mut scope, old.ino, 0, 64).unwrap(),
        b"original"
    );
    drop(fs);
    let engine = engine_for(&cx, &device);
    assert_eq!(
        native_stream(&cx, &engine.volume_view(&cx).unwrap(), victim, MARKER),
        b"user-owned stream"
    );
    assert!(
        engine
            .resolve_path_reference(&cx, "/.ffs-unlinked-collision")
            .is_ok()
    );
}

#[test]
fn ntfs_orphan_marker_cannot_be_forged_through_fsops() {
    let cx = Cx::for_testing();
    let device = synthetic_device();
    let mut engine = engine_for(&cx, &device);
    let victim = engine
        .create_file(&cx, "/", "ordinary", b"payload")
        .into_result()
        .unwrap()
        .0;
    engine
        .create_stream_at(
            &cx,
            victim,
            &utf16(MARKER),
            b"preexisting user stream",
            DEFAULT_NTFS_FILETIME,
        )
        .into_result()
        .unwrap();
    engine
        .create_stream_at(
            &cx,
            victim,
            &utf16("content"),
            b"other stream",
            DEFAULT_NTFS_FILETIME,
        )
        .into_result()
        .unwrap();
    engine
        .create_file(&cx, "/", ".ffs-unlinked-user", b"preserve")
        .into_result()
        .unwrap();
    let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    let stream = fs
        .lookup(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("ordinary:$FrankenFS.Orphan"),
        )
        .unwrap();
    assert_eq!(
        fs.read(&cx, &mut scope, stream.ino, 0, 64).unwrap(),
        b"preexisting user stream"
    );
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    for name in [
        ".ffs-unlinked-user:$FrankenFS.Orphan",
        ".ffs-unlinked-user:$frankenfs.orphan:$DATA",
    ] {
        assert!(matches!(
            fs.create(&cx, &mut scope, ROOT, OsStr::new(name), 0o666, 1000, 1000),
            Err(FfsError::PermissionDenied)
        ));
    }
    assert!(matches!(
        fs.open(&cx, &mut scope, stream.ino, libc::O_RDWR),
        Err(FfsError::PermissionDenied)
    ));
    assert!(matches!(
        fs.write(&cx, &mut scope, stream.ino, 0, b"forged intent"),
        Err(FfsError::PermissionDenied)
    ));
    assert!(matches!(
        fs.setattr(
            &cx,
            &mut scope,
            stream.ino,
            &SetAttrRequest {
                size: Some(0),
                ..SetAttrRequest::default()
            }
        ),
        Err(FfsError::PermissionDenied)
    ));
    assert!(matches!(
        fs.unlink(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("ordinary:$frankenfs.orphan")
        ),
        Err(FfsError::PermissionDenied)
    ));
    for (from, to) in [
        ("ordinary:content", "ordinary:$frankenfs.orphan"),
        ("ordinary:$FrankenFS.Orphan", "ordinary:renamed"),
    ] {
        assert!(matches!(
            fs.rename(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new(from),
                ROOT,
                OsStr::new(to)
            ),
            Err(FfsError::PermissionDenied)
        ));
    }
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);
}

#[test]
fn ntfs_removed_directory_keeps_parent_identity_and_cascades_final_forget() {
    let cx = Cx::for_testing();
    let cleanup_cx = Cx::for_testing();
    let device = synthetic_device();
    let mut engine = engine_for(&cx, &device);
    let cancellation = cleanup_cx.clone();
    let cleanup_commits = Arc::new(Mutex::new(0_usize));
    let observed_commits = Arc::clone(&cleanup_commits);
    engine.set_stage_hook(Some(Box::new(move |event| {
        if matches!(event.operation.as_str(), "unlink_at" | "unlink_file")
            && event.stage == NtfsPersistenceStage::LogCommitBarrier
        {
            let mut commits = observed_commits.lock().unwrap();
            *commits += 1;
            if *commits == 1 {
                cancellation.set_cancel_requested(true);
            }
        }
        Ok(())
    })));
    let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let pins = install_lookup_pins(&fs);
    let mut scope = RequestScope::empty();
    let left = fs
        .mkdir(&cx, &mut scope, ROOT, OsStr::new("left"), 0o755, 1000, 1000)
        .unwrap();
    let right = fs
        .mkdir(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("right"),
            0o755,
            1000,
            1000,
        )
        .unwrap();
    let parent = fs
        .mkdir(
            &cx,
            &mut scope,
            left.ino,
            OsStr::new("parent"),
            0o755,
            1000,
            1000,
        )
        .unwrap();
    let child = fs
        .mkdir(
            &cx,
            &mut scope,
            parent.ino,
            OsStr::new("child"),
            0o755,
            1000,
            1000,
        )
        .unwrap();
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
    pins.lock().unwrap().insert(child.ino);

    // Moving the parent both before and after removal must keep `..` bound
    // to the same FILE identity, while that parent's own ancestry changes.
    fs.rename(
        &cx,
        &mut scope,
        left.ino,
        OsStr::new("parent"),
        right.ino,
        OsStr::new("before"),
    )
    .unwrap();
    fs.rmdir(&cx, &mut scope, parent.ino, OsStr::new("child"))
        .unwrap();
    assert_removed_directory(&fs, &cx, &mut scope, child.ino, parent.ino);
    assert!(matches!(
        fs.lookup(&cx, &mut scope, parent.ino, OsStr::new("child")),
        Err(FfsError::NotFound(_))
    ));
    assert_eq!(
        fs.lookup(&cx, &mut scope, parent.ino, OsStr::new(".."))
            .unwrap()
            .ino,
        right.ino
    );
    fs.rename(
        &cx,
        &mut scope,
        right.ino,
        OsStr::new("before"),
        left.ino,
        OsStr::new("after"),
    )
    .unwrap();
    assert_removed_directory(&fs, &cx, &mut scope, child.ino, parent.ino);
    assert_eq!(
        fs.lookup(&cx, &mut scope, parent.ino, OsStr::new(".."))
            .unwrap()
            .ino,
        left.ino
    );

    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    assert!(matches!(
        fs.create(
            &cx,
            &mut scope,
            child.ino,
            OsStr::new("new"),
            0o644,
            1000,
            1000
        ),
        Err(FfsError::NotFound(_))
    ));
    assert!(matches!(
        fs.mkdir(
            &cx,
            &mut scope,
            child.ino,
            OsStr::new("new"),
            0o755,
            1000,
            1000
        ),
        Err(FfsError::NotFound(_))
    ));
    assert!(matches!(
        fs.link(&cx, &mut scope, source.ino, child.ino, OsStr::new("new")),
        Err(FfsError::NotFound(_))
    ));
    assert!(matches!(
        fs.rename(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("source"),
            child.ino,
            OsStr::new("new")
        ),
        Err(FfsError::NotFound(_))
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);

    // Neither ancestor has a transport reference. The retained child's `..`
    // must pin its parent, which in turn pins its own parent after removal.
    fs.rmdir(&cx, &mut scope, left.ino, OsStr::new("after"))
        .unwrap();
    fs.rmdir(&cx, &mut scope, ROOT, OsStr::new("left")).unwrap();
    assert_removed_directory(&fs, &cx, &mut scope, child.ino, parent.ino);
    assert_removed_directory(&fs, &cx, &mut scope, parent.ino, left.ino);
    assert_removed_directory(&fs, &cx, &mut scope, left.ino, ROOT);
    assert!(
        !fs.finalize_unlinked_inode(&cx, &mut scope, parent.ino)
            .unwrap()
    );
    assert!(
        !fs.finalize_unlinked_inode(&cx, &mut scope, left.ino)
            .unwrap()
    );
    assert!(
        fs.readdir(&cx, &mut scope, ROOT, 0)
            .unwrap()
            .iter()
            .all(|entry| !entry.name.starts_with(PREFIX.as_bytes()))
    );

    assert_eq!(*cleanup_commits.lock().unwrap(), 0);
    cleanup_cx.checkpoint().unwrap();
    pins.lock().unwrap().remove(&child.ino);
    assert!(
        fs.finalize_unlinked_inode(&cleanup_cx, &mut scope, child.ino)
            .unwrap()
    );
    assert_eq!(
        *cleanup_commits.lock().unwrap(),
        3,
        "cancel at the child's commit and finish both retained ancestors"
    );
    assert!(
        cleanup_cx.checkpoint().is_err(),
        "cleanup cancellation stays pending"
    );
    let committed = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    assert!(matches!(
        fs.mkdir(
            &cleanup_cx,
            &mut scope,
            ROOT,
            OsStr::new("cancelled"),
            0o755,
            1000,
            1000
        ),
        Err(FfsError::Cancelled)
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), committed);
    assert_eq!(device.snapshot_durable_only(), committed);
    for retired in [child.ino, parent.ino, left.ino] {
        assert!(fs.getattr(&cx, &mut scope, retired).is_err());
        assert!(fs.readdir(&cx, &mut scope, retired, 0).is_err());
        assert!(
            !fs.finalize_unlinked_inode(&cx, &mut scope, retired)
                .unwrap()
        );
    }
    let reused = fs
        .mkdir(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("reused"),
            0o755,
            1000,
            1000,
        )
        .unwrap();
    assert!(![child.ino, parent.ino, left.ino].contains(&reused.ino));
    drop(fs);
    let engine = engine_for(&cx, &device);
    engine.check_clean_consistency(&cx).unwrap();
    assert_eq!(
        owned_files(&cx, &engine),
        [] as [(NtfsReference, Vec<u16>); 0]
    );
    assert_eq!(
        engine
            .volume_view(&cx)
            .unwrap()
            .check_allocations(&cx, AllocationLimits::default())
            .unwrap()
            .allocated_without_reference,
        Some(0)
    );
}

#[test]
fn ntfs_replaced_directory_survives_until_reopen_and_preserves_unowned_names() {
    for version in [NtfsFormatVersion::V3_0, NtfsFormatVersion::V3_1] {
        let cx = Cx::for_testing();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("directory-orphan.img");
        let mut options = NtfsFormatOptions::new_image(path.clone(), 16);
        options.version = version;
        options.cluster_bytes = Some(4096);
        options.logfile_bytes = Some(256 * 1024);
        assert!(format_image_file(&cx, &options, None).unwrap().check_clean);
        let device = FaultInjectingNtfsDevice::new(std::fs::read(path).unwrap());
        let mut engine = engine_for(&cx, &device);
        let root = engine.resolve_path_reference(&cx, "/").unwrap();
        let left = engine
            .mkdir_at(&cx, root, &utf16("left"))
            .into_result()
            .unwrap()
            .0;
        let right = engine
            .mkdir_at(&cx, root, &utf16("right"))
            .into_result()
            .unwrap()
            .0;
        let source = engine
            .mkdir_at(&cx, left, &utf16("source"))
            .into_result()
            .unwrap()
            .0;
        let victim = engine
            .mkdir_at(&cx, right, &utf16("victim"))
            .into_result()
            .unwrap()
            .0;
        engine
            .create_file_at(&cx, source, &utf16("payload"), b"moved child")
            .into_result()
            .unwrap();
        let user = engine
            .mkdir_at(&cx, root, &utf16(".ffs-unlinked-user-directory"))
            .into_result()
            .unwrap()
            .0;
        engine
            .create_file_at(&cx, user, &utf16("keep"), b"unowned child")
            .into_result()
            .unwrap();
        let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        let pins = install_lookup_pins(&fs);
        let mut scope = RequestScope::empty();
        let left = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("left"))
            .unwrap();
        let right = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("right"))
            .unwrap();
        let old = fs
            .lookup(&cx, &mut scope, right.ino, OsStr::new("victim"))
            .unwrap();
        let incoming = fs
            .lookup(&cx, &mut scope, left.ino, OsStr::new("source"))
            .unwrap();
        pins.lock().unwrap().insert(old.ino);
        fs.rename(
            &cx,
            &mut scope,
            left.ino,
            OsStr::new("source"),
            right.ino,
            OsStr::new("victim"),
        )
        .unwrap();
        assert_removed_directory(&fs, &cx, &mut scope, old.ino, right.ino);
        assert_eq!(
            fs.lookup(&cx, &mut scope, right.ino, OsStr::new("victim"))
                .unwrap()
                .ino,
            incoming.ino
        );
        assert_eq!(
            fs.lookup(&cx, &mut scope, incoming.ino, OsStr::new(".."))
                .unwrap()
                .ino,
            right.ino
        );
        let before = device.snapshot_durable_only();
        drop(fs);

        let crashed = FaultInjectingNtfsDevice::new(before.clone());
        let engine = engine_for(&cx, &crashed);
        engine.check_clean_consistency(&cx).unwrap();
        let retained = owned_files(&cx, &engine);
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].0, victim);
        let retained_name = String::from_utf16(&retained[0].1).unwrap();
        let read_only = NtfsFs::new(&cx, engine.volume_view(&cx).unwrap(), 1000, 1000).unwrap();
        let survivor = read_only
            .lookup(&cx, &mut scope, ROOT, OsStr::new(&retained_name))
            .unwrap();
        assert_eq!(survivor.kind, FileType::Directory);
        assert_eq!(
            read_only
                .readdir(&cx, &mut scope, survivor.ino, 0)
                .unwrap()
                .len(),
            2
        );
        read_only.flush_on_destroy(&cx).unwrap();
        drop(read_only);
        assert_eq!(crashed.write_bytes_total(), 0);
        assert_eq!(crashed.snapshot_live(), before);

        let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        assert!(matches!(
            fs.lookup(&cx, &mut scope, ROOT, OsStr::new(&retained_name)),
            Err(FfsError::NotFound(_))
        ));
        let right = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("right"))
            .unwrap();
        let moved = fs
            .lookup(&cx, &mut scope, right.ino, OsStr::new("victim"))
            .unwrap();
        assert_eq!(moved.ino, incoming.ino);
        let payload = fs
            .lookup(&cx, &mut scope, moved.ino, OsStr::new("payload"))
            .unwrap();
        assert_eq!(
            fs.read(&cx, &mut scope, payload.ino, 0, 32).unwrap(),
            b"moved child"
        );
        let user = fs
            .lookup(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new(".ffs-unlinked-user-directory"),
            )
            .unwrap();
        let keep = fs
            .lookup(&cx, &mut scope, user.ino, OsStr::new("keep"))
            .unwrap();
        assert_eq!(
            fs.read(&cx, &mut scope, keep.ino, 0, 32).unwrap(),
            b"unowned child"
        );
        drop(fs);
        let engine = engine_for(&cx, &crashed);
        engine.check_clean_consistency(&cx).unwrap();
        assert_eq!(
            owned_files(&cx, &engine),
            [] as [(NtfsReference, Vec<u16>); 0]
        );
        assert!(
            engine
                .volume_view(&cx)
                .unwrap()
                .record(&cx, victim.record, Some(victim.sequence))
                .is_err()
        );
        assert_eq!(
            engine.resolve_path_reference(&cx, "/right/victim").unwrap(),
            source
        );
    }
}

#[test]
fn ntfs_pinned_nonempty_directory_rejects_remove_and_overwrite_without_writes() {
    let cx = Cx::for_testing();
    let device = synthetic_device();
    let fs = NtfsFs::from_engine(&cx, engine_for(&cx, &device), 1000, 1000).unwrap();
    let pins = install_lookup_pins(&fs);
    let mut scope = RequestScope::empty();
    let victim = fs
        .mkdir(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("victim"),
            0o755,
            1000,
            1000,
        )
        .unwrap();
    let child = fs
        .create(
            &cx,
            &mut scope,
            victim.ino,
            OsStr::new("child"),
            0o644,
            1000,
            1000,
        )
        .unwrap();
    fs.write(&cx, &mut scope, child.ino, 0, b"preserved")
        .unwrap();
    let source = fs
        .mkdir(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("source"),
            0o755,
            1000,
            1000,
        )
        .unwrap();
    pins.lock().unwrap().insert(victim.ino);
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    assert!(matches!(
        fs.rmdir(&cx, &mut scope, ROOT, OsStr::new("victim")),
        Err(FfsError::NotEmpty)
    ));
    assert!(matches!(
        fs.rename(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("source"),
            ROOT,
            OsStr::new("victim")
        ),
        Err(FfsError::NotEmpty)
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);
    assert_eq!(fs.getattr(&cx, &mut scope, victim.ino).unwrap().nlink, 1);
    assert_eq!(
        fs.read(&cx, &mut scope, child.ino, 0, 32).unwrap(),
        b"preserved"
    );
    assert_eq!(
        fs.lookup(&cx, &mut scope, ROOT, OsStr::new("source"))
            .unwrap()
            .ino,
        source.ino
    );
    assert!(
        !fs.finalize_unlinked_inode(&cx, &mut scope, victim.ino)
            .unwrap()
    );
    drop(fs);
    let engine = engine_for(&cx, &device);
    engine.check_clean_consistency(&cx).unwrap();
    assert_eq!(
        owned_files(&cx, &engine),
        [] as [(NtfsReference, Vec<u16>); 0]
    );
}

#[test]
fn ntfs_directory_orphan_recovery_checks_all_children_before_any_cleanup() {
    let cx = Cx::for_testing();
    let device = synthetic_device();
    let mut engine = engine_for(&cx, &device);
    let file = engine
        .create_file(&cx, "/", "file", b"earlier survivor")
        .into_result()
        .unwrap()
        .0;
    let root = engine.resolve_path_reference(&cx, "/").unwrap();
    let directory = engine
        .mkdir_at(&cx, root, &utf16("directory"))
        .into_result()
        .unwrap()
        .0;
    let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let pins = install_lookup_pins(&fs);
    let mut scope = RequestScope::empty();
    let file_attr = fs
        .lookup(&cx, &mut scope, ROOT, OsStr::new("file"))
        .unwrap();
    let directory_attr = fs
        .lookup(&cx, &mut scope, ROOT, OsStr::new("directory"))
        .unwrap();
    pins.lock()
        .unwrap()
        .extend([file_attr.ino, directory_attr.ino]);
    fs.unlink(&cx, &mut scope, ROOT, OsStr::new("file"))
        .unwrap();
    fs.rmdir(&cx, &mut scope, ROOT, OsStr::new("directory"))
        .unwrap();
    drop(fs);

    let mut engine = engine_for(&cx, &device);
    let retained = owned_files(&cx, &engine);
    assert_eq!(retained.len(), 2);
    assert_eq!(
        retained[0].0, file,
        "the malformed directory must be the later candidate"
    );
    assert_eq!(retained[1].0, directory);
    let rescued = engine
        .create_file_at(
            &cx,
            directory,
            &utf16("rescued-by-native-writer"),
            b"keep new child",
        )
        .into_result()
        .unwrap()
        .0;
    engine.check_clean_consistency(&cx).unwrap();
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    assert!(matches!(
        NtfsFs::from_engine(&cx, engine, 1000, 1000),
        Err(FfsError::Corruption { .. })
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);
    let engine = engine_for(&cx, &device);
    assert_eq!(owned_files(&cx, &engine).len(), 2);
    let volume = engine.volume_view(&cx).unwrap();
    assert_eq!(native_stream(&cx, &volume, file, ""), b"earlier survivor");
    assert_eq!(native_stream(&cx, &volume, rescued, ""), b"keep new child");
}

#[test]
fn ntfs_directory_orphan_retention_and_replacement_recover_at_native_barriers() {
    for replace in [false, true] {
        let cx = Cx::for_testing();
        let device = synthetic_device();
        let mut engine = engine_for(&cx, &device);
        let root = engine.resolve_path_reference(&cx, "/").unwrap();
        let victim = engine
            .mkdir_at(&cx, root, &utf16("victim"))
            .into_result()
            .unwrap()
            .0;
        let source = engine
            .mkdir_at(&cx, root, &utf16("source"))
            .into_result()
            .unwrap()
            .0;
        engine
            .create_file_at(&cx, source, &utf16("payload"), b"source contents")
            .into_result()
            .unwrap();
        let cuts = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&cuts);
        let backing = Arc::clone(&device);
        engine.set_stage_hook(Some(Box::new(move |event| {
            if matches!(
                event.stage,
                NtfsPersistenceStage::DirtyRestartBarrier
                    | NtfsPersistenceStage::LogCommitBarrier
                    | NtfsPersistenceStage::TargetMetadataBarrier
                    | NtfsPersistenceStage::AckPublished
            ) {
                captured
                    .lock()
                    .unwrap()
                    .push((event.stage, backing.snapshot_durable_only()));
            }
            Ok(())
        })));
        let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        let pins = install_lookup_pins(&fs);
        let mut scope = RequestScope::empty();
        let old = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("victim"))
            .unwrap();
        let incoming = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("source"))
            .unwrap();
        pins.lock().unwrap().insert(old.ino);
        if replace {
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
            fs.rmdir(&cx, &mut scope, ROOT, OsStr::new("victim"))
                .unwrap();
        }
        assert_removed_directory(&fs, &cx, &mut scope, old.ino, ROOT);
        drop(fs);
        let cuts = std::mem::take(&mut *cuts.lock().unwrap());
        for expected in [
            NtfsPersistenceStage::DirtyRestartBarrier,
            NtfsPersistenceStage::LogCommitBarrier,
            NtfsPersistenceStage::TargetMetadataBarrier,
            NtfsPersistenceStage::AckPublished,
        ] {
            assert!(cuts.iter().any(|(stage, _)| *stage == expected));
        }
        for (stage, image) in cuts {
            let committed = stage != NtfsPersistenceStage::DirtyRestartBarrier;
            let crashed = FaultInjectingNtfsDevice::new(image);
            let engine = engine_for(&cx, &crashed);
            engine.check_clean_consistency(&cx).unwrap();
            assert_eq!(
                owned_files(&cx, &engine).len(),
                usize::from(committed),
                "{stage:?}"
            );
            let volume = engine.volume_view(&cx).unwrap();
            let record = volume
                .record(&cx, victim.record, Some(victim.sequence))
                .unwrap();
            assert!(record.is_directory());
            assert_eq!(
                volume
                    .list_directory(&cx, &record)
                    .unwrap()
                    .into_iter()
                    .map(|entry| entry.reference)
                    .collect::<Vec<_>>(),
                [] as [NtfsReference; 0]
            );
            let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
            let destination = fs.lookup(&cx, &mut scope, ROOT, OsStr::new("victim"));
            if committed && !replace {
                assert!(matches!(destination, Err(FfsError::NotFound(_))));
            } else {
                assert_eq!(
                    destination.unwrap().ino,
                    if committed { incoming.ino } else { old.ino }
                );
            }
            assert_eq!(
                fs.lookup(&cx, &mut scope, ROOT, OsStr::new("source"))
                    .is_err(),
                committed && replace
            );
            let payload = fs
                .lookup(&cx, &mut scope, incoming.ino, OsStr::new("payload"))
                .unwrap();
            assert_eq!(
                fs.read(&cx, &mut scope, payload.ino, 0, 32).unwrap(),
                b"source contents"
            );
            assert_eq!(fs.getattr(&cx, &mut scope, old.ino).is_err(), committed);
            drop(fs);
            let engine = engine_for(&cx, &crashed);
            engine.check_clean_consistency(&cx).unwrap();
            assert_eq!(
                owned_files(&cx, &engine),
                [] as [(NtfsReference, Vec<u16>); 0]
            );
            assert_eq!(
                engine
                    .volume_view(&cx)
                    .unwrap()
                    .check_allocations(&cx, AllocationLimits::default())
                    .unwrap()
                    .allocated_without_reference,
                Some(0)
            );
        }
    }
}

#[test]
fn ntfs_directory_orphan_cleanup_recovers_at_barriers_and_failed_syncs() {
    let cx = Cx::for_testing();
    let seed = synthetic_device();
    let target = retain_directories(&cx, &seed, 1)[0];
    let retained_image = seed.snapshot_durable_only();
    let device = FaultInjectingNtfsDevice::new(retained_image.clone());
    let mut engine = engine_for(&cx, &device);
    let cuts = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&cuts);
    let backing = Arc::clone(&device);
    engine.set_stage_hook(Some(Box::new(move |event| {
        if matches!(
            event.stage,
            NtfsPersistenceStage::DirtyRestartBarrier
                | NtfsPersistenceStage::LogCommitBarrier
                | NtfsPersistenceStage::TargetMetadataBarrier
                | NtfsPersistenceStage::AckPublished
        ) {
            captured
                .lock()
                .unwrap()
                .push((event.stage, backing.snapshot_durable_only()));
        }
        Ok(())
    })));
    drop(NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap());
    let sync_count = device.state.lock().unwrap().sync_calls;
    assert!(sync_count > 0);
    let captured = std::mem::take(&mut *cuts.lock().unwrap());
    for expected in [
        NtfsPersistenceStage::DirtyRestartBarrier,
        NtfsPersistenceStage::LogCommitBarrier,
        NtfsPersistenceStage::TargetMetadataBarrier,
        NtfsPersistenceStage::AckPublished,
    ] {
        assert!(captured.iter().any(|(stage, _)| *stage == expected));
    }
    let mut images: Vec<_> = captured.into_iter().map(|(_, image)| image).collect();
    for fail_at in 1..=sync_count {
        let device = FaultInjectingNtfsDevice::new(retained_image.clone());
        let engine = engine_for(&cx, &device);
        device.set_fail_sync_call(Some(fail_at));
        assert!(
            NtfsFs::from_engine(&cx, engine, 1000, 1000).is_err(),
            "sync {fail_at}"
        );
        images.push(device.snapshot_durable_only());
    }
    for image in images {
        let crashed = FaultInjectingNtfsDevice::new(image);
        drop(NtfsFs::from_engine(&cx, engine_for(&cx, &crashed), 1000, 1000).unwrap());
        let engine = engine_for(&cx, &crashed);
        engine.check_clean_consistency(&cx).unwrap();
        assert_eq!(
            owned_files(&cx, &engine),
            [] as [(NtfsReference, Vec<u16>); 0]
        );
        assert!(
            engine
                .volume_view(&cx)
                .unwrap()
                .record(&cx, target.record, Some(target.sequence))
                .is_err()
        );
        let before = crashed.snapshot_durable_only();
        let writes = crashed.write_bytes_total();
        drop(NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap());
        assert_eq!(crashed.write_bytes_total(), writes);
        assert_eq!(crashed.snapshot_durable_only(), before);
    }
}

fn seed_ads_lookup_files(
    cx: &Cx,
    engine: &mut NtfsTransactionEngine,
) -> (NtfsReference, NtfsReference) {
    let victim = engine
        .create_file(cx, "/", "victim", &[0x61; 9000])
        .into_result()
        .unwrap()
        .0;
    engine
        .create_stream_at(
            cx,
            victim,
            &utf16("first"),
            b"first stream",
            DEFAULT_NTFS_FILETIME,
        )
        .into_result()
        .unwrap();
    engine
        .create_stream_at(
            cx,
            victim,
            &utf16("second"),
            &[0x42; 6000],
            DEFAULT_NTFS_FILETIME,
        )
        .into_result()
        .unwrap();
    let source = engine
        .create_file(cx, "/", "source", b"source bytes")
        .into_result()
        .unwrap()
        .0;
    engine
        .create_stream_at(
            cx,
            source,
            &utf16("first"),
            b"source stream",
            DEFAULT_NTFS_FILETIME,
        )
        .into_result()
        .unwrap();
    (victim, source)
}

#[test]
fn ntfs_ads_lookup_references_retain_files_until_final_forget_or_release() {
    for replace in [false, true] {
        for release_last in [false, true] {
            let cx = Cx::for_testing();
            let device = synthetic_device();
            let mut engine = engine_for(&cx, &device);
            let (victim, source) = seed_ads_lookup_files(&cx, &mut engine);
            let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
            let pins = install_lookup_pins(&fs);
            let mut scope = RequestScope::empty();
            let base = fs
                .lookup(&cx, &mut scope, ROOT, OsStr::new("victim"))
                .unwrap();
            let first = fs
                .lookup(&cx, &mut scope, ROOT, OsStr::new("victim:first"))
                .unwrap();
            let second = fs
                .lookup(&cx, &mut scope, ROOT, OsStr::new("victim:second"))
                .unwrap();
            let unrelated = fs
                .lookup(&cx, &mut scope, ROOT, OsStr::new("source:first"))
                .unwrap();
            // Model already-published ADS lookup replies, with neither a base
            // FILE lookup reference nor a local open handle at removal time.
            pins.lock()
                .unwrap()
                .extend([first.ino, second.ino, unrelated.ino]);
            assert_ne!(first.ino, base.ino);
            assert_ne!(first.ino, unrelated.ino);
            if replace {
                fs.rename(
                    &cx,
                    &mut scope,
                    ROOT,
                    OsStr::new("source"),
                    ROOT,
                    OsStr::new("victim"),
                )
                .unwrap();
                let new = fs
                    .lookup(&cx, &mut scope, ROOT, OsStr::new("victim:first"))
                    .unwrap();
                assert_eq!(new.ino, unrelated.ino);
                assert_eq!(
                    fs.read(&cx, &mut scope, new.ino, 0, 64).unwrap(),
                    b"source stream"
                );
            } else {
                fs.unlink(&cx, &mut scope, ROOT, OsStr::new("victim"))
                    .unwrap();
                assert!(matches!(
                    fs.lookup(&cx, &mut scope, ROOT, OsStr::new("victim")),
                    Err(FfsError::NotFound(_))
                ));
            }
            assert_eq!(fs.getattr(&cx, &mut scope, base.ino).unwrap().nlink, 0);
            assert_eq!(fs.getattr(&cx, &mut scope, first.ino).unwrap().nlink, 0);
            assert_eq!(
                fs.read(&cx, &mut scope, base.ino, 0, 9000).unwrap(),
                vec![0x61; 9000]
            );
            assert_eq!(
                fs.read(&cx, &mut scope, first.ino, 0, 64).unwrap(),
                b"first stream"
            );
            assert_eq!(
                fs.read(&cx, &mut scope, second.ino, 0, 8192).unwrap(),
                vec![0x42; 6000]
            );
            assert!(
                fs.readdir(&cx, &mut scope, ROOT, 0)
                    .unwrap()
                    .iter()
                    .all(|entry| !entry.name.starts_with(PREFIX.as_bytes()))
            );

            let handle =
                release_last.then(|| fs.open(&cx, &mut scope, first.ino, libc::O_RDWR).unwrap().0);
            let before = device.snapshot_durable_only();
            let writes = device.write_bytes_total();
            pins.lock().unwrap().remove(&first.ino);
            assert!(
                !fs.finalize_unlinked_inode(&cx, &mut scope, first.ino)
                    .unwrap()
            );
            assert!(
                !fs.finalize_unlinked_inode(&cx, &mut scope, base.ino)
                    .unwrap()
            );
            assert_eq!(device.write_bytes_total(), writes);
            assert_eq!(device.snapshot_live(), before);
            assert_eq!(
                fs.read(&cx, &mut scope, second.ino, 0, 8192).unwrap(),
                vec![0x42; 6000]
            );

            pins.lock().unwrap().remove(&second.ino);
            let cancelled = Cx::for_testing();
            cancelled.set_cancel_requested(true);
            if let Some(handle) = handle {
                assert!(
                    !fs.finalize_unlinked_inode(&cx, &mut scope, second.ino)
                        .unwrap()
                );
                assert_eq!(device.write_bytes_total(), writes);
                assert_eq!(device.snapshot_live(), before);
                // RELEASE must retire an existing handle despite cancellation;
                // final FORGET must not override that still-open local pin.
                release(&fs, &cancelled, &mut scope, first.ino, handle);
            } else {
                assert!(matches!(
                    fs.finalize_unlinked_inode(&cancelled, &mut scope, second.ino),
                    Err(FfsError::Cancelled)
                ));
                assert_eq!(device.write_bytes_total(), writes);
                assert_eq!(device.snapshot_live(), before);
                assert!(
                    fs.finalize_unlinked_inode(&cx, &mut scope, second.ino)
                        .unwrap()
                );
            }
            assert!(cancelled.checkpoint().is_err());
            for retired in [base.ino, first.ino, second.ino] {
                assert!(fs.getattr(&cx, &mut scope, retired).is_err());
                assert!(fs.read(&cx, &mut scope, retired, 0, 16).is_err());
            }
            assert!(
                !fs.finalize_unlinked_inode(&cx, &mut scope, base.ino)
                    .unwrap()
            );
            // An identically named stream belonging to another FILE must not
            // keep the victim alive, and must survive the victim's reclamation.
            assert!(pins.lock().unwrap().contains(&unrelated.ino));
            assert_eq!(
                fs.read(&cx, &mut scope, unrelated.ino, 0, 64).unwrap(),
                b"source stream"
            );
            drop(fs);

            let engine = engine_for(&cx, &device);
            engine.check_clean_consistency(&cx).unwrap();
            assert_eq!(
                owned_files(&cx, &engine),
                [] as [(NtfsReference, Vec<u16>); 0]
            );
            let volume = engine.volume_view(&cx).unwrap();
            assert!(
                volume
                    .record(&cx, victim.record, Some(victim.sequence))
                    .is_err()
            );
            assert_eq!(
                engine
                    .resolve_path_reference(&cx, if replace { "/victim" } else { "/source" })
                    .unwrap(),
                source
            );
            assert_eq!(native_stream(&cx, &volume, source, ""), b"source bytes");
            assert_eq!(
                native_stream(&cx, &volume, source, "first"),
                b"source stream"
            );
            assert_eq!(
                volume
                    .check_allocations(&cx, AllocationLimits::default())
                    .unwrap()
                    .allocated_without_reference,
                Some(0)
            );
        }
    }
}

#[test]
fn ntfs_ads_lookup_retention_is_durable_and_reaped_after_cold_reopen() {
    for version in [NtfsFormatVersion::V3_0, NtfsFormatVersion::V3_1] {
        for replace in [false, true] {
            let cx = Cx::for_testing();
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("ads-lookup-orphan.img");
            let mut options = NtfsFormatOptions::new_image(path.clone(), 16);
            options.version = version;
            options.cluster_bytes = Some(4096);
            options.logfile_bytes = Some(256 * 1024);
            assert!(format_image_file(&cx, &options, None).unwrap().check_clean);
            let device = FaultInjectingNtfsDevice::new(std::fs::read(path).unwrap());
            let mut engine = engine_for(&cx, &device);
            let (victim, source) = seed_ads_lookup_files(&cx, &mut engine);
            let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
            let pins = install_lookup_pins(&fs);
            let mut scope = RequestScope::empty();
            let ads = fs
                .lookup(&cx, &mut scope, ROOT, OsStr::new("victim:second"))
                .unwrap();
            pins.lock().unwrap().insert(ads.ino);
            if replace {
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
            assert_eq!(
                fs.read(&cx, &mut scope, ads.ino, 0, 8192).unwrap(),
                vec![0x42; 6000]
            );
            // Lose the mount-local lookup table without a normal destroy flush.
            drop(fs);
            let before = device.snapshot_durable_only();
            let crashed = FaultInjectingNtfsDevice::new(before.clone());
            let engine = engine_for(&cx, &crashed);
            engine.check_clean_consistency(&cx).unwrap();
            let retained = owned_files(&cx, &engine);
            assert_eq!(retained.len(), 1);
            assert_eq!(retained[0].0, victim);
            let volume = engine.volume_view(&cx).unwrap();
            assert_eq!(native_stream(&cx, &volume, victim, ""), vec![0x61; 9000]);
            assert_eq!(
                native_stream(&cx, &volume, victim, "first"),
                b"first stream"
            );
            assert_eq!(
                native_stream(&cx, &volume, victim, "second"),
                vec![0x42; 6000]
            );
            let name = String::from_utf16(&retained[0].1).unwrap();
            let read_only = NtfsFs::new(&cx, volume, 1000, 1000).unwrap();
            let visible = read_only
                .lookup(&cx, &mut scope, ROOT, OsStr::new(&format!("{name}:second")))
                .unwrap();
            assert_eq!(
                read_only
                    .read(&cx, &mut scope, visible.ino, 0, 8192)
                    .unwrap(),
                vec![0x42; 6000]
            );
            drop(read_only);
            assert_eq!(crashed.write_bytes_total(), 0);
            assert_eq!(crashed.snapshot_live(), before);

            let reopened = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
            assert!(reopened.last_durable_token().unwrap().is_some());
            drop(reopened);
            let engine = engine_for(&cx, &crashed);
            engine.check_clean_consistency(&cx).unwrap();
            assert_eq!(
                owned_files(&cx, &engine),
                [] as [(NtfsReference, Vec<u16>); 0]
            );
            let volume = engine.volume_view(&cx).unwrap();
            assert!(
                volume
                    .record(&cx, victim.record, Some(victim.sequence))
                    .is_err()
            );
            assert_eq!(
                engine
                    .resolve_path_reference(&cx, if replace { "/victim" } else { "/source" })
                    .unwrap(),
                source
            );
            assert_eq!(native_stream(&cx, &volume, source, ""), b"source bytes");
            assert_eq!(
                native_stream(&cx, &volume, source, "first"),
                b"source stream"
            );
            assert_eq!(
                volume
                    .check_allocations(&cx, AllocationLimits::default())
                    .unwrap()
                    .allocated_without_reference,
                Some(0)
            );
            let after = crashed.snapshot_durable_only();
            let writes = crashed.write_bytes_total();
            drop(NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap());
            assert_eq!(crashed.write_bytes_total(), writes);
            assert_eq!(crashed.snapshot_durable_only(), after);
        }
    }
}
