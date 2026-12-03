//! Open named DATA lifetime, ownership admission and native WAL recovery.
//! This fixture exercises FrankenFS/native image reopening, not Windows recovery.

use super::super::{CLUSTER_BYTES, RECORD_BYTES, protect_record_bytes};
use super::{
    ROOT, engine_for, install_lookup_pins, native_stream, owned_files, release, synthetic_device,
    utf16,
};
use asupersync::Cx;
use ffs_core::{FsOps, RequestScope, SetAttrRequest};
use ffs_error::FfsError;
use ffs_ntfs::formatter::{NtfsFormatOptions, NtfsFormatVersion, format_image_file};
use ffs_ntfs::reader::allocation::AllocationLimits;
use ffs_ntfs::transaction::{
    DEFAULT_NTFS_FILETIME, NtfsPersistenceStage, NtfsTransactionEngine, NtfsTxOutcome,
};
use ffs_ntfs::{NtfsFs, NtfsVolume};
use ffs_ondisk::ntfs::{
    DATA, NtfsFileRecord, NtfsReference, NtfsValue, decode_mapping_pairs, restore_record,
};
use std::ffi::OsStr;
use std::sync::{Arc, Mutex};

use super::FaultInjectingNtfsDevice;

const STREAM_MARKER: &str = "$FrankenFS.RetainedStream.";
const RETAINED_DATA: &str = "$FrankenFS.UnlinkedStream.";

#[derive(Debug)]
struct OwnedStream {
    target: NtfsReference,
    name: Vec<u16>,
    marker: Vec<u16>,
}

fn owned_streams(cx: &Cx, engine: &NtfsTransactionEngine) -> Vec<OwnedStream> {
    let volume = engine.volume_view(cx).unwrap();
    let root = volume.record(cx, 5, None).unwrap();
    let catalog = volume.attributes(cx, &root).unwrap();
    let mut owned = Vec::new();
    for attribute in catalog.all().unwrap() {
        if attribute.kind != DATA || !attribute.name.starts_with(&utf16(STREAM_MARKER)) {
            continue;
        }
        assert_eq!(attribute.flags, 0);
        let NtfsValue::Resident(bytes) = attribute.value else {
            panic!("retained stream marker must stay resident");
        };
        assert_eq!(bytes.len(), 184);
        assert_eq!(&bytes[..16], b"FFS_NTFS_STREAM\0");
        assert_eq!(&bytes[16..24], &1_u64.to_le_bytes());
        assert_eq!(
            &bytes[24..32],
            &engine.storage_identity().volume_serial.to_le_bytes()
        );
        assert_eq!(&bytes[32..64], &engine.storage_identity().boot_blake3);
        let target = u64::from_le_bytes(bytes[64..72].try_into().unwrap());
        let target = NtfsReference {
            record: target & 0x0000_ffff_ffff_ffff,
            sequence: (target >> 48) as u16,
        };
        let root_ref = NtfsReference {
            record: 5,
            sequence: root.sequence,
        };
        assert_eq!(&bytes[72..80], &root_ref.encode().unwrap().to_le_bytes());
        let nonce = u64::from_le_bytes(bytes[80..88].try_into().unwrap());
        let suffix = format!(
            "{:012x}-{:04x}-{nonce:016x}",
            target.record, target.sequence
        );
        let name = utf16(&format!("{RETAINED_DATA}{suffix}"));
        assert_eq!(attribute.name, utf16(&format!("{STREAM_MARKER}{suffix}")));
        for (field, units) in [(88, &name), (120, &attribute.name)] {
            let bytes_of_name: Vec<_> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
            assert_eq!(
                &bytes[field..field + 32],
                blake3::hash(&bytes_of_name).as_bytes()
            );
        }
        assert_eq!(&bytes[152..], blake3::hash(&bytes[..152]).as_bytes());
        let target_record = volume
            .record(cx, target.record, Some(target.sequence))
            .unwrap();
        volume.data_stream(cx, &target_record, &name).unwrap();
        owned.push(OwnedStream {
            target,
            name,
            marker: attribute.name,
        });
    }
    owned
}

fn format_device(cx: &Cx, version: NtfsFormatVersion) -> Arc<FaultInjectingNtfsDevice> {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("retained-stream.img");
    let mut options = NtfsFormatOptions::new_image(path.clone(), 16);
    options.version = version;
    options.cluster_bytes = Some(4096);
    options.logfile_bytes = Some(256 * 1024);
    assert!(format_image_file(cx, &options, None).unwrap().check_clean);
    FaultInjectingNtfsDevice::new(std::fs::read(path).unwrap())
}

fn seed_streams(
    cx: &Cx,
    device: &Arc<FaultInjectingNtfsDevice>,
) -> (NtfsTransactionEngine, NtfsReference) {
    let mut engine = engine_for(cx, device);
    let target = engine
        .create_file(cx, "/", "file", b"unnamed payload")
        .into_result()
        .unwrap()
        .0;
    for (name, bytes) in [
        ("victim", vec![0x61; 9000]),
        ("source", b"new stream".to_vec()),
    ] {
        engine
            .create_stream_at(cx, target, &utf16(name), &bytes, DEFAULT_NTFS_FILETIME)
            .into_result()
            .unwrap();
    }
    (engine, target)
}

#[derive(Debug, PartialEq, Eq)]
enum PayloadShape {
    Resident(u16, Vec<u8>),
    Mapped(u16, u64, u64, u16, u64, u64, u64, Vec<u8>),
}

fn payload_shape(
    cx: &Cx,
    volume: &NtfsVolume,
    target: NtfsReference,
    name: &[u16],
) -> Vec<PayloadShape> {
    let record = volume
        .record(cx, target.record, Some(target.sequence))
        .unwrap();
    let catalog = volume.attributes(cx, &record).unwrap();
    catalog
        .all()
        .unwrap()
        .into_iter()
        .filter(|attribute| attribute.kind == DATA && attribute.name == name)
        .map(|attribute| match attribute.value {
            NtfsValue::Resident(bytes) => PayloadShape::Resident(attribute.flags, bytes.to_vec()),
            NtfsValue::NonResident(value) => PayloadShape::Mapped(
                attribute.flags,
                value.first_vcn,
                value.last_vcn,
                value.compression_unit,
                value.allocated_bytes,
                value.data_bytes,
                value.initialized_bytes,
                value.mapping_pairs.to_vec(),
            ),
        })
        .collect()
}

/// Change one exact fixture attribute, including extension records, through the
/// native MFT mapping while preserving MST/USA protection.
fn edit_fixture_attribute(
    image: &mut [u8],
    owner: NtfsReference,
    name: &[u16],
    edit: impl FnOnce(&mut [u8]),
) {
    let mft_cluster = u64::from_le_bytes(image[0x30..0x38].try_into().unwrap());
    let mft_at = usize::try_from(mft_cluster).unwrap() * CLUSTER_BYTES;
    let mft = NtfsFileRecord::parse(&image[mft_at..mft_at + RECORD_BYTES]).unwrap();
    let attributes = mft.attributes().unwrap();
    let data = attributes
        .iter()
        .find(|attribute| attribute.kind == DATA && attribute.name.is_empty())
        .unwrap();
    let NtfsValue::NonResident(data) = &data.value else {
        panic!("fixture MFT must be nonresident");
    };
    let runs = decode_mapping_pairs(
        data.mapping_pairs,
        data.first_vcn,
        data.last_vcn,
        (image.len() / CLUSTER_BYTES) as u64,
    )
    .unwrap();
    let records = usize::try_from(data.initialized_bytes).unwrap() / RECORD_BYTES;
    for number in 0..records {
        let logical = number * RECORD_BYTES;
        let vcn = (logical / CLUSTER_BYTES) as u64;
        let run = runs
            .iter()
            .find(|run| vcn >= run.vcn && vcn < run.vcn + run.clusters)
            .unwrap();
        let at = usize::try_from(run.lcn.unwrap() + vcn - run.vcn).unwrap() * CLUSTER_BYTES
            + logical % CLUSTER_BYTES;
        let Ok(record) = NtfsFileRecord::parse(&image[at..at + RECORD_BYTES]) else {
            continue;
        };
        if !record.in_use()
            || !((number as u64 == owner.record && record.sequence == owner.sequence)
                || record.base == owner)
        {
            continue;
        }
        let mut raw = restore_record(&image[at..at + RECORD_BYTES], b"FILE").unwrap();
        let mut cursor = usize::from(u16::from_le_bytes(raw[20..22].try_into().unwrap()));
        loop {
            let kind = u32::from_le_bytes(raw[cursor..cursor + 4].try_into().unwrap());
            if kind == u32::MAX {
                break;
            }
            let length =
                u32::from_le_bytes(raw[cursor + 4..cursor + 8].try_into().unwrap()) as usize;
            let name_offset = usize::from(u16::from_le_bytes(
                raw[cursor + 10..cursor + 12].try_into().unwrap(),
            ));
            let units: Vec<_> = raw
                [cursor + name_offset..cursor + name_offset + usize::from(raw[cursor + 9]) * 2]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&unit| u16::from_le_bytes(unit))
                .collect();
            if kind == DATA && units == name {
                edit(&mut raw[cursor..cursor + length]);
                image[at..at + RECORD_BYTES].copy_from_slice(&protect_record_bytes(raw, 0x5a63));
                return;
            }
            cursor += length;
        }
    }
    panic!("fixture attribute not found");
}

#[test]
fn retained_ads_unlink_keeps_handles_writable_and_recreation_independent() {
    for version in [NtfsFormatVersion::V3_0, NtfsFormatVersion::V3_1] {
        let cx = Cx::for_testing();
        let device = format_device(&cx, version);
        let (mut engine, target) = seed_streams(&cx, &device);
        let user_name = format!("{RETAINED_DATA}user");
        engine
            .create_stream_at(
                &cx,
                target,
                &utf16(&user_name),
                b"unowned prefix stream",
                DEFAULT_NTFS_FILETIME,
            )
            .into_result()
            .unwrap();
        let before_volume = engine.volume_view(&cx).unwrap();
        let shape = payload_shape(&cx, &before_volume, target, &utf16("victim"));
        let before_record = before_volume
            .record(&cx, target.record, Some(target.sequence))
            .unwrap();
        let security = before_volume
            .security_descriptor(&cx, &before_record)
            .unwrap()
            .bytes;
        let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        let mut scope = RequestScope::empty();
        let old = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("file:victim"))
            .unwrap();
        let first = fs.open(&cx, &mut scope, old.ino, libc::O_RDWR).unwrap().0;
        let second = fs.open(&cx, &mut scope, old.ino, libc::O_RDWR).unwrap().0;
        fs.unlink(&cx, &mut scope, ROOT, OsStr::new("file:VICTIM:$DATA"))
            .unwrap();
        assert!(matches!(
            fs.lookup(&cx, &mut scope, ROOT, OsStr::new("file:victim")),
            Err(FfsError::NotFound(_))
        ));
        assert_eq!(fs.getattr(&cx, &mut scope, old.ino).unwrap().nlink, 0);
        assert_eq!(
            fs.read(&cx, &mut scope, old.ino, 0, 9000).unwrap(),
            vec![0x61; 9000]
        );

        let snapshot = FaultInjectingNtfsDevice::new(device.snapshot_durable_only());
        let inspection = engine_for(&cx, &snapshot);
        let owned = owned_streams(&cx, &inspection);
        assert_eq!(owned.len(), 1);
        assert_eq!(owned[0].target, target);
        let volume = inspection.volume_view(&cx).unwrap();
        assert_eq!(payload_shape(&cx, &volume, target, &owned[0].name), shape);
        let record = volume
            .record(&cx, target.record, Some(target.sequence))
            .unwrap();
        assert_eq!(
            volume.security_descriptor(&cx, &record).unwrap().bytes,
            security
        );
        let guessed = format!("file:{}", String::from_utf16(&owned[0].name).unwrap());
        assert!(matches!(
            fs.lookup(&cx, &mut scope, ROOT, OsStr::new(&guessed)),
            Err(FfsError::NotFound(_))
        ));
        let unchanged = device.snapshot_durable_only();
        let writes = device.write_bytes_total();
        assert!(matches!(
            fs.rename(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("file:source"),
                ROOT,
                OsStr::new(&guessed)
            ),
            Err(FfsError::PermissionDenied)
        ));
        assert!(matches!(
            fs.create(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new(&guessed),
                0o666,
                1000,
                1000
            ),
            Err(FfsError::PermissionDenied)
        ));
        assert_eq!(device.write_bytes_total(), writes);
        assert_eq!(device.snapshot_live(), unchanged);

        let new = fs
            .create(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("file:victim"),
                0o666,
                1000,
                1000,
            )
            .unwrap();
        assert_ne!(new.ino, old.ino);
        fs.write(&cx, &mut scope, new.ino, 0, b"recreated").unwrap();
        release(&fs, &cx, &mut scope, old.ino, first);
        fs.write(&cx, &mut scope, old.ino, 0, b"old handle")
            .unwrap();
        fs.setattr(
            &cx,
            &mut scope,
            old.ino,
            &SetAttrRequest {
                size: Some(10),
                ..SetAttrRequest::default()
            },
        )
        .unwrap();
        assert_eq!(
            fs.read(&cx, &mut scope, old.ino, 0, 64).unwrap(),
            b"old handle"
        );
        assert_eq!(
            fs.read(&cx, &mut scope, new.ino, 0, 64).unwrap(),
            b"recreated"
        );
        release(&fs, &cx, &mut scope, old.ino, second);
        assert!(fs.getattr(&cx, &mut scope, old.ino).is_err());
        assert!(
            !fs.finalize_unlinked_inode(&cx, &mut scope, old.ino)
                .unwrap()
        );
        let unowned = fs
            .lookup(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new(&format!("file:{user_name}")),
            )
            .unwrap();
        assert_eq!(
            fs.read(&cx, &mut scope, unowned.ino, 0, 64).unwrap(),
            b"unowned prefix stream"
        );
        drop(fs);
        let engine = engine_for(&cx, &device);
        assert!(owned_streams(&cx, &engine).is_empty());
        assert_eq!(
            native_stream(&cx, &engine.volume_view(&cx).unwrap(), target, "victim"),
            b"recreated"
        );
        assert_eq!(
            engine
                .volume_view(&cx)
                .unwrap()
                .check_allocations(&cx, AllocationLimits::default(),)
                .unwrap()
                .allocated_without_reference,
            Some(0)
        );
    }
}

#[test]
fn retained_ads_overwrite_and_lookup_pins_keep_both_stream_identities() {
    let cx = Cx::for_testing();
    let device = synthetic_device();
    let (engine, target) = seed_streams(&cx, &device);
    let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let pins = install_lookup_pins(&fs);
    let mut scope = RequestScope::empty();
    let victim = fs
        .lookup(&cx, &mut scope, ROOT, OsStr::new("file:victim"))
        .unwrap();
    let source = fs
        .lookup(&cx, &mut scope, ROOT, OsStr::new("file:source"))
        .unwrap();
    pins.lock().unwrap().insert(victim.ino);
    let handle = fs
        .open(&cx, &mut scope, source.ino, libc::O_RDWR)
        .unwrap()
        .0;
    let unchanged = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    assert!(matches!(
        fs.rename2(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("file:source"),
            ROOT,
            OsStr::new("file:victim"),
            libc::RENAME_NOREPLACE,
        ),
        Err(FfsError::Exists)
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), unchanged);
    fs.rename(
        &cx,
        &mut scope,
        ROOT,
        OsStr::new("file:source"),
        ROOT,
        OsStr::new("file:VICTIM"),
    )
    .unwrap();
    let replacement = fs
        .lookup(&cx, &mut scope, ROOT, OsStr::new("file:victim"))
        .unwrap();
    assert_eq!(replacement.ino, source.ino);
    assert_ne!(replacement.ino, victim.ino);
    assert_eq!(fs.getattr(&cx, &mut scope, victim.ino).unwrap().nlink, 0);
    assert_eq!(
        fs.read(&cx, &mut scope, replacement.ino, 0, 32).unwrap(),
        b"new stream"
    );
    assert_eq!(
        fs.read(&cx, &mut scope, victim.ino, 0, 9000).unwrap(),
        vec![0x61; 9000]
    );
    fs.write(&cx, &mut scope, victim.ino, 0, b"old").unwrap();
    fs.write(&cx, &mut scope, source.ino, 0, b"NEW").unwrap();
    assert_eq!(fs.read(&cx, &mut scope, victim.ino, 0, 3).unwrap(), b"old");
    assert_eq!(
        fs.read(&cx, &mut scope, replacement.ino, 0, 3).unwrap(),
        b"NEW"
    );
    assert!(
        !fs.finalize_unlinked_inode(&cx, &mut scope, victim.ino)
            .unwrap()
    );
    pins.lock().unwrap().remove(&victim.ino);
    assert!(
        fs.finalize_unlinked_inode(&cx, &mut scope, victim.ino)
            .unwrap()
    );
    assert!(fs.getattr(&cx, &mut scope, victim.ino).is_err());
    release(&fs, &cx, &mut scope, source.ino, handle);
    drop(fs);
    let engine = engine_for(&cx, &device);
    assert!(owned_streams(&cx, &engine).is_empty());
    assert_eq!(
        native_stream(&cx, &engine.volume_view(&cx).unwrap(), target, "VICTIM"),
        b"NEW stream"
    );
    engine.check_clean_consistency(&cx).unwrap();
}

#[test]
fn retained_ads_multiple_streams_pin_base_until_release_or_destroy() {
    for force in [false, true] {
        let cx = Cx::for_testing();
        let device = synthetic_device();
        let (mut engine, target) = seed_streams(&cx, &device);
        engine
            .create_stream_at(
                &cx,
                target,
                &utf16("third"),
                b"third stream",
                DEFAULT_NTFS_FILETIME,
            )
            .into_result()
            .unwrap();
        let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        let pins = install_lookup_pins(&fs);
        let mut scope = RequestScope::empty();
        let base = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("file"))
            .unwrap();
        let first = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("file:victim"))
            .unwrap();
        let second = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("file:source"))
            .unwrap();
        let third = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("file:third"))
            .unwrap();
        pins.lock()
            .unwrap()
            .extend([first.ino, second.ino, third.ino]);
        fs.unlink(&cx, &mut scope, ROOT, OsStr::new("file:victim"))
            .unwrap();
        fs.unlink(&cx, &mut scope, ROOT, OsStr::new("file:source"))
            .unwrap();
        fs.unlink(&cx, &mut scope, ROOT, OsStr::new("file:third"))
            .unwrap();
        fs.unlink(&cx, &mut scope, ROOT, OsStr::new("file"))
            .unwrap();
        let snapshot = FaultInjectingNtfsDevice::new(device.snapshot_durable_only());
        let inspection = engine_for(&cx, &snapshot);
        assert_eq!(owned_streams(&cx, &inspection).len(), 3);
        assert!(
            inspection
                .volume_view(&cx)
                .unwrap()
                .record(&cx, 5, None)
                .unwrap()
                .attributes()
                .unwrap()
                .iter()
                .any(|attribute| attribute.kind == ffs_ondisk::ntfs::ATTRIBUTE_LIST)
        );
        assert_eq!(fs.getattr(&cx, &mut scope, base.ino).unwrap().nlink, 0);
        assert!(
            !fs.finalize_unlinked_inode(&cx, &mut scope, base.ino)
                .unwrap()
        );
        if force {
            fs.flush_on_destroy(&cx).unwrap();
        } else {
            pins.lock().unwrap().remove(&first.ino);
            assert!(
                fs.finalize_unlinked_inode(&cx, &mut scope, first.ino)
                    .unwrap()
            );
            assert_eq!(
                fs.read(&cx, &mut scope, second.ino, 0, 64).unwrap(),
                b"new stream"
            );
            assert!(fs.getattr(&cx, &mut scope, base.ino).is_ok());
            pins.lock().unwrap().remove(&second.ino);
            assert!(
                fs.finalize_unlinked_inode(&cx, &mut scope, second.ino)
                    .unwrap()
            );
            assert_eq!(
                fs.read(&cx, &mut scope, third.ino, 0, 64).unwrap(),
                b"third stream"
            );
            pins.lock().unwrap().remove(&third.ino);
            assert!(
                fs.finalize_unlinked_inode(&cx, &mut scope, third.ino)
                    .unwrap()
            );
        }
        drop(fs);
        let engine = engine_for(&cx, &device);
        assert!(owned_streams(&cx, &engine).is_empty());
        assert_eq!(owned_files(&cx, &engine), Vec::new());
        let volume = engine.volume_view(&cx).unwrap();
        assert!(
            volume
                .record(&cx, target.record, Some(target.sequence))
                .is_err()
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

#[test]
fn retained_ads_preserves_sparse_vdl_and_read_only_reopen_never_reaps() {
    let cx = Cx::for_testing();
    let device = synthetic_device();
    let (mut engine, target) = seed_streams(&cx, &device);
    engine
        .set_sparse_at(&cx, target, &utf16("victim"), true, DEFAULT_NTFS_FILETIME)
        .into_result()
        .unwrap();
    let mut image = device.snapshot_durable_only();
    drop(engine);
    edit_fixture_attribute(&mut image, target, &utf16("victim"), |attribute| {
        assert_eq!(attribute[8], 1);
        attribute[56..64].copy_from_slice(&5_u64.to_le_bytes());
    });
    let device = FaultInjectingNtfsDevice::new(image);
    let engine = engine_for(&cx, &device);
    let shape = payload_shape(
        &cx,
        &engine.volume_view(&cx).unwrap(),
        target,
        &utf16("victim"),
    );
    let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    let stream = fs
        .lookup(&cx, &mut scope, ROOT, OsStr::new("file:victim"))
        .unwrap();
    fs.open(&cx, &mut scope, stream.ino, libc::O_RDWR).unwrap();
    fs.unlink(&cx, &mut scope, ROOT, OsStr::new("file:victim"))
        .unwrap();
    let mut expected = vec![0; 9000];
    expected[..5].fill(0x61);
    assert_eq!(
        fs.read(&cx, &mut scope, stream.ino, 0, 9000).unwrap(),
        expected
    );
    drop(fs);
    let engine = engine_for(&cx, &device);
    let owned = owned_streams(&cx, &engine);
    assert_eq!(owned.len(), 1);
    let volume = engine.volume_view(&cx).unwrap();
    assert_eq!(payload_shape(&cx, &volume, target, &owned[0].name), shape);
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    let read_only = NtfsFs::new(&cx, volume, 1000, 1000).unwrap();
    let retained_name = format!("file:{}", String::from_utf16(&owned[0].name).unwrap());
    let visible = read_only
        .lookup(&cx, &mut scope, ROOT, OsStr::new(&retained_name))
        .unwrap();
    assert_eq!(
        read_only
            .read(&cx, &mut scope, visible.ino, 0, 9000)
            .unwrap(),
        expected
    );
    read_only.flush_on_destroy(&cx).unwrap();
    drop(read_only);
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
    assert!(fs.last_durable_token().unwrap().is_some());
    assert!(matches!(
        fs.lookup(&cx, &mut scope, ROOT, OsStr::new(&retained_name)),
        Err(FfsError::NotFound(_))
    ));
    drop(fs);
    let engine = engine_for(&cx, &device);
    assert!(owned_streams(&cx, &engine).is_empty());
    assert_eq!(
        native_stream(&cx, &engine.volume_view(&cx).unwrap(), target, ""),
        b"unnamed payload"
    );
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    drop(NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap());
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
}

fn retain_two_streams_and_base(cx: &Cx, device: &Arc<FaultInjectingNtfsDevice>) -> NtfsReference {
    let (engine, target) = seed_streams(cx, device);
    let fs = NtfsFs::from_engine(cx, engine, 1000, 1000).unwrap();
    let mut scope = RequestScope::empty();
    for name in ["file:victim", "file:source"] {
        let stream = fs.lookup(cx, &mut scope, ROOT, OsStr::new(name)).unwrap();
        fs.open(cx, &mut scope, stream.ino, libc::O_RDWR).unwrap();
        fs.unlink(cx, &mut scope, ROOT, OsStr::new(name)).unwrap();
    }
    fs.unlink(cx, &mut scope, ROOT, OsStr::new("file")).unwrap();
    drop(fs);
    target
}

fn refused<T: std::fmt::Debug>(outcome: &NtfsTxOutcome<T>) {
    assert!(
        matches!(
            outcome,
            NtfsTxOutcome::NotCommitted(FfsError::PermissionDenied | FfsError::IsDirectory)
        ),
        "public root stream mutation admitted cleanup metadata: {outcome:?}"
    );
}

#[test]
fn retained_ads_root_markers_cannot_be_forged_or_mutated_by_public_stream_apis() {
    let cx = Cx::for_testing();
    let device = synthetic_device();
    retain_two_streams_and_base(&cx, &device);
    let mut engine = engine_for(&cx, &device);
    let root = engine.resolve_path_reference(&cx, "/").unwrap();
    let owned = owned_streams(&cx, &engine);
    assert_eq!(owned.len(), 2);
    let marker = &owned[0].marker;
    let other = utf16("ordinary");
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    refused(&engine.create_stream(&cx, root, marker, b"forged"));
    refused(&engine.create_stream_at(&cx, root, marker, b"forged", DEFAULT_NTFS_FILETIME));
    refused(&engine.write_stream_range(&cx, root, marker, 0, b"forged"));
    refused(&engine.write_stream_at(
        &cx,
        root,
        marker,
        0,
        b"forged",
        false,
        DEFAULT_NTFS_FILETIME,
    ));
    refused(&engine.replace_stream_at(&cx, root, marker, b"forged", DEFAULT_NTFS_FILETIME));
    refused(&engine.truncate_stream(&cx, root, marker, 0));
    refused(&engine.truncate_stream_at(&cx, root, marker, 0, DEFAULT_NTFS_FILETIME));
    refused(&engine.remove_stream(&cx, root, marker));
    refused(&engine.unlink_stream_at(&cx, root, marker, DEFAULT_NTFS_FILETIME));
    refused(&engine.rename_stream_at(&cx, root, marker, &other, false, DEFAULT_NTFS_FILETIME));
    refused(&engine.rename_stream_at(&cx, root, &other, marker, false, DEFAULT_NTFS_FILETIME));
    refused(&engine.create_file_stream(&cx, "/", marker, b"forged"));
    refused(&engine.write_file_stream_range(&cx, "/", marker, 0, b"forged"));
    refused(&engine.truncate_file_stream(&cx, "/", marker, 0));
    refused(&engine.remove_file_stream(&cx, "/", marker));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
    assert_eq!(device.snapshot_durable_only(), before);
    assert_eq!(owned_streams(&cx, &engine).len(), 2);
}

#[test]
fn retained_ads_recovery_validates_all_stream_and_file_owners_before_writes() {
    let cx = Cx::for_testing();
    let seed = synthetic_device();
    let target = retain_two_streams_and_base(&cx, &seed);
    let clean = seed.snapshot_durable_only();
    let inventory = engine_for(&cx, &seed);
    let root = inventory.resolve_path_reference(&cx, "/").unwrap();
    let owned = owned_streams(&cx, &inventory);
    assert_eq!(owned.len(), 2);
    assert_eq!(owned_files(&cx, &inventory).len(), 1);
    drop(inventory);

    // Poison the later root marker with valid integrity checksums but foreign
    // ownership fields. Neither read-only admission nor writable cleanup may
    // consume the earlier, otherwise valid survivor.
    for offset in [0, 16, 24, 32, 64, 70, 72, 78, 80, 88, 120, 152] {
        let mut image = clean.clone();
        edit_fixture_attribute(&mut image, root, &owned[1].marker, |attribute| {
            assert_eq!(attribute[8], 0);
            let at = usize::from(u16::from_le_bytes(attribute[20..22].try_into().unwrap()));
            let marker = &mut attribute[at..at + 184];
            marker[offset] ^= 1;
            if offset != 152 {
                let checksum = blake3::hash(&marker[..152]);
                marker[152..].copy_from_slice(checksum.as_bytes());
            }
        });
        let device = FaultInjectingNtfsDevice::new(image.clone());
        let engine = engine_for(&cx, &device);
        let writes = device.write_bytes_total();
        assert!(
            matches!(
                NtfsFs::new(&cx, engine.volume_view(&cx).unwrap(), 1000, 1000),
                Err(FfsError::Corruption { .. })
            ),
            "read-only marker offset {offset}"
        );
        assert!(
            matches!(
                NtfsFs::from_engine(&cx, engine, 1000, 1000),
                Err(FfsError::Corruption { .. })
            ),
            "writable marker offset {offset}"
        );
        assert_eq!(device.write_bytes_total(), writes);
        assert_eq!(device.snapshot_live(), image);
        assert_eq!(device.snapshot_durable_only(), image);
    }

    for remove in [false, true] {
        let device = FaultInjectingNtfsDevice::new(clean.clone());
        let mut engine = engine_for(&cx, &device);
        if remove {
            engine
                .remove_stream(&cx, target, &owned[1].name)
                .into_result()
                .unwrap();
        } else {
            let upper = utf16(&String::from_utf16(&owned[1].name).unwrap().to_uppercase());
            engine
                .rename_stream_at(
                    &cx,
                    target,
                    &owned[1].name,
                    &upper,
                    false,
                    DEFAULT_NTFS_FILETIME,
                )
                .into_result()
                .unwrap();
        }
        let before = device.snapshot_durable_only();
        let writes = device.write_bytes_total();
        assert!(matches!(
            NtfsFs::from_engine(&cx, engine, 1000, 1000),
            Err(FfsError::Corruption { .. })
        ));
        assert_eq!(device.write_bytes_total(), writes);
        assert_eq!(device.snapshot_live(), before);
    }

    // The two ownership domains share one preflight: a malformed whole-FILE
    // marker must prevent earlier valid stream markers from being consumed.
    let device = FaultInjectingNtfsDevice::new(clean);
    let mut engine = engine_for(&cx, &device);
    engine
        .write_stream_at(
            &cx,
            target,
            &utf16(super::MARKER),
            0,
            b"foreign owner",
            false,
            DEFAULT_NTFS_FILETIME,
        )
        .into_result()
        .unwrap();
    let before = device.snapshot_durable_only();
    let writes = device.write_bytes_total();
    assert!(matches!(
        NtfsFs::from_engine(&cx, engine, 1000, 1000),
        Err(FfsError::Corruption { .. })
    ));
    assert_eq!(device.write_bytes_total(), writes);
    assert_eq!(device.snapshot_live(), before);
}

type CrashCuts = Arc<Mutex<Vec<(NtfsPersistenceStage, Vec<u8>)>>>;

fn capture_barriers(
    engine: &mut NtfsTransactionEngine,
    device: &Arc<FaultInjectingNtfsDevice>,
) -> CrashCuts {
    let cuts = Arc::new(Mutex::new(Vec::new()));
    let saved = Arc::clone(&cuts);
    let backing = Arc::clone(device);
    engine.set_stage_hook(Some(Box::new(move |event| {
        if matches!(
            event.stage,
            NtfsPersistenceStage::DirtyRestartBarrier
                | NtfsPersistenceStage::LogCommitBarrier
                | NtfsPersistenceStage::TargetMetadataBarrier
                | NtfsPersistenceStage::AckPublished
        ) {
            saved
                .lock()
                .unwrap()
                .push((event.stage, backing.snapshot_durable_only()));
        }
        Ok(())
    })));
    cuts
}

fn assert_barriers(cuts: &[(NtfsPersistenceStage, Vec<u8>)]) {
    for wanted in [
        NtfsPersistenceStage::DirtyRestartBarrier,
        NtfsPersistenceStage::LogCommitBarrier,
        NtfsPersistenceStage::TargetMetadataBarrier,
        NtfsPersistenceStage::AckPublished,
    ] {
        assert!(
            cuts.iter().any(|(stage, _)| *stage == wanted),
            "missing {wanted:?}"
        );
    }
}

#[test]
fn retained_ads_unlink_and_overwrite_recover_atomically_at_native_barriers() {
    for replace in [false, true] {
        let cx = Cx::for_testing();
        let device = synthetic_device();
        let (mut engine, target) = seed_streams(&cx, &device);
        let cuts = capture_barriers(&mut engine, &device);
        let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        let mut scope = RequestScope::empty();
        let old = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("file:victim"))
            .unwrap();
        fs.open(&cx, &mut scope, old.ino, libc::O_RDWR).unwrap();
        if replace {
            fs.rename(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("file:source"),
                ROOT,
                OsStr::new("file:victim"),
            )
            .unwrap();
        } else {
            fs.unlink(&cx, &mut scope, ROOT, OsStr::new("file:victim"))
                .unwrap();
        }
        assert_eq!(
            fs.read(&cx, &mut scope, old.ino, 0, 9000).unwrap(),
            vec![0x61; 9000]
        );
        drop(fs);
        let cuts = std::mem::take(&mut *cuts.lock().unwrap());
        assert_barriers(&cuts);
        for (stage, image) in cuts {
            let committed = stage != NtfsPersistenceStage::DirtyRestartBarrier;
            let crashed = FaultInjectingNtfsDevice::new(image);
            let engine = engine_for(&cx, &crashed);
            let owned = owned_streams(&cx, &engine);
            assert_eq!(owned.len(), usize::from(committed), "{stage:?}");
            let volume = engine.volume_view(&cx).unwrap();
            assert_eq!(native_stream(&cx, &volume, target, ""), b"unnamed payload");
            if committed {
                assert_eq!(
                    native_stream(
                        &cx,
                        &volume,
                        target,
                        &String::from_utf16(&owned[0].name).unwrap(),
                    ),
                    vec![0x61; 9000]
                );
            }
            let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
            let current = fs.lookup(&cx, &mut scope, ROOT, OsStr::new("file:victim"));
            if committed && !replace {
                assert!(matches!(current, Err(FfsError::NotFound(_))));
            } else {
                let expected = if committed {
                    b"new stream".to_vec()
                } else {
                    vec![0x61; 9000]
                };
                assert_eq!(
                    fs.read(&cx, &mut scope, current.unwrap().ino, 0, 9000)
                        .unwrap(),
                    expected
                );
            }
            assert_eq!(
                fs.lookup(&cx, &mut scope, ROOT, OsStr::new("file:source"))
                    .is_err(),
                committed && replace,
            );
            drop(fs);
            let engine = engine_for(&cx, &crashed);
            assert!(owned_streams(&cx, &engine).is_empty());
            engine.check_clean_consistency(&cx).unwrap();
            assert_eq!(
                engine
                    .volume_view(&cx)
                    .unwrap()
                    .check_allocations(&cx, AllocationLimits::default(),)
                    .unwrap()
                    .allocated_without_reference,
                Some(0)
            );
        }
    }
}

#[test]
fn retained_ads_cleanup_recovers_after_every_native_barrier_and_failed_sync() {
    let cx = Cx::for_testing();
    let seed = synthetic_device();
    let target = retain_two_streams_and_base(&cx, &seed);
    let retained = seed.snapshot_durable_only();
    let device = FaultInjectingNtfsDevice::new(retained.clone());
    let mut engine = engine_for(&cx, &device);
    let captured = capture_barriers(&mut engine, &device);
    drop(NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap());
    let calls = device.state.lock().unwrap().sync_calls;
    let cuts = std::mem::take(&mut *captured.lock().unwrap());
    assert_barriers(&cuts);
    let mut images: Vec<_> = cuts.into_iter().map(|(_, image)| image).collect();
    assert!(calls > 0);
    for fail_at in 1..=calls {
        let device = FaultInjectingNtfsDevice::new(retained.clone());
        let engine = engine_for(&cx, &device);
        device.set_fail_sync_call(Some(fail_at));
        let _ = NtfsFs::from_engine(&cx, engine, 1000, 1000);
        images.push(device.snapshot_durable_only());
    }
    for image in images {
        let crashed = FaultInjectingNtfsDevice::new(image);
        drop(NtfsFs::from_engine(&cx, engine_for(&cx, &crashed), 1000, 1000).unwrap());
        let engine = engine_for(&cx, &crashed);
        assert!(owned_streams(&cx, &engine).is_empty());
        assert_eq!(owned_files(&cx, &engine), Vec::new());
        let volume = engine.volume_view(&cx).unwrap();
        assert!(
            volume
                .record(&cx, target.record, Some(target.sequence))
                .is_err()
        );
        assert_eq!(
            volume
                .check_allocations(&cx, AllocationLimits::default())
                .unwrap()
                .allocated_without_reference,
            Some(0)
        );
        let before = crashed.snapshot_durable_only();
        let writes = crashed.write_bytes_total();
        drop(NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap());
        assert_eq!(crashed.write_bytes_total(), writes);
        assert_eq!(crashed.snapshot_live(), before);
    }
}

#[test]
fn retained_ads_committed_cancellation_finishes_identity_publication_and_close() {
    for stage in [
        NtfsPersistenceStage::LogCommitBarrier,
        NtfsPersistenceStage::TargetMetadataBarrier,
        NtfsPersistenceStage::AckPublished,
    ] {
        let cx = Cx::for_testing();
        let device = synthetic_device();
        let (mut engine, _) = seed_streams(&cx, &device);
        let cancellation = cx.clone();
        engine.set_stage_hook(Some(Box::new(move |event| {
            if event.stage == stage {
                cancellation.set_cancel_requested(true);
            }
            Ok(())
        })));
        let fs = NtfsFs::from_engine(&cx, engine, 1000, 1000).unwrap();
        let mut scope = RequestScope::empty();
        let old = fs
            .lookup(&cx, &mut scope, ROOT, OsStr::new("file:victim"))
            .unwrap();
        let handle = fs.open(&cx, &mut scope, old.ino, libc::O_RDWR).unwrap().0;
        fs.unlink(&cx, &mut scope, ROOT, OsStr::new("file:victim"))
            .unwrap();
        assert!(cx.checkpoint().is_err());
        let next = Cx::for_testing();
        assert_eq!(fs.getattr(&next, &mut scope, old.ino).unwrap().nlink, 0);
        assert_eq!(
            fs.read(&next, &mut scope, old.ino, 0, 9000).unwrap(),
            vec![0x61; 9000]
        );
        let new = fs
            .create(
                &next,
                &mut scope,
                ROOT,
                OsStr::new("file:victim"),
                0o666,
                1000,
                1000,
            )
            .unwrap();
        assert_ne!(old.ino, new.ino);
        // RELEASE must finish its native cleanup despite a cancelled caller.
        release(&fs, &cx, &mut scope, old.ino, handle);
        assert!(fs.getattr(&next, &mut scope, old.ino).is_err());
        drop(fs);
        let engine = engine_for(&next, &device);
        assert!(owned_streams(&next, &engine).is_empty());
        engine.check_clean_consistency(&next).unwrap();
    }
}
