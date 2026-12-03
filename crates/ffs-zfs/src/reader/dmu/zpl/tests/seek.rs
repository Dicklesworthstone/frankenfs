//! Constructed recovered-view regressions, separate from native log admission.
//! A sparse-copy consumer must never omit bytes supplied by an admitted edit.

use super::*;
use ffs_core::SeekWhence;

fn assert_no_data(result: Result<u64>) {
    assert!(matches!(
        result,
        Err(FfsError::Io(error)) if error.raw_os_error() == Some(libc::ENXIO)
    ));
}

fn sparse_copy(cx: &Cx, view: &mut Zpl, object: u64, length: usize) -> Vec<u8> {
    let mut copied = vec![0; length];
    let mut offset = 0;
    while offset < length as u64 {
        let start = match view.seek(cx, object, offset, SeekWhence::Data) {
            Ok(start) => start,
            Err(FfsError::Io(error)) if error.raw_os_error() == Some(libc::ENXIO) => break,
            Err(error) => panic!("sparse copy data seek failed: {error}"),
        };
        let end = view.seek(cx, object, start, SeekWhence::Hole).unwrap();
        assert!(start >= offset && start < end && end <= length as u64);
        let start = usize::try_from(start).unwrap();
        let end = usize::try_from(end).unwrap();
        let bytes = view.read(cx, object, start as u64, end - start).unwrap();
        assert_eq!(bytes.len(), end - start);
        copied[start..end].copy_from_slice(&bytes);
        offset = end as u64;
    }
    copied
}

#[test]
#[allow(clippy::too_many_lines)]
fn recovered_sparse_seek_preserves_existing_log_writes_and_truncates() {
    let cx = Cx::for_testing();
    for order in [Endian::Little, Endian::Big] {
        let (leaf, meta) = graph(order, 0, 0, Arc::default(), None);
        let mut view = mos(&leaf, meta).zpl(&cx, &[]).unwrap();
        assert_eq!(view.seek(&cx, 3, 512, SeekWhence::Data).unwrap(), 1024);
        assert_eq!(view.seek(&cx, 3, 0, SeekWhence::Hole).unwrap(), 512);

        let mut expected = vec![b'A'; 512];
        expected.resize(1024, 0);
        expected.extend_from_slice(b"BBB");
        let mut overlay = ZilOverlay::default();
        view.apply_file_edit(
            &cx,
            &mut overlay,
            3,
            OwnedEdit::Write {
                object: 3,
                offset: 600,
                data: b"ZIL-data".to_vec(),
            },
        )
        .unwrap();
        expected[600..608].copy_from_slice(b"ZIL-data");
        view.zil_overlay = Some(overlay);

        assert_eq!(view.read(&cx, 3, 0, 4096).unwrap(), expected);
        let copied = sparse_copy(&cx, &mut view, 3, expected.len());
        assert_eq!(&copied[600..608], b"ZIL-data");
        assert_eq!(copied, expected);
        assert_eq!(view.seek(&cx, 3, 512, SeekWhence::Data).unwrap(), 512);
        assert_eq!(view.seek(&cx, 3, 0, SeekWhence::Hole).unwrap(), 1027);

        // Shrink/regrowth must retire old allocation beyond the new EOF.
        // Free and subsequent writes still belong to the recovered view.
        let mut overlay = view.zil_overlay.take().unwrap();
        for edit in [
            OwnedEdit::Truncate {
                object: 3,
                size: 300,
            },
            OwnedEdit::Truncate {
                object: 3,
                size: 1400,
            },
            OwnedEdit::Free {
                object: 3,
                offset: 50,
                end: 75,
            },
            OwnedEdit::Write {
                object: 3,
                offset: 1300,
                data: b"new-tail".to_vec(),
            },
        ] {
            view.apply_file_edit(&cx, &mut overlay, 3, edit).unwrap();
        }
        expected.truncate(300);
        expected.resize(1400, 0);
        expected[50..75].fill(0);
        expected[1300..1308].copy_from_slice(b"new-tail");
        view.zil_overlay = Some(overlay);
        assert_eq!(view.read(&cx, 3, 0, 4096).unwrap(), expected);
        assert_eq!(sparse_copy(&cx, &mut view, 3, expected.len()), expected);
        assert_eq!(view.seek(&cx, 3, 1300, SeekWhence::Data).unwrap(), 1300);
        assert_eq!(view.seek(&cx, 3, 0, SeekWhence::Hole).unwrap(), 1400);
        for whence in [SeekWhence::Data, SeekWhence::Hole] {
            for offset in [1400, 1401, u64::MAX] {
                assert_no_data(view.seek(&cx, 3, offset, whence));
            }
        }

        let mut overlay = view.zil_overlay.take().unwrap();
        view.apply_file_edit(
            &cx,
            &mut overlay,
            3,
            OwnedEdit::Truncate { object: 3, size: 0 },
        )
        .unwrap();
        view.zil_overlay = Some(overlay);
        for whence in [SeekWhence::Data, SeekWhence::Hole] {
            assert_no_data(view.seek(&cx, 3, 0, whence));
        }
        assert_eq!(view.read(&cx, 3, 0, 1).unwrap(), Vec::<u8>::new());
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn recovered_sparse_seek_ignores_created_placeholder_and_preserves_untouched_holes() {
    let cx = Cx::for_testing();
    let reads: Reads = Arc::default();
    let (leaf, meta) = graph(Endian::Little, 0, 0, Arc::clone(&reads), None);
    let mut view = mos(&leaf, meta).zpl(&cx, &[]).unwrap();
    let mut overlay = ZilOverlay::default();
    view.apply_zil_record(
        &cx,
        &mut overlay,
        &ZilRecordPayload::Create {
            dir_obj: 2,
            file_obj: 50,
            mode: 0o100_600,
            uid: 1000,
            gid: 1000,
            generation: 62,
            crtime: [1_700_000_100, 0],
            rdev: 0,
            name: b"recovered".to_vec(),
            symlink_target: None,
            is_dir: false,
        },
        None,
    )
    .unwrap();
    // Metadata-only recovery does not invalidate an existing file's data tree.
    let mut metadata = view.stat(&cx, 3).unwrap().0;
    metadata.uid = 1234;
    overlay.objects.insert(3, metadata);
    view.zil_overlay = Some(overlay);
    for whence in [SeekWhence::Data, SeekWhence::Hole] {
        assert_no_data(view.seek(&cx, 50, 0, whence));
    }

    // The log data is beyond the placeholder meta-dnode's 16 KiB range.
    // A seek over that unrelated tree used to drop the entire recovered tail.
    let payload = b"created log data";
    let start = 20_017;
    let mut overlay = view.zil_overlay.take().unwrap();
    view.apply_file_edit(
        &cx,
        &mut overlay,
        50,
        OwnedEdit::Write {
            object: 50,
            offset: start as u64,
            data: payload.to_vec(),
        },
    )
    .unwrap();
    view.zil_overlay = Some(overlay);
    let length = start + payload.len();
    reads.lock().unwrap().clear();
    let copied = sparse_copy(&cx, &mut view, 50, length);
    assert_eq!(&copied[start..], payload);
    assert!(copied[..start].iter().all(|byte| *byte == 0));
    for offset in [0, 16_384, start, length - 1] {
        assert_eq!(
            view.seek(&cx, 50, offset as u64, SeekWhence::Data).unwrap(),
            offset as u64
        );
        assert_eq!(
            view.seek(&cx, 50, offset as u64, SeekWhence::Hole).unwrap(),
            length as u64
        );
    }
    for whence in [SeekWhence::Data, SeekWhence::Hole] {
        for offset in [length as u64, u64::MAX] {
            assert_no_data(view.seek(&cx, 50, offset, whence));
        }
    }
    assert!(reads.lock().unwrap().is_empty());

    // The same recovered namespace keeps exact native allocation for files
    // with no data edits, including metadata-only overlays and sparse tails.
    assert_eq!(view.stat(&cx, 3).unwrap().0.uid, 1234);
    assert_eq!(view.seek(&cx, 3, 512, SeekWhence::Data).unwrap(), 1024);
    assert_eq!(view.seek(&cx, 3, 0, SeekWhence::Hole).unwrap(), 512);
    assert_eq!(view.seek(&cx, 3, 1024, SeekWhence::Hole).unwrap(), 1027);
    assert_no_data(view.seek(&cx, 7, 0, SeekWhence::Data));
    assert_eq!(view.seek(&cx, 7, 512, SeekWhence::Hole).unwrap(), 512);
    for whence in [SeekWhence::Data, SeekWhence::Hole] {
        assert_no_data(view.seek(&cx, 6, 0, whence));
    }
    assert!(matches!(
        view.seek(&cx, 2, 0, SeekWhence::Data),
        Err(FfsError::UnsupportedFeature(_))
    ));
}
