//! FsOps integration using the parent's native-layout/faultable-storage fixtures.
//! These fixtures exercise the storage model, not native OpenZFS or FUSE mounts.

#[path = "directory_lifetime.rs"]
mod directory_lifetime;

#[path = "setid.rs"]
mod setid;

use super::*;
use ffs_core::vfs::{FileType, ReleaseRequest, RequestOp};
use ffs_core::{FsOps, InodeAttr, RequestScope, SetAttrRequest};
use ffs_types::InodeNumber;
use ffs_zfs::ZfsFs;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

const ROOT: InodeNumber = InodeNumber(1);

fn writer_fixture(
    cx: &Cx,
    spec: &PoolFixtureSpec,
) -> (ZfsTransactionEngine, Vec<FaultableMemberDevice>) {
    let built = build_clean_zfs_pool(spec);
    let devices: Vec<_> = built
        .members
        .into_iter()
        .map(FaultableMemberDevice::new)
        .collect();
    let engine = open_engine_on_devices(
        cx,
        &devices,
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    (engine, devices)
}

fn lookup(fs: &ZfsFs, cx: &Cx, parent: InodeNumber, name: &str) -> InodeAttr {
    fs.lookup(cx, &mut RequestScope::empty(), parent, OsStr::new(name))
        .unwrap()
}

fn create(fs: &ZfsFs, cx: &Cx, parent: InodeNumber, name: &str) -> InodeAttr {
    fs.create(
        cx,
        &mut RequestScope::empty(),
        parent,
        OsStr::new(name),
        0o640,
        1234,
        5678,
    )
    .unwrap()
}

fn read(fs: &ZfsFs, cx: &Cx, ino: InodeNumber) -> Vec<u8> {
    fs.read(cx, &mut RequestScope::empty(), ino, 0, 65_536)
        .unwrap()
}

fn release(fs: &ZfsFs, cx: &Cx, ino: InodeNumber, fh: u64) {
    fs.release(
        cx,
        &mut RequestScope::empty(),
        ReleaseRequest {
            ino,
            fh,
            flags: libc::O_RDWR,
            lock_owner: None,
            flush: false,
        },
    )
    .unwrap();
}

fn io_counts(devices: &[FaultableMemberDevice]) -> Vec<(usize, usize)> {
    devices
        .iter()
        .map(|device| {
            let media = device.state.lock().unwrap();
            (media.write_calls, media.sync_calls)
        })
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn rename_exchange_fsops_keeps_handles_and_moves_nonempty_directories() {
    let cx = Cx::for_testing();
    for zpl_version in [4, 5] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let mut scope = RequestScope::empty();
        let first = lookup(&fs, &cx, ROOT, "hello.txt");
        let second = lookup(&fs, &cx, ROOT, "keep.bin");
        let first_bytes = read(&fs, &cx, first.ino);
        let second_bytes = read(&fs, &cx, second.ino);
        let (first_handle, _) = fs.open(&cx, &mut scope, first.ino, libc::O_RDWR).unwrap();
        let (second_handle, _) = fs
            .open(&cx, &mut scope, second.ino, libc::O_RDONLY)
            .unwrap();
        fs.rename2(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("hello.txt"),
            ROOT,
            OsStr::new("keep.bin"),
            libc::RENAME_EXCHANGE,
        )
        .unwrap();
        assert_eq!(lookup(&fs, &cx, ROOT, "hello.txt").ino, second.ino);
        assert_eq!(lookup(&fs, &cx, ROOT, "keep.bin").ino, first.ino);
        assert_eq!(read(&fs, &cx, first.ino), first_bytes);
        assert_eq!(read(&fs, &cx, second.ino), second_bytes);
        fs.write(&cx, &mut scope, first.ino, 0, b"open handle")
            .unwrap();
        assert!(read(&fs, &cx, lookup(&fs, &cx, ROOT, "keep.bin").ino).starts_with(b"open handle"));
        fs.fsync(&cx, &mut scope, first.ino, first_handle, false)
            .unwrap();
        fs.fsync(&cx, &mut scope, second.ino, second_handle, false)
            .unwrap();
        release(&fs, &cx, first.ino, first_handle);
        release(&fs, &cx, second.ino, second_handle);

        fs.link(&cx, &mut scope, first.ino, ROOT, OsStr::new("alias"))
            .unwrap();
        // Exchanging two hard links (or the same name) is a namespace no-op.
        let alias_io = io_counts(&devices);
        for destination in ["keep.bin", "alias"] {
            fs.rename2(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("alias"),
                ROOT,
                OsStr::new(destination),
                libc::RENAME_EXCHANGE,
            )
            .unwrap();
            assert_eq!(lookup(&fs, &cx, ROOT, "alias").ino, first.ino);
            assert_eq!(lookup(&fs, &cx, ROOT, "keep.bin").ino, first.ino);
            assert_eq!(fs.getattr(&cx, &mut scope, first.ino).unwrap().nlink, 2);
            assert_eq!(io_counts(&devices), alias_io);
        }
        let symlink = fs
            .symlink(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("shortcut"),
                Path::new("keep.bin"),
                0,
                0,
            )
            .unwrap();
        fs.rename2(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("alias"),
            ROOT,
            OsStr::new("shortcut"),
            libc::RENAME_EXCHANGE,
        )
        .unwrap();
        assert_eq!(lookup(&fs, &cx, ROOT, "alias").ino, symlink.ino);
        assert_eq!(lookup(&fs, &cx, ROOT, "shortcut").ino, first.ino);
        assert_eq!(
            fs.readlink(&cx, &mut scope, symlink.ino).unwrap(),
            b"keep.bin"
        );
        assert_eq!(fs.getattr(&cx, &mut scope, first.ino).unwrap().nlink, 2);

        let left = fs
            .mkdir(&cx, &mut scope, ROOT, OsStr::new("left"), 0o755, 0, 0)
            .unwrap();
        let right = fs
            .mkdir(&cx, &mut scope, ROOT, OsStr::new("right"), 0o755, 0, 0)
            .unwrap();
        let inner = fs
            .mkdir(&cx, &mut scope, left.ino, OsStr::new("inner"), 0o755, 0, 0)
            .unwrap();
        let left_child = create(&fs, &cx, inner.ino, "left-child");
        let right_child = create(&fs, &cx, right.ino, "right-child");
        let root_links = fs.getattr(&cx, &mut scope, ROOT).unwrap().nlink;
        let left_links = fs.getattr(&cx, &mut scope, left.ino).unwrap().nlink;
        // A nonempty directory can exchange with a regular file in another parent.
        fs.rename2(
            &cx,
            &mut scope,
            left.ino,
            OsStr::new("inner"),
            right.ino,
            OsStr::new("right-child"),
            libc::RENAME_EXCHANGE,
        )
        .unwrap();
        assert_eq!(lookup(&fs, &cx, left.ino, "inner").ino, right_child.ino);
        assert_eq!(lookup(&fs, &cx, right.ino, "right-child").ino, inner.ino);
        assert_eq!(
            lookup(&fs, &cx, inner.ino, "left-child").ino,
            left_child.ino
        );
        assert_eq!(lookup(&fs, &cx, inner.ino, "..").ino, right.ino);
        assert_eq!(fs.getattr(&cx, &mut scope, ROOT).unwrap().nlink, root_links);
        assert_eq!(
            fs.getattr(&cx, &mut scope, left.ino).unwrap().nlink,
            left_links - 1
        );
        assert_eq!(fs.getattr(&cx, &mut scope, right.ino).unwrap().nlink, 3);
        // Both directories are nonempty. A same-parent exchange preserves nlinks.
        fs.rename2(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("left"),
            ROOT,
            OsStr::new("right"),
            libc::RENAME_EXCHANGE,
        )
        .unwrap();
        assert_eq!(lookup(&fs, &cx, ROOT, "left").ino, right.ino);
        assert_eq!(lookup(&fs, &cx, ROOT, "right").ino, left.ino);
        assert_eq!(fs.getattr(&cx, &mut scope, ROOT).unwrap().nlink, root_links);

        let before = io_counts(&devices);
        for flags in [
            libc::RENAME_EXCHANGE | libc::RENAME_NOREPLACE,
            libc::RENAME_EXCHANGE | libc::RENAME_WHITEOUT,
        ] {
            assert_eq!(
                fs.rename2(
                    &cx,
                    &mut scope,
                    ROOT,
                    OsStr::new("left"),
                    ROOT,
                    OsStr::new("right"),
                    flags
                )
                .unwrap_err()
                .to_errno(),
                libc::EINVAL
            );
        }
        assert_eq!(
            fs.rename2(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("left"),
                ROOT,
                OsStr::new("absent"),
                libc::RENAME_EXCHANGE
            )
            .unwrap_err()
            .to_errno(),
            libc::ENOENT
        );
        assert_eq!(io_counts(&devices), before);
        assert_eq!(lookup(&fs, &cx, ROOT, "left").ino, right.ino);
        assert_eq!(lookup(&fs, &cx, ROOT, "right").ino, left.ino);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn rename_whiteout_fsops_preserves_caller_ownership_aliases_and_open_replacements() {
    let cx = Cx::for_testing();
    for zpl_version in [4, 5] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let mut scope = RequestScope::empty();
        let source = lookup(&fs, &cx, ROOT, "hello.txt");
        let target = lookup(&fs, &cx, ROOT, "keep.bin");
        let source_bytes = read(&fs, &cx, source.ino);
        let target_bytes = read(&fs, &cx, target.ino);
        let (source_handle, _) = fs.open(&cx, &mut scope, source.ino, libc::O_RDWR).unwrap();
        let (target_handle, _) = fs.open(&cx, &mut scope, target.ino, libc::O_RDWR).unwrap();
        let root_before = fs.getattr(&cx, &mut scope, ROOT).unwrap();
        fs.rename2_with_owner(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("hello.txt"),
            ROOT,
            OsStr::new("keep.bin"),
            libc::RENAME_WHITEOUT,
            (3456, 7890),
        )
        .unwrap();
        let whiteout = lookup(&fs, &cx, ROOT, "hello.txt");
        assert_eq!(whiteout.kind, FileType::CharDevice);
        assert_eq!((whiteout.perm, whiteout.rdev, whiteout.size), (0, 0, 0));
        assert_eq!((whiteout.uid, whiteout.gid, whiteout.nlink), (3456, 7890, 1));
        assert_ne!(whiteout.ino, source.ino);
        assert_eq!(lookup(&fs, &cx, ROOT, "keep.bin").ino, source.ino);
        assert_eq!(
            fs.getattr(&cx, &mut scope, ROOT).unwrap().size,
            root_before.size
        );
        assert_eq!(read(&fs, &cx, source.ino), source_bytes);
        assert_eq!(read(&fs, &cx, target.ino), target_bytes);
        assert_eq!(fs.getattr(&cx, &mut scope, target.ino).unwrap().nlink, 0);
        fs.write(&cx, &mut scope, target.ino, 0, b"held target")
            .unwrap();
        assert!(read(&fs, &cx, target.ino).starts_with(b"held target"));
        assert_eq!(read(&fs, &cx, source.ino), source_bytes);
        release(&fs, &cx, target.ino, target_handle);
        assert!(fs.getattr(&cx, &mut scope, target.ino).is_err());
        release(&fs, &cx, source.ino, source_handle);

        fs.link(&cx, &mut scope, source.ino, ROOT, OsStr::new("alias"))
            .unwrap();
        let counts = io_counts(&devices);
        for destination in ["keep.bin", "alias"] {
            fs.rename2_with_owner(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("keep.bin"),
                ROOT,
                OsStr::new(destination),
                libc::RENAME_WHITEOUT,
                (8888, 9999),
            )
            .unwrap();
            assert_eq!(lookup(&fs, &cx, ROOT, "keep.bin").ino, source.ino);
            assert_eq!(lookup(&fs, &cx, ROOT, "alias").ino, source.ino);
            assert_eq!(fs.getattr(&cx, &mut scope, source.ino).unwrap().nlink, 2);
            assert_eq!(
                fs.rename2_with_owner(
                    &cx,
                    &mut scope,
                    ROOT,
                    OsStr::new("keep.bin"),
                    ROOT,
                    OsStr::new(destination),
                    libc::RENAME_WHITEOUT | libc::RENAME_NOREPLACE,
                    (8888, 9999),
                )
                .unwrap_err()
                .to_errno(),
                libc::EEXIST
            );
            assert_eq!(io_counts(&devices), counts);
        }

        let group = fs
            .mkdir(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("group"),
                0o2750,
                1111,
                4321
            )
            .unwrap();
        let grouped = create(&fs, &cx, group.ino, "source");
        fs.write(&cx, &mut scope, grouped.ino, 0, b"cross-parent")
            .unwrap();
        let group_before = fs.getattr(&cx, &mut scope, group.ino).unwrap();
        let root_before = fs.getattr(&cx, &mut scope, ROOT).unwrap();
        fs.rename2_with_owner(
            &cx,
            &mut scope,
            group.ino,
            OsStr::new("source"),
            ROOT,
            OsStr::new("moved"),
            libc::RENAME_WHITEOUT | libc::RENAME_NOREPLACE,
            (9012, 3456),
        )
        .unwrap();
        let grouped_whiteout = lookup(&fs, &cx, group.ino, "source");
        assert_eq!(grouped_whiteout.kind, FileType::CharDevice);
        assert_eq!((grouped_whiteout.uid, grouped_whiteout.gid), (9012, 4321));
        assert_eq!((grouped_whiteout.perm, grouped_whiteout.rdev), (0, 0));
        assert_eq!(lookup(&fs, &cx, ROOT, "moved").ino, grouped.ino);
        assert_eq!(read(&fs, &cx, grouped.ino), b"cross-parent");
        assert_eq!(
            fs.getattr(&cx, &mut scope, group.ino).unwrap().size,
            group_before.size
        );
        assert_eq!(
            fs.getattr(&cx, &mut scope, ROOT).unwrap().size,
            root_before.size + 1
        );

        let token = fs.last_durable_token().unwrap().unwrap();
        drop(fs);
        for device in &devices {
            device.state.lock().unwrap().crash_drop_unsynced();
        }
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let engine = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        assert!(
            engine
                .pending_unlinks(&cx, &[b"data".to_vec()])
                .unwrap()
                .is_empty()
        );
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let group = lookup(&fs, &cx, ROOT, "group");
        let whiteout = lookup(&fs, &cx, group.ino, "source");
        assert_eq!(
            (whiteout.kind, whiteout.uid, whiteout.gid),
            (FileType::CharDevice, 9012, 4321)
        );
        assert_eq!(
            read(&fs, &cx, lookup(&fs, &cx, ROOT, "moved").ino),
            b"cross-parent"
        );
        assert_eq!(
            read(&fs, &cx, lookup(&fs, &cx, ROOT, "keep.bin").ino),
            source_bytes
        );
        assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, None);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn rename_whiteout_moves_nonempty_directories_and_keeps_native_parent_counts() {
    let cx = Cx::for_testing();
    for zpl_version in [4, 5] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let mut scope = RequestScope::empty();
        let left = fs
            .mkdir(&cx, &mut scope, ROOT, OsStr::new("left"), 0o755, 0, 0)
            .unwrap();
        let right = fs
            .mkdir(&cx, &mut scope, ROOT, OsStr::new("right"), 0o755, 0, 0)
            .unwrap();
        let directory = fs
            .mkdir(
                &cx,
                &mut scope,
                left.ino,
                OsStr::new("directory"),
                0o755,
                0,
                0
            )
            .unwrap();
        let child = create(&fs, &cx, directory.ino, "child");
        let left_before = fs.getattr(&cx, &mut scope, left.ino).unwrap();
        let right_before = fs.getattr(&cx, &mut scope, right.ino).unwrap();
        fs.rename2_with_owner(
            &cx,
            &mut scope,
            left.ino,
            OsStr::new("directory"),
            right.ino,
            OsStr::new("moved"),
            libc::RENAME_WHITEOUT,
            (1234, 5678),
        )
        .unwrap();
        assert_eq!(
            lookup(&fs, &cx, left.ino, "directory").kind,
            FileType::CharDevice
        );
        assert_eq!(lookup(&fs, &cx, right.ino, "moved").ino, directory.ino);
        assert_eq!(lookup(&fs, &cx, directory.ino, "..").ino, right.ino);
        assert_eq!(lookup(&fs, &cx, directory.ino, "child").ino, child.ino);
        let left_after = fs.getattr(&cx, &mut scope, left.ino).unwrap();
        let right_after = fs.getattr(&cx, &mut scope, right.ino).unwrap();
        assert_eq!(
            (left_after.size, left_after.nlink),
            (left_before.size, left_before.nlink - 1)
        );
        assert_eq!(
            (right_after.size, right_after.nlink),
            (right_before.size + 1, right_before.nlink + 1)
        );
        fs.mkdir(
            &cx,
            &mut scope,
            right.ino,
            OsStr::new("empty"),
            0o755,
            0,
            0
        )
        .unwrap();
        let before = fs.getattr(&cx, &mut scope, right.ino).unwrap();
        fs.rename2_with_owner(
            &cx,
            &mut scope,
            right.ino,
            OsStr::new("moved"),
            right.ino,
            OsStr::new("empty"),
            libc::RENAME_WHITEOUT,
            (1234, 5678),
        )
        .unwrap();
        let after = fs.getattr(&cx, &mut scope, right.ino).unwrap();
        assert_eq!(
            (after.size, after.nlink),
            (before.size, before.nlink - 1)
        );
        assert_eq!(lookup(&fs, &cx, right.ino, "moved").kind, FileType::CharDevice);
        assert_eq!(lookup(&fs, &cx, right.ino, "empty").ino, directory.ino);
        assert_eq!(lookup(&fs, &cx, directory.ino, "child").ino, child.ino);
        let counts = io_counts(&devices);
        assert_eq!(
            fs.rename2_with_owner(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("right"),
                directory.ino,
                OsStr::new("cycle"),
                libc::RENAME_WHITEOUT,
                (1234, 5678),
            )
            .unwrap_err()
            .to_errno(),
            libc::EINVAL
        );
        assert_eq!(io_counts(&devices), counts);
        assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn rename_whiteout_refuses_invalid_flags_quota_and_native_ownership_without_writes() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_000_340,
        nanos: 41
    };
    let (mut engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    for destination in [b"hello.txt".as_slice(), b"keep.bin"] {
        assert_native_write_refused(&mut engine, &devices, libc::EEXIST, |writer| {
            writer.rename_entry_with_whiteout(
                &cx,
                &dataset,
                2,
                b"hello.txt",
                2,
                destination,
                Some(4),
                None,
                (2000, 3000),
                true,
                timestamp,
            )
        });
    }
    assert_native_write_refused(&mut engine, &devices, libc::EAGAIN, |writer| {
        writer.rename_entry_with_whiteout(
            &cx,
            &dataset,
            2,
            b"hello.txt",
            2,
            b"new",
            Some(99),
            None,
            (2000, 3000),
            false,
            timestamp,
        )
    });
    assert_native_write_refused(&mut engine, &devices, libc::ESTALE, |writer| {
        writer.rename_entry_with_whiteout(
            &cx,
            &dataset,
            2,
            b"hello.txt",
            2,
            b"keep.bin",
            Some(4),
            Some(ZfsUnlinkedObject {
                object: 5,
                generation: u64::MAX
            }),
            (2000, 3000),
            false,
            timestamp,
        )
    });
    assert_native_write_refused(&mut engine, &devices, libc::EINVAL, |writer| {
        writer.rename_entry_with_whiteout(
            &cx,
            &dataset,
            2,
            b"hello.txt",
            2,
            b"new",
            Some(4),
            None,
            (2000, 3000),
            false,
            Timestamp {
                seconds: 1,
                nanos: 1_000_000_000
            },
        )
    });
    let fs = ZfsFs::with_writer(&cx, engine, dataset.to_vec()).unwrap();
    let mut scope = RequestScope::empty();
    let source = lookup(&fs, &cx, ROOT, "hello.txt");
    let counts = io_counts(&devices);
    for flags in [
        libc::RENAME_WHITEOUT | libc::RENAME_EXCHANGE,
        libc::RENAME_WHITEOUT | libc::RENAME_EXCHANGE | libc::RENAME_NOREPLACE,
        libc::RENAME_WHITEOUT | (1 << 31),
    ] {
        assert_eq!(
            fs.rename2_with_owner(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("hello.txt"),
                ROOT,
                OsStr::new("new"),
                flags,
                (2000, 3000),
            )
            .unwrap_err()
            .to_errno(),
            libc::EINVAL
        );
    }
    assert_eq!(
        fs.rename2(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("hello.txt"),
            ROOT,
            OsStr::new("new"),
            libc::RENAME_WHITEOUT,
        )
        .unwrap_err()
        .to_errno(),
        libc::EINVAL
    );
    let ctl = lookup(&fs, &cx, ROOT, ".zfs");
    let snapshots = lookup(&fs, &cx, ctl.ino, "snapshot");
    let snapshot = lookup(&fs, &cx, snapshots.ino, "before");
    assert_eq!(
        fs.rename2_with_owner(
            &cx,
            &mut scope,
            snapshot.ino,
            OsStr::new("hello.txt"),
            ROOT,
            OsStr::new("new"),
            libc::RENAME_WHITEOUT,
            (2000, 3000),
        )
        .unwrap_err()
        .to_errno(),
        libc::EROFS
    );
    assert_eq!(lookup(&fs, &cx, ROOT, "hello.txt").ino, source.ino);
    assert_eq!(io_counts(&devices), counts);
    assert!(fs.last_durable_token().unwrap().is_none());

    for (spec, expected_errno) in [
        (
            PoolFixtureSpec {
                zpl_flags: BTreeMap::from([(2, 1 << 36)]),
                ..PoolFixtureSpec::default()
            },
            libc::EPERM
        ),
        (
            PoolFixtureSpec {
                zpl_flags: BTreeMap::from([(2, 1 << 38)]),
                ..PoolFixtureSpec::default()
            },
            libc::EPERM
        ),
        (
            PoolFixtureSpec {
                zpl_flags: BTreeMap::from([(4, 1 << 37)]),
                ..PoolFixtureSpec::default()
            },
            libc::EPERM
        ),
        (
            PoolFixtureSpec {
                zpl_flags: BTreeMap::from([(5, 1 << 37)]),
                ..PoolFixtureSpec::default()
            },
            libc::EPERM
        ),
        (
            PoolFixtureSpec {
                zpl_version: 4,
                zpl_flags: BTreeMap::from([(2, 0x2)]),
                ..PoolFixtureSpec::default()
            },
            libc::EOPNOTSUPP
        ),
        (
            PoolFixtureSpec {
                zpl_flags: BTreeMap::from([(2, 0x2)]),
                ..PoolFixtureSpec::default()
            },
            libc::EOPNOTSUPP
        ),
        (
            PoolFixtureSpec {
                root_properties: vec![(b"readonly", 1)],
                ..PoolFixtureSpec::default()
            },
            libc::EROFS
        ),
        (
            PoolFixtureSpec {
                user_accounting: true,
                owner_quota_objects: vec![(b"userobjquota@", 11)],
                owner_quota_entries: BTreeMap::from([(11, vec![(b"7d0".as_slice(), 0)])]),
                ..PoolFixtureSpec::default()
            },
            libc::EDQUOT
        ),
    ] {
        let (mut engine, devices) = writer_fixture(&cx, &spec);
        let before = devices
            .iter()
            .map(FaultableMemberDevice::durable_snapshot)
            .collect::<Vec<_>>();
        assert_native_write_refused(&mut engine, &devices, expected_errno, |writer| {
            writer.rename_entry_with_whiteout(
                &cx,
                &dataset,
                2,
                b"hello.txt",
                2,
                b"keep.bin",
                Some(4),
                None,
                (2000, 3000),
                false,
                timestamp,
            )
        });
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        assert_eq!(head.resolve(&cx, b"/hello.txt").unwrap(), 4);
        assert_eq!(head.resolve(&cx, b"/keep.bin").unwrap(), 5);
        for (device, original) in devices.iter().zip(before) {
            assert_eq!(device.durable_snapshot(), original);
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn rename_whiteout_publication_cuts_keep_both_names_owners_and_quotas_atomic() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_000_345,
        nanos: 43
    };
    for overwrite in [false, true] {
        let destination = if overwrite {
            b"keep.bin".as_slice()
        } else {
            b"moved"
        };
        let destination_path = if overwrite {
            b"/keep.bin".as_slice()
        } else {
            b"/moved"
        };
        let built = build_clean_zfs_pool(&PoolFixtureSpec {
            mirror_width: 2,
            project_accounting: true,
            deadlist_mode: DeadlistMode::NativeDeadlist,
            additional_write_features: vec![(b"org.zfsonlinux:project_quota", 1)],
            ..PoolFixtureSpec::default()
        });
        let probe_devices: Vec<_> = built
            .members
            .iter()
            .cloned()
            .map(FaultableMemberDevice::new)
            .collect();
        let mut probe = open_engine_on_devices(
            &cx,
            &probe_devices,
            default_write_opts(built.pool_guid, built.initial_slot),
        )
        .unwrap();
        let (_, old_counters) = native_accounting_snapshot(&cx, &probe, &probe_devices[0]);
        let initial_size = probe
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap()
            .stat(&cx, 2)
            .unwrap()
            .0
            .size;
        let (moved, token) = probe
            .rename_entry_with_whiteout(
                &cx,
                &dataset,
                2,
                b"hello.txt",
                2,
                destination,
                Some(4),
                None,
                (2000, 3000),
                false,
                timestamp,
            )
            .into_result()
            .unwrap();
        assert_eq!(moved, 4);
        assert_eq!(token.committed_txg(), INITIAL_TXG + 1);
        let (_, new_counters) = native_accounting_snapshot(&cx, &probe, &probe_devices[0]);
        assert_eq!(new_counters[0][b"obj-7d0".as_slice()], 1);
        assert_eq!(new_counters[1][b"obj-bb8".as_slice()], 1);
        assert_eq!(
            new_counters[2][b"obj-0".as_slice()],
            old_counters[2][b"obj-0".as_slice()] + u64::from(!overwrite)
        );
        assert_native_write_refused(&mut probe, &probe_devices, libc::EAGAIN, |writer| {
            writer.rename_entry_with_whiteout(
                &cx,
                &dataset,
                2,
                b"hello.txt",
                2,
                destination,
                Some(4),
                None,
                (2000, 3000),
                false,
                timestamp,
            )
        });
        let events = probe.persistence_events().to_vec();
        let first_publication = events
            .iter()
            .find(|event| matches!(event.stage, ZfsPersistenceStage::UberblockWrite { .. }))
            .unwrap()
            .seq;
        let durable = events
            .iter()
            .find(|event| event.stage == ZfsPersistenceStage::BeforeAcknowledge)
            .unwrap()
            .seq;
        for cut in events {
            for reorder in [false, true] {
                let devices: Vec<_> = built
                    .members
                    .iter()
                    .cloned()
                    .map(FaultableMemberDevice::new)
                    .collect();
                let mut engine = open_engine_on_devices(
                    &cx,
                    &devices,
                    default_write_opts(built.pool_guid, built.initial_slot),
                )
                .unwrap();
                let sequence = cut.seq;
                engine.with_fault_hook(move |event| {
                    if event.seq == sequence {
                        Err(FfsError::Cancelled)
                    } else {
                        Ok(())
                    }
                });
                let result = engine.rename_entry_with_whiteout(
                    &cx,
                    &dataset,
                    2,
                    b"hello.txt",
                    2,
                    destination,
                    Some(4),
                    None,
                    (2000, 3000),
                    false,
                    timestamp,
                );
                if sequence <= first_publication {
                    assert!(
                        matches!(result, ZfsTxOutcome::NotCommitted(_)),
                        "{:?}",
                        cut.stage
                    );
                } else if sequence < durable {
                    assert!(
                        matches!(result, ZfsTxOutcome::Uncertain { .. }),
                        "{:?}",
                        cut.stage
                    );
                } else {
                    assert!(result.is_committed(), "{:?}", cut.stage);
                }
                for device in &devices {
                    let mut media = device.state.lock().unwrap();
                    if reorder {
                        media.crash_reorder_and_drop_half_unsynced();
                    } else {
                        media.crash_drop_unsynced();
                    }
                }
                let leaves = devices
                    .iter()
                    .map(|device| {
                        let fresh = device.fresh_from_durable();
                        let len = fresh.len_bytes();
                        Leaf::from_device(&cx, Box::new(fresh), 0, len).unwrap()
                    })
                    .collect();
                let pool = Pool::from_leaves(leaves).unwrap();
                let mut mos = pool.import_objects(&cx, Some(built.pool_guid)).unwrap();
                assert!([INITIAL_TXG, INITIAL_TXG + 1].contains(&mos.txg));
                let published = mos.txg == INITIAL_TXG + 1;
                if sequence <= first_publication {
                    assert!(!published);
                }
                if sequence >= durable {
                    assert!(published);
                }

                // Decode all owner counters from the very root used for the
                // namespace, without a live writer surviving this crash.
                let head_node = mos.object(&cx, 18).unwrap();
                let pointer =
                    BlockPointer::parse(&head_node.bonus()[128..256], head_node.order()).unwrap();
                let image = devices[0].durable_snapshot();
                let read_block = |pointer: &BlockPointer| {
                    let dva = pointer.regular_dvas().unwrap()[0];
                    let start = usize::try_from(DATA_OFFSET + dva.offset).unwrap();
                    ffs_ondisk::zfs::decompress(
                        &image[start..start + pointer.physical_bytes()],
                        pointer.compression(),
                        pointer.logical_bytes(),
                    )
                    .unwrap()
                };
                let objectset =
                    ObjectSet::parse(&read_block(&pointer), pointer.payload_order()).unwrap();
                for (index, offset) in [
                    OBJSET_USERUSED_OFFSET,
                    OBJSET_GROUPUSED_OFFSET,
                    OBJSET_PROJECTUSED_OFFSET
                ]
                .into_iter()
                .enumerate()
                {
                    let accounting = objectset
                        .embedded_dnode(offset, pointer.payload_order())
                        .unwrap()
                        .unwrap();
                    let counter_pointer = &accounting.pointers()[0];
                    let actual: BTreeMap<_, _> = ffs_ondisk::zfs_dmu::microzap(
                        &read_block(counter_pointer),
                        counter_pointer.payload_order()
                    )
                    .unwrap()
                    .into_iter()
                    .map(|entry| (entry.name, entry.value))
                    .collect();
                    assert_eq!(
                        actual,
                        if published {
                            new_counters[index].clone()
                        } else {
                            old_counters[index].clone()
                        }
                    );
                }
                let mut head = mos.zpl(&cx, &dataset).unwrap();
                if published {
                    assert_eq!(head.resolve(&cx, destination_path).unwrap(), 4);
                    let whiteout = head.resolve(&cx, b"/hello.txt").unwrap();
                    assert_ne!(whiteout, 4);
                    let metadata = head.stat(&cx, whiteout).unwrap().0;
                    assert_eq!(
                        (metadata.kind, metadata.mode, metadata.rdev, metadata.size),
                        (Kind::CharDevice, 0o020_000, 0, 0)
                    );
                    assert_eq!(
                        (metadata.uid, metadata.gid, metadata.links, metadata.parent),
                        (2000, 3000, 1, 2)
                    );
                    assert_eq!(metadata.generation, INITIAL_TXG + 1);
                    assert_eq!(metadata.times, [timestamp; 4]);
                    assert_eq!(
                        head.stat(&cx, 2).unwrap().0.size,
                        initial_size + u64::from(!overwrite)
                    );
                } else {
                    assert_eq!(head.resolve(&cx, b"/hello.txt").unwrap(), 4);
                    assert_eq!(head.resolve(&cx, b"/keep.bin").unwrap(), 5);
                    if !overwrite {
                        assert_eq!(
                            head.resolve(&cx, destination_path).unwrap_err().to_errno(),
                            libc::ENOENT
                        );
                    }
                    assert_eq!(head.stat(&cx, 2).unwrap().0.size, initial_size);
                }
                assert_eq!(head.read(&cx, 4, 0, 8192).unwrap(), built.snap_hello_expected);
                let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
                assert_eq!(snapshot.resolve(&cx, b"/hello.txt").unwrap(), 4);
                assert_eq!(snapshot.resolve(&cx, b"/keep.bin").unwrap(), 5);
                assert_eq!(
                    snapshot.read(&cx, 4, 0, 8192).unwrap(),
                    built.snap_hello_expected
                );
                assert_eq!(snapshot.read(&cx, 5, 0, 7).unwrap(), vec![0x5a; 7]);
                assert_pool_scrub_and_allocation_clean(&cx, &devices, built.pool_guid, None);
            }
        }
    }
}

#[test]
fn native_fsops_lifecycle_persists_metadata_and_reads_its_latest_txg() {
    let cx = Cx::for_testing();
    for (zpl_version, mirror_width, ashift) in [(4, 1, 9), (5, 2, 12)] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                mirror_width,
                ashift,
                image_bytes: 24 * 1024 * 1024,
                ..PoolFixtureSpec::default()
            },
        );
        let native_capacity = engine.storage_identity().asize;
        let native_free = engine.free_bytes();
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let mut scope = RequestScope::empty();
        let stats = fs.statfs(&cx, &mut scope, ROOT).unwrap();
        assert_eq!(stats.fragment_size, 1_u32 << ashift);
        assert_eq!(
            stats.blocks,
            native_capacity / u64::from(stats.fragment_size)
        );
        assert_eq!(
            stats.blocks_free,
            native_free / u64::from(stats.fragment_size)
        );
        let dir = fs
            .mkdir(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("work"),
                0o2750,
                1234,
                5678,
            )
            .unwrap();
        assert_eq!((dir.perm, dir.uid, dir.gid), (0o2750, 1234, 5678));
        let file = fs
            .create(
                &cx,
                &mut scope,
                dir.ino,
                OsStr::new("payload"),
                0o640,
                1234,
                9999,
            )
            .unwrap();
        assert_eq!((file.perm, file.uid, file.gid), (0o640, 1234, 5678));
        let nested = fs
            .mkdir(
                &cx,
                &mut scope,
                dir.ino,
                OsStr::new("inherited"),
                0o750,
                1234,
                9999,
            )
            .unwrap();
        assert_eq!((nested.perm, nested.gid), (0o2750, 5678));
        fs.rmdir(&cx, &mut scope, dir.ino, OsStr::new("inherited"))
            .unwrap();
        let before_killpriv = io_counts(&devices);
        assert!(
            !fs.removexattr(&cx, &mut scope, file.ino, "security.capability")
                .unwrap()
        );
        assert_eq!(io_counts(&devices), before_killpriv);
        assert_eq!(
            fs.write(&cx, &mut scope, file.ino, 3, b"payload").unwrap(),
            7
        );
        assert_eq!(read(&fs, &cx, file.ino), b"\0\0\0payload");
        assert_eq!(lookup(&fs, &cx, dir.ino, "payload").ino, file.ino);
        let linked = fs
            .link(&cx, &mut scope, file.ino, ROOT, OsStr::new("alias"))
            .unwrap();
        assert_eq!((linked.ino, linked.nlink), (file.ino, 2));
        fs.rename(
            &cx,
            &mut scope,
            dir.ino,
            OsStr::new("payload"),
            ROOT,
            OsStr::new("persisted"),
        )
        .unwrap();
        assert_eq!(lookup(&fs, &cx, ROOT, "persisted").ino, file.ino);
        fs.unlink(&cx, &mut scope, ROOT, OsStr::new("alias"))
            .unwrap();
        fs.rmdir(&cx, &mut scope, ROOT, OsStr::new("work")).unwrap();
        let resized = fs
            .setattr(
                &cx,
                &mut scope,
                file.ino,
                &SetAttrRequest {
                    size: Some(6),
                    ..SetAttrRequest::default()
                },
            )
            .unwrap();
        assert_eq!((resized.size, resized.nlink), (6, 1));
        assert_eq!(read(&fs, &cx, file.ino), b"\0\0\0pay");
        // The preceding lifecycle both allocates and reclaims storage, so its
        // net free-space delta need not be negative. Exercise allocation and
        // reclamation separately; a stale statfs result must fail both checks.
        let probe = create(&fs, &cx, ROOT, "allocation-probe");
        let before_allocation = fs.statfs(&cx, &mut scope, ROOT).unwrap().blocks_free;
        let payload = vec![0xA5; 1024 * 1024];
        assert_eq!(
            fs.write(&cx, &mut scope, probe.ino, 0, &payload).unwrap(),
            u32::try_from(payload.len()).unwrap()
        );
        let after_allocation = fs.statfs(&cx, &mut scope, ROOT).unwrap().blocks_free;
        assert!(
            after_allocation < before_allocation,
            "new data must consume native space: {before_allocation} -> {after_allocation}"
        );
        fs.unlink(&cx, &mut scope, ROOT, OsStr::new("allocation-probe"))
            .unwrap();
        let reported_free = fs.statfs(&cx, &mut scope, ROOT).unwrap().blocks_free;
        assert!(
            reported_free > after_allocation,
            "final unlink must release native data: {after_allocation} -> {reported_free}"
        );

        let before_rejected = io_counts(&devices);
        let token = fs.last_durable_token().unwrap().unwrap();
        let error = fs
            .setattr(
                &cx,
                &mut scope,
                file.ino,
                &SetAttrRequest {
                    size: Some(0),
                    mode: Some(0o777),
                    ..SetAttrRequest::default()
                },
            )
            .unwrap_err();
        assert_eq!(error.to_errno(), libc::EOPNOTSUPP);
        assert_eq!(io_counts(&devices), before_rejected);
        assert_eq!(fs.last_durable_token().unwrap().unwrap(), token);
        assert_eq!(read(&fs, &cx, file.ino), b"\0\0\0pay");
        let error = fs
            .setattr(
                &cx,
                &mut scope,
                file.ino,
                &SetAttrRequest {
                    size: Some(0),
                    mtime: Some(resized.mtime),
                    uid: Some(resized.uid + 1),
                    ..SetAttrRequest::default()
                },
            )
            .unwrap_err();
        assert_eq!(error.to_errno(), libc::EOPNOTSUPP);
        assert_eq!(io_counts(&devices), before_rejected);
        assert_eq!(read(&fs, &cx, file.ino), b"\0\0\0pay");
        fs.fsync(&cx, &mut scope, file.ino, 0, false).unwrap();
        fs.fsyncdir(&cx, &mut scope, ROOT, 0, false).unwrap();
        fs.flush_on_destroy(&cx).unwrap();
        drop(fs);

        for device in &devices {
            device.state.lock().unwrap().crash_drop_unsynced();
        }
        assert_pool_scrub_and_allocation_clean(
            &cx,
            &devices,
            POOL_GUID,
            Some(token.published_slot()),
        );
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let reopened = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        assert_eq!(
            reported_free,
            reopened.free_bytes() / u64::from(stats.fragment_size),
            "mounted statfs must match allocation reconstructed from durable media"
        );
        let fs = ZfsFs::with_writer(&cx, reopened, vec![b"data".to_vec()]).unwrap();
        assert_eq!(
            fs.statfs(&cx, &mut scope, ROOT).unwrap().blocks_free,
            reported_free
        );
        let persisted = lookup(&fs, &cx, ROOT, "persisted");
        assert_eq!(
            (persisted.perm, persisted.uid, persisted.gid),
            (0o640, 1234, 5678)
        );
        assert_eq!(read(&fs, &cx, persisted.ino), b"\0\0\0pay");
        assert_eq!(persisted.generation, file.generation);
        assert!(
            fs.lookup(&cx, &mut scope, ROOT, OsStr::new("work"))
                .is_err()
        );
    }
}

#[test]
fn native_setattr_persists_exact_times_and_size_together_without_changing_snapshots() {
    let cx = Cx::for_testing();
    let access_time = UNIX_EPOCH - Duration::new(1, 123_456_789);
    let modified_time = UNIX_EPOCH + Duration::new(4_100_000_000, 987_654_321);
    for (zpl_version, mirror_width, ashift, deadlist_mode, with_sa_spill) in [
        (4, 1, 9, DeadlistMode::Bpobj, false),
        (5, 2, 12, DeadlistMode::NativeDeadlist, true),
    ] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                mirror_width,
                ashift,
                deadlist_mode,
                with_sa_spill,
                with_sa_spill_timestamps: zpl_version == 5,
                user_accounting: true,
                image_bytes: 24 * 1024 * 1024,
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let mut scope = RequestScope::empty();
        let original = lookup(&fs, &cx, ROOT, "hello.txt");
        let original_bytes = read(&fs, &cx, original.ino);
        let control = lookup(&fs, &cx, ROOT, ".zfs");
        let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
        let snapshot = lookup(&fs, &cx, snapshots.ino, "before");
        let historical = lookup(&fs, &cx, snapshot.ino, "hello.txt");

        let updated = fs
            .setattr(
                &cx,
                &mut scope,
                original.ino,
                &SetAttrRequest {
                    atime: Some(access_time),
                    mtime: Some(modified_time),
                    ..SetAttrRequest::default()
                },
            )
            .unwrap();
        assert_eq!((updated.atime, updated.mtime), (access_time, modified_time));
        assert!(updated.ctime > original.ctime);
        assert_eq!(
            (
                updated.generation,
                updated.crtime,
                updated.size,
                updated.nlink
            ),
            (
                original.generation,
                original.crtime,
                original.size,
                original.nlink
            )
        );
        assert_eq!(
            (updated.perm, updated.uid, updated.gid),
            (original.perm, original.uid, original.gid)
        );
        assert_eq!(read(&fs, &cx, original.ino), original_bytes);
        assert_eq!(
            fs.last_durable_token().unwrap().unwrap().committed_txg(),
            INITIAL_TXG + 1
        );

        let directory = fs
            .setattr(
                &cx,
                &mut scope,
                ROOT,
                &SetAttrRequest {
                    atime: Some(access_time),
                    mtime: Some(modified_time),
                    ..SetAttrRequest::default()
                },
            )
            .unwrap();
        assert_eq!(
            (directory.atime, directory.mtime),
            (access_time, modified_time)
        );
        assert_eq!(lookup(&fs, &cx, ROOT, "hello.txt").ino, original.ino);

        let previous = fs.last_durable_token().unwrap().unwrap();
        let resized = fs
            .setattr(
                &cx,
                &mut scope,
                original.ino,
                &SetAttrRequest {
                    size: Some(8),
                    atime: Some(access_time),
                    mtime: Some(modified_time),
                    ..SetAttrRequest::default()
                },
            )
            .unwrap();
        assert_eq!(
            (resized.size, resized.atime, resized.mtime),
            (8, access_time, modified_time)
        );
        assert_eq!(read(&fs, &cx, original.ino), original_bytes[..8]);
        assert_eq!(
            fs.last_durable_token().unwrap().unwrap().committed_txg(),
            previous.committed_txg() + 1,
            "one compound request must publish one TXG"
        );

        let grown_size = original.size + 17;
        let grown = fs
            .setattr(
                &cx,
                &mut scope,
                original.ino,
                &SetAttrRequest {
                    size: Some(grown_size),
                    mtime: Some(modified_time),
                    ..SetAttrRequest::default()
                },
            )
            .unwrap();
        let mut expected = original_bytes[..8].to_vec();
        expected.resize(usize::try_from(grown_size).unwrap(), 0);
        assert_eq!(
            (grown.size, grown.atime, grown.mtime),
            (grown_size, access_time, modified_time)
        );
        assert_eq!(read(&fs, &cx, original.ino), expected);
        assert_eq!(read(&fs, &cx, historical.ino), original_bytes);
        let unchanged = fs.getattr(&cx, &mut scope, historical.ino).unwrap();
        assert_eq!(
            (unchanged.atime, unchanged.mtime, unchanged.ctime),
            (historical.atime, historical.mtime, historical.ctime)
        );
        let counts = io_counts(&devices);
        assert_eq!(
            fs.setattr(
                &cx,
                &mut scope,
                historical.ino,
                &SetAttrRequest {
                    mtime: Some(modified_time),
                    ..SetAttrRequest::default()
                }
            )
            .unwrap_err()
            .to_errno(),
            libc::EROFS
        );
        assert_eq!(io_counts(&devices), counts);
        let token = fs.last_durable_token().unwrap().unwrap();
        drop(fs);

        for device in &devices {
            device.state.lock().unwrap().crash_drop_unsynced();
        }
        assert_pool_scrub_and_allocation_clean(
            &cx,
            &devices,
            POOL_GUID,
            Some(token.published_slot()),
        );
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let reopened = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        let fs = ZfsFs::with_writer(&cx, reopened, vec![b"data".to_vec()]).unwrap();
        let persisted = lookup(&fs, &cx, ROOT, "hello.txt");
        assert_eq!(
            (persisted.size, persisted.atime, persisted.mtime),
            (grown_size, access_time, modified_time)
        );
        assert_eq!(persisted.generation, original.generation);
        assert_eq!(persisted.crtime, original.crtime);
        assert_eq!(read(&fs, &cx, persisted.ino), expected);
        let root = fs.getattr(&cx, &mut scope, ROOT).unwrap();
        assert_eq!((root.atime, root.mtime), (access_time, modified_time));
    }
}

#[test]
fn native_setattr_refuses_unsupported_compound_fields_before_any_mutation() {
    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            with_sa_spill: true,
            ..PoolFixtureSpec::default()
        },
    );
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let mut scope = RequestScope::empty();
    let original = lookup(&fs, &cx, ROOT, "hello.txt");
    let payload = read(&fs, &cx, original.ino);
    let counts = io_counts(&devices);
    for attrs in [
        SetAttrRequest {
            mode: Some(0o777),
            ..SetAttrRequest::default()
        },
        SetAttrRequest {
            uid: Some(original.uid + 1),
            ..SetAttrRequest::default()
        },
        SetAttrRequest {
            gid: Some(original.gid + 1),
            ..SetAttrRequest::default()
        },
    ] {
        let attrs = SetAttrRequest {
            size: Some(0),
            atime: Some(UNIX_EPOCH),
            mtime: Some(UNIX_EPOCH),
            ..attrs
        };
        assert_eq!(
            fs.setattr(&cx, &mut scope, original.ino, &attrs)
                .unwrap_err()
                .to_errno(),
            libc::EOPNOTSUPP
        );
        let after = fs.getattr(&cx, &mut scope, original.ino).unwrap();
        assert_eq!(
            (after.size, after.atime, after.mtime, after.ctime),
            (
                original.size,
                original.atime,
                original.mtime,
                original.ctime
            )
        );
        assert_eq!(read(&fs, &cx, original.ino), payload);
        assert_eq!(io_counts(&devices), counts);
        assert!(fs.last_durable_token().unwrap().is_none());
    }
    assert_eq!(
        fs.setattr(
            &cx,
            &mut scope,
            ROOT,
            &SetAttrRequest {
                size: Some(0),
                mtime: Some(UNIX_EPOCH),
                ..SetAttrRequest::default()
            }
        )
        .unwrap_err()
        .to_errno(),
        libc::EISDIR
    );
    assert_eq!(io_counts(&devices), counts);
    // Exact mode/owner values need no ACL or ownership mutation and can accompany times.
    let accepted = fs
        .setattr(
            &cx,
            &mut scope,
            original.ino,
            &SetAttrRequest {
                mode: Some(original.perm),
                uid: Some(original.uid),
                gid: Some(original.gid),
                mtime: Some(UNIX_EPOCH),
                ..SetAttrRequest::default()
            },
        )
        .unwrap();
    assert_eq!(accepted.mtime, UNIX_EPOCH);
    assert_eq!(read(&fs, &cx, original.ino), payload);
}

#[test]
fn native_setattr_obeys_native_immutable_readonly_and_append_flags() {
    let cx = Cx::for_testing();
    for (flags, mtime_allowed) in [
        (0x0000_0010_0000_0000, false), // ZFS_IMMUTABLE allows atime only.
        (0x0000_0001_0000_0000, true),  // ZFS_READONLY prohibits size changes.
        (0x0000_0040_0000_0000, true),  // ZFS_APPENDONLY prohibits truncation.
    ] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                deadlist_mode: DeadlistMode::NativeDeadlist,
                zpl_flags: BTreeMap::from([(4, flags)]),
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let mut scope = RequestScope::empty();
        let file = lookup(&fs, &cx, ROOT, "hello.txt");
        let payload = read(&fs, &cx, file.ino);
        let atime = UNIX_EPOCH + Duration::new(100, 1);
        let updated = fs
            .setattr(
                &cx,
                &mut scope,
                file.ino,
                &SetAttrRequest {
                    atime: Some(atime),
                    ..SetAttrRequest::default()
                },
            )
            .unwrap();
        assert_eq!((updated.atime, updated.mtime), (atime, file.mtime));
        let token = fs.last_durable_token().unwrap().unwrap();
        let counts = io_counts(&devices);
        assert_eq!(
            fs.setattr(
                &cx,
                &mut scope,
                file.ino,
                &SetAttrRequest {
                    size: Some(0),
                    mtime: Some(UNIX_EPOCH),
                    ..SetAttrRequest::default()
                }
            )
            .unwrap_err()
            .to_errno(),
            libc::EPERM
        );
        assert_eq!(io_counts(&devices), counts);
        assert_eq!(fs.last_durable_token().unwrap().unwrap(), token);
        let outcome = fs.setattr(
            &cx,
            &mut scope,
            file.ino,
            &SetAttrRequest {
                mtime: Some(UNIX_EPOCH),
                ..SetAttrRequest::default()
            },
        );
        if mtime_allowed {
            assert_eq!(outcome.unwrap().mtime, UNIX_EPOCH);
        } else {
            assert_eq!(outcome.unwrap_err().to_errno(), libc::EPERM);
            assert_eq!(io_counts(&devices), counts);
            assert_eq!(fs.last_durable_token().unwrap().unwrap(), token);
        }
        assert_eq!(read(&fs, &cx, file.ino), payload);
    }
}

#[test]
fn native_setattr_rejects_invalid_times_without_truncating_or_publishing() {
    let cx = Cx::for_testing();
    let (mut engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let dataset = [b"data".to_vec()];
    let valid = Timestamp {
        seconds: -1,
        nanos: 500_000_000,
    };
    let invalid = Timestamp {
        seconds: 1,
        nanos: 1_000_000_000,
    };
    let counts = io_counts(&devices);
    for (atime, mtime, ctime) in [
        (Some(invalid), None, valid),
        (None, Some(invalid), valid),
        (Some(valid), Some(valid), invalid),
    ] {
        let result = engine.set_attributes(
            &cx,
            &dataset,
            4,
            &ffs_zfs::ZfsSetAttr {
                size: Some(0),
                atime,
                mtime,
            },
            ctime,
            ZfsDataChecksum::Fletcher4,
        );
        assert!(matches!(result, ZfsTxOutcome::NotCommitted(_)));
        assert_eq!(engine.committed_txg(), INITIAL_TXG);
        assert!(!engine.requires_recovery());
        assert_eq!(io_counts(&devices), counts);
    }
    for attrs in [
        ffs_zfs::ZfsSetAttr::default(),
        ffs_zfs::ZfsSetAttr {
            size: Some(u64::MAX),
            ..ffs_zfs::ZfsSetAttr::default()
        },
    ] {
        let result =
            engine.set_attributes(&cx, &dataset, 4, &attrs, valid, ZfsDataChecksum::Fletcher4);
        assert!(matches!(result, ZfsTxOutcome::NotCommitted(ref error)
            if error.to_errno() == libc::EINVAL));
        assert_eq!(engine.committed_txg(), INITIAL_TXG);
        assert_eq!(io_counts(&devices), counts);
    }
    let mut mos = engine.open_read_objects(&cx).unwrap();
    let mut head = mos.zpl(&cx, &dataset).unwrap();
    assert_eq!(head.read(&cx, 4, 0, 8192).unwrap(), b"SNAPDATA".repeat(512));
    assert_eq!(
        head.stat(&cx, 4).unwrap().0.times,
        [Timestamp {
            seconds: 1_700_000_000,
            nanos: 0
        }; 4]
    );
}

#[test]
fn native_setattr_persistence_cuts_never_split_size_from_explicit_times() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let attrs = ffs_zfs::ZfsSetAttr {
        size: Some(8),
        atime: Some(Timestamp {
            seconds: -2,
            nanos: 876_543_211,
        }),
        mtime: Some(Timestamp {
            seconds: 4_100_000_000,
            nanos: 987_654_321,
        }),
    };
    let ctime = Timestamp {
        seconds: 1_715_000_300,
        nanos: 17,
    };
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        mirror_width: 2,
        with_sa_spill: true,
        deadlist_mode: DeadlistMode::NativeDeadlist,
        ..PoolFixtureSpec::default()
    });
    let probe_devices: Vec<_> = built
        .members
        .iter()
        .cloned()
        .map(FaultableMemberDevice::new)
        .collect();
    let mut probe = open_engine_on_devices(
        &cx,
        &probe_devices,
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    probe
        .set_attributes(&cx, &dataset, 4, &attrs, ctime, ZfsDataChecksum::Fletcher4)
        .into_result()
        .unwrap();
    let events = probe.persistence_events().to_vec();
    let first_publication = events
        .iter()
        .find(|event| matches!(event.stage, ZfsPersistenceStage::UberblockWrite { .. }))
        .unwrap()
        .seq;
    let durable = events
        .iter()
        .find(|event| event.stage == ZfsPersistenceStage::BeforeAcknowledge)
        .unwrap()
        .seq;
    for cut in events {
        for reorder in [false, true] {
            let devices: Vec<_> = built
                .members
                .iter()
                .cloned()
                .map(FaultableMemberDevice::new)
                .collect();
            let mut engine = open_engine_on_devices(
                &cx,
                &devices,
                default_write_opts(built.pool_guid, built.initial_slot),
            )
            .unwrap();
            let sequence = cut.seq;
            engine.with_fault_hook(move |event| {
                if event.seq == sequence {
                    Err(FfsError::Cancelled)
                } else {
                    Ok(())
                }
            });
            let result =
                engine.set_attributes(&cx, &dataset, 4, &attrs, ctime, ZfsDataChecksum::Fletcher4);
            if sequence <= first_publication {
                assert!(
                    matches!(result, ZfsTxOutcome::NotCommitted(_)),
                    "{:?}",
                    cut.stage
                );
            } else if sequence < durable {
                assert!(
                    matches!(result, ZfsTxOutcome::Uncertain { .. }),
                    "{:?}",
                    cut.stage
                );
            } else {
                assert!(result.is_committed(), "{:?}", cut.stage);
            }
            for device in &devices {
                let mut media = device.state.lock().unwrap();
                if reorder {
                    media.crash_reorder_and_drop_half_unsynced();
                } else {
                    media.crash_drop_unsynced();
                }
            }
            let leaves = devices
                .iter()
                .map(|device| {
                    let fresh = device.fresh_from_durable();
                    let len = fresh.len_bytes();
                    Leaf::from_device(&cx, Box::new(fresh), 0, len).unwrap()
                })
                .collect();
            let pool = Pool::from_leaves(leaves).unwrap();
            let mut mos = pool.import_objects(&cx, Some(built.pool_guid)).unwrap();
            assert!([INITIAL_TXG, INITIAL_TXG + 1].contains(&mos.txg));
            let committed = mos.txg == INITIAL_TXG + 1;
            if sequence <= first_publication {
                assert!(!committed);
            }
            if sequence >= durable {
                assert!(committed);
            }
            let mut head = mos.zpl(&cx, &dataset).unwrap();
            let metadata = head.stat(&cx, 4).unwrap().0;
            if committed {
                assert_eq!(metadata.size, 8);
                assert_eq!(
                    metadata.times[..3],
                    [attrs.atime.unwrap(), attrs.mtime.unwrap(), ctime]
                );
                assert_eq!(head.read(&cx, 4, 0, 8192).unwrap(), b"SNAPDATA");
            } else {
                assert_eq!(metadata.size, built.snap_hello_expected.len() as u64);
                assert_eq!(
                    metadata.times,
                    [Timestamp {
                        seconds: 1_700_000_000,
                        nanos: 0
                    }; 4]
                );
                assert_eq!(
                    head.read(&cx, 4, 0, 8192).unwrap(),
                    built.snap_hello_expected
                );
            }
            let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
            assert_eq!(
                snapshot.stat(&cx, 4).unwrap().0.times,
                [Timestamp {
                    seconds: 1_700_000_000,
                    nanos: 0
                }; 4]
            );
            assert_eq!(
                snapshot.read(&cx, 4, 0, 8192).unwrap(),
                built.snap_hello_expected
            );
            assert_pool_scrub_and_allocation_clean(&cx, &devices, built.pool_guid, None);
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn native_mknod_fsops_preserves_device_ids_and_special_file_namespace_lifecycle() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let cases = [
        ("pipe", 0o010_640, u32::MAX, Kind::Fifo, FileType::Fifo, 0),
        (
            "socket",
            0o140_640,
            u32::MAX,
            Kind::Socket,
            FileType::Socket,
            0,
        ),
        (
            "char",
            0o020_640,
            0x1230_0845,
            Kind::CharDevice,
            FileType::CharDevice,
            0x0081_2345,
        ),
        (
            "block",
            0o060_640,
            u32::MAX,
            Kind::BlockDevice,
            FileType::BlockDevice,
            0xffff_ffff,
        ),
        (
            "whiteout",
            0o020_600,
            0,
            Kind::CharDevice,
            FileType::CharDevice,
            0,
        ),
    ];
    for (zpl_version, mirror_width, ashift) in [(4, 1, 9), (5, 2, 12)] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                mirror_width,
                ashift,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                user_accounting: true,
                image_bytes: 24 * 1024 * 1024,
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, dataset.to_vec()).unwrap();
        let mut scope = RequestScope::empty();
        let directory = fs
            .mkdir(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("nodes"),
                0o2750,
                1234,
                5678,
            )
            .unwrap();
        let mut created = Vec::new();
        for (name, mode, rdev, kind, file_type, native_rdev) in cases {
            let before = fs.last_durable_token().unwrap().unwrap();
            let attr = fs
                .mknod(
                    &cx,
                    &mut scope,
                    directory.ino,
                    OsStr::new(name),
                    mode,
                    rdev,
                    1234,
                    9999,
                )
                .unwrap();
            let expected_rdev = if matches!(kind, Kind::CharDevice | Kind::BlockDevice) {
                rdev
            } else {
                0
            };
            assert_eq!(attr.kind, file_type);
            assert_eq!((attr.perm, attr.uid, attr.gid), (mode & 0o7777, 1234, 5678));
            assert_eq!(
                (attr.nlink, attr.size, attr.blocks, attr.rdev),
                (1, 0, 0, expected_rdev)
            );
            assert_eq!(lookup(&fs, &cx, directory.ino, name), attr);
            assert_eq!(
                fs.last_durable_token().unwrap().unwrap().committed_txg(),
                before.committed_txg() + 1
            );
            assert!(
                fs.readdir(&cx, &mut scope, directory.ino, 0)
                    .unwrap()
                    .iter()
                    .any(|entry| entry.name == name.as_bytes()
                        && entry.ino == attr.ino
                        && entry.kind == file_type)
            );
            let counts = io_counts(&devices);
            assert_eq!(
                fs.mknod(
                    &cx,
                    &mut scope,
                    directory.ino,
                    OsStr::new(name),
                    mode,
                    rdev,
                    1234,
                    5678,
                )
                .unwrap_err()
                .to_errno(),
                libc::EEXIST
            );
            assert_eq!(io_counts(&devices), counts);
            let alias = format!("alias-{name}");
            let linked = fs
                .link(&cx, &mut scope, attr.ino, ROOT, OsStr::new(&alias))
                .unwrap();
            assert_eq!(
                (linked.ino, linked.generation, linked.nlink),
                (attr.ino, attr.generation, 2)
            );
            assert_eq!((linked.kind, linked.rdev), (file_type, expected_rdev));
            let moved = format!("moved-{name}");
            fs.rename(
                &cx,
                &mut scope,
                directory.ino,
                OsStr::new(name),
                ROOT,
                OsStr::new(&moved),
            )
            .unwrap();
            assert_eq!(
                lookup(&fs, &cx, ROOT, &moved),
                lookup(&fs, &cx, ROOT, &alias)
            );
            created.push((moved, alias, attr, kind, native_rdev));
        }
        let control = lookup(&fs, &cx, ROOT, ".zfs");
        let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
        let before = lookup(&fs, &cx, snapshots.ino, "before");
        let counts = io_counts(&devices);
        assert_eq!(
            fs.mknod(
                &cx,
                &mut scope,
                before.ino,
                OsStr::new("forbidden"),
                0o010_600,
                0,
                0,
                0,
            )
            .unwrap_err()
            .to_errno(),
            libc::EROFS
        );
        assert_eq!(io_counts(&devices), counts);
        let token = fs.last_durable_token().unwrap().unwrap();
        drop(fs);
        for device in &devices {
            device.state.lock().unwrap().crash_drop_unsynced();
        }
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let engine = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        for (name, _, original, kind, native_rdev) in &created {
            let object = head.resolve(&cx, format!("/{name}").as_bytes()).unwrap();
            let metadata = head.stat(&cx, object).unwrap().0;
            assert_eq!(metadata.kind, *kind);
            assert_eq!(
                (metadata.rdev, metadata.links, metadata.size),
                (*native_rdev, 2, 0)
            );
            assert_eq!(metadata.mode & 0o7777, u64::from(original.perm));
            assert_eq!(metadata.generation, original.generation);
            assert_ne!(metadata.flags & 0x4, 0);
            let node = native_zpl_file_dnode(&cx, &engine, &fresh[0], &dataset, object);
            assert!(native_plain_leaf_pointers(&fresh[0], &node).is_empty());
            if zpl_version == 4 {
                let raw = node.bonus();
                assert_eq!(u16::from_le_bytes(raw[188..190].try_into().unwrap()), 1);
                let bytes = u32::from_le_bytes(raw[184..188].try_into().unwrap()) as usize;
                let count = u16::from_le_bytes(raw[190..192].try_into().unwrap());
                let acl = ffs_ondisk::zfs_zpl::acl::NativeAcl::parse_v1(
                    &raw[192..192 + bytes],
                    u64::from(count),
                    Endian::Little,
                )
                .unwrap();
                assert!(acl.is_trivial());
                assert_eq!(
                    acl.ownership_mode(*kind, metadata.mode, metadata.uid, metadata.gid)
                        .0,
                    metadata.mode
                );
            }
        }
        let reopened = ZfsFs::with_writer(&cx, engine, dataset.to_vec()).unwrap();
        for (name, alias_name, original, _, _) in created {
            let attr = lookup(&reopened, &cx, ROOT, &name);
            assert_eq!(attr, lookup(&reopened, &cx, ROOT, &alias_name));
            assert_eq!(
                (
                    attr.kind,
                    attr.rdev,
                    attr.generation,
                    attr.crtime,
                    attr.uid,
                    attr.gid
                ),
                (
                    original.kind,
                    original.rdev,
                    original.generation,
                    original.crtime,
                    1234,
                    5678
                )
            );
            let changed = reopened
                .setattr(
                    &cx,
                    &mut scope,
                    attr.ino,
                    &SetAttrRequest {
                        mode: Some(0o600),
                        ..SetAttrRequest::default()
                    },
                )
                .unwrap();
            assert_eq!(
                (changed.kind, changed.rdev, changed.perm),
                (attr.kind, attr.rdev, 0o600)
            );
            reopened
                .unlink(&cx, &mut scope, ROOT, OsStr::new(&name))
                .unwrap();
            let alias = lookup(&reopened, &cx, ROOT, &alias_name);
            assert_eq!((alias.ino, alias.nlink), (attr.ino, 1));
            reopened
                .unlink(&cx, &mut scope, ROOT, OsStr::new(&alias_name))
                .unwrap();
            assert!(reopened.getattr(&cx, &mut scope, attr.ino).is_err());
        }
        reopened
            .rmdir(&cx, &mut scope, ROOT, OsStr::new("nodes"))
            .unwrap();
        let live = lookup(&reopened, &cx, ROOT, "hello.txt");
        assert_eq!(read(&reopened, &cx, live.ino), b"SNAPDATA".repeat(512));
        let token = reopened.last_durable_token().unwrap().unwrap();
        assert_pool_scrub_and_allocation_clean(
            &cx,
            &fresh,
            POOL_GUID,
            Some(token.published_slot()),
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn native_mknod_rejects_invalid_requests_and_protected_parents_without_writes() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_000_330,
        nanos: 31,
    };
    let (mut engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    for mode in [0, 0o100_600, 0o040_700, 0o120_777, 0o170_600] {
        assert_native_write_refused(&mut engine, &devices, libc::EINVAL, |writer| {
            writer.create_special_file(&cx, &dataset, 2, b"refused", mode, 0, 0, 0, timestamp)
        });
    }
    assert_native_write_refused(&mut engine, &devices, libc::EOVERFLOW, |writer| {
        writer.create_special_file(
            &cx,
            &dataset,
            2,
            b"refused",
            0o020_600,
            1_u64 << 32,
            0,
            0,
            timestamp,
        )
    });
    assert_native_write_refused(&mut engine, &devices, libc::EINVAL, |writer| {
        writer.create_special_file(
            &cx,
            &dataset,
            2,
            b"refused",
            0o010_600,
            0,
            0,
            0,
            Timestamp {
                seconds: 1,
                nanos: 1_000_000_000,
            },
        )
    });
    for (parent, name, errno) in [
        (4, b"node".as_slice(), libc::ENOTDIR),
        (2, b"hello.txt".as_slice(), libc::EEXIST),
        (2, b"bad/name".as_slice(), libc::EINVAL),
    ] {
        assert_native_write_refused(&mut engine, &devices, errno, |writer| {
            writer.create_special_file(&cx, &dataset, parent, name, 0o010_600, 0, 0, 0, timestamp)
        });
    }
    let fs = ZfsFs::with_writer(&cx, engine, dataset.to_vec()).unwrap();
    let mut scope = RequestScope::empty();
    let counts = io_counts(&devices);
    for mode in [0, 0o100_600, 0o040_700, 0o120_777, 0o170_600] {
        assert_eq!(
            fs.mknod(&cx, &mut scope, ROOT, OsStr::new("refused"), mode, 0, 0, 0,)
                .unwrap_err()
                .to_errno(),
            libc::EINVAL
        );
        assert_eq!(io_counts(&devices), counts);
        assert!(fs.last_durable_token().unwrap().is_none());
    }
    for (spec, errno) in [
        (
            PoolFixtureSpec {
                zpl_flags: BTreeMap::from([(2, 1 << 36)]),
                ..PoolFixtureSpec::default()
            },
            libc::EPERM,
        ),
        (
            PoolFixtureSpec {
                zpl_version: 4,
                zpl_flags: BTreeMap::from([(2, 0x2)]),
                ..PoolFixtureSpec::default()
            },
            libc::EOPNOTSUPP,
        ),
        (
            PoolFixtureSpec {
                zpl_flags: BTreeMap::from([(2, 0x2)]),
                ..PoolFixtureSpec::default()
            },
            libc::EOPNOTSUPP,
        ),
        (
            PoolFixtureSpec {
                zpl_flags: BTreeMap::from([(2, 1 << 46)]),
                ..PoolFixtureSpec::default()
            },
            libc::EOPNOTSUPP,
        ),
        (
            PoolFixtureSpec {
                root_properties: vec![(b"readonly", 1)],
                ..PoolFixtureSpec::default()
            },
            libc::EROFS,
        ),
    ] {
        let (mut engine, devices) = writer_fixture(&cx, &spec);
        assert_native_write_refused(&mut engine, &devices, errno, |writer| {
            writer.create_special_file(
                &cx,
                &dataset,
                2,
                b"refused",
                0o020_600,
                0x0010_0003,
                0,
                0,
                timestamp,
            )
        });
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn native_mknod_persistence_cuts_publish_complete_device_metadata_or_no_node() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_000_335,
        nanos: 37,
    };
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        mirror_width: 2,
        deadlist_mode: DeadlistMode::NativeDeadlist,
        user_accounting: true,
        ..PoolFixtureSpec::default()
    });
    let probe_devices: Vec<_> = built
        .members
        .iter()
        .cloned()
        .map(FaultableMemberDevice::new)
        .collect();
    let mut probe = open_engine_on_devices(
        &cx,
        &probe_devices,
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    probe
        .create_special_file(
            &cx,
            &dataset,
            2,
            b"atomic-device",
            0o020_640,
            0x0081_2345,
            1234,
            5678,
            timestamp,
        )
        .into_result()
        .unwrap();
    let events = probe.persistence_events().to_vec();
    let first_publication = events
        .iter()
        .find(|event| matches!(event.stage, ZfsPersistenceStage::UberblockWrite { .. }))
        .unwrap()
        .seq;
    let durable = events
        .iter()
        .find(|event| event.stage == ZfsPersistenceStage::BeforeAcknowledge)
        .unwrap()
        .seq;
    for cut in events {
        for reorder in [false, true] {
            let devices: Vec<_> = built
                .members
                .iter()
                .cloned()
                .map(FaultableMemberDevice::new)
                .collect();
            let mut engine = open_engine_on_devices(
                &cx,
                &devices,
                default_write_opts(built.pool_guid, built.initial_slot),
            )
            .unwrap();
            let sequence = cut.seq;
            engine.with_fault_hook(move |event| {
                if event.seq == sequence {
                    Err(FfsError::Cancelled)
                } else {
                    Ok(())
                }
            });
            let result = engine.create_special_file(
                &cx,
                &dataset,
                2,
                b"atomic-device",
                0o020_640,
                0x0081_2345,
                1234,
                5678,
                timestamp,
            );
            if sequence <= first_publication {
                assert!(
                    matches!(result, ZfsTxOutcome::NotCommitted(_)),
                    "{:?}",
                    cut.stage
                );
            } else if sequence < durable {
                assert!(
                    matches!(result, ZfsTxOutcome::Uncertain { .. }),
                    "{:?}",
                    cut.stage
                );
            } else {
                assert!(result.is_committed(), "{:?}", cut.stage);
            }
            for device in &devices {
                let mut media = device.state.lock().unwrap();
                if reorder {
                    media.crash_reorder_and_drop_half_unsynced();
                } else {
                    media.crash_drop_unsynced();
                }
            }
            let leaves = devices
                .iter()
                .map(|device| {
                    let fresh = device.fresh_from_durable();
                    let len = fresh.len_bytes();
                    Leaf::from_device(&cx, Box::new(fresh), 0, len).unwrap()
                })
                .collect();
            let pool = Pool::from_leaves(leaves).unwrap();
            let mut mos = pool.import_objects(&cx, Some(built.pool_guid)).unwrap();
            assert!([INITIAL_TXG, INITIAL_TXG + 1].contains(&mos.txg));
            let committed = mos.txg == INITIAL_TXG + 1;
            if sequence <= first_publication {
                assert!(!committed);
            }
            if sequence >= durable {
                assert!(committed);
            }
            let mut head = mos.zpl(&cx, &dataset).unwrap();
            if committed {
                let object = head.resolve(&cx, b"/atomic-device").unwrap();
                let metadata = head.stat(&cx, object).unwrap().0;
                assert_eq!(metadata.kind, Kind::CharDevice);
                assert_eq!(
                    (metadata.mode, metadata.links, metadata.size, metadata.rdev),
                    (0o020_640, 1, 0, 0x0081_2345)
                );
                assert_eq!(
                    (metadata.uid, metadata.gid, metadata.parent),
                    (1234, 5678, 2)
                );
                assert_eq!(metadata.times, [timestamp; 4]);
                assert_ne!(metadata.flags & 0x4, 0);
            } else {
                assert_eq!(
                    head.resolve(&cx, b"/atomic-device").unwrap_err().to_errno(),
                    libc::ENOENT
                );
            }
            let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
            assert_eq!(
                snapshot
                    .resolve(&cx, b"/atomic-device")
                    .unwrap_err()
                    .to_errno(),
                libc::ENOENT
            );
            assert_eq!(
                snapshot.read(&cx, 4, 0, 8192).unwrap(),
                built.snap_hello_expected
            );
            assert_pool_scrub_and_allocation_clean(&cx, &devices, built.pool_guid, None);
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn native_symlink_targets_persist_inline_and_in_data_with_namespace_lifecycle() {
    let cx = Cx::for_testing();
    for (zpl_version, mirror_width, ashift) in [(4, 1, 9), (5, 2, 12)] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                mirror_width,
                ashift,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                with_sa_spill: zpl_version == 5,
                user_accounting: true,
                image_bytes: 24 * 1024 * 1024,
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let mut scope = RequestScope::empty();
        let directory = fs
            .mkdir(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("links"),
                0o2750,
                1234,
                5678,
            )
            .unwrap();
        let targets = [
            b".".to_vec(),
            vec![b'a'; 56],
            vec![b'b'; 57],
            vec![b'c'; 4095],
            vec![b'.', b'/', 0xff, b'/', 0xfe],
        ];
        let mut created = Vec::new();
        for (index, target) in targets.into_iter().enumerate() {
            let name = format!("link-{index}");
            let previous = fs.last_durable_token().unwrap().unwrap();
            let link = fs
                .symlink(
                    &cx,
                    &mut scope,
                    directory.ino,
                    OsStr::new(&name),
                    Path::new(OsStr::from_bytes(&target)),
                    1234,
                    9999,
                )
                .unwrap();
            assert_eq!(link.kind, FileType::Symlink);
            assert_eq!(
                (link.perm, link.uid, link.gid, link.nlink),
                (0o777, 1234, 5678, 1)
            );
            assert_eq!(link.size, u64::try_from(target.len()).unwrap());
            if target.len() <= 56 {
                assert_eq!(link.blocks, 0);
            } else {
                assert!(link.blocks > 0);
            }
            assert_eq!(fs.readlink(&cx, &mut scope, link.ino).unwrap(), target);
            assert_eq!(lookup(&fs, &cx, directory.ino, &name), link);
            assert_eq!(
                fs.last_durable_token().unwrap().unwrap().committed_txg(),
                previous.committed_txg() + 1
            );
            assert!(
                fs.readdir(&cx, &mut scope, directory.ino, 0)
                    .unwrap()
                    .iter()
                    .any(|entry| entry.name == name.as_bytes()
                        && entry.ino == link.ino
                        && entry.kind == FileType::Symlink)
            );
            let counts = io_counts(&devices);
            let token = fs.last_durable_token().unwrap().unwrap();
            assert_eq!(
                fs.symlink(
                    &cx,
                    &mut scope,
                    directory.ino,
                    OsStr::new(&name),
                    Path::new("different-target"),
                    0,
                    0,
                )
                .unwrap_err()
                .to_errno(),
                libc::EEXIST
            );
            assert_eq!(io_counts(&devices), counts);
            assert_eq!(fs.last_durable_token().unwrap().unwrap(), token);
            // link(2) aliases the symlink itself, even for dangling and relative
            // targets. Both directory entries must retain the native symlink tag.
            let alias_name = format!("alias-{index}");
            let alias = fs
                .link(&cx, &mut scope, link.ino, ROOT, OsStr::new(&alias_name))
                .unwrap();
            assert_eq!(
                (alias.ino, alias.generation, alias.nlink),
                (link.ino, link.generation, 2)
            );
            assert_eq!(alias.kind, FileType::Symlink);
            assert_eq!(lookup(&fs, &cx, ROOT, &alias_name), alias);
            assert_eq!(fs.readlink(&cx, &mut scope, alias.ino).unwrap(), target);
            let retained_name = format!("kept-{index}");
            fs.rename(
                &cx,
                &mut scope,
                directory.ino,
                OsStr::new(&name),
                directory.ino,
                OsStr::new(&retained_name),
            )
            .unwrap();
            let retained = lookup(&fs, &cx, directory.ino, &retained_name);
            assert_eq!(
                (retained.ino, retained.generation),
                (link.ino, link.generation)
            );
            assert_eq!(fs.readlink(&cx, &mut scope, retained.ino).unwrap(), target);
            created.push((retained_name, alias_name, target, retained));
        }
        let control = lookup(&fs, &cx, ROOT, ".zfs");
        let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
        let before = lookup(&fs, &cx, snapshots.ino, "before");
        assert_eq!(
            fs.lookup(&cx, &mut scope, before.ino, OsStr::new("links"))
                .unwrap_err()
                .to_errno(),
            libc::ENOENT
        );
        let counts = io_counts(&devices);
        assert_eq!(
            fs.symlink(
                &cx,
                &mut scope,
                before.ino,
                OsStr::new("forbidden"),
                Path::new("target"),
                0,
                0,
            )
            .unwrap_err()
            .to_errno(),
            libc::EROFS
        );
        assert_eq!(io_counts(&devices), counts);
        let historical = lookup(&fs, &cx, before.ino, "hello.txt");
        assert_eq!(read(&fs, &cx, historical.ino), b"SNAPDATA".repeat(512));
        let token = fs.last_durable_token().unwrap().unwrap();
        drop(fs);
        for device in &devices {
            device.state.lock().unwrap().crash_drop_unsynced();
        }
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let engine = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        let reopened = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let directory = lookup(&reopened, &cx, ROOT, "links");
        for (name, alias_name, target, original) in created {
            let link = lookup(&reopened, &cx, directory.ino, &name);
            let alias = lookup(&reopened, &cx, ROOT, &alias_name);
            assert_eq!(alias, link);
            assert_eq!(alias.nlink, 2);
            assert_eq!(
                (
                    link.kind,
                    link.size,
                    link.generation,
                    link.crtime,
                    link.uid,
                    link.gid
                ),
                (
                    original.kind,
                    original.size,
                    original.generation,
                    original.crtime,
                    1234,
                    5678
                )
            );
            assert_eq!(
                reopened.readlink(&cx, &mut scope, link.ino).unwrap(),
                target
            );
            reopened
                .unlink(&cx, &mut scope, directory.ino, OsStr::new(&name))
                .unwrap();
            let remaining = lookup(&reopened, &cx, ROOT, &alias_name);
            assert_eq!((remaining.ino, remaining.nlink), (link.ino, 1));
            assert_eq!(
                reopened.readlink(&cx, &mut scope, remaining.ino).unwrap(),
                target
            );
            reopened
                .unlink(&cx, &mut scope, ROOT, OsStr::new(&alias_name))
                .unwrap();
            assert!(reopened.getattr(&cx, &mut scope, link.ino).is_err());
        }
        reopened
            .rmdir(&cx, &mut scope, ROOT, OsStr::new("links"))
            .unwrap();
        let live = lookup(&reopened, &cx, ROOT, "hello.txt");
        assert_eq!(read(&reopened, &cx, live.ino), b"SNAPDATA".repeat(512));
        let token = reopened.last_durable_token().unwrap().unwrap();
        assert_pool_scrub_and_allocation_clean(
            &cx,
            &fresh,
            POOL_GUID,
            Some(token.published_slot()),
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn native_symlink_creation_refuses_invalid_targets_and_parent_restrictions_without_writes() {
    let cx = Cx::for_testing();
    let timestamp = Timestamp {
        seconds: 1_715_000_310,
        nanos: 19,
    };
    let dataset = [b"data".to_vec()];
    let (mut engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    for (target, time, errno) in [
        (Vec::new(), timestamp, libc::ENOENT),
        (b"has\0nul".to_vec(), timestamp, libc::EINVAL),
        (vec![b'x'; 4096], timestamp, libc::ENAMETOOLONG),
        (
            b"target".to_vec(),
            Timestamp {
                seconds: 1,
                nanos: 1_000_000_000,
            },
            libc::EINVAL,
        ),
    ] {
        assert_native_write_refused(&mut engine, &devices, errno, |writer| {
            writer.create_symlink(
                &cx,
                &dataset,
                2,
                b"refused",
                &target,
                0,
                0,
                time,
                ZfsDataChecksum::Fletcher4,
            )
        });
    }
    let fs = ZfsFs::with_writer(&cx, engine, dataset.to_vec()).unwrap();
    let mut scope = RequestScope::empty();
    let counts = io_counts(&devices);
    for (target, errno) in [
        (Vec::new(), libc::ENOENT),
        (b"has\0nul".to_vec(), libc::EINVAL),
        (vec![b'x'; 4096], libc::ENAMETOOLONG),
    ] {
        assert_eq!(
            fs.symlink(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("refused"),
                Path::new(OsStr::from_bytes(&target)),
                0,
                0,
            )
            .unwrap_err()
            .to_errno(),
            errno
        );
        assert_eq!(io_counts(&devices), counts);
        assert!(fs.last_durable_token().unwrap().is_none());
    }
    assert_eq!(
        fs.lookup(&cx, &mut scope, ROOT, OsStr::new("refused"))
            .unwrap_err()
            .to_errno(),
        libc::ENOENT
    );

    for (spec, errno) in [
        (
            PoolFixtureSpec {
                zpl_flags: BTreeMap::from([(2, 0x0000_0010_0000_0000)]),
                ..PoolFixtureSpec::default()
            },
            libc::EPERM,
        ),
        (
            PoolFixtureSpec {
                zpl_flags: BTreeMap::from([(2, 0x0000_4000_0000_0000)]),
                ..PoolFixtureSpec::default()
            },
            libc::EOPNOTSUPP,
        ),
        (
            PoolFixtureSpec {
                root_properties: vec![(b"readonly", 1)],
                ..PoolFixtureSpec::default()
            },
            libc::EROFS,
        ),
    ] {
        let (mut engine, devices) = writer_fixture(&cx, &spec);
        assert_native_write_refused(&mut engine, &devices, errno, |writer| {
            writer.create_symlink(
                &cx,
                &dataset,
                2,
                b"refused",
                b"target",
                0,
                0,
                timestamp,
                ZfsDataChecksum::Fletcher4,
            )
        });
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn native_symlink_persistence_cuts_publish_complete_target_or_no_link() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let target = vec![b'x'; 4095];
    let timestamp = Timestamp {
        seconds: 1_715_000_320,
        nanos: 23,
    };
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        mirror_width: 2,
        with_sa_spill: true,
        deadlist_mode: DeadlistMode::NativeDeadlist,
        user_accounting: true,
        ..PoolFixtureSpec::default()
    });
    let probe_devices: Vec<_> = built
        .members
        .iter()
        .cloned()
        .map(FaultableMemberDevice::new)
        .collect();
    let mut probe = open_engine_on_devices(
        &cx,
        &probe_devices,
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    probe
        .create_symlink(
            &cx,
            &dataset,
            2,
            b"atomic-link",
            &target,
            1234,
            5678,
            timestamp,
            ZfsDataChecksum::Sha256,
        )
        .into_result()
        .unwrap();
    let events = probe.persistence_events().to_vec();
    let first_publication = events
        .iter()
        .find(|event| matches!(event.stage, ZfsPersistenceStage::UberblockWrite { .. }))
        .unwrap()
        .seq;
    let durable = events
        .iter()
        .find(|event| event.stage == ZfsPersistenceStage::BeforeAcknowledge)
        .unwrap()
        .seq;
    for cut in events {
        for reorder in [false, true] {
            let devices: Vec<_> = built
                .members
                .iter()
                .cloned()
                .map(FaultableMemberDevice::new)
                .collect();
            let mut engine = open_engine_on_devices(
                &cx,
                &devices,
                default_write_opts(built.pool_guid, built.initial_slot),
            )
            .unwrap();
            let sequence = cut.seq;
            engine.with_fault_hook(move |event| {
                if event.seq == sequence {
                    Err(FfsError::Cancelled)
                } else {
                    Ok(())
                }
            });
            let result = engine.create_symlink(
                &cx,
                &dataset,
                2,
                b"atomic-link",
                &target,
                1234,
                5678,
                timestamp,
                ZfsDataChecksum::Sha256,
            );
            if sequence <= first_publication {
                assert!(
                    matches!(result, ZfsTxOutcome::NotCommitted(_)),
                    "{:?}",
                    cut.stage
                );
            } else if sequence < durable {
                assert!(
                    matches!(result, ZfsTxOutcome::Uncertain { .. }),
                    "{:?}",
                    cut.stage
                );
            } else {
                assert!(result.is_committed(), "{:?}", cut.stage);
            }
            for device in &devices {
                let mut media = device.state.lock().unwrap();
                if reorder {
                    media.crash_reorder_and_drop_half_unsynced();
                } else {
                    media.crash_drop_unsynced();
                }
            }
            let leaves = devices
                .iter()
                .map(|device| {
                    let fresh = device.fresh_from_durable();
                    let len = fresh.len_bytes();
                    Leaf::from_device(&cx, Box::new(fresh), 0, len).unwrap()
                })
                .collect();
            let pool = Pool::from_leaves(leaves).unwrap();
            let mut mos = pool.import_objects(&cx, Some(built.pool_guid)).unwrap();
            assert!([INITIAL_TXG, INITIAL_TXG + 1].contains(&mos.txg));
            let committed = mos.txg == INITIAL_TXG + 1;
            if sequence <= first_publication {
                assert!(!committed);
            }
            if sequence >= durable {
                assert!(committed);
            }
            let mut head = mos.zpl(&cx, &dataset).unwrap();
            if committed {
                let object = head.resolve(&cx, b"/atomic-link").unwrap();
                let metadata = head.stat(&cx, object).unwrap().0;
                assert_eq!(metadata.kind, ffs_ondisk::zfs_zpl::Kind::Symlink);
                assert_eq!(
                    (metadata.mode, metadata.links, metadata.size),
                    (0o120_777, 1, 4095)
                );
                assert_eq!((metadata.uid, metadata.gid), (1234, 5678));
                assert_eq!(metadata.times, [timestamp; 4]);
                assert_eq!(head.readlink(&cx, object).unwrap(), target);
            } else {
                assert_eq!(
                    head.resolve(&cx, b"/atomic-link").unwrap_err().to_errno(),
                    libc::ENOENT
                );
            }
            let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
            assert_eq!(
                snapshot
                    .resolve(&cx, b"/atomic-link")
                    .unwrap_err()
                    .to_errno(),
                libc::ENOENT
            );
            assert_eq!(
                snapshot.read(&cx, 4, 0, 8192).unwrap(),
                built.snap_hello_expected
            );
            assert_pool_scrub_and_allocation_clean(&cx, &devices, built.pool_guid, None);
        }
    }
}

#[test]
fn reused_native_objects_get_new_inodes_and_old_directory_cookies_fail_closed() {
    let cx = Cx::for_testing();
    let (engine, _devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let mut scope = RequestScope::empty();
    let old = create(&fs, &cx, ROOT, "old");
    fs.write(&cx, &mut scope, old.ino, 0, b"old private content")
        .unwrap();
    let page = fs.readdir(&cx, &mut scope, ROOT, 0).unwrap();
    let cookie = page.last().unwrap().offset;
    assert!(i64::try_from(cookie).is_ok());
    fs.unlink(&cx, &mut scope, ROOT, OsStr::new("old")).unwrap();
    let new = create(&fs, &cx, ROOT, "new");
    assert_ne!(new.ino, old.ino);
    assert_ne!(new.generation, old.generation);
    fs.write(&cx, &mut scope, new.ino, 0, b"new independent content")
        .unwrap();
    assert_eq!(read(&fs, &cx, new.ino), b"new independent content");
    assert_eq!(
        fs.read(&cx, &mut scope, old.ino, 0, 1024)
            .unwrap_err()
            .to_errno(),
        libc::ESTALE
    );
    assert_eq!(
        fs.write(&cx, &mut scope, old.ino, 0, b"wrong object")
            .unwrap_err()
            .to_errno(),
        libc::ESTALE
    );
    assert_eq!(
        fs.readdir(&cx, &mut scope, ROOT, cookie)
            .unwrap_err()
            .to_errno(),
        libc::ESTALE
    );
    assert!(
        fs.readdir(&cx, &mut scope, ROOT, 0)
            .unwrap()
            .iter()
            .any(|entry| entry.name == b"new")
    );
}

#[test]
fn directory_moves_refresh_cached_parents_and_no_replace_is_atomic() {
    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let mut scope = RequestScope::empty();
    let left = fs
        .mkdir(&cx, &mut scope, ROOT, OsStr::new("left"), 0o755, 0, 0)
        .unwrap();
    let right = fs
        .mkdir(&cx, &mut scope, ROOT, OsStr::new("right"), 0o755, 0, 0)
        .unwrap();
    let nested = fs
        .mkdir(&cx, &mut scope, left.ino, OsStr::new("nested"), 0o700, 0, 0)
        .unwrap();
    let child = create(&fs, &cx, nested.ino, "child");
    fs.write(&cx, &mut scope, child.ino, 0, b"inside moved directory")
        .unwrap();
    assert_eq!(lookup(&fs, &cx, nested.ino, "..").ino, left.ino);
    fs.rename(
        &cx,
        &mut scope,
        left.ino,
        OsStr::new("nested"),
        right.ino,
        OsStr::new("nested"),
    )
    .unwrap();
    assert_eq!(lookup(&fs, &cx, right.ino, "nested").ino, nested.ino);
    assert_eq!(lookup(&fs, &cx, nested.ino, "..").ino, right.ino);
    assert_eq!(
        read(&fs, &cx, lookup(&fs, &cx, nested.ino, "child").ino),
        b"inside moved directory"
    );
    let other = create(&fs, &cx, ROOT, "other");
    let target = create(&fs, &cx, ROOT, "target");
    let before = io_counts(&devices);
    assert_eq!(
        fs.rename2(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("other"),
            ROOT,
            OsStr::new("target"),
            libc::RENAME_NOREPLACE
        )
        .unwrap_err()
        .to_errno(),
        libc::EEXIST
    );
    assert_eq!(io_counts(&devices), before);
    assert_eq!(lookup(&fs, &cx, ROOT, "other").ino, other.ino);
    assert_eq!(lookup(&fs, &cx, ROOT, "target").ino, target.ino);
}

#[test]
fn create_and_open_handles_retain_replaced_files_until_the_last_release() {
    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let mut scope = RequestScope::empty();
    assert!(fs.requires_stateful_open());
    let (file, created_handle, _) = fs
        .create_open(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("open"),
            0o640,
            1234,
            5678,
            libc::O_CREAT | libc::O_RDWR,
        )
        .unwrap();
    assert_ne!(created_handle, 0);
    fs.write(&cx, &mut scope, file.ino, 0, b"still open")
        .unwrap();
    let (handle, _) = fs.open(&cx, &mut scope, file.ino, libc::O_RDWR).unwrap();
    assert_ne!(handle, 0);
    assert_ne!(handle, created_handle);
    release(&fs, &cx, file.ino, created_handle);
    fs.link(&cx, &mut scope, file.ino, ROOT, OsStr::new("another-link"))
        .unwrap();
    fs.unlink(&cx, &mut scope, ROOT, OsStr::new("another-link"))
        .unwrap();
    let replacement = create(&fs, &cx, ROOT, "replacement");
    fs.write(&cx, &mut scope, replacement.ino, 0, b"replacement bytes")
        .unwrap();
    fs.rename(
        &cx,
        &mut scope,
        ROOT,
        OsStr::new("replacement"),
        ROOT,
        OsStr::new("open"),
    )
    .unwrap();
    assert_eq!(lookup(&fs, &cx, ROOT, "open").ino, replacement.ino);
    assert_eq!(fs.getattr(&cx, &mut scope, file.ino).unwrap().nlink, 0);
    assert_eq!(read(&fs, &cx, file.ino), b"still open");
    fs.write(&cx, &mut scope, file.ino, 0, b"after move")
        .unwrap();
    assert_eq!(read(&fs, &cx, file.ino), b"after move");
    assert_eq!(read(&fs, &cx, replacement.ino), b"replacement bytes");
    release(&fs, &cx, file.ino, handle);

    // FUSE's legacy oracle counts cached LOOKUP references. A closed file must
    // remain removable even while its old inode is present in the kernel cache.
    fs.install_open_handle_oracle(Arc::new(|_| 1));
    assert_eq!(lookup(&fs, &cx, ROOT, "open").ino, replacement.ino);
    assert!(fs.getattr(&cx, &mut scope, file.ino).is_err());
    assert_eq!(
        fs.flush(&cx, &mut scope, file.ino, handle, 0)
            .unwrap_err()
            .to_errno(),
        libc::EBADF
    );
    assert_eq!(
        fs.release(
            &cx,
            &mut scope,
            ReleaseRequest {
                ino: file.ino,
                fh: handle,
                flags: libc::O_RDWR,
                lock_owner: None,
                flush: false,
            }
        )
        .unwrap_err()
        .to_errno(),
        libc::EBADF
    );
    fs.unlink(&cx, &mut scope, ROOT, OsStr::new("open"))
        .unwrap();
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
}

#[test]
fn symlink_replacement_retains_open_regular_data_and_refuses_orphan_relink() {
    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let mut scope = RequestScope::empty();
    let old = create(&fs, &cx, ROOT, "destination");
    fs.write(&cx, &mut scope, old.ino, 0, b"old payload")
        .unwrap();
    let (handle, _) = fs.open(&cx, &mut scope, old.ino, libc::O_RDWR).unwrap();
    let link = fs
        .symlink(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("source-link"),
            Path::new("target/location"),
            1234,
            5678,
        )
        .unwrap();

    fs.rename(
        &cx,
        &mut scope,
        ROOT,
        OsStr::new("source-link"),
        ROOT,
        OsStr::new("destination"),
    )
    .unwrap();
    let replacement = lookup(&fs, &cx, ROOT, "destination");
    assert_eq!(replacement.ino, link.ino);
    assert_eq!(replacement.kind, FileType::Symlink);
    assert_eq!(
        fs.readlink(&cx, &mut scope, replacement.ino).unwrap(),
        b"target/location"
    );
    assert!(matches!(
        fs.lookup(&cx, &mut scope, ROOT, OsStr::new("source-link")),
        Err(FfsError::NotFound(_))
    ));
    assert_eq!(fs.getattr(&cx, &mut scope, old.ino).unwrap().nlink, 0);
    assert_eq!(read(&fs, &cx, old.ino), b"old payload");
    fs.write(&cx, &mut scope, old.ino, 0, b"new payload")
        .unwrap();
    assert_eq!(read(&fs, &cx, old.ino), b"new payload");

    // A queued zero-link object cannot be resurrected while its orphan record
    // still authorizes reclamation on final release.
    let counts = io_counts(&devices);
    let token = fs.last_durable_token().unwrap().unwrap();
    assert_eq!(
        fs.link(&cx, &mut scope, old.ino, ROOT, OsStr::new("resurrected"))
            .unwrap_err()
            .to_errno(),
        libc::ENOENT
    );
    assert_eq!(io_counts(&devices), counts);
    assert_eq!(fs.last_durable_token().unwrap().unwrap(), token);
    assert!(matches!(
        fs.lookup(&cx, &mut scope, ROOT, OsStr::new("resurrected")),
        Err(FfsError::NotFound(_))
    ));

    release(&fs, &cx, old.ino, handle);
    assert!(fs.getattr(&cx, &mut scope, old.ino).is_err());
    assert_eq!(lookup(&fs, &cx, ROOT, "destination").ino, link.ino);
    assert_eq!(
        fs.readlink(&cx, &mut scope, link.ino).unwrap(),
        b"target/location"
    );
    assert!(
        !fs.finalize_unlinked_inode(&cx, &mut scope, old.ino)
            .unwrap()
    );
    fs.unlink(&cx, &mut scope, ROOT, OsStr::new("destination"))
        .unwrap();
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
}

#[test]
fn unlinked_open_files_survive_name_reuse_and_restart_reclaims_only_the_orphan() {
    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    for zpl_version in [4, 5] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                mirror_width: 2,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                user_accounting: true,
                image_bytes: 24 * 1024 * 1024,
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
        let mut scope = RequestScope::empty();
        let old = lookup(&fs, &cx, ROOT, "hello.txt");
        let original = read(&fs, &cx, old.ino);
        let (first, _) = fs.open(&cx, &mut scope, old.ino, libc::O_RDWR).unwrap();
        let (second, _) = fs.open(&cx, &mut scope, old.ino, libc::O_RDWR).unwrap();
        fs.unlink(&cx, &mut scope, ROOT, OsStr::new("hello.txt"))
            .unwrap();
        assert!(matches!(
            fs.lookup(&cx, &mut scope, ROOT, OsStr::new("hello.txt")),
            Err(FfsError::NotFound(_))
        ));
        assert_eq!(fs.getattr(&cx, &mut scope, old.ino).unwrap().nlink, 0);
        assert_eq!(read(&fs, &cx, old.ino), original);
        release(&fs, &cx, old.ino, first);
        let replacement = create(&fs, &cx, ROOT, "hello.txt");
        assert_ne!(old.ino, replacement.ino);
        fs.write(&cx, &mut scope, replacement.ino, 0, b"new name")
            .unwrap();
        let orphan_mtime = UNIX_EPOCH + Duration::new(1_715_000_333, 987_654_321);
        let truncated = fs
            .setattr(
                &cx,
                &mut scope,
                old.ino,
                &SetAttrRequest {
                    size: Some(0),
                    mtime: Some(orphan_mtime),
                    ..SetAttrRequest::default()
                },
            )
            .unwrap();
        assert_eq!((truncated.size, truncated.nlink), (0, 0));
        assert_eq!(truncated.mtime, orphan_mtime);
        assert_eq!(truncated.generation, old.generation);
        fs.write(&cx, &mut scope, old.ino, 0, b"unlinked but still open")
            .unwrap();
        assert_eq!(read(&fs, &cx, old.ino), b"unlinked but still open");
        assert_eq!(read(&fs, &cx, replacement.ino), b"new name");
        fs.fsync(&cx, &mut scope, old.ino, second, false).unwrap();
        let token = fs.last_durable_token().unwrap().unwrap();
        drop(fs); // Process death: no final RELEASE, only the durable native queue survives.
        for device in &devices {
            device.state.lock().unwrap().crash_drop_unsynced();
        }
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let engine = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        let pending = engine.pending_unlinks(&cx, &dataset).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].generation, old.generation);
        let mut mos = engine.open_read_objects(&cx).unwrap();
        let mut head = mos.zpl(&cx, &dataset).unwrap();
        assert_eq!(
            head.read(&cx, pending[0].object, 0, 4096).unwrap(),
            b"unlinked but still open"
        );
        let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
        assert_eq!(
            snapshot.read(&cx, pending[0].object, 0, 8192).unwrap(),
            original
        );

        let recovered = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
        assert_eq!(
            read(
                &recovered,
                &cx,
                lookup(&recovered, &cx, ROOT, "hello.txt").ino
            ),
            b"new name"
        );
        let recovered_token = recovered.last_durable_token().unwrap().unwrap();
        assert!(recovered_token.committed_txg() > token.committed_txg());
        drop(recovered);
        let engine = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, recovered_token.published_slot()),
        )
        .unwrap();
        assert_eq!(
            engine.pending_unlinks(&cx, &dataset).unwrap(),
            [] as [ffs_zfs::ZfsUnlinkedObject; 0]
        );
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        assert!(head.stat(&cx, pending[0].object).is_err());
        let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
        assert_eq!(
            snapshot.read(&cx, pending[0].object, 0, 8192).unwrap(),
            original
        );
        assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, None);
    }
}

#[test]
fn cancelled_or_failed_last_release_keeps_durable_reclamation_retryable() {
    let cx = Cx::for_testing();
    for cancelled_release in [true, false] {
        let (engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let mut scope = RequestScope::empty();
        let (file, handle, _) = fs
            .create_open(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("deferred"),
                0o600,
                0,
                0,
                libc::O_RDWR,
            )
            .unwrap();
        fs.write(&cx, &mut scope, file.ino, 0, b"recoverable")
            .unwrap();
        fs.unlink(&cx, &mut scope, ROOT, OsStr::new("deferred"))
            .unwrap();
        let token = fs.last_durable_token().unwrap().unwrap();
        let release_cx = Cx::for_testing();
        if cancelled_release {
            release_cx.cancel_with(
                asupersync::types::CancelKind::User,
                Some("last release cancelled"),
            );
        } else {
            let call_index = devices[0].write_calls();
            devices[0].set_fault(DeviceFault::FailWriteOnCall { call_index });
        }
        let error = fs
            .release(
                &release_cx,
                &mut scope,
                ReleaseRequest {
                    ino: file.ino,
                    fh: handle,
                    flags: libc::O_RDWR,
                    lock_owner: None,
                    flush: false,
                },
            )
            .unwrap_err();
        assert_eq!(
            error.to_errno(),
            if cancelled_release {
                libc::EINTR
            } else {
                libc::EIO
            }
        );
        assert_eq!(fs.last_durable_token().unwrap().unwrap(), token);
        assert_eq!(read(&fs, &cx, file.ino), b"recoverable");
        assert_eq!(
            fs.flush(&cx, &mut scope, file.ino, handle, 0)
                .unwrap_err()
                .to_errno(),
            libc::EBADF
        );
        devices[0].set_fault(DeviceFault::None);
        fs.sync_fs(&cx, &mut scope).unwrap();
        assert!(fs.getattr(&cx, &mut scope, file.ino).is_err());
        assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
    }
}

#[test]
fn invalid_create_open_flags_are_rejected_before_namespace_mutation() {
    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let mut scope = RequestScope::empty();
    let before = io_counts(&devices);
    for (flags, expected) in [
        (libc::O_ACCMODE, libc::EINVAL),
        (libc::O_DIRECTORY, libc::ENOTDIR),
    ] {
        assert_eq!(
            fs.create_open(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new("rejected"),
                0o600,
                0,
                0,
                flags
            )
            .unwrap_err()
            .to_errno(),
            expected
        );
        assert!(
            fs.lookup(&cx, &mut scope, ROOT, OsStr::new("rejected"))
                .is_err()
        );
    }
    assert_eq!(io_counts(&devices), before);
    assert!(fs.last_durable_token().unwrap().is_none());
}

#[test]
fn failed_release_still_drops_the_backend_lifetime_pin() {
    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let mut scope = RequestScope::empty();
    let (file, handle, _) = fs
        .create_open(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("cancelled-release"),
            0o600,
            0,
            0,
            libc::O_RDWR,
        )
        .unwrap();
    let cancelled = Cx::for_testing();
    cancelled.cancel_with(
        asupersync::types::CancelKind::User,
        Some("release cancelled"),
    );
    assert!(matches!(
        fs.begin_request_scope(&cancelled, RequestOp::Create),
        Err(FfsError::Cancelled)
    ));
    let mut release_scope = fs
        .begin_request_scope(&cancelled, RequestOp::Release)
        .unwrap();
    assert!(matches!(
        fs.release(
            &cancelled,
            &mut release_scope,
            ReleaseRequest {
                ino: file.ino,
                fh: handle,
                flags: libc::O_RDWR,
                lock_owner: None,
                flush: false,
            }
        ),
        Err(FfsError::Cancelled)
    ));
    fs.end_request_scope(&cancelled, RequestOp::Release, release_scope)
        .unwrap();
    fs.unlink(&cx, &mut scope, ROOT, OsStr::new("cancelled-release"))
        .unwrap();

    let (file, handle, _) = fs
        .create_open(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("failed-flush"),
            0o600,
            0,
            0,
            libc::O_RDWR,
        )
        .unwrap();
    let sync_index = devices[0].state.lock().unwrap().sync_calls;
    devices[0].set_fault(DeviceFault::FailSyncOnCall { sync_index });
    assert!(
        fs.release(
            &cx,
            &mut scope,
            ReleaseRequest {
                ino: file.ino,
                fh: handle,
                flags: libc::O_RDWR,
                lock_owner: None,
                flush: true,
            }
        )
        .is_err()
    );
    devices[0].set_fault(DeviceFault::None);
    fs.unlink(&cx, &mut scope, ROOT, OsStr::new("failed-flush"))
        .unwrap();
    assert_eq!(
        fs.release(
            &cx,
            &mut scope,
            ReleaseRequest {
                ino: file.ino,
                fh: handle,
                flags: libc::O_RDWR,
                lock_owner: None,
                flush: false,
            }
        )
        .unwrap_err()
        .to_errno(),
        libc::EBADF
    );
}

#[test]
fn removed_directory_references_cannot_operate_on_a_reused_native_object() {
    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let mut scope = RequestScope::empty();
    let old = fs
        .mkdir(&cx, &mut scope, ROOT, OsStr::new("old"), 0o700, 0, 0)
        .unwrap();
    fs.readdir(&cx, &mut scope, old.ino, 0).unwrap();
    let pinned = Arc::new(AtomicBool::new(true));
    let observed = Arc::clone(&pinned);
    let old_ino = old.ino;
    fs.install_open_handle_oracle(Arc::new(move |ino| {
        u64::from(ino == old_ino && observed.load(Ordering::SeqCst))
    }));
    fs.rmdir(&cx, &mut scope, ROOT, OsStr::new("old")).unwrap();
    assert_eq!(fs.getattr(&cx, &mut scope, old.ino).unwrap().nlink, 0);
    assert_eq!(fs.readdir(&cx, &mut scope, old.ino, 0).unwrap().len(), 2);
    assert_eq!(lookup(&fs, &cx, old.ino, "..").ino, ROOT);
    pinned.store(false, Ordering::SeqCst);
    assert!(fs.finalize_unlinked_inode(&cx, &mut scope, old.ino).unwrap());
    let new = fs
        .mkdir(&cx, &mut scope, ROOT, OsStr::new("new"), 0o750, 0, 0)
        .unwrap();
    assert_ne!(new.ino, old.ino);
    assert_ne!(new.generation, old.generation);
    let before = io_counts(&devices);
    assert!(fs.readdir(&cx, &mut scope, old.ino, 0).is_err());
    assert!(
        fs.create(
            &cx,
            &mut scope,
            old.ino,
            OsStr::new("wrong-directory"),
            0o600,
            0,
            0
        )
        .is_err()
    );
    assert_eq!(io_counts(&devices), before);
    assert!(
        fs.lookup(&cx, &mut scope, new.ino, OsStr::new("wrong-directory"))
            .is_err()
    );
    assert_eq!(lookup(&fs, &cx, new.ino, "..").ino, ROOT);
}

#[test]
fn writable_head_keeps_named_snapshots_immutable_and_read_only() {
    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let mut scope = RequestScope::empty();
    let head = lookup(&fs, &cx, ROOT, "hello.txt");
    let control = lookup(&fs, &cx, ROOT, ".zfs");
    let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
    let before = lookup(&fs, &cx, snapshots.ino, "before");
    let historical = lookup(&fs, &cx, before.ino, "hello.txt");
    let original = read(&fs, &cx, historical.ino);
    assert_eq!(original, b"SNAPDATA".repeat(512));
    assert_eq!(historical.perm & 0o222, 0);
    fs.write(&cx, &mut scope, head.ino, 0, b"changed live bytes")
        .unwrap();
    fs.setattr(
        &cx,
        &mut scope,
        head.ino,
        &SetAttrRequest {
            size: Some(18),
            ..SetAttrRequest::default()
        },
    )
    .unwrap();
    assert_eq!(read(&fs, &cx, head.ino), b"changed live bytes");
    assert_eq!(read(&fs, &cx, historical.ino), original);
    let counts = io_counts(&devices);
    assert_eq!(
        fs.write(&cx, &mut scope, historical.ino, 0, b"forbidden")
            .unwrap_err()
            .to_errno(),
        libc::EROFS
    );
    assert_eq!(
        fs.removexattr(&cx, &mut scope, historical.ino, "security.capability")
            .unwrap_err()
            .to_errno(),
        libc::EROFS
    );
    assert_eq!(
        fs.create(
            &cx,
            &mut scope,
            before.ino,
            OsStr::new("forbidden"),
            0o600,
            0,
            0
        )
        .unwrap_err()
        .to_errno(),
        libc::EROFS
    );
    assert_eq!(
        fs.link(
            &cx,
            &mut scope,
            historical.ino,
            ROOT,
            OsStr::new("forbidden")
        )
        .unwrap_err()
        .to_errno(),
        libc::EROFS
    );
    assert_eq!(
        fs.rename(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("hello.txt"),
            before.ino,
            OsStr::new("forbidden")
        )
        .unwrap_err()
        .to_errno(),
        libc::EROFS
    );
    assert_eq!(io_counts(&devices), counts);
    let token = fs.last_durable_token().unwrap().unwrap();
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, Some(token.published_slot()));
}

type SnapshotTransportPins = Arc<Mutex<BTreeMap<InodeNumber, u64>>>;

fn snapshot_transport_pins(fs: &ZfsFs) -> SnapshotTransportPins {
    let pins = Arc::new(Mutex::new(BTreeMap::new()));
    let observed = Arc::clone(&pins);
    fs.install_open_handle_oracle(Arc::new(move |ino| {
        observed.lock().unwrap().get(&ino).copied().unwrap_or(0)
    }));
    pins
}

fn assert_snapshot_transport_pin_blocks_destruction(
    fs: &ZfsFs,
    cx: &Cx,
    devices: &[FaultableMemberDevice],
    name: &[u8],
) {
    let before_io = io_counts(devices);
    let before_token = fs
        .last_durable_token()
        .unwrap()
        .map(|token| (token.committed_txg(), token.published_slot()));
    let before_durable: Vec<_> = devices
        .iter()
        .map(|device| blake3::hash(&device.durable_snapshot()))
        .collect();
    for defer in [false, true] {
        assert_eq!(
            fs.destroy_snapshot(cx, name, defer)
                .unwrap_err()
                .to_errno(),
            libc::EBUSY,
            "kernel references must block normal and deferred reclamation"
        );
        assert_eq!(io_counts(devices), before_io);
        assert_eq!(
            fs.last_durable_token()
                .unwrap()
                .map(|token| (token.committed_txg(), token.published_slot())),
            before_token
        );
        for (device, expected) in devices.iter().zip(&before_durable) {
            assert_eq!(blake3::hash(&device.durable_snapshot()), *expected);
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn snapshot_lookup_reply_pins_bridge_kernel_reference_publication() {
    let cx = Cx::for_testing();
    for (zpl_version, mirror_width, ashift) in [(4, 1, 9), (5, 2, 12)] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                mirror_width,
                ashift,
                image_bytes: 32 * 1024 * 1024,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let mut scope = RequestScope::empty();
        let transport = snapshot_transport_pins(&fs);
        let head = lookup(&fs, &cx, ROOT, "hello.txt");
        let old_bytes = vec![0x39; 65_536];
        let new_bytes = vec![0xA2; 65_536];
        fs.write(&cx, &mut scope, head.ino, 0, &old_bytes).unwrap();
        fs.create_snapshot(&cx, b"pending").unwrap();
        let control = lookup(&fs, &cx, ROOT, ".zfs");
        let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
        let snapshot = lookup(&fs, &cx, snapshots.ino, "pending");
        let historical_dir = lookup(&fs, &cx, snapshot.ino, "sub");
        let historical = lookup(&fs, &cx, snapshot.ino, "hello.txt");
        fs.write(&cx, &mut scope, head.ino, 0, &new_bytes).unwrap();

        // Exercise the precise pause after backend attributes were returned,
        // before the transport publishes its LOOKUP/READDIRPLUS reference.
        for attr in [&snapshot, &historical_dir, &historical] {
            let first = fs.pin_lookup_inode(&cx, attr).unwrap();
            let second = fs.pin_lookup_inode(&cx, &historical).unwrap();
            assert!(transport.lock().unwrap().is_empty());
            assert_snapshot_transport_pin_blocks_destruction(&fs, &cx, &devices, b"pending");
            assert_eq!(read(&fs, &cx, historical.ino), old_bytes);
            drop(first);
            assert_snapshot_transport_pin_blocks_destruction(&fs, &cx, &devices, b"pending");

            // Kernel reference publication happens before the reply guard is
            // dropped. Neither side of this handoff permits reclamation.
            transport.lock().unwrap().insert(historical.ino, 1);
            drop(second);
            assert_snapshot_transport_pin_blocks_destruction(&fs, &cx, &devices, b"pending");
            transport.lock().unwrap().remove(&historical.ino);
        }

        // Head/control observations do not pin any individual snapshot.
        let root = fs.getattr(&cx, &mut scope, ROOT).unwrap();
        let _root_pin = fs.pin_lookup_inode(&cx, &root).unwrap();
        let _head_pin = fs.pin_lookup_inode(&cx, &head).unwrap();
        let _control_pin = fs.pin_lookup_inode(&cx, &control).unwrap();
        let _catalog_pin = fs.pin_lookup_inode(&cx, &snapshots).unwrap();
        let free_before = fs.statfs(&cx, &mut scope, ROOT).unwrap().blocks_free;
        fs.destroy_snapshot(&cx, b"pending", false).unwrap();
        assert!(fs.statfs(&cx, &mut scope, ROOT).unwrap().blocks_free > free_before);
        assert_eq!(read(&fs, &cx, head.ino), new_bytes);
        let token = fs.last_durable_token().unwrap().unwrap();
        assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, Some(token.published_slot()));

        drop(fs);
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let engine = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        let mut objects = engine.open_read_objects(&cx).unwrap();
        let dataset = [b"data".to_vec()];
        assert!(
            objects
                .snapshots(&cx, &dataset)
                .unwrap()
                .iter()
                .all(|snapshot| snapshot.name != b"pending")
        );
        let mut view = objects.zpl(&cx, &dataset).unwrap();
        let object = view.resolve(&cx, b"/hello.txt").unwrap();
        assert_eq!(view.read(&cx, object, 0, 65_536).unwrap(), new_bytes);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn snapshot_lookup_reply_rejects_destroyed_or_mismatched_identity_without_pins() {
    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            mirror_width: 2,
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let control = lookup(&fs, &cx, ROOT, ".zfs");
    let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
    let snapshot = lookup(&fs, &cx, snapshots.ino, "before");
    let historical_dir = lookup(&fs, &cx, snapshot.ino, "sub");
    let historical = lookup(&fs, &cx, snapshot.ino, "hello.txt");
    let before_io = io_counts(&devices);
    let before_media: Vec<_> = devices
        .iter()
        .map(|device| blake3::hash(&device.durable_snapshot()))
        .collect();
    let mut wrong_generation = historical.clone();
    wrong_generation.generation = wrong_generation.generation.wrapping_add(1);
    let mut wrong_kind = historical.clone();
    wrong_kind.kind = FileType::Directory;
    for attr in [&wrong_generation, &wrong_kind] {
        assert_eq!(
            fs.pin_lookup_inode(&cx, attr).unwrap_err().to_errno(),
            libc::ESTALE
        );
    }
    let cancelled = Cx::for_testing();
    cancelled.cancel_with(
        asupersync::types::CancelKind::User,
        Some("cancel snapshot reply admission"),
    );
    assert!(matches!(
        fs.pin_lookup_inode(&cancelled, &snapshot),
        Err(FfsError::Cancelled)
    ));
    assert_eq!(io_counts(&devices), before_io);
    for (device, expected) in devices.iter().zip(&before_media) {
        assert_eq!(blake3::hash(&device.durable_snapshot()), *expected);
    }

    // Destruction wins the gap between returning attributes and admission:
    // the late reply must fail, rather than grant a reference to freed storage.
    fs.destroy_snapshot(&cx, b"before", false).unwrap();
    let destroyed_io = io_counts(&devices);
    let destroyed_token = fs.last_durable_token().unwrap().unwrap();
    for attr in [&snapshot, &historical_dir, &historical] {
        assert_eq!(
            fs.pin_lookup_inode(&cx, attr).unwrap_err().to_errno(),
            libc::ESTALE
        );
    }
    assert_eq!(io_counts(&devices), destroyed_io);
    assert_eq!(
        fs.last_durable_token().unwrap().unwrap().committed_txg(),
        destroyed_token.committed_txg()
    );

    fs.create_snapshot(&cx, b"before").unwrap();
    let replacement = lookup(&fs, &cx, snapshots.ino, "before");
    assert_ne!(replacement.ino, snapshot.ino);
    for attr in [&snapshot, &historical_dir, &historical] {
        assert_eq!(
            fs.pin_lookup_inode(&cx, attr).unwrap_err().to_errno(),
            libc::ESTALE
        );
    }
    let replacement_pin = fs.pin_lookup_inode(&cx, &replacement).unwrap();
    assert_snapshot_transport_pin_blocks_destruction(&fs, &cx, &devices, b"before");
    drop(replacement_pin);
    // Failed, stale and cancelled admissions must leave no phantom pin on the
    // name's replacement or the old snapshot identity.
    fs.destroy_snapshot(&cx, b"before", false).unwrap();
    let token = fs.last_durable_token().unwrap().unwrap();
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, Some(token.published_slot()));
}

#[test]
fn snapshot_lookup_reply_pins_follow_rename_and_release_after_cancellation() {
    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let control = lookup(&fs, &cx, ROOT, ".zfs");
    let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
    let snapshot = lookup(&fs, &cx, snapshots.ino, "before");
    let historical = lookup(&fs, &cx, snapshot.ino, "hello.txt");
    let original = read(&fs, &cx, historical.ino);
    let root_pin = fs.pin_lookup_inode(&cx, &snapshot).unwrap();
    let reply_cx = Cx::for_testing();
    let file_pin = fs.pin_lookup_inode(&reply_cx, &historical).unwrap();

    fs.rename_snapshot(&cx, b"before", b"renamed").unwrap();
    assert_eq!(lookup(&fs, &cx, snapshots.ino, "renamed").ino, snapshot.ino);
    assert_snapshot_transport_pin_blocks_destruction(&fs, &cx, &devices, b"renamed");
    fs.create_snapshot(&cx, b"before").unwrap();
    let replacement = lookup(&fs, &cx, snapshots.ino, "before");
    assert_ne!(replacement.ino, snapshot.ino);
    fs.destroy_snapshot(&cx, b"before", false).unwrap();
    assert_eq!(read(&fs, &cx, historical.ino), original);

    drop(root_pin);
    assert_snapshot_transport_pin_blocks_destruction(&fs, &cx, &devices, b"renamed");
    reply_cx.cancel_with(
        asupersync::types::CancelKind::User,
        Some("cancel after snapshot reply admission"),
    );
    assert!(matches!(
        fs.pin_lookup_inode(&reply_cx, &historical),
        Err(FfsError::Cancelled)
    ));
    assert_snapshot_transport_pin_blocks_destruction(&fs, &cx, &devices, b"renamed");
    // A dropped reply (including a full READDIRPLUS buffer) releases its
    // temporary pin without I/O or a cancellable backend call.
    let before_drop = io_counts(&devices);
    drop(file_pin);
    assert_eq!(io_counts(&devices), before_drop);
    fs.destroy_snapshot(&cx, b"renamed", false).unwrap();
    assert_eq!(
        fs.pin_lookup_inode(&cx, &historical).unwrap_err().to_errno(),
        libc::ESTALE
    );
    let token = fs.last_durable_token().unwrap().unwrap();
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, Some(token.published_slot()));
}

#[test]
#[allow(clippy::too_many_lines)]
fn snapshot_destroy_transport_pins_follow_guid_across_rename_and_name_reuse() {
    let cx = Cx::for_testing();
    for (zpl_version, mirror_width, ashift) in [(4, 1, 9), (5, 2, 12)] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                mirror_width,
                ashift,
                image_bytes: 32 * 1024 * 1024,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let mut scope = RequestScope::empty();
        let pins = snapshot_transport_pins(&fs);
        let head_dir = lookup(&fs, &cx, ROOT, "sub");
        let head_file = create(&fs, &cx, head_dir.ino, "payload");
        let old_bytes = vec![0x35; 65_536];
        let new_bytes = vec![0xA6; 65_536];
        fs.write(&cx, &mut scope, head_file.ino, 0, &old_bytes)
            .unwrap();
        fs.create_snapshot(&cx, b"retained").unwrap();
        let control = lookup(&fs, &cx, ROOT, ".zfs");
        let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
        let snapshot = lookup(&fs, &cx, snapshots.ino, "retained");
        let historical_dir = lookup(&fs, &cx, snapshot.ino, "sub");
        let historical = lookup(&fs, &cx, historical_dir.ino, "payload");

        // No backend OPEN occurs: directory handles, cwd and zero-message
        // opens remain reachable through kernel lookup references alone.
        for inode in [snapshot.ino, historical_dir.ino, historical.ino] {
            pins.lock().unwrap().insert(inode, 1);
            assert_snapshot_transport_pin_blocks_destruction(&fs, &cx, &devices, b"retained");
            assert_eq!(read(&fs, &cx, historical.ino), old_bytes);
            pins.lock().unwrap().remove(&inode);
        }
        pins.lock().unwrap().insert(historical_dir.ino, 2);
        pins.lock().unwrap().insert(historical.ino, 1);
        fs.create_snapshot(&cx, b"unrelated").unwrap();
        fs.write(&cx, &mut scope, head_file.ino, 0, &new_bytes)
            .unwrap();
        fs.destroy_snapshot(&cx, b"unrelated", false).unwrap();
        assert_eq!(read(&fs, &cx, head_file.ino), new_bytes);
        assert_eq!(read(&fs, &cx, historical.ino), old_bytes);
        assert!(
            fs.readdir(&cx, &mut scope, historical_dir.ino, 0)
                .unwrap()
                .iter()
                .any(|entry| entry.name == b"payload")
        );

        fs.rename_snapshot(&cx, b"retained", b"renamed")
            .unwrap();
        assert_eq!(lookup(&fs, &cx, snapshots.ino, "renamed").ino, snapshot.ino);
        assert_snapshot_transport_pin_blocks_destruction(&fs, &cx, &devices, b"renamed");
        fs.create_snapshot(&cx, b"retained").unwrap();
        let replacement = lookup(&fs, &cx, snapshots.ino, "retained");
        assert_ne!(replacement.ino, snapshot.ino);
        let replacement_dir = lookup(&fs, &cx, replacement.ino, "sub");
        let replacement_file = lookup(&fs, &cx, replacement_dir.ino, "payload");
        assert_eq!(read(&fs, &cx, replacement_file.ino), new_bytes);
        fs.destroy_snapshot(&cx, b"retained", false).unwrap();

        // A partial FORGET cannot release the directory or a different inode's
        // reference. Only the complete last-reference release permits reclaim.
        pins.lock().unwrap().insert(historical_dir.ino, 1);
        assert_snapshot_transport_pin_blocks_destruction(&fs, &cx, &devices, b"renamed");
        pins.lock().unwrap().remove(&historical_dir.ino);
        assert!(
            !fs.finalize_unlinked_inode(&cx, &mut scope, historical_dir.ino)
                .unwrap()
        );
        assert_snapshot_transport_pin_blocks_destruction(&fs, &cx, &devices, b"renamed");
        pins.lock().unwrap().remove(&historical.ino);
        assert!(
            !fs.finalize_unlinked_inode(&cx, &mut scope, historical.ino)
                .unwrap()
        );
        let before_free = fs.statfs(&cx, &mut scope, ROOT).unwrap().blocks_free;
        fs.destroy_snapshot(&cx, b"renamed", false).unwrap();
        assert!(fs.statfs(&cx, &mut scope, ROOT).unwrap().blocks_free > before_free);
        for stale in [snapshot.ino, historical_dir.ino, historical.ino] {
            assert!(matches!(
                fs.getattr(&cx, &mut scope, stale),
                Err(FfsError::NotFound(_))
            ));
        }
        assert_eq!(read(&fs, &cx, head_file.ino), new_bytes);

        // A late reference to the destroyed GUID cannot pin a newly created
        // snapshot that happens to reuse its catalog name.
        pins.lock().unwrap().insert(snapshot.ino, 1);
        fs.create_snapshot(&cx, b"renamed").unwrap();
        let recreated = lookup(&fs, &cx, snapshots.ino, "renamed");
        assert_ne!(recreated.ino, snapshot.ino);
        fs.destroy_snapshot(&cx, b"renamed", false).unwrap();
        let token = fs.last_durable_token().unwrap().unwrap();
        assert_pool_scrub_and_allocation_clean(
            &cx,
            &devices,
            POOL_GUID,
            Some(token.published_slot()),
        );
        drop(fs);
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let engine = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        let mut objects = engine.open_read_objects(&cx).unwrap();
        let dataset = [b"data".to_vec()];
        assert_eq!(objects.snapshots(&cx, &dataset).unwrap().len(), 1);
        let mut view = objects.zpl(&cx, &dataset).unwrap();
        let object = view.resolve(&cx, b"/sub/payload").unwrap();
        assert_eq!(view.read(&cx, object, 0, 65_536).unwrap(), new_bytes);
    }
}

#[test]
fn snapshot_destroy_transport_pin_survives_cancelled_backend_release() {
    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            mirror_width: 2,
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let pins = snapshot_transport_pins(&fs);
    let mut scope = RequestScope::empty();
    let control = lookup(&fs, &cx, ROOT, ".zfs");
    let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
    let snapshot = lookup(&fs, &cx, snapshots.ino, "before");
    let historical = lookup(&fs, &cx, snapshot.ino, "hello.txt");
    let expected = read(&fs, &cx, historical.ino);
    let (handle, _) = fs
        .open_read_only(&cx, historical.ino, libc::O_RDONLY)
        .unwrap();
    assert_snapshot_transport_pin_blocks_destruction(&fs, &cx, &devices, b"before");

    pins.lock().unwrap().insert(snapshot.ino, 2);
    let cancelled = Cx::for_testing();
    cancelled.cancel_with(
        asupersync::types::CancelKind::User,
        Some("release file while directory references remain"),
    );
    let mut release_scope = fs
        .begin_request_scope(&cancelled, RequestOp::Release)
        .unwrap();
    assert!(matches!(
        fs.release(
            &cancelled,
            &mut release_scope,
            ReleaseRequest {
                ino: historical.ino,
                fh: handle,
                flags: libc::O_RDONLY,
                lock_owner: None,
                flush: false,
            },
        ),
        Err(FfsError::Cancelled)
    ));
    fs.end_request_scope(&cancelled, RequestOp::Release, release_scope)
        .unwrap();
    assert_snapshot_transport_pin_blocks_destruction(&fs, &cx, &devices, b"before");
    assert_eq!(read(&fs, &cx, historical.ino), expected);
    pins.lock().unwrap().insert(snapshot.ino, 1);
    assert_snapshot_transport_pin_blocks_destruction(&fs, &cx, &devices, b"before");
    pins.lock().unwrap().remove(&snapshot.ino);
    assert!(
        !fs.finalize_unlinked_inode(&cx, &mut scope, snapshot.ino)
            .unwrap()
    );
    fs.destroy_snapshot(&cx, b"before", false).unwrap();
    assert!(matches!(
        fs.getattr(&cx, &mut scope, historical.ino),
        Err(FfsError::NotFound(_))
    ));
    let token = fs.last_durable_token().unwrap().unwrap();
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, Some(token.published_slot()));
}

#[test]
fn snapshot_destroy_transport_root_pin_precedes_view_materialization() {
    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let pins = snapshot_transport_pins(&fs);
    let mut scope = RequestScope::empty();
    let head = lookup(&fs, &cx, ROOT, "hello.txt");
    let head_bytes = read(&fs, &cx, head.ino);
    let control = lookup(&fs, &cx, ROOT, ".zfs");
    let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
    // Catalog entries have stable inode identities before snapshot_view has
    // materialized any root metadata or descendant identities.
    let snapshot_ino = fs
        .readdir(&cx, &mut scope, snapshots.ino, 0)
        .unwrap()
        .iter()
        .find(|entry| entry.name == b"before")
        .unwrap()
        .ino;
    pins.lock().unwrap().insert(snapshot_ino, 1);
    assert_snapshot_transport_pin_blocks_destruction(&fs, &cx, &devices, b"before");

    pins.lock().unwrap().remove(&snapshot_ino);
    // The head and control directories do not own an individual snapshot.
    // Keeping them open must not prevent unreferenced snapshot reclamation.
    for inode in [ROOT, head.ino, control.ino, snapshots.ino] {
        pins.lock().unwrap().insert(inode, 1);
    }
    fs.destroy_snapshot(&cx, b"before", false).unwrap();
    assert_eq!(
        fs.readdir(&cx, &mut scope, snapshots.ino, 0)
            .unwrap()
            .len(),
        2
    );
    assert!(matches!(
        fs.getattr(&cx, &mut scope, snapshot_ino),
        Err(FfsError::NotFound(_))
    ));
    assert_eq!(read(&fs, &cx, head.ino), head_bytes);
    let token = fs.last_durable_token().unwrap().unwrap();
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, Some(token.published_slot()));
}

#[test]
#[allow(clippy::too_many_lines)]
fn snapshot_destroy_preserves_live_handles_across_rename_and_cancelled_release() {
    let cx = Cx::for_testing();
    for (zpl_version, mirror_width, ashift) in [(4, 1, 9), (5, 2, 12)] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                mirror_width,
                ashift,
                image_bytes: 32 * 1024 * 1024,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let mut scope = RequestScope::empty();
        let head = create(&fs, &cx, ROOT, "retained.bin");
        let old_bytes = vec![0x41; 65_536];
        let new_bytes = vec![0x42; 65_536];
        fs.write(&cx, &mut scope, head.ino, 0, &old_bytes).unwrap();
        fs.create_snapshot(&cx, b"pinned").unwrap();
        let control = lookup(&fs, &cx, ROOT, ".zfs");
        let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
        let snapshot = lookup(&fs, &cx, snapshots.ino, "pinned");
        let historical = lookup(&fs, &cx, snapshot.ino, "retained.bin");
        let (first, _) = fs
            .open(&cx, &mut scope, historical.ino, libc::O_RDONLY)
            .unwrap();
        let (second, _) = fs
            .open(&cx, &mut scope, historical.ino, libc::O_RDONLY)
            .unwrap();
        assert_ne!(first, 0);
        assert_ne!(first, second);

        // A handle pins its own immutable view, not the entire dataset. A
        // separately named snapshot remains destroyable, and head COW must
        // preserve both the live bytes and the pinned historical payload.
        fs.create_snapshot(&cx, b"unrelated").unwrap();
        fs.write(&cx, &mut scope, head.ino, 0, &new_bytes).unwrap();
        fs.destroy_snapshot(&cx, b"unrelated", false).unwrap();
        assert_eq!(read(&fs, &cx, head.ino), new_bytes);
        assert_eq!(read(&fs, &cx, historical.ino), old_bytes);

        let assert_pinned = |name: &[u8]| {
            let before_io = io_counts(&devices);
            let before_token = fs.last_durable_token().unwrap().unwrap();
            let before_durable: Vec<_> = devices
                .iter()
                .map(|device| blake3::hash(&device.durable_snapshot()))
                .collect();
            for defer in [false, true] {
                assert_eq!(
                    fs.destroy_snapshot(&cx, name, defer)
                        .unwrap_err()
                        .to_errno(),
                    libc::EBUSY,
                    "neither normal nor deferred destruction may reclaim an open snapshot"
                );
                assert_eq!(io_counts(&devices), before_io);
                assert_eq!(
                    fs.last_durable_token().unwrap().unwrap().committed_txg(),
                    before_token.committed_txg(),
                    "a refused destruction must not publish a TXG"
                );
                for (device, expected) in devices.iter().zip(&before_durable) {
                    assert_eq!(blake3::hash(&device.durable_snapshot()), *expected);
                }
                assert_eq!(read(&fs, &cx, historical.ino), old_bytes);
            }
        };
        assert_pinned(b"pinned");
        fs.rename_snapshot(&cx, b"pinned", b"renamed").unwrap();
        let renamed = lookup(&fs, &cx, snapshots.ino, "renamed");
        assert_eq!(renamed.ino, snapshot.ino);
        assert_eq!(
            lookup(&fs, &cx, renamed.ino, "retained.bin").ino,
            historical.ino
        );
        assert_eq!(
            fs.destroy_snapshot(&cx, b"pinned", false)
                .unwrap_err()
                .to_errno(),
            libc::ENOENT
        );
        assert_pinned(b"renamed");

        release(&fs, &cx, historical.ino, first);
        assert_pinned(b"renamed");
        // A forged release for a different inode must not drop the remaining
        // pin, even though its numeric handle exists.
        assert_eq!(
            fs.release(
                &cx,
                &mut scope,
                ReleaseRequest {
                    ino: head.ino,
                    fh: second,
                    flags: libc::O_RDONLY,
                    lock_owner: None,
                    flush: false,
                },
            )
            .unwrap_err()
            .to_errno(),
            libc::EBADF
        );
        assert_pinned(b"renamed");
        fs.fsync(&cx, &mut scope, historical.ino, second, false)
            .unwrap();

        let cancelled = Cx::for_testing();
        cancelled.cancel_with(
            asupersync::types::CancelKind::User,
            Some("snapshot release cancelled"),
        );
        let mut release_scope = fs
            .begin_request_scope(&cancelled, RequestOp::Release)
            .unwrap();
        assert!(matches!(
            fs.release(
                &cancelled,
                &mut release_scope,
                ReleaseRequest {
                    ino: historical.ino,
                    fh: second,
                    flags: libc::O_RDONLY,
                    lock_owner: None,
                    flush: false,
                },
            ),
            Err(FfsError::Cancelled)
        ));
        fs.end_request_scope(&cancelled, RequestOp::Release, release_scope)
            .unwrap();
        let before_free = fs.statfs(&cx, &mut scope, ROOT).unwrap().blocks_free;
        fs.destroy_snapshot(&cx, b"renamed", false).unwrap();
        assert!(fs.statfs(&cx, &mut scope, ROOT).unwrap().blocks_free > before_free);
        assert!(matches!(
            fs.getattr(&cx, &mut scope, historical.ino),
            Err(FfsError::NotFound(_))
        ));
        assert_eq!(read(&fs, &cx, head.ino), new_bytes);

        fs.create_snapshot(&cx, b"renamed").unwrap();
        let recreated = lookup(&fs, &cx, snapshots.ino, "renamed");
        assert_ne!(recreated.ino, snapshot.ino);
        let current = lookup(&fs, &cx, recreated.ino, "retained.bin");
        assert_eq!(read(&fs, &cx, current.ino), new_bytes);
        // LOOKUP alone is not an open lifetime pin, nor may an obsolete handle
        // from the previous GUID protect the recreated snapshot.
        fs.destroy_snapshot(&cx, b"renamed", false).unwrap();
        let token = fs.last_durable_token().unwrap().unwrap();
        assert_pool_scrub_and_allocation_clean(
            &cx,
            &devices,
            POOL_GUID,
            Some(token.published_slot()),
        );
        let reopened_devices: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let reopened = open_engine_on_devices(
            &cx,
            &reopened_devices,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        let mut objects = reopened.open_read_objects(&cx).unwrap();
        let dataset = [b"data".to_vec()];
        assert_eq!(objects.snapshots(&cx, &dataset).unwrap().len(), 1);
        let mut view = objects.zpl(&cx, &dataset).unwrap();
        let object = view.resolve(&cx, b"/retained.bin").unwrap();
        assert_eq!(view.read(&cx, object, 0, 65_536).unwrap(), new_bytes);
    }
}

#[test]
fn read_only_open_pins_snapshot_after_a_durable_rename_with_late_cancellation() {
    let cx = Cx::for_testing();
    let (mut engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let dataset = vec![b"data".to_vec()];
    let immutable = ZfsFs::new(
        &cx,
        engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap(),
        0,
        0,
    )
    .unwrap();
    let read_only_file = lookup(&immutable, &cx, ROOT, "hello.txt");
    assert_eq!(
        immutable
            .open_read_only(&cx, read_only_file.ino, libc::O_RDONLY)
            .unwrap(),
        (0, 0),
        "an immutable owner retains its stateless open contract"
    );
    drop(immutable);

    let rename_cx = Cx::for_testing();
    let cancel_rename = rename_cx.clone();
    engine.with_fault_hook(move |event| {
        if event.operation == "rename_snapshot"
            && event.stage == ZfsPersistenceStage::BeforeAcknowledge
        {
            cancel_rename.cancel_with(
                asupersync::types::CancelKind::User,
                Some("snapshot rename committed before cancellation"),
            );
        }
        Ok(())
    });
    let fs = ZfsFs::with_writer(&cx, engine, dataset).unwrap();
    let mut scope = RequestScope::empty();
    let control = lookup(&fs, &cx, ROOT, ".zfs");
    let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
    let snapshot = lookup(&fs, &cx, snapshots.ino, "before");
    let historical = lookup(&fs, &cx, snapshot.ino, "hello.txt");
    let (handle, _) = fs
        .open_read_only(&cx, historical.ino, libc::O_RDONLY)
        .unwrap();
    assert_ne!(
        handle, 0,
        "read-only opens on a writer must retain lifetime pins"
    );
    fs.rename_snapshot(&rename_cx, b"before", b"renamed")
        .expect("a durable snapshot rename must return success");
    assert!(rename_cx.checkpoint().is_err());
    let token = fs.last_durable_token().unwrap().unwrap();
    assert_eq!(token.committed_txg(), INITIAL_TXG + 1);

    // Do not look up the renamed entry first: reclamation must preserve the
    // open pin's committed GUID identity across catalog refresh and rename.
    let before_io = io_counts(&devices);
    assert_eq!(
        fs.destroy_snapshot(&cx, b"renamed", false)
            .unwrap_err()
            .to_errno(),
        libc::EBUSY
    );
    assert_eq!(io_counts(&devices), before_io);
    assert_eq!(
        fs.last_durable_token().unwrap().unwrap().committed_txg(),
        token.committed_txg()
    );
    assert_eq!(read(&fs, &cx, historical.ino), b"SNAPDATA".repeat(512));
    release(&fs, &cx, historical.ino, handle);
    fs.destroy_snapshot(&cx, b"renamed", false).unwrap();
    assert!(matches!(
        fs.getattr(&cx, &mut scope, historical.ino),
        Err(FfsError::NotFound(_))
    ));
    let token = fs.last_durable_token().unwrap().unwrap();
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, Some(token.published_slot()));
}

#[test]
fn late_cancelled_snapshot_destroy_returns_success_and_invalidates_stale_inodes() {
    let cx = Cx::for_testing();
    let (mut engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let destroy_cx = Cx::for_testing();
    let cancel_destroy = destroy_cx.clone();
    engine.with_fault_hook(move |event| {
        if event.operation == "destroy_snapshot"
            && event.stage == ZfsPersistenceStage::BeforeAcknowledge
        {
            cancel_destroy.cancel_with(
                asupersync::types::CancelKind::User,
                Some("snapshot destroy committed before cancellation"),
            );
        }
        Ok(())
    });
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let mut scope = RequestScope::empty();
    let control = lookup(&fs, &cx, ROOT, ".zfs");
    let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
    let before = lookup(&fs, &cx, snapshots.ino, "before");
    let historical = lookup(&fs, &cx, before.ino, "hello.txt");
    // A cached LOOKUP without OPEN does not pin the snapshot. Its stale inode
    // must become unusable as soon as the committed destroy is observed.
    fs.destroy_snapshot(&destroy_cx, b"before", false)
        .expect("a durable snapshot destroy must return success");
    assert!(destroy_cx.checkpoint().is_err());
    let destroyed = fs.last_durable_token().unwrap().unwrap();
    assert_eq!(destroyed.committed_txg(), INITIAL_TXG + 1);
    let before_io = io_counts(&devices);
    assert!(matches!(
        fs.open(&cx, &mut scope, historical.ino, libc::O_RDONLY),
        Err(FfsError::NotFound(_))
    ));
    assert!(matches!(
        fs.open_read_only(&cx, historical.ino, libc::O_RDONLY),
        Err(FfsError::NotFound(_))
    ));
    assert!(matches!(
        fs.read(&cx, &mut scope, historical.ino, 0, 8192),
        Err(FfsError::NotFound(_))
    ));
    assert!(matches!(
        fs.lookup(&cx, &mut scope, snapshots.ino, OsStr::new("before")),
        Err(FfsError::NotFound(_))
    ));
    assert_eq!(io_counts(&devices), before_io);
    assert_eq!(
        fs.last_durable_token().unwrap().unwrap().committed_txg(),
        destroyed.committed_txg()
    );

    // Reusing the old catalog name publishes a distinct GUID/index. Even
    // after allocating new head data, the destroyed inode must stay stale.
    let head = lookup(&fs, &cx, ROOT, "hello.txt");
    let new_bytes = vec![0x5A; 65_536];
    fs.write(&cx, &mut scope, head.ino, 0, &new_bytes).unwrap();
    fs.create_snapshot(&cx, b"before").unwrap();
    let recreated = lookup(&fs, &cx, snapshots.ino, "before");
    assert_ne!(recreated.ino, before.ino);
    let current = lookup(&fs, &cx, recreated.ino, "hello.txt");
    assert_ne!(current.ino, historical.ino);
    assert_eq!(read(&fs, &cx, current.ino), new_bytes);
    assert!(matches!(
        fs.open(&cx, &mut scope, historical.ino, libc::O_RDONLY),
        Err(FfsError::NotFound(_))
    ));
    let token = fs.last_durable_token().unwrap().unwrap();
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, Some(token.published_slot()));
}

#[test]
fn writable_mount_admission_refuses_inherited_readonly_and_uncertain_owners() {
    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            root_properties: vec![(b"readonly", 1)],
            ..PoolFixtureSpec::default()
        },
    );
    assert!(matches!(
        ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]),
        Err(FfsError::ReadOnly)
    ));
    assert!(io_counts(&devices).iter().all(|&count| count == (0, 0)));

    let (mut engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    engine.with_fault_hook(|event| {
        if matches!(
            event.stage,
            ZfsPersistenceStage::UberblockWrite { label: 2, .. }
        ) {
            return Err(FfsError::Cancelled);
        }
        Ok(())
    });
    assert!(matches!(
        engine.mkdir(
            &cx,
            &[b"data".to_vec()],
            2,
            b"uncertain",
            0o755,
            0,
            0,
            Timestamp {
                seconds: 1_715_000_000,
                nanos: 0
            }
        ),
        ZfsTxOutcome::Uncertain { .. }
    ));
    let counts = io_counts(&devices);
    assert!(ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).is_err());
    assert_eq!(io_counts(&devices), counts);
}

#[test]
fn uncertain_commit_poisoning_prevents_stale_reads_writes_and_false_fsync_success() {
    let cx = Cx::for_testing();
    let (mut engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    let armed = Arc::new(AtomicBool::new(false));
    let hook_armed = Arc::clone(&armed);
    engine.with_fault_hook(move |event| {
        if hook_armed.load(Ordering::SeqCst)
            && matches!(
                event.stage,
                ZfsPersistenceStage::UberblockWrite { label: 2, .. }
            )
        {
            return Err(FfsError::Cancelled);
        }
        Ok(())
    });
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let mut scope = RequestScope::empty();
    let file = create(&fs, &cx, ROOT, "known");
    fs.write(&cx, &mut scope, file.ino, 0, b"old").unwrap();
    let previous = fs.last_durable_token().unwrap().unwrap();
    armed.store(true, Ordering::SeqCst);
    assert!(fs.write(&cx, &mut scope, file.ino, 0, b"new").is_err());
    let counts = io_counts(&devices);
    assert_eq!(
        fs.read(&cx, &mut scope, file.ino, 0, 10)
            .unwrap_err()
            .to_errno(),
        libc::EIO
    );
    assert_eq!(
        fs.write(&cx, &mut scope, file.ino, 0, b"again")
            .unwrap_err()
            .to_errno(),
        libc::EIO
    );
    assert_eq!(
        fs.getattr(&cx, &mut scope, ROOT).unwrap_err().to_errno(),
        libc::EIO
    );
    assert_eq!(
        fs.fsync(&cx, &mut scope, file.ino, 0, false)
            .unwrap_err()
            .to_errno(),
        libc::EIO
    );
    assert_eq!(fs.flush_on_destroy(&cx).unwrap_err().to_errno(), libc::EIO);
    assert_eq!(fs.last_durable_token().unwrap().unwrap(), previous);
    assert_eq!(io_counts(&devices), counts);
}

#[test]
#[allow(clippy::too_many_lines)]
fn postcommit_cancellation_returns_success_for_metadata_publication() {
    for zpl_version in [4, 5] {
        for operation in [
            "create",
            "mkdir",
            "symlink",
            "link",
            "setattr",
            "setxattr",
            "removexattr",
        ] {
            let cx = Cx::for_testing();
            let request = Cx::for_testing();
            let (mut engine, devices) = writer_fixture(
                &cx,
                &PoolFixtureSpec {
                    zpl_version,
                    deadlist_mode: DeadlistMode::NativeDeadlist,
                    ..PoolFixtureSpec::default()
                },
            );
            let armed = Arc::new(AtomicBool::new(false));
            let cancel_at_ack = Arc::clone(&armed);
            let cancelled = request.clone();
            engine.with_fault_hook(move |event| {
                if event.stage == ZfsPersistenceStage::BeforeAcknowledge
                    && cancel_at_ack.swap(false, Ordering::SeqCst)
                {
                    cancelled.cancel_with(
                        asupersync::types::CancelKind::User,
                        Some("native metadata committed before its mounted reply"),
                    );
                }
                Ok(())
            });
            let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
            let mut scope = RequestScope::empty();
            let file = lookup(&fs, &cx, ROOT, "hello.txt");
            if operation == "removexattr" {
                fs.setxattr(
                    &cx,
                    &mut scope,
                    file.ino,
                    "user.committed",
                    b"retained",
                    ffs_core::vfs::XattrSetMode::Create,
                )
                .unwrap();
            }
            let previous_txg = fs
                .last_durable_token()
                .unwrap()
                .map_or(INITIAL_TXG, |token| token.committed_txg());
            armed.store(true, Ordering::SeqCst);
            let result = match operation {
                "create" => fs
                    .create(
                        &request,
                        &mut scope,
                        ROOT,
                        OsStr::new("published"),
                        0o600,
                        0,
                        0,
                    )
                    .map(|attr| assert_eq!(attr.size, 0)),
                "mkdir" => fs
                    .mkdir(
                        &request,
                        &mut scope,
                        ROOT,
                        OsStr::new("published"),
                        0o700,
                        0,
                        0,
                    )
                    .map(|attr| assert_eq!(attr.kind, FileType::Directory)),
                "symlink" => fs
                    .symlink(
                        &request,
                        &mut scope,
                        ROOT,
                        OsStr::new("published"),
                        Path::new("hello.txt"),
                        0,
                        0,
                    )
                    .map(|attr| assert_eq!(attr.kind, FileType::Symlink)),
                "link" => fs
                    .link(
                        &request,
                        &mut scope,
                        file.ino,
                        ROOT,
                        OsStr::new("published"),
                    )
                    .map(|attr| assert_eq!(attr.nlink, file.nlink + 1)),
                "setattr" => fs
                    .setattr(
                        &request,
                        &mut scope,
                        file.ino,
                        &SetAttrRequest {
                            size: Some(17),
                            ..SetAttrRequest::default()
                        },
                    )
                    .map(|attr| assert_eq!(attr.size, 17)),
                "setxattr" => fs.setxattr(
                    &request,
                    &mut scope,
                    file.ino,
                    "user.committed",
                    b"durable",
                    ffs_core::vfs::XattrSetMode::Create,
                ),
                "removexattr" => fs
                    .removexattr(&request, &mut scope, file.ino, "user.committed")
                    .map(|removed| assert!(removed)),
                _ => unreachable!(),
            };
            // The comprehensive native-format plan requires the reply to
            // preserve a known durable outcome. Returning EINTR here permits
            // callers to retry a namespace mutation that already happened.
            assert!(result.is_ok(), "ZPL v{zpl_version} {operation}: {result:?}");
            assert!(
                request.checkpoint().is_err(),
                "reply masking consumed cancellation"
            );
            assert!(
                !armed.load(Ordering::SeqCst),
                "the durable boundary was not reached"
            );
            let token = fs.last_durable_token().unwrap().unwrap();
            assert_eq!(token.committed_txg(), previous_txg + 1);

            let verify = |view: &ZfsFs| {
                let file = lookup(view, &cx, ROOT, "hello.txt");
                match operation {
                    "create" => assert_eq!(lookup(view, &cx, ROOT, "published").size, 0),
                    "mkdir" => assert_eq!(
                        lookup(view, &cx, ROOT, "published").kind,
                        FileType::Directory
                    ),
                    "symlink" => {
                        let link = lookup(view, &cx, ROOT, "published");
                        assert_eq!(
                            view.readlink(&cx, &mut RequestScope::empty(), link.ino)
                                .unwrap(),
                            b"hello.txt"
                        );
                    }
                    "link" => {
                        let link = lookup(view, &cx, ROOT, "published");
                        assert_eq!(link.ino, file.ino);
                        assert_eq!(link.nlink, 2);
                    }
                    "setattr" => assert_eq!(read(view, &cx, file.ino).len(), 17),
                    "setxattr" => assert_eq!(
                        view.getxattr(&cx, file.ino, "user.committed").unwrap(),
                        Some(b"durable".to_vec())
                    ),
                    "removexattr" => assert!(
                        view.getxattr(&cx, file.ino, "user.committed")
                            .unwrap()
                            .is_none()
                    ),
                    _ => unreachable!(),
                }
            };
            verify(&fs);
            let fresh: Vec<_> = devices
                .iter()
                .map(FaultableMemberDevice::fresh_from_durable)
                .collect();
            let reopened = open_engine_on_devices(
                &cx,
                &fresh,
                default_write_opts(POOL_GUID, token.published_slot()),
            )
            .unwrap();
            let mut objects = reopened.open_read_objects(&cx).unwrap();
            let view =
                ZfsFs::new(&cx, objects.zpl(&cx, &[b"data".to_vec()]).unwrap(), 0, 0).unwrap();
            verify(&view);
            assert_pool_scrub_and_allocation_clean(
                &cx,
                &fresh,
                POOL_GUID,
                Some(token.published_slot()),
            );
        }
    }
}

#[test]
fn precommit_cancellation_does_not_publish_a_native_name_or_mask_later_requests() {
    let cx = Cx::for_testing();
    let request = Cx::for_testing();
    let (mut engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    let tripped = Arc::new(AtomicBool::new(false));
    let hook_tripped = Arc::clone(&tripped);
    let cancelled = request.clone();
    engine.with_fault_hook(move |_event| {
        if !hook_tripped.swap(true, Ordering::SeqCst) {
            cancelled.cancel_with(
                asupersync::types::CancelKind::User,
                Some("before the first native persistence operation"),
            );
        }
        Ok(())
    });
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let before = io_counts(&devices);
    let mut scope = RequestScope::empty();
    assert!(matches!(
        fs.create_open(
            &request,
            &mut scope,
            ROOT,
            OsStr::new("cancelled"),
            0o600,
            0,
            0,
            libc::O_RDWR
        ),
        Err(FfsError::Cancelled)
    ));
    assert!(
        tripped.load(Ordering::SeqCst),
        "the precommit cut was not exercised"
    );
    assert!(request.checkpoint().is_err());
    assert_eq!(io_counts(&devices), before);
    assert!(fs.last_durable_token().unwrap().is_none());
    assert!(matches!(
        fs.lookup(&cx, &mut scope, ROOT, OsStr::new("cancelled")),
        Err(FfsError::NotFound(_))
    ));
    assert!(matches!(
        fs.create_snapshot(&request, b"cancelled"),
        Err(FfsError::Cancelled)
    ));
    assert_eq!(io_counts(&devices), before);
    let file = create(&fs, &cx, ROOT, "accepted");
    assert_eq!(file.size, 0);
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
}

#[test]
#[allow(clippy::too_many_lines)]
fn postcommit_publication_io_error_still_fences_a_cancelled_mount() {
    struct PublicationReadFault {
        device: FaultableMemberDevice,
        fail: Arc<AtomicBool>,
        observed: Arc<AtomicBool>,
    }
    impl ByteDevice for PublicationReadFault {
        fn len_bytes(&self) -> u64 {
            self.device.len_bytes()
        }
        fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, bytes: &mut [u8]) -> Result<()> {
            if self.fail.load(Ordering::SeqCst) {
                self.observed.store(true, Ordering::SeqCst);
                return Err(FfsError::Io(std::io::Error::from_raw_os_error(libc::EIO)));
            }
            self.device.read_exact_at(cx, offset, bytes)
        }
        fn write_all_at(&self, cx: &Cx, offset: ByteOffset, bytes: &[u8]) -> Result<()> {
            self.device.write_all_at(cx, offset, bytes)
        }
        fn sync(&self, cx: &Cx) -> Result<()> {
            self.device.sync(cx)
        }
        fn begin_durability_commit(&self, cx: &Cx) -> Result<()> {
            self.device.begin_durability_commit(cx)
        }
        fn complete_durability_commit(&self) {
            self.device.complete_durability_commit();
        }
        fn abort_durability_commit(&self) {
            self.device.abort_durability_commit();
        }
    }

    let cx = Cx::for_testing();
    let request = Cx::for_testing();
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        mirror_width: 2,
        ..PoolFixtureSpec::default()
    });
    let devices: Vec<_> = built
        .members
        .into_iter()
        .map(FaultableMemberDevice::new)
        .collect();
    let failed = Arc::new(AtomicBool::new(false));
    let observed = Arc::new(AtomicBool::new(false));
    let members = devices
        .iter()
        .cloned()
        .map(|device| {
            Box::new(PublicationReadFault {
                device,
                fail: Arc::clone(&failed),
                observed: Arc::clone(&observed),
            }) as Box<dyn ByteDevice>
        })
        .collect();
    let mut engine = ZfsTransactionEngine::from_devices(
        &cx,
        members,
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    let cancelled = request.clone();
    let fail_at_ack = Arc::clone(&failed);
    engine.with_fault_hook(move |event| {
        if event.stage == ZfsPersistenceStage::BeforeAcknowledge {
            fail_at_ack.store(true, Ordering::SeqCst);
            cancelled.cancel_with(
                asupersync::types::CancelKind::User,
                Some("native commit followed by unavailable reply metadata"),
            );
        }
        Ok(())
    });
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let mut scope = RequestScope::empty();
    let error = fs
        .create(
            &request,
            &mut scope,
            ROOT,
            OsStr::new("committed"),
            0o600,
            0,
            0,
        )
        .unwrap_err();
    assert_eq!(
        error.to_errno(),
        libc::EIO,
        "the actual publication failure must propagate: {error}"
    );
    assert!(
        observed.load(Ordering::SeqCst),
        "the read-error control never reached backing I/O"
    );
    assert!(request.checkpoint().is_err());
    let token = fs.last_durable_token().unwrap().unwrap();
    assert_eq!(token.committed_txg(), INITIAL_TXG + 1);
    let before = io_counts(&devices);
    failed.store(false, Ordering::SeqCst);
    assert_eq!(
        fs.getattr(&cx, &mut scope, ROOT).unwrap_err().to_errno(),
        libc::EIO
    );
    assert_eq!(
        fs.create(&cx, &mut scope, ROOT, OsStr::new("refused"), 0o600, 0, 0)
            .unwrap_err()
            .to_errno(),
        libc::EIO
    );
    assert_eq!(io_counts(&devices), before);
    assert_eq!(fs.last_durable_token().unwrap().unwrap(), token);

    let fresh: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::fresh_from_durable)
        .collect();
    let reopened = open_engine_on_devices(
        &cx,
        &fresh,
        default_write_opts(POOL_GUID, token.published_slot()),
    )
    .unwrap();
    let mut objects = reopened.open_read_objects(&cx).unwrap();
    let view = ZfsFs::new(&cx, objects.zpl(&cx, &[b"data".to_vec()]).unwrap(), 0, 0).unwrap();
    assert_eq!(lookup(&view, &cx, ROOT, "committed").size, 0);
    assert!(matches!(
        view.lookup(&cx, &mut scope, ROOT, OsStr::new("refused")),
        Err(FfsError::NotFound(_))
    ));
    assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, Some(token.published_slot()));
}

#[test]
fn late_cancellation_preserves_durable_create_reply_and_open_handle() {
    let cx = Cx::for_testing();
    let (mut engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    let cancelled = cx.clone();
    let once = Arc::new(AtomicBool::new(true));
    engine.with_fault_hook(move |event| {
        if event.stage == ZfsPersistenceStage::BeforeAcknowledge
            && once.swap(false, Ordering::SeqCst)
        {
            cancelled.cancel_with(
                asupersync::types::CancelKind::User,
                Some("after native commit"),
            );
        }
        Ok(())
    });
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let mut scope = RequestScope::empty();
    let (created, handle, _) = fs
        .create_open(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("durable"),
            0o600,
            0,
            0,
            libc::O_CREAT | libc::O_RDWR,
        )
        .expect("a durable create must return its attributes and open handle");
    assert_ne!(handle, 0);
    assert!(cx.checkpoint().is_err());
    let token = fs.last_durable_token().unwrap().unwrap();
    assert_eq!(token.committed_txg(), INITIAL_TXG + 1);
    let next = Cx::for_testing();
    let file = lookup(&fs, &next, ROOT, "durable");
    assert_eq!(file.ino, created.ino);
    fs.write(&next, &mut scope, file.ino, 0, b"usable after cancellation")
        .unwrap();
    assert_eq!(read(&fs, &next, file.ino), b"usable after cancellation");
    // CREATE delivered a real handle even though cancellation is still pending.
    // Unlink retains that object until the caller releases its lifetime pin.
    fs.unlink(&next, &mut scope, ROOT, OsStr::new("durable"))
        .unwrap();
    assert_eq!(fs.getattr(&next, &mut scope, file.ino).unwrap().nlink, 0);
    assert_eq!(read(&fs, &next, file.ino), b"usable after cancellation");
    release(&fs, &next, file.ino, handle);
    assert!(matches!(
        fs.getattr(&next, &mut scope, file.ino),
        Err(FfsError::NotFound(_))
    ));
    assert_pool_scrub_and_allocation_clean(&next, &devices, POOL_GUID, None);
}

struct CancelAfterMemberSync {
    device: FaultableMemberDevice,
    cancel_after_sync: Arc<AtomicBool>,
}

impl ByteDevice for CancelAfterMemberSync {
    fn len_bytes(&self) -> u64 {
        self.device.len_bytes()
    }

    fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, bytes: &mut [u8]) -> Result<()> {
        self.device.read_exact_at(cx, offset, bytes)
    }

    fn write_all_at(&self, cx: &Cx, offset: ByteOffset, bytes: &[u8]) -> Result<()> {
        self.device.write_all_at(cx, offset, bytes)
    }

    fn sync(&self, cx: &Cx) -> Result<()> {
        let outcome = self.device.sync(cx);
        if self.cancel_after_sync.swap(false, Ordering::SeqCst) {
            cx.cancel_with(
                asupersync::types::CancelKind::User,
                Some("member sync returned before cancellation"),
            );
        }
        outcome
    }

    fn begin_durability_commit(&self, cx: &Cx) -> Result<()> {
        self.device.begin_durability_commit(cx)
    }

    fn complete_durability_commit(&self) {
        self.device.complete_durability_commit();
    }

    fn abort_durability_commit(&self) {
        self.device.abort_durability_commit();
    }
}

fn sync_cancellation_fixture(
    cx: &Cx,
) -> (
    ZfsTransactionEngine,
    Vec<FaultableMemberDevice>,
    Vec<Arc<AtomicBool>>,
) {
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        mirror_width: 2,
        deadlist_mode: DeadlistMode::NativeDeadlist,
        ..PoolFixtureSpec::default()
    });
    let devices: Vec<_> = built
        .members
        .into_iter()
        .map(FaultableMemberDevice::new)
        .collect();
    let controls: Vec<_> = devices
        .iter()
        .map(|_| Arc::new(AtomicBool::new(false)))
        .collect();
    let members = devices
        .iter()
        .cloned()
        .zip(controls.iter().cloned())
        .map(|(device, cancel_after_sync)| {
            Box::new(CancelAfterMemberSync {
                device,
                cancel_after_sync,
            }) as Box<dyn ByteDevice>
        })
        .collect();
    let engine = ZfsTransactionEngine::from_devices(
        cx,
        members,
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    (engine, devices, controls)
}

#[test]
#[allow(clippy::too_many_lines)]
fn mounted_sync_preserves_success_after_final_member_cancellation() {
    for operation in [
        "fsync", "fsyncdir", "sync_fs", "periodic", "destroy", "release",
    ] {
        let cx = Cx::for_testing();
        let request = Cx::for_testing();
        let (engine, devices, controls) = sync_cancellation_fixture(&cx);
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let mut scope = RequestScope::empty();
        let file = create(&fs, &cx, ROOT, "synced");
        fs.write(&cx, &mut scope, file.ino, 0, b"already durable")
            .unwrap();
        let token = fs.last_durable_token().unwrap().unwrap();
        let (handle, _) = fs.open(&cx, &mut scope, file.ino, libc::O_RDWR).unwrap();
        let before = io_counts(&devices);
        controls[1].store(true, Ordering::SeqCst);
        let result = match operation {
            "fsync" => fs.fsync(&request, &mut scope, file.ino, handle, false),
            "fsyncdir" => fs.fsyncdir(&request, &mut scope, ROOT, 0, false),
            "sync_fs" => fs.sync_fs(&request, &mut scope),
            "periodic" => fs
                .periodic_commit(&request)
                .map(|committed| assert!(committed)),
            "destroy" => fs.flush_on_destroy(&request),
            "release" => fs.release(
                &request,
                &mut scope,
                ReleaseRequest {
                    ino: file.ino,
                    fh: handle,
                    flags: libc::O_RDWR,
                    lock_owner: None,
                    flush: true,
                },
            ),
            _ => unreachable!(),
        };
        assert!(result.is_ok(), "{operation}: {result:?}");
        assert!(request.checkpoint().is_err());
        assert!(!controls[1].load(Ordering::SeqCst));
        let expected: Vec<_> = before
            .iter()
            .map(|&(writes, syncs)| (writes, syncs + 1))
            .collect();
        assert_eq!(io_counts(&devices), expected, "{operation}");
        assert_eq!(fs.last_durable_token().unwrap().unwrap(), token);
        assert_eq!(read(&fs, &cx, file.ino), b"already durable");

        // Success must not consume cancellation or authorize another operation.
        assert!(matches!(
            fs.sync_fs(&request, &mut scope),
            Err(FfsError::Cancelled)
        ));
        assert_eq!(io_counts(&devices), expected);
        if operation == "release" {
            assert_eq!(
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
                .unwrap_err()
                .to_errno(),
                libc::EBADF
            );
        } else {
            release(&fs, &cx, file.ino, handle);
        }
        fs.fsync(&cx, &mut scope, file.ino, 0, false).unwrap();
        assert_eq!(fs.last_durable_token().unwrap().unwrap(), token);

        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let reopened = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        let mut objects = reopened.open_read_objects(&cx).unwrap();
        let mut view = objects.zpl(&cx, &[b"data".to_vec()]).unwrap();
        let object = view.resolve(&cx, b"/synced").unwrap();
        assert_eq!(view.read(&cx, object, 0, 64).unwrap(), b"already durable");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn mounted_sync_refuses_cancelled_or_incomplete_barriers_and_preserves_io_errors() {
    for scenario in ["before", "between", "failed"] {
        let cx = Cx::for_testing();
        let request = Cx::for_testing();
        let (engine, devices, controls) = sync_cancellation_fixture(&cx);
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let mut scope = RequestScope::empty();
        let file = create(&fs, &cx, ROOT, "synced");
        fs.write(&cx, &mut scope, file.ino, 0, b"prior native commit")
            .unwrap();
        let token = fs.last_durable_token().unwrap().unwrap();
        let before = io_counts(&devices);
        match scenario {
            "before" => {
                request.cancel_with(
                    asupersync::types::CancelKind::User,
                    Some("before synchronization"),
                );
            }
            "between" => controls[0].store(true, Ordering::SeqCst),
            "failed" => {
                devices[1].set_fault(DeviceFault::FailSyncOnCall {
                    sync_index: before[1].1,
                });
                controls[1].store(true, Ordering::SeqCst);
            }
            _ => unreachable!(),
        }
        let error = fs
            .fsync(&request, &mut scope, file.ino, 0, false)
            .unwrap_err();
        if scenario == "failed" {
            assert_eq!(error.to_errno(), libc::EIO);
        } else {
            assert!(matches!(error, FfsError::Cancelled));
        }
        assert!(request.checkpoint().is_err());
        let mut expected = before.clone();
        if scenario != "before" {
            expected[0].1 += 1;
        }
        if scenario == "failed" {
            expected[1].1 += 1;
        }
        assert_eq!(io_counts(&devices), expected, "{scenario}");
        assert_eq!(fs.last_durable_token().unwrap().unwrap(), token);
        assert!(controls.iter().all(|flag| !flag.load(Ordering::SeqCst)));

        // RELEASE always consumes its real lifetime pin, including a cancelled
        // no-flush request. Each case uses a different handle, never a retry of
        // an already released handle for a successful flush.
        for flush in [false, true] {
            let (handle, _) = fs.open(&cx, &mut scope, file.ino, libc::O_RDWR).unwrap();
            let release_request = ReleaseRequest {
                ino: file.ino,
                fh: handle,
                flags: libc::O_RDWR,
                lock_owner: None,
                flush,
            };
            assert!(matches!(
                fs.release(&request, &mut scope, release_request),
                Err(FfsError::Cancelled)
            ));
            assert_eq!(
                fs.release(&cx, &mut scope, release_request)
                    .unwrap_err()
                    .to_errno(),
                libc::EBADF
            );
            assert_eq!(io_counts(&devices), expected);
        }

        // These are extra barriers after a known native commit, not uncertain
        // TXG publication. Preserve the existing retryable error policy.
        devices[1].set_fault(DeviceFault::None);
        fs.fsync(&cx, &mut scope, file.ino, 0, false).unwrap();
        for member in &mut expected {
            member.1 += 1;
        }
        assert_eq!(io_counts(&devices), expected);
        assert_eq!(fs.last_durable_token().unwrap().unwrap(), token);
        assert_eq!(read(&fs, &cx, file.ino), b"prior native commit");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn native_final_barrier_cancellation_preserves_only_fully_committed_outcomes() {
    for scenario in ["complete", "incomplete", "failed"] {
        let cx = Cx::for_testing();
        let request = Cx::for_testing();
        let (mut engine, devices, controls) = sync_cancellation_fixture(&cx);
        let member = usize::from(scenario != "incomplete");
        let cancel_after_sync = Arc::clone(&controls[member]);
        let failed_device = devices[member].clone();
        let tripped = Arc::new(AtomicBool::new(false));
        let hook_tripped = Arc::clone(&tripped);
        engine.with_fault_hook(move |event| {
            if event.stage
                == (ZfsPersistenceStage::UberblockBarrier {
                    member_index: member,
                    wave: 2,
                })
            {
                assert!(!hook_tripped.swap(true, Ordering::SeqCst));
                if scenario == "failed" {
                    let sync_index = failed_device.state.lock().unwrap().sync_calls;
                    failed_device.set_fault(DeviceFault::FailSyncOnCall { sync_index });
                }
                cancel_after_sync.store(true, Ordering::SeqCst);
            }
            Ok(())
        });
        let outcome = engine.create_file(
            &request,
            &[b"data".to_vec()],
            2,
            b"committed-at-barrier",
            0o600,
            0,
            0,
            Timestamp {
                seconds: 1_715_000_000,
                nanos: 0,
            },
            ZfsDataChecksum::Inherit,
        );
        assert!(tripped.load(Ordering::SeqCst), "{scenario}");
        assert!(!controls[member].load(Ordering::SeqCst), "{scenario}");
        assert!(request.checkpoint().is_err());
        match outcome {
            ZfsTxOutcome::Committed { value, token } if scenario == "complete" => {
                assert_eq!(token.committed_txg(), INITIAL_TXG + 1);
                assert_eq!(engine.committed_txg(), token.committed_txg());
                assert!(!engine.requires_recovery());
                engine.verify_token(&token).unwrap();
                let fresh: Vec<_> = devices
                    .iter()
                    .map(FaultableMemberDevice::fresh_from_durable)
                    .collect();
                let reopened = open_engine_on_devices(
                    &cx,
                    &fresh,
                    default_write_opts(POOL_GUID, token.published_slot()),
                )
                .unwrap();
                let mut objects = reopened.open_read_objects(&cx).unwrap();
                let mut view = objects.zpl(&cx, &[b"data".to_vec()]).unwrap();
                let object = view.resolve(&cx, b"/committed-at-barrier").unwrap();
                assert_eq!(object, value);
                assert_eq!(view.read(&cx, object, 0, 1).unwrap(), [] as [u8; 0]);
                assert_pool_scrub_and_allocation_clean(
                    &cx,
                    &fresh,
                    POOL_GUID,
                    Some(token.published_slot()),
                );
                // The durable-byte reopen above precedes any additional sync.
                // A fresh caller can then use the still-healthy native owner.
                engine.sync_devices(&cx).unwrap();
            }
            ZfsTxOutcome::Uncertain {
                reason, target_txg, ..
            } if scenario != "complete" => {
                if scenario == "failed" {
                    assert_eq!(reason.to_errno(), libc::EIO);
                } else {
                    assert!(matches!(reason, FfsError::Cancelled));
                }
                assert_eq!(target_txg, INITIAL_TXG + 1);
                assert_eq!(engine.committed_txg(), INITIAL_TXG);
                assert!(engine.requires_recovery());
                let before = io_counts(&devices);
                assert!(engine.sync_devices(&cx).is_err());
                assert_eq!(io_counts(&devices), before);
            }
            other => panic!("{scenario}: unexpected native outcome {other:?}"),
        }
    }
}

#[test]
fn cancellation_after_staged_root_sync_does_not_begin_uberblock_publication() {
    let cx = Cx::for_testing();
    let request = Cx::for_testing();
    let (mut engine, devices, controls) = sync_cancellation_fixture(&cx);
    let original_slot = engine.committed_slot();
    let mut original = engine.open_read_objects(&cx).unwrap();
    let mut original_view = original.zpl(&cx, &[b"data".to_vec()]).unwrap();
    let original_file = original_view.resolve(&cx, b"/hello.txt").unwrap();
    let expected = original_view.read(&cx, original_file, 0, 65_536).unwrap();
    let cancel_after_sync = Arc::clone(&controls[1]);
    let tripped = Arc::new(AtomicBool::new(false));
    let hook_tripped = Arc::clone(&tripped);
    engine.with_fault_hook(move |event| {
        if event.stage == (ZfsPersistenceStage::MosRootBarrier { member_index: 1 }) {
            assert!(!hook_tripped.swap(true, Ordering::SeqCst));
            cancel_after_sync.store(true, Ordering::SeqCst);
        }
        Ok(())
    });
    let outcome = engine.create_file(
        &request,
        &[b"data".to_vec()],
        2,
        b"not-published",
        0o600,
        0,
        0,
        Timestamp {
            seconds: 1_715_000_000,
            nanos: 0,
        },
        ZfsDataChecksum::Inherit,
    );
    assert!(
        matches!(outcome, ZfsTxOutcome::NotCommitted(FfsError::Cancelled)),
        "staged-only cancellation changed the native outcome: {outcome:?}"
    );
    assert!(tripped.load(Ordering::SeqCst));
    assert!(!controls[1].load(Ordering::SeqCst));
    assert!(request.checkpoint().is_err());
    assert_eq!(engine.committed_txg(), INITIAL_TXG);
    assert_eq!(engine.committed_slot(), original_slot);
    assert!(!engine.requires_recovery());
    assert!(!engine.persistence_events().iter().any(|event| matches!(
        event.stage,
        ZfsPersistenceStage::UberblockWrite { .. }
            | ZfsPersistenceStage::UberblockBarrier { .. }
            | ZfsPersistenceStage::BeforeAcknowledge
            | ZfsPersistenceStage::AckPublished
    )));
    let fresh: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::fresh_from_durable)
        .collect();
    let reopened =
        open_engine_on_devices(&cx, &fresh, default_write_opts(POOL_GUID, original_slot)).unwrap();
    let mut objects = reopened.open_read_objects(&cx).unwrap();
    let mut view = objects.zpl(&cx, &[b"data".to_vec()]).unwrap();
    assert!(matches!(
        view.resolve(&cx, b"/not-published"),
        Err(FfsError::NotFound(_))
    ));
    let object = view.resolve(&cx, b"/hello.txt").unwrap();
    assert_eq!(view.read(&cx, object, 0, 65_536).unwrap(), expected);
    assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, Some(original_slot));
}

#[test]
fn fsync_propagates_member_flush_failures_after_a_known_commit_and_can_retry() {
    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            mirror_width: 2,
            ..PoolFixtureSpec::default()
        },
    );
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let mut scope = RequestScope::empty();
    let file = create(&fs, &cx, ROOT, "synced");
    fs.write(&cx, &mut scope, file.ino, 0, b"already durable")
        .unwrap();
    let token = fs.last_durable_token().unwrap().unwrap();
    let sync_index = devices[1].state.lock().unwrap().sync_calls;
    devices[1].set_fault(DeviceFault::FailSyncOnCall { sync_index });
    assert!(fs.fsync(&cx, &mut scope, file.ino, 0, false).is_err());
    assert_eq!(fs.last_durable_token().unwrap().unwrap(), token);
    devices[1].set_fault(DeviceFault::None);
    fs.fsync(&cx, &mut scope, file.ino, 0, false).unwrap();
    fs.sync_fs(&cx, &mut scope).unwrap();
    assert_eq!(read(&fs, &cx, file.ino), b"already durable");
}

#[test]
fn data_mutations_clear_set_id_in_the_same_native_commit() {
    let cx = Cx::for_testing();
    for (zpl_version, mode, expected_mode) in
        [(4, 0o6755, 0o755), (5, 0o4755, 0o755), (5, 0o2644, 0o2644)]
    {
        let (mut engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                image_bytes: 24 * 1024 * 1024,
                ..PoolFixtureSpec::default()
            },
        );
        let dataset = vec![b"data".to_vec()];
        let timestamp = Timestamp {
            seconds: 1_715_000_000,
            nanos: 0,
        };
        let payload = b"0123456789abcdefghijklmnopqrstuvwxyz";
        let names = [
            "write",
            "copy",
            "truncate",
            "open-truncate",
            "punch",
            "zero",
            "compound",
        ];
        let mut identities = Vec::new();
        // The explicit native editor retains privileged bits. FsOps has no
        // caller capability granting retention and must drop them atomically.
        for name in names {
            let (object, _) = engine
                .create_file(
                    &cx,
                    &dataset,
                    2,
                    name.as_bytes(),
                    mode,
                    1234,
                    5678,
                    timestamp,
                    ZfsDataChecksum::Fletcher4,
                )
                .into_result()
                .unwrap();
            engine
                .write_file_data(
                    &cx,
                    &dataset,
                    object,
                    0,
                    payload,
                    timestamp,
                    ZfsDataChecksum::Fletcher4,
                )
                .into_result()
                .unwrap();
            identities.push((name, object));
        }
        let fs = ZfsFs::with_writer_options(
            &cx,
            engine,
            dataset.clone(),
            ffs_zfs::ZfsMountWriteOptions {
                allow_mode_and_owner_setattr: true,
            },
        )
        .unwrap();
        let mut scope = RequestScope::empty();
        let source = create(&fs, &cx, ROOT, "source");
        let replacement = b"updated";
        fs.write(&cx, &mut scope, source.ino, 0, replacement)
            .unwrap();
        fs.create_snapshot(&cx, b"privileged-before").unwrap();
        let control = lookup(&fs, &cx, ROOT, ".zfs");
        let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
        let snapshot = lookup(&fs, &cx, snapshots.ino, "privileged-before");
        let mut expected_files = Vec::new();
        for (name, object) in identities {
            let file = lookup(&fs, &cx, ROOT, name);
            assert_eq!(file.perm, mode);
            let token = fs.last_durable_token().unwrap().unwrap();
            let counts = io_counts(&devices);
            assert_eq!(fs.write(&cx, &mut scope, file.ino, 0, b"").unwrap(), 0);
            assert_eq!(fs.getattr(&cx, &mut scope, file.ino).unwrap(), file);
            assert_eq!(fs.last_durable_token().unwrap().unwrap(), token);
            assert_eq!(io_counts(&devices), counts);
            let mut expected = payload.to_vec();
            match name {
                "write" => {
                    assert_eq!(
                        fs.write(&cx, &mut scope, file.ino, 3, replacement).unwrap(),
                        replacement.len() as u32
                    );
                    expected[3..3 + replacement.len()].copy_from_slice(replacement);
                }
                "copy" => {
                    assert_eq!(
                        fs.copy_file_range(
                            &cx,
                            &mut scope,
                            source.ino,
                            0,
                            file.ino,
                            5,
                            replacement.len() as u64,
                        )
                        .unwrap(),
                        replacement.len() as u64
                    );
                    expected[5..5 + replacement.len()].copy_from_slice(replacement);
                }
                "truncate" | "compound" => {
                    fs.setattr(
                        &cx,
                        &mut scope,
                        file.ino,
                        &SetAttrRequest {
                            size: Some(9),
                            // A compound request must not reinstall privilege
                            // bits after its data change has removed them.
                            mode: (name == "compound").then_some(0o6755),
                            ..SetAttrRequest::default()
                        },
                    )
                    .unwrap();
                    expected.truncate(9);
                }
                "open-truncate" => {
                    let (handle, _) = fs
                        .open(&cx, &mut scope, file.ino, libc::O_WRONLY | libc::O_TRUNC)
                        .unwrap();
                    release(&fs, &cx, file.ino, handle);
                    expected.clear();
                }
                "punch" | "zero" => {
                    fs.fallocate(
                        &cx,
                        &mut scope,
                        file.ino,
                        5,
                        11,
                        if name == "punch" {
                            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE
                        } else {
                            libc::FALLOC_FL_ZERO_RANGE | libc::FALLOC_FL_KEEP_SIZE
                        },
                    )
                    .unwrap();
                    expected[5..16].fill(0);
                }
                _ => unreachable!(),
            }
            let updated = fs.getattr(&cx, &mut scope, file.ino).unwrap();
            let expected_perm = if name == "compound" {
                0o755
            } else {
                expected_mode
            };
            assert_eq!(updated.perm, expected_perm, "{name}, ZPL {zpl_version}");
            assert_eq!((updated.uid, updated.gid), (1234, 5678));
            assert_eq!(updated.generation, file.generation);
            assert_eq!(updated.size, expected.len() as u64);
            assert_eq!(read(&fs, &cx, file.ino), expected);
            assert_eq!(
                fs.last_durable_token().unwrap().unwrap().committed_txg(),
                token.committed_txg() + 1,
                "data and mode require one native commit for {name}"
            );
            let historical = lookup(&fs, &cx, snapshot.ino, name);
            assert_eq!(historical.perm, mode & !0o222);
            assert_eq!(read(&fs, &cx, historical.ino), payload);
            expected_files.push((object, expected_perm, expected));
        }
        let token = fs.last_durable_token().unwrap().unwrap();
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let recovered = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        let mut head = recovered
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        for (object, expected_perm, expected) in expected_files {
            assert_eq!(
                head.stat(&cx, object).unwrap().0.mode & 0o7777,
                u64::from(expected_perm)
            );
            assert_eq!(head.read(&cx, object, 0, 8192).unwrap(), expected);
        }
        assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
    }
}

#[test]
fn cancelled_set_id_data_mutations_preserve_bytes_permissions_and_handle_lifetime() {
    let cx = Cx::for_testing();
    let (mut engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    let dataset = vec![b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_000_000,
        nanos: 0,
    };
    let payload = b"privileged contents survive cancelled publication";
    let (object, _) = engine
        .create_file(
            &cx,
            &dataset,
            2,
            b"privileged",
            0o6755,
            1234,
            5678,
            timestamp,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    engine
        .write_file_data(
            &cx,
            &dataset,
            object,
            0,
            payload,
            timestamp,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let fail_next = Arc::new(AtomicBool::new(false));
    let inject = Arc::clone(&fail_next);
    engine.with_fault_hook(move |event| {
        if matches!(
            event.stage,
            ZfsPersistenceStage::ChildBlocksWrite { .. }
                | ZfsPersistenceStage::DatasetMetadataWrite { .. }
        ) && inject.swap(false, Ordering::SeqCst)
        {
            return Err(FfsError::Cancelled);
        }
        Ok(())
    });
    // The default writer does not grant chmod authority. Atomic set-ID removal
    // is nevertheless required for a data operation that it already admits.
    let fs = ZfsFs::with_writer(&cx, engine, dataset).unwrap();
    let mut scope = RequestScope::empty();
    let file = lookup(&fs, &cx, ROOT, "privileged");
    let (first_handle, _) = fs.open(&cx, &mut scope, file.ino, libc::O_RDONLY).unwrap();
    release(&fs, &cx, file.ino, first_handle);
    let token = fs.last_durable_token().unwrap();
    let counts = io_counts(&devices);
    for operation in 0..4 {
        fail_next.store(true, Ordering::SeqCst);
        let error = match operation {
            0 => fs
                .open(&cx, &mut scope, file.ino, libc::O_WRONLY | libc::O_TRUNC)
                .unwrap_err(),
            1 => fs
                .write(&cx, &mut scope, file.ino, 3, b"changed")
                .unwrap_err(),
            2 => fs
                .setattr(
                    &cx,
                    &mut scope,
                    file.ino,
                    &SetAttrRequest {
                        size: Some(4),
                        ..SetAttrRequest::default()
                    },
                )
                .unwrap_err(),
            _ => fs
                .fallocate(
                    &cx,
                    &mut scope,
                    file.ino,
                    3,
                    8,
                    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                )
                .unwrap_err(),
        };
        assert!(matches!(error, FfsError::Cancelled), "{error:?}");
        assert!(
            !fail_next.load(Ordering::SeqCst),
            "reached the native publication boundary"
        );
        assert_eq!(io_counts(&devices), counts);
        assert_eq!(fs.last_durable_token().unwrap(), token);
        assert_eq!(fs.getattr(&cx, &mut scope, file.ino).unwrap(), file);
        assert_eq!(read(&fs, &cx, file.ino), payload);
    }
    let (next_handle, _) = fs.open(&cx, &mut scope, file.ino, libc::O_RDONLY).unwrap();
    assert_eq!(
        next_handle,
        first_handle + 1,
        "failed O_TRUNC must not consume a handle"
    );
    release(&fs, &cx, file.ino, next_handle);
    fs.write(&cx, &mut scope, file.ino, 0, b"retry").unwrap();
    assert_eq!(fs.getattr(&cx, &mut scope, file.ino).unwrap().perm, 0o755);
    fs.unlink(&cx, &mut scope, ROOT, OsStr::new("privileged"))
        .unwrap();
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
}

#[test]
fn native_reclamation_refuses_external_owners_without_writes() {
    use ffs_ondisk::zfs_zpl::ReclamationOwnership;

    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_000_400,
        nanos: 23,
    };
    let unowned = ReclamationOwnership {
        xattr_directory: 0,
        external_acl_object: 0,
        project_id: 0,
    };
    for zpl_version in [4, 5] {
        for ownership in [
            ReclamationOwnership {
                xattr_directory: 6,
                ..unowned
            },
            ReclamationOwnership {
                external_acl_object: 42,
                ..unowned
            },
        ] {
            let expected_errno = if ownership.external_acl_object != 0 {
                libc::EOPNOTSUPP
            } else {
                // Object 6 is a public directory belonging to the root, not
                // a private xattr directory owned by this file.
                libc::EIO
            };
            let (mut engine, devices) = writer_fixture(
                &cx,
                &PoolFixtureSpec {
                    zpl_version,
                    hello_ownership: Some(ownership),
                    deadlist_mode: DeadlistMode::NativeDeadlist,
                    ..PoolFixtureSpec::default()
                },
            );
            let mut head = engine
                .open_read_objects(&cx)
                .unwrap()
                .zpl(&cx, &dataset)
                .unwrap();
            let object = head.resolve(&cx, b"/hello.txt").unwrap();
            let source = head.resolve(&cx, b"/keep.bin").unwrap();
            let payload = head.read(&cx, object, 0, 8192).unwrap();
            let identity = ZfsUnlinkedObject {
                object,
                generation: head.stat(&cx, object).unwrap().0.generation,
            };
            assert_native_write_refused(&mut engine, &devices, expected_errno, |writer| {
                writer.unlink_open_file(&cx, &dataset, 2, b"hello.txt", identity, timestamp)
            });
            assert_native_write_refused(&mut engine, &devices, expected_errno, |writer| {
                writer.rename_retaining_open_target(
                    &cx,
                    &dataset,
                    2,
                    b"keep.bin",
                    2,
                    b"hello.txt",
                    Some(source),
                    identity,
                    timestamp,
                )
            });
            assert_native_write_refused(&mut engine, &devices, expected_errno, |writer| {
                writer.rename_entry_with_whiteout(
                    &cx,
                    &dataset,
                    2,
                    b"keep.bin",
                    2,
                    b"hello.txt",
                    Some(source),
                    Some(identity),
                    (1000, 1000),
                    false,
                    timestamp,
                )
            });
            assert_native_write_refused(&mut engine, &devices, expected_errno, |writer| {
                writer.unlink_entry(&cx, &dataset, 2, b"hello.txt", false, timestamp)
            });
            assert_native_write_refused(&mut engine, &devices, expected_errno, |writer| {
                writer.rename_entry(
                    &cx,
                    &dataset,
                    2,
                    b"keep.bin",
                    2,
                    b"hello.txt",
                    Some(source),
                    timestamp,
                )
            });
            assert_eq!(
                engine.pending_unlinks(&cx, &dataset).unwrap(),
                [] as [ffs_zfs::ZfsUnlinkedObject; 0]
            );
            let mut head = engine
                .open_read_objects(&cx)
                .unwrap()
                .zpl(&cx, &dataset)
                .unwrap();
            assert_eq!(head.resolve(&cx, b"/hello.txt").unwrap(), object);
            assert_eq!(head.resolve(&cx, b"/keep.bin").unwrap(), source);
            assert_eq!(head.read(&cx, object, 0, 8192).unwrap(), payload);

            // A nonfinal link removal keeps all native ownership intact and
            // remains supported even when final reclamation is not admitted.
            engine
                .link_entry(&cx, &dataset, object, 2, b"alias", timestamp)
                .into_result()
                .unwrap();
            engine
                .unlink_entry(&cx, &dataset, 2, b"alias", false, timestamp)
                .into_result()
                .unwrap();
            let mut head = engine
                .open_read_objects(&cx)
                .unwrap()
                .zpl(&cx, &dataset)
                .unwrap();
            assert_eq!(head.stat(&cx, object).unwrap().0.links, 1);
            assert_eq!(head.resolve(&cx, b"/hello.txt").unwrap(), object);
            assert_eq!(head.read(&cx, object, 0, 8192).unwrap(), payload);
        }
    }
}

#[test]
fn mount_admission_precedes_durable_orphan_cleanup() {
    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    let out_of_range = u64::from(u32::MAX) + 1;
    let timestamp = Timestamp {
        seconds: 1_715_000_401,
        nanos: 29,
    };
    for zpl_version in [4, 5] {
        for root_ids in [(out_of_range, 0), (0, out_of_range)] {
            let (mut engine, devices) = writer_fixture(
                &cx,
                &PoolFixtureSpec {
                    zpl_version,
                    root_ids,
                    deadlist_mode: DeadlistMode::NativeDeadlist,
                    ..PoolFixtureSpec::default()
                },
            );
            let mut head = engine
                .open_read_objects(&cx)
                .unwrap()
                .zpl(&cx, &dataset)
                .unwrap();
            let object = head.resolve(&cx, b"/hello.txt").unwrap();
            let identity = ZfsUnlinkedObject {
                object,
                generation: head.stat(&cx, object).unwrap().0.generation,
            };
            let payload = head.read(&cx, object, 0, 8192).unwrap();
            let (_, token) = engine
                .unlink_open_file(&cx, &dataset, 2, b"hello.txt", identity, timestamp)
                .into_result()
                .unwrap();
            let before = io_counts(&devices);
            let error = ZfsFs::with_writer(&cx, engine, dataset.clone())
                .err()
                .expect("unrepresentable root identity must refuse mounting");
            assert_eq!(error.to_errno(), libc::EOVERFLOW);
            assert_eq!(
                io_counts(&devices),
                before,
                "mount admission refusal reclaimed storage"
            );

            let recovered = open_engine_on_devices(
                &cx,
                &devices,
                default_write_opts(POOL_GUID, token.published_slot()),
            )
            .unwrap();
            assert_eq!(
                recovered.pending_unlinks(&cx, &dataset).unwrap(),
                vec![identity]
            );
            let mut head = recovered
                .open_read_objects(&cx)
                .unwrap()
                .zpl(&cx, &dataset)
                .unwrap();
            assert_eq!(head.stat(&cx, object).unwrap().0.links, 0);
            assert_eq!(head.read(&cx, object, 0, 8192).unwrap(), payload);
        }
    }
}

#[test]
fn file_range_fsops_support_sparse_modes_and_keep_snapshots_read_only() {
    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            ashift: 12,
            deadlist_mode: DeadlistMode::NativeDeadlist,
            data_properties: vec![(b"recordsize", 4096)],
            image_bytes: 24 * 1024 * 1024,
            ..PoolFixtureSpec::default()
        },
    );
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let mut scope = RequestScope::empty();
    let file = lookup(&fs, &cx, ROOT, "hello.txt");
    let payload: Vec<_> = (0..6 * 4096 + 17)
        .map(|i| 0x60 + u8::try_from(i / 4096).unwrap())
        .collect();
    fs.write(&cx, &mut scope, file.ino, 0, &payload).unwrap();
    fs.create_snapshot(&cx, b"range-view").unwrap();
    let control = lookup(&fs, &cx, ROOT, ".zfs");
    let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
    let snapshot = lookup(&fs, &cx, snapshots.ino, "range-view");
    let historical = lookup(&fs, &cx, snapshot.ino, "hello.txt");
    let before = fs.getattr(&cx, &mut scope, file.ino).unwrap();

    fs.fallocate(
        &cx,
        &mut scope,
        file.ino,
        31,
        3 * 4096 + 61,
        libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
    )
    .unwrap();
    let mut expected = payload.clone();
    expected[31..3 * 4096 + 92].fill(0);
    assert_eq!(read(&fs, &cx, file.ino), expected);
    let punched = fs.getattr(&cx, &mut scope, file.ino).unwrap();
    assert_eq!(punched.size, before.size);
    assert_eq!(punched.blocks, before.blocks - 2 * 4096 / 512);
    assert_eq!(punched.generation, before.generation);
    assert_eq!(read(&fs, &cx, historical.ino), payload);
    assert_eq!(
        fs.lseek(&cx, &mut scope, file.ino, 4096, ffs_core::SeekWhence::Data)
            .unwrap(),
        3 * 4096
    );

    let tail = expected.len() - 7;
    fs.fallocate(
        &cx,
        &mut scope,
        file.ino,
        tail as u64,
        8192,
        libc::FALLOC_FL_ZERO_RANGE | libc::FALLOC_FL_KEEP_SIZE,
    )
    .unwrap();
    expected[tail..].fill(0);
    assert_eq!(read(&fs, &cx, file.ino), expected);
    assert_eq!(
        fs.getattr(&cx, &mut scope, file.ino).unwrap().size,
        before.size
    );
    let extension = expected.len() + 4096;
    fs.fallocate(
        &cx,
        &mut scope,
        file.ino,
        extension as u64,
        17,
        libc::FALLOC_FL_ZERO_RANGE,
    )
    .unwrap();
    expected.resize(extension + 17, 0);
    assert_eq!(read(&fs, &cx, file.ino), expected);
    assert_eq!(
        fs.getattr(&cx, &mut scope, file.ino).unwrap().size,
        expected.len() as u64
    );

    // Right-shift overlapping records and holes; then collapse a different
    // interval. The hard boundary at the original partial last block moves too.
    fs.fallocate(
        &cx,
        &mut scope,
        file.ino,
        4096,
        8192,
        libc::FALLOC_FL_INSERT_RANGE,
    )
    .unwrap();
    drop(expected.splice(4096..4096, std::iter::repeat_n(0, 8192)));
    assert_eq!(read(&fs, &cx, file.ino), expected);
    assert_eq!(
        fs.lseek(&cx, &mut scope, file.ino, 4096, ffs_core::SeekWhence::Data)
            .unwrap(),
        5 * 4096
    );
    fs.fallocate(
        &cx,
        &mut scope,
        file.ino,
        2 * 4096,
        4 * 4096,
        libc::FALLOC_FL_COLLAPSE_RANGE,
    )
    .unwrap();
    drop(expected.drain(2 * 4096..6 * 4096));
    assert_eq!(read(&fs, &cx, file.ino), expected);
    assert_eq!(read(&fs, &cx, historical.ino), payload);

    let writes = io_counts(&devices);
    let token = fs.last_durable_token().unwrap().unwrap();
    for unsupported_mode in [
        0,
        libc::FALLOC_FL_KEEP_SIZE,
        libc::FALLOC_FL_PUNCH_HOLE,
        libc::FALLOC_FL_COLLAPSE_RANGE | libc::FALLOC_FL_KEEP_SIZE,
        libc::FALLOC_FL_INSERT_RANGE | libc::FALLOC_FL_ZERO_RANGE,
        libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_ZERO_RANGE | libc::FALLOC_FL_KEEP_SIZE,
        1 << 30,
    ] {
        assert_eq!(
            fs.fallocate(&cx, &mut scope, file.ino, 0, 4096, unsupported_mode)
                .unwrap_err()
                .to_errno(),
            libc::EOPNOTSUPP
        );
    }
    for (mode, offset, length) in [
        (libc::FALLOC_FL_INSERT_RANGE, 1, 4096),
        (libc::FALLOC_FL_INSERT_RANGE, 0, 4095),
        (libc::FALLOC_FL_INSERT_RANGE, 32 * 4096, 4096),
        (libc::FALLOC_FL_COLLAPSE_RANGE, 0, 32 * 4096),
        (libc::FALLOC_FL_COLLAPSE_RANGE, 4095, 4096),
    ] {
        assert_eq!(
            fs.fallocate(&cx, &mut scope, file.ino, offset, length, mode)
                .unwrap_err()
                .to_errno(),
            libc::EINVAL
        );
    }
    for (offset, length) in [(0, 0), (u64::MAX, 1), (i64::MAX as u64, 1)] {
        assert_eq!(
            fs.fallocate(
                &cx,
                &mut scope,
                file.ino,
                offset,
                length,
                libc::FALLOC_FL_ZERO_RANGE
            )
            .unwrap_err()
            .to_errno(),
            libc::EINVAL
        );
    }
    assert_eq!(
        fs.fallocate(&cx, &mut scope, ROOT, 0, 4096, libc::FALLOC_FL_ZERO_RANGE)
            .unwrap_err()
            .to_errno(),
        libc::EISDIR
    );
    assert!(matches!(
        fs.fallocate(
            &cx,
            &mut scope,
            historical.ino,
            0,
            4096,
            libc::FALLOC_FL_ZERO_RANGE
        ),
        Err(FfsError::ReadOnly)
    ));
    assert_eq!(io_counts(&devices), writes);
    assert_eq!(fs.last_durable_token().unwrap().unwrap(), token);
    assert_eq!(read(&fs, &cx, file.ino), expected);
    assert_eq!(read(&fs, &cx, historical.ino), payload);

    let leaves = devices
        .iter()
        .map(|device| {
            let fresh = device.fresh_from_durable();
            let len = fresh.len_bytes();
            Leaf::from_device(&cx, Box::new(fresh), 0, len).unwrap()
        })
        .collect();
    let pool = Pool::from_leaves(leaves).unwrap();
    let view = pool
        .import_objects(&cx, Some(POOL_GUID))
        .unwrap()
        .zpl(&cx, &[b"data".to_vec()])
        .unwrap();
    let read_only = ZfsFs::new(&cx, view, 0, 0).unwrap();
    let cold_file = lookup(&read_only, &cx, ROOT, "hello.txt");
    assert_eq!(read(&read_only, &cx, cold_file.ino), expected);
    assert!(matches!(
        read_only.fallocate(
            &cx,
            &mut scope,
            cold_file.ino,
            0,
            4096,
            libc::FALLOC_FL_ZERO_RANGE
        ),
        Err(FfsError::ReadOnly)
    ));
    assert_eq!(io_counts(&devices), writes);
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
}

#[test]
fn whole_file_shifts_cross_sparse_indirect_levels_and_reopen() {
    use ffs_zfs::ZfsFileRangeOperation::{CollapseRange, InsertRange};

    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    let (mut engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            ashift: 12,
            deadlist_mode: DeadlistMode::NativeDeadlist,
            data_properties: vec![(b"recordsize", 4096)],
            image_bytes: 24 * 1024 * 1024,
            ..PoolFixtureSpec::default()
        },
    );
    let timestamp = Timestamp {
        seconds: 1_729_000_000,
        nanos: 0,
    };
    let hole = 64_u64 * 1024 * 1024;
    let original = b"SNAPDATA".repeat(512);
    for (operation, offset) in [(InsertRange, hole), (CollapseRange, 0)] {
        let prev_txg = engine.committed_txg();
        let (size, token) = engine
            .edit_file_range(
                &cx,
                &dataset,
                4,
                0,
                hole,
                operation,
                timestamp,
                ZfsDataChecksum::Inherit,
            )
            .into_result()
            .unwrap();
        assert_eq!(token.committed_txg(), prev_txg + 1);
        assert_eq!(size, offset + 4096);
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let cold = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        let mut head = file_range_head(&cx, &cold);
        assert_eq!(
            head.seek(&cx, 4, 0, ffs_core::SeekWhence::Data).unwrap(),
            offset
        );
        assert_eq!(head.read(&cx, 4, offset, 4096).unwrap(), original);
        let mut before = head.open_snapshot(&cx, b"before").unwrap();
        assert_eq!(before.read(&cx, 4, 0, 4096).unwrap(), original);
        assert_pool_scrub_and_allocation_clean(
            &cx,
            &fresh,
            POOL_GUID,
            Some(token.published_slot()),
        );
    }
}

#[test]
fn file_range_fsops_late_cancellation_preserves_success_and_refreshes_next_request() {
    let cx = Cx::for_testing();
    let (mut engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_730_000_005,
        nanos: 0,
    };
    let (object, _) = engine
        .create_file(
            &cx,
            &dataset,
            2,
            b"hello.txt",
            0o644,
            1000,
            1000,
            timestamp,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .expect("create the file before exercising committed cancellation");
    engine
        .write_file_data(
            &cx,
            &dataset,
            object,
            0,
            b"abcdefghi",
            timestamp,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    engine
        .truncate_file(
            &cx,
            &dataset,
            object,
            9,
            timestamp,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let pre_txg = engine.committed_txg();
    let cancelled = cx.clone();
    let once = Arc::new(AtomicBool::new(true));
    engine.with_fault_hook(move |event| {
        if event.stage == ZfsPersistenceStage::BeforeAcknowledge
            && once.swap(false, Ordering::SeqCst)
        {
            cancelled.cancel_with(
                asupersync::types::CancelKind::User,
                Some("after sparse range commit"),
            );
        }
        Ok(())
    });
    let fs = ZfsFs::with_writer(&cx, engine, dataset.to_vec()).unwrap();
    let mut scope = RequestScope::empty();
    let file = lookup(&fs, &cx, ROOT, "hello.txt");
    fs.fallocate(
        &cx,
        &mut scope,
        file.ino,
        2,
        3,
        libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
    )
    .expect("durable range mutation must retain success after cancellation");
    assert_eq!(
        fs.last_durable_token().unwrap().unwrap().committed_txg(),
        pre_txg + 1
    );
    let writes = io_counts(&devices);
    assert!(matches!(
        fs.fallocate(&cx, &mut scope, file.ino, 0, 9, libc::FALLOC_FL_ZERO_RANGE),
        Err(FfsError::Cancelled)
    ));
    assert_eq!(io_counts(&devices), writes);
    let next = Cx::for_testing();
    assert_eq!(read(&fs, &next, file.ino), b"ab\0\0\0fghi");
    fs.write(&next, &mut scope, file.ino, 3, b"X").unwrap();
    assert_eq!(read(&fs, &next, file.ino), b"ab\0X\0fghi");
    assert_pool_scrub_and_allocation_clean(&next, &devices, POOL_GUID, None);
}

#[test]
#[allow(clippy::too_many_lines)]
fn native_fsops_data_mutations_follow_inherited_checksum_policy() {
    const RECEIVED: &[u8] = b"checksum$recvd";
    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    for (data_properties, expected_checksum) in [(vec![], 8_u8), (vec![(RECEIVED, 7)], 7)] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                root_properties: vec![(b"checksum", 8)],
                data_properties,
                ..PoolFixtureSpec::default()
            },
        );
        let pool_guid = engine.storage_identity().pool_guid;
        let fs = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
        let mut scope = RequestScope::empty();
        let file = create(&fs, &cx, ROOT, "checksummed");
        let payload = vec![0x63; 8192];
        assert_eq!(
            fs.write(&cx, &mut scope, file.ino, 0, &payload).unwrap(),
            8192
        );
        fs.setattr(
            &cx,
            &mut scope,
            file.ino,
            &SetAttrRequest {
                size: Some(3073),
                ..SetAttrRequest::default()
            },
        )
        .unwrap();
        fs.fallocate(
            &cx,
            &mut scope,
            file.ino,
            13,
            71,
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
        )
        .unwrap();
        let target = "x".repeat(1024);
        fs.symlink(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("checksummed-link"),
            Path::new(&target),
            1234,
            5678,
        )
        .unwrap();
        let token = fs.last_durable_token().unwrap().unwrap();
        drop(fs);

        let durable: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let reopened = open_engine_on_devices(
            &cx,
            &durable,
            default_write_opts(pool_guid, token.published_slot()),
        )
        .unwrap();
        let mut view = reopened
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        let file_object = view.resolve(&cx, b"/checksummed").unwrap();
        let mut expected = vec![0x63; 3073];
        expected[13..84].fill(0);
        assert_eq!(view.read(&cx, file_object, 0, 8192).unwrap(), expected);
        let link_object = view.resolve(&cx, b"/checksummed-link").unwrap();
        assert_eq!(view.readlink(&cx, link_object).unwrap(), target.as_bytes());
        for object in [file_object, link_object] {
            let node = native_zpl_file_dnode(&cx, &reopened, &durable[0], &dataset, object);
            assert_eq!(node.checksum_type(), 0);
            assert!(!node.pointers()[0].hole());
            assert_eq!(node.pointers()[0].checksum_type(), expected_checksum);
        }
        assert_pool_scrub_and_allocation_clean(
            &cx,
            &durable,
            pool_guid,
            Some(token.published_slot()),
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn native_private_xattr_reclamation_debits_distinct_owners_and_preserves_snapshots() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_000_450,
        nanos: 31,
    };
    for (zpl_version, mirror_width, ashift) in [(4, 1, 9), (5, 2, 12)] {
        for replace in [false, true] {
            let (mut engine, devices) = writer_fixture(
                &cx,
                &PoolFixtureSpec {
                    zpl_version,
                    mirror_width,
                    ashift,
                    project_accounting: zpl_version == 5,
                    additional_write_features: if zpl_version == 5 {
                        vec![(b"org.zfsonlinux:project_quota", 1)]
                    } else {
                        Vec::new()
                    },
                    deadlist_mode: DeadlistMode::NativeDeadlist,
                    auxiliary_ownership: Some((4, AuxiliaryOwnership::XattrDirectory)),
                    auxiliary_xattr_owner_ids: Some((2001, 3001)),
                    ..PoolFixtureSpec::default()
                },
            );
            let before =
                (zpl_version == 5).then(|| native_accounting_snapshot(&cx, &engine, &devices[0]).1);
            let outcome = if replace {
                engine.rename_entry(
                    &cx,
                    &dataset,
                    2,
                    b"keep.bin",
                    2,
                    b"hello.txt",
                    Some(5),
                    timestamp,
                )
            } else {
                engine.unlink_entry(&cx, &dataset, 2, b"hello.txt", false, timestamp)
            };
            let (_, token) = outcome.into_result().unwrap();
            drop(engine);
            let fresh: Vec<_> = devices
                .iter()
                .map(FaultableMemberDevice::fresh_from_durable)
                .collect();
            let reopened = open_engine_on_devices(
                &cx,
                &fresh,
                default_write_opts(POOL_GUID, token.published_slot()),
            )
            .unwrap();
            let mut head = reopened
                .open_read_objects(&cx)
                .unwrap()
                .zpl(&cx, &dataset)
                .unwrap();
            for object in [4, 13, 14] {
                assert!(
                    matches!(head.stat(&cx, object), Err(FfsError::NotFound(_))),
                    "owner and every private object must leave the live dnode table"
                );
            }
            if replace {
                assert_eq!(head.resolve(&cx, b"/hello.txt").unwrap(), 5);
                assert_eq!(head.read(&cx, 5, 0, 4096).unwrap(), vec![0x5A; 4096]);
            } else {
                assert!(matches!(
                    head.resolve(&cx, b"/hello.txt"),
                    Err(FfsError::NotFound(_))
                ));
            }
            let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
            assert_eq!(
                snapshot.getxattr(&cx, 4, "user.retained").unwrap(),
                Some(b"private value survives namespace changes".to_vec())
            );
            assert_eq!(
                snapshot.read(&cx, 4, 0, 8192).unwrap(),
                b"SNAPDATA".repeat(512)
            );
            if let Some(before) = before {
                let after = native_accounting_snapshot(&cx, &reopened, &fresh[0]).1;
                for index in [0, 1] {
                    assert_eq!(
                        after[index][b"obj-3e8".as_slice()],
                        before[index][b"obj-3e8".as_slice()] - 2
                    );
                }
                for (index, owner) in [(0, b"7d1".as_slice()), (1, b"bb9".as_slice())] {
                    assert!(before[index][owner] > 512);
                    assert!(
                        !after[index].contains_key(owner),
                        "private value bytes were not reclaimed"
                    );
                    let mut key = b"obj-".to_vec();
                    key.extend_from_slice(owner);
                    assert_eq!(before[index][&key], 1);
                    assert!(!after[index].contains_key(&key));
                }
                assert_eq!(
                    after[2][b"obj-0".as_slice()],
                    before[2][b"obj-0".as_slice()] - 3
                );
            }
            assert_pool_scrub_and_allocation_clean(
                &cx,
                &fresh,
                POOL_GUID,
                Some(token.published_slot()),
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn malformed_private_xattr_ownership_refuses_retention_and_reclamation_before_writes() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_000_451,
        nanos: 37,
    };
    for zpl_version in [4, 5] {
        for fault in [
            XattrOwnershipFault::DirectoryParent,
            XattrOwnershipFault::DirectoryPublic,
            XattrOwnershipFault::DirectoryLinks,
            XattrOwnershipFault::DirectorySize,
            XattrOwnershipFault::DirectoryNested,
            XattrOwnershipFault::ValueParent,
            XattrOwnershipFault::ValuePublic,
            XattrOwnershipFault::ValueLinks,
            XattrOwnershipFault::ValueAlias,
            XattrOwnershipFault::DuplicateValue,
            XattrOwnershipFault::DotName,
            XattrOwnershipFault::ValueNested,
            XattrOwnershipFault::ValueExternalAcl,
            XattrOwnershipFault::OversizedValue,
        ] {
            let (mut engine, devices) = writer_fixture(
                &cx,
                &PoolFixtureSpec {
                    zpl_version,
                    deadlist_mode: DeadlistMode::NativeDeadlist,
                    auxiliary_ownership: Some((4, AuxiliaryOwnership::XattrDirectory)),
                    auxiliary_xattr_fault: Some(fault),
                    ..PoolFixtureSpec::default()
                },
            );
            let before: Vec<_> = devices
                .iter()
                .map(FaultableMemberDevice::durable_snapshot)
                .collect();
            let mut head = engine
                .open_read_objects(&cx)
                .unwrap()
                .zpl(&cx, &dataset)
                .unwrap();
            let identity = ZfsUnlinkedObject {
                object: 4,
                generation: head.stat(&cx, 4).unwrap().0.generation,
            };
            let errno = if matches!(
                fault,
                XattrOwnershipFault::ValueExternalAcl | XattrOwnershipFault::OversizedValue
            ) {
                libc::EOPNOTSUPP
            } else {
                libc::EIO
            };
            assert_native_write_refused(&mut engine, &devices, errno, |writer| {
                writer.unlink_open_file(&cx, &dataset, 2, b"hello.txt", identity, timestamp)
            });
            assert_native_write_refused(&mut engine, &devices, errno, |writer| {
                writer.unlink_entry(&cx, &dataset, 2, b"hello.txt", false, timestamp)
            });
            assert_native_write_refused(&mut engine, &devices, errno, |writer| {
                writer.rename_entry(
                    &cx,
                    &dataset,
                    2,
                    b"keep.bin",
                    2,
                    b"hello.txt",
                    Some(5),
                    timestamp,
                )
            });
            for (device, original) in devices.iter().zip(before) {
                assert_eq!(device.durable_snapshot(), original, "{fault:?}");
            }
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn open_unlinked_private_xattrs_survive_until_release_or_restart_recovery() {
    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    for restart in [false, true] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                deadlist_mode: DeadlistMode::NativeDeadlist,
                auxiliary_ownership: Some((4, AuxiliaryOwnership::XattrDirectory)),
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
        let file = lookup(&fs, &cx, ROOT, "hello.txt");
        let (handle, _) = fs
            .open(&cx, &mut RequestScope::empty(), file.ino, libc::O_RDONLY)
            .unwrap();
        fs.unlink(
            &cx,
            &mut RequestScope::empty(),
            ROOT,
            OsStr::new("hello.txt"),
        )
        .unwrap();
        assert_eq!(read(&fs, &cx, file.ino), b"SNAPDATA".repeat(512));
        if !restart {
            release(&fs, &cx, file.ino, handle);
        }
        let token = fs.last_durable_token().unwrap().unwrap();
        drop(fs);
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let engine = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        assert_eq!(
            engine.pending_unlinks(&cx, &dataset).unwrap().len(),
            usize::from(restart)
        );
        if restart {
            let mut head = engine
                .open_read_objects(&cx)
                .unwrap()
                .zpl(&cx, &dataset)
                .unwrap();
            assert_eq!(
                head.getxattr(&cx, 4, "user.retained").unwrap(),
                Some(b"private value survives namespace changes".to_vec())
            );
        }
        let recovered = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
        let recovered_slot = recovered
            .last_durable_token()
            .unwrap()
            .map_or_else(|| token.published_slot(), |next| next.published_slot());
        drop(recovered);
        let engine =
            open_engine_on_devices(&cx, &fresh, default_write_opts(POOL_GUID, recovered_slot))
                .unwrap();
        assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap().len(), 0);
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        for object in [4, 13, 14] {
            assert!(matches!(head.stat(&cx, object), Err(FfsError::NotFound(_))));
        }
        let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
        assert_eq!(
            snapshot.getxattr(&cx, 4, "user.retained").unwrap(),
            Some(b"private value survives namespace changes".to_vec())
        );
        assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, None);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn private_xattr_reclamation_crash_prefixes_keep_all_owners_or_retire_them_together() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_000_452,
        nanos: 41,
    };
    let (seed, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            auxiliary_ownership: Some((4, AuxiliaryOwnership::XattrDirectory)),
            ..PoolFixtureSpec::default()
        },
    );
    let pre_slot = seed.committed_slot();
    let pre_txg = seed.committed_txg();
    let initial: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::durable_snapshot)
        .collect();
    drop(seed);
    drop(devices);
    for stage in 0..6_u8 {
        let devices: Vec<_> = initial
            .iter()
            .cloned()
            .map(FaultableMemberDevice::new)
            .collect();
        let mut engine =
            open_engine_on_devices(&cx, &devices, default_write_opts(POOL_GUID, pre_slot)).unwrap();
        let tripped = Arc::new(AtomicBool::new(false));
        let hook_tripped = Arc::clone(&tripped);
        engine.with_fault_hook(move |event| {
            let cut = matches!(
                (stage, event.stage),
                (0, ZfsPersistenceStage::ChildBlocksWrite { .. })
                    | (1, ZfsPersistenceStage::DatasetMetadataBarrier { .. })
                    | (2, ZfsPersistenceStage::MosSpaceMapBarrier { .. })
                    | (3, ZfsPersistenceStage::MosRootBarrier { .. })
                    | (4, ZfsPersistenceStage::UberblockWrite { label: 2, .. })
                    | (5, ZfsPersistenceStage::BeforeAcknowledge)
            );
            if cut {
                hook_tripped.store(true, Ordering::SeqCst);
                Err(FfsError::Cancelled)
            } else {
                Ok(())
            }
        });
        let outcome = engine.unlink_entry(&cx, &dataset, 2, b"hello.txt", false, timestamp);
        assert!(
            tripped.load(Ordering::SeqCst),
            "missed reclamation cut {stage}"
        );
        let published = stage >= 4;
        let slot = match outcome {
            ZfsTxOutcome::NotCommitted(FfsError::Cancelled) if !published => pre_slot,
            ZfsTxOutcome::Uncertain {
                target_txg,
                target_slot,
                ..
            } if stage == 4 => {
                assert_eq!(target_txg, pre_txg + 1);
                assert!(engine.requires_recovery());
                target_slot
            }
            ZfsTxOutcome::Committed { value, token } if stage == 5 => {
                assert_eq!(value, 4);
                assert_eq!(token.committed_txg(), pre_txg + 1);
                token.published_slot()
            }
            other => panic!("unexpected reclamation outcome at cut {stage}: {other:?}"),
        };
        drop(engine);
        let crashed: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let mut options = default_write_opts(POOL_GUID, slot);
        options.reconcile_torn_uberblocks = stage == 4;
        let recovered = open_engine_on_devices(&cx, &crashed, options).unwrap();
        assert_eq!(recovered.committed_txg(), pre_txg + u64::from(published));
        let mut head = recovered
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        if published {
            assert!(matches!(
                head.resolve(&cx, b"/hello.txt"),
                Err(FfsError::NotFound(_))
            ));
            for object in [4, 13, 14] {
                assert!(matches!(head.stat(&cx, object), Err(FfsError::NotFound(_))));
            }
        } else {
            assert_eq!(head.resolve(&cx, b"/hello.txt").unwrap(), 4);
            assert_eq!(
                head.getxattr(&cx, 4, "user.retained").unwrap(),
                Some(b"private value survives namespace changes".to_vec())
            );
            assert_eq!(head.read(&cx, 4, 0, 8192).unwrap(), b"SNAPDATA".repeat(512));
        }
        let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
        assert_eq!(
            snapshot.getxattr(&cx, 4, "user.retained").unwrap(),
            Some(b"private value survives namespace changes".to_vec())
        );
        assert_pool_scrub_and_allocation_clean(
            &cx,
            &crashed,
            POOL_GUID,
            Some(recovered.committed_slot()),
        );
    }
}

#[test]
fn private_xattr_root_aliases_refuse_killpriv_and_reclamation_before_writes() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_000_453,
        nanos: 43,
    };
    for (zpl_version, mirror_width, ashift) in [(4, 1, 9), (5, 2, 12)] {
        for fault in [
            XattrOwnershipFault::DirectoryRootAlias,
            XattrOwnershipFault::ValueRootAlias,
        ] {
            // Both private nodes have valid kind, parent, flag and link metadata.
            // Only the authoritative master ROOT identity makes them reserved.
            // Use native engine operations: mounting this deliberately malformed
            // namespace could reject the root before testing private ownership.
            let (mut engine, devices) = writer_fixture(
                &cx,
                &PoolFixtureSpec {
                    zpl_version,
                    mirror_width,
                    ashift,
                    hello_mode: 0o6755,
                    deadlist_mode: DeadlistMode::NativeDeadlist,
                    auxiliary_ownership: Some((4, AuxiliaryOwnership::CapabilityXattr)),
                    auxiliary_xattr_fault: Some(fault),
                    ..PoolFixtureSpec::default()
                },
            );
            let before: Vec<_> = devices
                .iter()
                .map(FaultableMemberDevice::durable_snapshot)
                .collect();
            assert_native_write_refused(&mut engine, &devices, libc::EIO, |writer| {
                writer.write_file_data_clearing_privileges(
                    &cx,
                    &dataset,
                    4,
                    0,
                    b"must not publish",
                    timestamp,
                    ZfsDataChecksum::Inherit,
                )
            });
            assert_native_write_refused(&mut engine, &devices, libc::EIO, |writer| {
                writer.unlink_entry(&cx, &dataset, 2, b"hello.txt", false, timestamp)
            });
            assert_native_write_refused(&mut engine, &devices, libc::EIO, |writer| {
                writer.unlink_open_file(
                    &cx,
                    &dataset,
                    2,
                    b"hello.txt",
                    ZfsUnlinkedObject {
                        object: 4,
                        generation: SNAP_TXG,
                    },
                    timestamp,
                )
            });
            assert_native_write_refused(&mut engine, &devices, libc::EIO, |writer| {
                writer.rename_entry(
                    &cx,
                    &dataset,
                    2,
                    b"keep.bin",
                    2,
                    b"hello.txt",
                    Some(5),
                    timestamp,
                )
            });
            for (device, original) in devices.iter().zip(before) {
                assert_eq!(device.durable_snapshot(), original, "{fault:?}");
            }
        }
    }
}

#[test]
fn legacy_xattr_lifecycle_preserves_native_objects_data_and_empty_values() {
    use ffs_core::XattrSetMode;
    use ffs_ondisk::zfs_zpl::XattrSources;
    use ffs_zfs::ZfsXattrSetMode;

    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_100,
        nanos: 42,
    };
    for (zpl_version, ashift) in [(4, 9), (5, 12)] {
        let (mut engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                legacy_hello: true,
                ashift,
                mirror_width: 2,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                ..PoolFixtureSpec::default()
            },
        );
        let before = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 4);
        assert_eq!(before.bonus_type(), 17);
        engine
            .set_xattr(
                &cx,
                &dataset,
                4,
                "user.legacy",
                b"",
                ZfsXattrSetMode::Create,
                timestamp,
            )
            .into_result()
            .unwrap();
        let mut head = file_range_head(&cx, &engine);
        assert_eq!(
            head.getxattr(&cx, 4, "user.legacy").unwrap(),
            Some(Vec::new())
        );
        let owner = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 4);
        let directory = XattrSources::legacy(owner.bonus(), owner.order())
            .unwrap()
            .directory;
        assert_ne!(directory, 0);
        let dir = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, directory);
        let dir_meta = Metadata::legacy(dir.bonus(), dir.order()).unwrap();
        assert_eq!(
            (
                dir_meta.parent,
                dir_meta.links,
                dir_meta.size,
                dir_meta.mode
            ),
            (4, 2, 3, 0o041_777)
        );
        assert_eq!(dir_meta.flags & 1, 1);
        assert_eq!((dir_meta.uid, dir_meta.gid), (1000, 1000));
        let pointer = &dir.pointers()[0];
        let image = devices[0].durable_snapshot();
        let start =
            usize::try_from(DATA_OFFSET + pointer.regular_dvas().unwrap()[0].offset).unwrap();
        let bytes = ffs_ondisk::zfs::decompress(
            &image[start..start + pointer.physical_bytes()],
            pointer.compression(),
            pointer.logical_bytes(),
        )
        .unwrap();
        let entries = ffs_ondisk::zfs_dmu::microzap(&bytes, pointer.payload_order()).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, b"user.legacy");
        let (value_object, kind) =
            ffs_ondisk::zfs_zpl::directory_reference(entries[0].value).unwrap();
        assert_eq!(kind, Some(Kind::Regular));
        let original_value =
            native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, value_object);
        let original_metadata =
            Metadata::legacy(original_value.bonus(), original_value.order()).unwrap();
        assert_eq!(
            (
                original_metadata.parent,
                original_metadata.links,
                original_metadata.mode
            ),
            (directory, 1, 0o100_644)
        );
        assert_eq!(original_metadata.flags & 1, 1);
        for value in [vec![0x5B; 65_536], b"short".to_vec(), Vec::new()] {
            engine
                .set_xattr(
                    &cx,
                    &dataset,
                    4,
                    "user.legacy",
                    &value,
                    ZfsXattrSetMode::Replace,
                    timestamp,
                )
                .into_result()
                .unwrap();
            let mut view = file_range_head(&cx, &engine);
            assert_eq!(
                view.getxattr(&cx, 4, "user.legacy").unwrap(),
                Some(value.clone())
            );
            assert_eq!(view.listxattr(&cx, 4).unwrap(), ["user.legacy"]);
            assert_eq!(view.read(&cx, 4, 0, 8192).unwrap(), b"SNAPDATA".repeat(512));
            let current = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, value_object);
            let metadata = Metadata::legacy(current.bonus(), current.order()).unwrap();
            assert_eq!(metadata.generation, original_metadata.generation);
            assert_eq!(metadata.size, value.len() as u64);
            assert_eq!(
                &current.bonus()[176..264],
                &original_value.bonus()[176..264]
            );
            let owner = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 4);
            assert_eq!(owner.pointers(), before.pointers());
            assert_eq!(&owner.bonus()[176..264], &before.bonus()[176..264]);
        }
        let fs = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
        let file = lookup(&fs, &cx, ROOT, "hello.txt");
        let mut scope = RequestScope::empty();
        let counts = io_counts(&devices);
        assert_eq!(
            fs.setxattr(
                &cx,
                &mut scope,
                file.ino,
                "user.legacy",
                b"no",
                XattrSetMode::Create
            )
            .unwrap_err()
            .to_errno(),
            libc::EEXIST
        );
        assert_eq!(
            fs.setxattr(
                &cx,
                &mut scope,
                file.ino,
                "user.absent",
                b"no",
                XattrSetMode::Replace
            )
            .unwrap_err()
            .to_errno(),
            libc::ENODATA
        );
        assert_eq!(
            fs.setxattr(
                &cx,
                &mut scope,
                file.ino,
                "user.bad/name",
                b"no",
                XattrSetMode::Set
            )
            .unwrap_err()
            .to_errno(),
            libc::EINVAL
        );
        assert_eq!(
            fs.setxattr(
                &cx,
                &mut scope,
                file.ino,
                "user.large",
                &vec![0; 65_537],
                XattrSetMode::Set
            )
            .unwrap_err()
            .to_errno(),
            libc::E2BIG
        );
        assert_eq!(io_counts(&devices), counts);
        fs.setxattr(
            &cx,
            &mut scope,
            file.ino,
            "user.fsops",
            b"frontend",
            XattrSetMode::Create,
        )
        .unwrap();
        assert_eq!(
            fs.getxattr(&cx, file.ino, "user.fsops").unwrap(),
            Some(b"frontend".to_vec())
        );
        assert!(
            fs.removexattr(&cx, &mut scope, file.ino, "user.legacy")
                .unwrap()
        );
        assert!(
            fs.removexattr(&cx, &mut scope, file.ino, "user.fsops")
                .unwrap()
        );
        assert!(
            !fs.removexattr(&cx, &mut scope, file.ino, "user.legacy")
                .unwrap()
        );
        let token = fs.last_durable_token().unwrap().unwrap();
        drop(fs);
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let reopened = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        let owner = native_zpl_file_dnode(&cx, &reopened, &fresh[0], &dataset, 4);
        assert_eq!(
            XattrSources::legacy(owner.bonus(), owner.order())
                .unwrap()
                .directory,
            directory
        );
        assert!(native_zpl_file_slot(&cx, &reopened, &fresh[0], &dataset, value_object).is_none());
        let dir = native_zpl_file_dnode(&cx, &reopened, &fresh[0], &dataset, directory);
        assert_eq!(Metadata::legacy(dir.bonus(), dir.order()).unwrap().size, 2);
        let mut head = file_range_head(&cx, &reopened);
        assert!(head.listxattr(&cx, 4).unwrap().is_empty());
        let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
        assert_eq!(snapshot.getxattr(&cx, 4, "user.legacy").unwrap(), None);
        assert_eq!(
            snapshot.read(&cx, 4, 0, 8192).unwrap(),
            b"SNAPDATA".repeat(512)
        );
        assert_pool_scrub_and_allocation_clean(
            &cx,
            &fresh,
            POOL_GUID,
            Some(token.published_slot()),
        );
    }
}

#[test]
fn legacy_xattr_alias_replacement_preserves_owners_and_snapshot_bytes() {
    use ffs_zfs::ZfsXattrSetMode;

    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_101,
        nanos: 8,
    };
    let (mut engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            legacy_hello: true,
            project_accounting: true,
            additional_write_features: vec![(b"org.zfsonlinux:project_quota", 1)],
            deadlist_mode: DeadlistMode::NativeDeadlist,
            auxiliary_ownership: Some((4, AuxiliaryOwnership::XattrDirectory)),
            auxiliary_xattr_owner_ids: Some((2001, 3001)),
            auxiliary_xattr_names: Some((b"retained", Some(b"user.retained"))),
            ..PoolFixtureSpec::default()
        },
    );
    let before = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
    let first = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 14);
    let preferred = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 15);
    let original_meta = Metadata::legacy(preferred.bonus(), preferred.order()).unwrap();
    let replacement = vec![0x6D; 65_536];
    engine
        .set_xattr(
            &cx,
            &dataset,
            4,
            "user.retained",
            &replacement,
            ZfsXattrSetMode::Replace,
            timestamp,
        )
        .into_result()
        .unwrap();
    let after = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
    assert!(native_zpl_file_slot(&cx, &engine, &devices[0], &dataset, 14).is_none());
    let current = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 15);
    let current_meta = Metadata::legacy(current.bonus(), current.order()).unwrap();
    assert_eq!(
        (current_meta.uid, current_meta.gid, current_meta.generation),
        (2001, 3001, original_meta.generation)
    );
    assert_eq!(&current.bonus()[176..264], &preferred.bonus()[176..264]);
    let delta = i128::from(current.used_bytes())
        - i128::from(preferred.used_bytes())
        - i128::from(first.used_bytes())
        - DNODE_BYTES as i128;
    for (index, owner) in [(0, b"7d1".as_slice()), (1, b"bb9".as_slice())] {
        let count = [b"obj-".as_slice(), owner].concat();
        assert_eq!(
            i128::from(after[index][owner]),
            i128::from(before[index][owner]) + delta
        );
        assert_eq!(after[index][&count], before[index][&count] - 1);
    }
    let mut head = file_range_head(&cx, &engine);
    assert_eq!(
        head.getxattr(&cx, 4, "user.retained").unwrap(),
        Some(replacement)
    );
    let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
    assert_eq!(
        snapshot.getxattr(&cx, 4, "user.retained").unwrap(),
        Some(b"private value survives namespace changes".to_vec())
    );
    engine
        .remove_xattr(&cx, &dataset, 4, "user.retained", timestamp)
        .into_result()
        .unwrap();
    assert!(native_zpl_file_slot(&cx, &engine, &devices[0], &dataset, 15).is_none());
    assert_eq!(
        file_range_head(&cx, &engine)
            .getxattr(&cx, 4, "user.retained")
            .unwrap(),
        None
    );
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, Some(engine.committed_slot()));
}

#[test]
fn legacy_xattr_mutation_rejects_ambiguous_ownership_and_flags_without_writes() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_102,
        nanos: 0,
    };
    for fault in [
        XattrOwnershipFault::DirectoryRootAlias,
        XattrOwnershipFault::ValueRootAlias,
        XattrOwnershipFault::DirectoryParent,
        XattrOwnershipFault::DirectorySize,
        XattrOwnershipFault::ValueLinks,
        XattrOwnershipFault::DuplicateValue,
        XattrOwnershipFault::ValueExternalAcl,
        XattrOwnershipFault::OversizedValue,
    ] {
        let (mut engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                legacy_hello: true,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                auxiliary_ownership: Some((4, AuxiliaryOwnership::XattrDirectory)),
                auxiliary_xattr_fault: Some(fault),
                ..PoolFixtureSpec::default()
            },
        );
        let errno = if matches!(
            fault,
            XattrOwnershipFault::ValueExternalAcl | XattrOwnershipFault::OversizedValue
        ) {
            libc::EOPNOTSUPP
        } else {
            libc::EIO
        };
        assert_native_write_refused(&mut engine, &devices, errno, |writer| {
            writer.set_xattr(
                &cx,
                &dataset,
                4,
                "user.retained",
                b"replacement",
                ffs_zfs::ZfsXattrSetMode::Replace,
                timestamp,
            )
        });
        assert_native_write_refused(&mut engine, &devices, errno, |writer| {
            writer.remove_xattr(&cx, &dataset, 4, "user.retained", timestamp)
        });
    }
    for flags in [
        0x0000_0001_0000_0000,
        0x0000_0010_0000_0000,
        0x0000_0040_0000_0000,
    ] {
        let (mut engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                legacy_hello: true,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                zpl_flags: BTreeMap::from([(4, flags)]),
                ..PoolFixtureSpec::default()
            },
        );
        assert_native_write_refused(&mut engine, &devices, libc::EPERM, |writer| {
            writer.set_xattr(
                &cx,
                &dataset,
                4,
                "user.refused",
                b"replacement",
                ffs_zfs::ZfsXattrSetMode::Auto,
                timestamp,
            )
        });
    }
}

#[test]
fn legacy_xattr_persistence_cuts_publish_the_complete_private_graph() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_103,
        nanos: 19,
    };
    for operation in ["create", "replace", "remove"] {
        let built = build_clean_zfs_pool(&PoolFixtureSpec {
            legacy_hello: true,
            mirror_width: 2,
            ashift: 12,
            deadlist_mode: DeadlistMode::NativeDeadlist,
            auxiliary_ownership: (operation != "create")
                .then_some((4, AuxiliaryOwnership::XattrDirectory)),
            auxiliary_xattr_names: Some((b"retained", Some(b"user.retained"))),
            ..PoolFixtureSpec::default()
        });
        for stage in 0..6_u8 {
            let devices: Vec<_> = built
                .members
                .iter()
                .cloned()
                .map(FaultableMemberDevice::new)
                .collect();
            let mut engine = open_engine_on_devices(
                &cx,
                &devices,
                default_write_opts(POOL_GUID, built.initial_slot),
            )
            .unwrap();
            let tripped = Arc::new(AtomicBool::new(false));
            let observed = Arc::clone(&tripped);
            engine.with_fault_hook(move |event| {
                if matches!(
                    (stage, event.stage),
                    (0, ZfsPersistenceStage::ChildBlocksWrite { .. })
                        | (1, ZfsPersistenceStage::DatasetMetadataBarrier { .. })
                        | (2, ZfsPersistenceStage::MosSpaceMapBarrier { .. })
                        | (3, ZfsPersistenceStage::MosRootBarrier { .. })
                        | (4, ZfsPersistenceStage::UberblockWrite { label: 2, .. })
                        | (5, ZfsPersistenceStage::BeforeAcknowledge)
                ) {
                    observed.store(true, Ordering::SeqCst);
                    Err(FfsError::Cancelled)
                } else {
                    Ok(())
                }
            });
            let outcome = if operation == "remove" {
                engine.remove_xattr(&cx, &dataset, 4, "user.retained", timestamp)
            } else {
                engine.set_xattr(
                    &cx,
                    &dataset,
                    4,
                    "user.retained",
                    b"committed private value",
                    ffs_zfs::ZfsXattrSetMode::Auto,
                    timestamp,
                )
            };
            assert!(
                tripped.load(Ordering::SeqCst),
                "missed {operation} xattr cut {stage}"
            );
            let committed = stage >= 4;
            let slot = match outcome {
                ZfsTxOutcome::NotCommitted(FfsError::Cancelled) if !committed => built.initial_slot,
                ZfsTxOutcome::Uncertain {
                    target_txg,
                    target_slot,
                    ..
                } if stage == 4 => {
                    assert_eq!(target_txg, INITIAL_TXG + 1);
                    assert!(engine.requires_recovery());
                    target_slot
                }
                ZfsTxOutcome::Committed { value: 4, token } if stage == 5 => token.published_slot(),
                other => panic!("unexpected {operation} xattr cut {stage}: {other:?}"),
            };
            drop(engine);
            let fresh: Vec<_> = devices
                .iter()
                .map(FaultableMemberDevice::fresh_from_durable)
                .collect();
            let mut options = default_write_opts(POOL_GUID, slot);
            options.reconcile_torn_uberblocks = stage == 4;
            let recovered = open_engine_on_devices(&cx, &fresh, options).unwrap();
            assert_eq!(
                recovered.committed_txg(),
                INITIAL_TXG + u64::from(committed)
            );
            let mut head = file_range_head(&cx, &recovered);
            let old = (operation != "create")
                .then_some(b"private value survives namespace changes".to_vec());
            let expected = if committed {
                (operation != "remove").then_some(b"committed private value".to_vec())
            } else {
                old.clone()
            };
            assert_eq!(head.getxattr(&cx, 4, "user.retained").unwrap(), expected);
            assert_eq!(
                head.read(&cx, 4, 0, 8192).unwrap(),
                built.snap_hello_expected
            );
            let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
            assert_eq!(snapshot.getxattr(&cx, 4, "user.retained").unwrap(), old);
            if operation != "create" {
                assert_eq!(
                    native_zpl_file_slot(&cx, &recovered, &fresh[0], &dataset, 14).is_some(),
                    !committed
                );
                assert_eq!(
                    native_zpl_file_slot(&cx, &recovered, &fresh[0], &dataset, 15).is_some(),
                    !committed || operation == "replace"
                );
            }
            assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, Some(slot));
        }
    }
}

#[test]
fn legacy_xattrs_on_v5_preserve_symlink_bytes_and_charge_private_object_owners() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_001_004,
        nanos: 23,
    };
    let (mut engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            project_accounting: true,
            additional_write_features: vec![(b"org.zfsonlinux:project_quota", 1)],
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let (object, _) = engine
        .create_symlink(
            &cx,
            &dataset,
            2,
            b"legacy-symlink",
            b"hello.txt",
            1000,
            1000,
            timestamp,
            ZfsDataChecksum::Inherit,
        )
        .into_result()
        .unwrap();
    let before = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
    let owner_node = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, object);
    assert_eq!(
        owner_node.bonus_type(),
        17,
        "v5 symlinks use native legacy znodes"
    );
    engine
        .set_xattr(
            &cx,
            &dataset,
            object,
            "user.label",
            b"native legacy node",
            ffs_zfs::ZfsXattrSetMode::Create,
            timestamp,
        )
        .into_result()
        .unwrap();
    let after = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
    for (index, key) in [
        (0, b"obj-3e8".as_slice()),
        (1, b"obj-3e8".as_slice()),
        (2, b"obj-0".as_slice()),
    ] {
        assert_eq!(after[index][key], before[index][key] + 2);
    }
    let node = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, object);
    assert_eq!(&node.bonus()[264..], &owner_node.bonus()[264..]);
    assert_eq!(
        file_range_head(&cx, &engine).readlink(&cx, object).unwrap(),
        b"hello.txt"
    );
    engine
        .remove_xattr(&cx, &dataset, object, "user.label", timestamp)
        .into_result()
        .unwrap();
    let after_remove = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
    for (index, key) in [
        (0, b"obj-3e8".as_slice()),
        (1, b"obj-3e8".as_slice()),
        (2, b"obj-0".as_slice()),
    ] {
        assert_eq!(
            after_remove[index][key],
            before[index][key] + 1,
            "empty private directory remains owned"
        );
    }
    engine
        .unlink_entry(&cx, &dataset, 2, b"legacy-symlink", false, timestamp)
        .into_result()
        .unwrap();
    let after_unlink = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
    for (index, key) in [
        (0, b"obj-3e8".as_slice()),
        (1, b"obj-3e8".as_slice()),
        (2, b"obj-0".as_slice()),
    ] {
        assert_eq!(after_unlink[index][key], before[index][key] - 1);
    }
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
}

#[test]
#[allow(clippy::too_many_lines)]
fn legacy_xattr_sgid_directory_and_snapshot_owners_survive_reopen_and_unlink() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_001_005,
        nanos: 29,
    };
    let (mut engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            zpl_version: 4,
            legacy_hello: true,
            mirror_width: 2,
            ashift: 12,
            hello_mode: 0o2644,
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let original = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 4);
    let large = vec![0x6b; 65_536];
    for (object, name, value) in [
        (4, "user.full", large.as_slice()),
        (2, "user.directory", b"root metadata".as_slice()),
    ] {
        engine
            .set_xattr(
                &cx,
                &dataset,
                object,
                name,
                value,
                ffs_zfs::ZfsXattrSetMode::Create,
                timestamp,
            )
            .into_result()
            .unwrap();
    }
    engine
        .create_snapshot(&cx, &dataset, b"with-xattrs", timestamp)
        .into_result()
        .unwrap();
    let (_, token) = engine
        .set_xattr(
            &cx,
            &dataset,
            4,
            "user.full",
            b"short",
            ffs_zfs::ZfsXattrSetMode::Replace,
            timestamp,
        )
        .into_result()
        .unwrap();
    drop(engine);
    let fresh: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::fresh_from_durable)
        .collect();
    let mut reopened = open_engine_on_devices(
        &cx,
        &fresh,
        default_write_opts(POOL_GUID, token.published_slot()),
    )
    .unwrap();
    let owner = native_zpl_file_dnode(&cx, &reopened, &fresh[0], &dataset, 4);
    assert_eq!(owner.pointers(), original.pointers());
    assert_eq!(&owner.bonus()[176..264], &original.bonus()[176..264]);
    let xattrs = ffs_ondisk::zfs_zpl::XattrSources::legacy(owner.bonus(), owner.order()).unwrap();
    let directory = native_zpl_file_dnode(&cx, &reopened, &fresh[0], &dataset, xattrs.directory);
    let directory_metadata = Metadata::legacy(directory.bonus(), directory.order()).unwrap();
    assert_eq!(directory_metadata.mode & 0o7777, 0o3777);
    assert_eq!(directory_metadata.flags & (1 | 4 | 0x40), 1 | 4 | 0x40);
    let pointer = &directory.pointers()[0];
    let image = fresh[0].durable_snapshot();
    let start = usize::try_from(DATA_OFFSET + pointer.regular_dvas().unwrap()[0].offset).unwrap();
    let directory_bytes = ffs_ondisk::zfs::decompress(
        &image[start..start + pointer.physical_bytes()],
        pointer.compression(),
        pointer.logical_bytes(),
    )
    .unwrap();
    let entries = ffs_ondisk::zfs_dmu::microzap(&directory_bytes, pointer.payload_order()).unwrap();
    let reference = entries
        .iter()
        .find(|entry| entry.name == b"user.full")
        .unwrap()
        .value;
    let (value_object, _) = ffs_ondisk::zfs_zpl::directory_reference(reference).unwrap();
    let value = native_zpl_file_dnode(&cx, &reopened, &fresh[0], &dataset, value_object);
    let value_metadata = Metadata::legacy(value.bonus(), value.order()).unwrap();
    assert_eq!(value_metadata.mode & 0o7777, 0o644);
    assert_eq!(value_metadata.flags & 0x40, 0);
    let mut head = file_range_head(&cx, &reopened);
    assert_eq!(
        head.getxattr(&cx, 4, "user.full").unwrap(),
        Some(b"short".to_vec())
    );
    assert_eq!(
        head.getxattr(&cx, 2, "user.directory").unwrap(),
        Some(b"root metadata".to_vec())
    );
    assert_eq!(
        head.open_snapshot(&cx, b"with-xattrs")
            .unwrap()
            .getxattr(&cx, 4, "user.full")
            .unwrap(),
        Some(large.clone())
    );
    reopened
        .unlink_entry(&cx, &dataset, 2, b"hello.txt", false, timestamp)
        .into_result()
        .unwrap();
    let mut head = file_range_head(&cx, &reopened);
    assert!(matches!(
        head.resolve(&cx, b"/hello.txt"),
        Err(FfsError::NotFound(_))
    ));
    assert_eq!(
        head.open_snapshot(&cx, b"with-xattrs")
            .unwrap()
            .getxattr(&cx, 4, "user.full")
            .unwrap(),
        Some(large)
    );
    assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, None);
}

#[test]
fn legacy_xattr_new_directory_refuses_nested_owner_inheritance_and_quota_without_writes() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_001_006,
        nanos: 31,
    };
    for flags in [1, 2] {
        let (mut engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                legacy_hello: true,
                zpl_flags: BTreeMap::from([(4, flags)]),
                ..PoolFixtureSpec::default()
            },
        );
        let before: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::durable_snapshot)
            .collect();
        assert_native_write_refused(&mut engine, &devices, libc::EOPNOTSUPP, |writer| {
            writer.set_xattr(
                &cx,
                &dataset,
                4,
                "user.refused",
                b"native admission",
                ffs_zfs::ZfsXattrSetMode::Create,
                timestamp,
            )
        });
        if flags == 2 {
            assert_native_write_refused(&mut engine, &devices, libc::ENODATA, |writer| {
                writer.set_xattr(
                    &cx,
                    &dataset,
                    4,
                    "user.absent",
                    b"no directory needed",
                    ffs_zfs::ZfsXattrSetMode::Replace,
                    timestamp,
                )
            });
            assert_native_write_refused(&mut engine, &devices, libc::ENODATA, |writer| {
                writer.remove_xattr(&cx, &dataset, 4, "user.absent", timestamp)
            });
        }
        for (device, original) in devices.iter().zip(before) {
            assert_eq!(device.durable_snapshot(), original);
        }
    }
    let (mut engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            zpl_version: 4,
            user_accounting: true,
            owner_quota_objects: vec![(b"userobjquota@", 11)],
            ..PoolFixtureSpec::default()
        },
    );
    let before: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::durable_snapshot)
        .collect();
    assert_native_write_refused(&mut engine, &devices, libc::EDQUOT, |writer| {
        writer.set_xattr(
            &cx,
            &dataset,
            4,
            "user.new",
            b"cannot allocate private owners",
            ffs_zfs::ZfsXattrSetMode::Create,
            timestamp,
        )
    });
    for (device, original) in devices.iter().zip(before) {
        assert_eq!(device.durable_snapshot(), original);
    }
}

#[test]
fn legacy_xattr_nounlink_allows_canonical_overwrite_but_refuses_name_removal() {
    const XATTR_NOUNLINK: u64 = 1 | 0x0000_0020_0000_0000;
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_001_007,
        nanos: 37,
    };
    for (first_name, second_name, canonical_only) in [
        (b"user.retained".as_slice(), None, true),
        (b"retained".as_slice(), None, false),
        (
            b"retained".as_slice(),
            Some(b"user.retained".as_slice()),
            false,
        ),
    ] {
        let (mut engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                legacy_hello: true,
                auxiliary_ownership: Some((4, AuxiliaryOwnership::XattrDirectory)),
                auxiliary_xattr_names: Some((first_name, second_name)),
                zpl_flags: BTreeMap::from([(14, XATTR_NOUNLINK)]),
                deadlist_mode: DeadlistMode::NativeDeadlist,
                ..PoolFixtureSpec::default()
            },
        );
        let original = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 14);
        assert_eq!(
            Metadata::legacy(original.bonus(), original.order())
                .unwrap()
                .flags,
            XATTR_NOUNLINK
        );
        if canonical_only {
            engine
                .set_xattr(
                    &cx,
                    &dataset,
                    4,
                    "user.retained",
                    b"same protected name",
                    ffs_zfs::ZfsXattrSetMode::Replace,
                    timestamp,
                )
                .into_result()
                .unwrap();
            let current = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 14);
            let metadata = Metadata::legacy(current.bonus(), current.order()).unwrap();
            assert_eq!(metadata.flags, XATTR_NOUNLINK);
            assert_eq!(
                metadata.generation,
                Metadata::legacy(original.bonus(), original.order())
                    .unwrap()
                    .generation
            );
            assert_eq!(
                file_range_head(&cx, &engine)
                    .getxattr(&cx, 4, "user.retained")
                    .unwrap(),
                Some(b"same protected name".to_vec())
            );
        }
        let before: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::durable_snapshot)
            .collect();
        if !canonical_only {
            assert_native_write_refused(&mut engine, &devices, libc::EPERM, |writer| {
                writer.set_xattr(
                    &cx,
                    &dataset,
                    4,
                    "user.retained",
                    b"cannot rename or retire protected alias",
                    ffs_zfs::ZfsXattrSetMode::Replace,
                    timestamp,
                )
            });
        }
        assert_native_write_refused(&mut engine, &devices, libc::EPERM, |writer| {
            writer.remove_xattr(&cx, &dataset, 4, "user.retained", timestamp)
        });
        for (device, original) in devices.iter().zip(before) {
            assert_eq!(device.durable_snapshot(), original);
        }
        assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
    }
}

fn private_xattr_directory(cx: &Cx, engine: &ZfsTransactionEngine, owner: u64) -> Option<u64> {
    // These fixtures fit in one dnode block. Find the native private owner,
    // independently of which free object the allocator chooses for it.
    let mut head = file_range_head(cx, engine);
    let mut directories = (1..32).filter(|&object| {
        head.stat(cx, object).is_ok_and(|(metadata, _)| {
            metadata.kind == Kind::Directory && metadata.parent == owner && metadata.flags & 1 != 0
        })
    });
    let directory = directories.next();
    assert!(
        directories.next().is_none(),
        "owner has multiple private directories",
    );
    directory
}

#[test]
#[allow(clippy::too_many_lines)]
fn sa_xattr_fallback_boundaries_migrate_both_ways_and_reopen() {
    use ffs_core::XattrSetMode;
    use ffs_zfs::ZfsXattrSetMode;

    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_111,
        nanos: 51,
    };
    for ashift in [9, 12] {
        let (mut engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                ashift,
                mirror_width: 2,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                hello_sa_xattrs: BTreeMap::from([
                    ("user.keep".to_owned(), b"untouched".to_vec()),
                    ("user.value".to_owned(), b"old SA value".to_vec()),
                    ("value".to_owned(), b"old compatibility value".to_vec()),
                ]),
                hello_sa_xattrs_in_spill: true,
                ..PoolFixtureSpec::default()
            },
        );
        let original = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 4);
        let original_metadata = file_range_head(&cx, &engine).stat(&cx, 4).unwrap().0;
        let mut retained_private: Option<(u64, u64, Vec<u8>)> = None;
        for (length, in_directory) in [
            (32_768, false),
            (32_769, true),
            (65_536, true),
            (0, false),
        ] {
            let value = vec![0x73; length];
            engine
                .set_xattr(
                    &cx,
                    &dataset,
                    4,
                    "user.value",
                    &value,
                    ZfsXattrSetMode::Replace,
                    timestamp,
                )
                .into_result()
                .unwrap();
            let mut head = file_range_head(&cx, &engine);
            assert_eq!(head.getxattr(&cx, 4, "user.value").unwrap(), Some(value));
            assert_eq!(
                head.getxattr(&cx, 4, "user.keep").unwrap(),
                Some(b"untouched".to_vec()),
            );
            assert_eq!(head.listxattr(&cx, 4).unwrap(), ["user.keep", "user.value"]);
            assert_eq!(head.read(&cx, 4, 0, 8192).unwrap(), b"SNAPDATA".repeat(512));
            let node = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 4);
            assert_eq!(node.bonus_type(), 44);
            assert_eq!(node.pointers(), original.pointers());
            let metadata = head.stat(&cx, 4).unwrap().0;
            assert_eq!(metadata.generation, original_metadata.generation);
            assert_eq!(
                (metadata.uid, metadata.gid),
                (original_metadata.uid, original_metadata.gid),
            );
            assert_eq!(metadata.times[3], original_metadata.times[3]);
            assert_eq!(metadata.times[2], timestamp);
            let directory = private_xattr_directory(&cx, &engine, 4);
            let entries =
                directory.map_or_else(Vec::new, |directory| head.list(&cx, directory).unwrap());
            assert_eq!(entries.len(), usize::from(in_directory));
            if in_directory {
                let entry = &entries[0];
                assert_eq!(entry.name, b"user.value");
                assert_eq!(entry.metadata.size, length as u64);
                assert_eq!((entry.metadata.uid, entry.metadata.gid), (1000, 1000));
                let value_node =
                    native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, entry.object);
                if let Some((object, generation, ref acl)) = retained_private {
                    assert_eq!(entry.object, object);
                    assert_eq!(entry.metadata.generation, generation);
                    assert_eq!(&value_node.bonus()[176..264], acl.as_slice());
                } else {
                    retained_private = Some((
                        entry.object,
                        entry.metadata.generation,
                        value_node.bonus()[176..264].to_vec(),
                    ));
                }
            } else if let Some((object, _, _)) = &retained_private {
                assert!(
                    native_zpl_file_slot(&cx, &engine, &devices[0], &dataset, *object).is_none(),
                );
            } else {
                assert!(directory.is_none(), "32 KiB must still use native SA storage");
            }
            if length == 65_536 {
                engine
                    .create_snapshot(&cx, &dataset, b"large-xattr", timestamp)
                    .into_result()
                    .unwrap();
            }
        }
        let slot = engine.committed_slot();
        drop(engine);
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let reopened =
            open_engine_on_devices(&cx, &fresh, default_write_opts(POOL_GUID, slot)).unwrap();
        let mut head = file_range_head(&cx, &reopened);
        assert_eq!(head.getxattr(&cx, 4, "user.value").unwrap(), Some(Vec::new()));
        assert_eq!(
            head.open_snapshot(&cx, b"before")
                .unwrap()
                .getxattr(&cx, 4, "user.value")
                .unwrap(),
            Some(b"old SA value".to_vec()),
        );
        assert_eq!(
            head.open_snapshot(&cx, b"large-xattr")
                .unwrap()
                .getxattr(&cx, 4, "user.value")
                .unwrap(),
            Some(vec![0x73; 65_536]),
        );
        let fs = ZfsFs::with_writer(&cx, reopened, dataset.clone()).unwrap();
        let file = lookup(&fs, &cx, ROOT, "hello.txt");
        let mut scope = RequestScope::empty();
        let counts = io_counts(&fresh);
        for (name, size, mode, errno) in [
            ("user.value", 65_536, XattrSetMode::Create, libc::EEXIST),
            ("user.absent", 65_536, XattrSetMode::Replace, libc::ENODATA),
            ("user.value", 65_537, XattrSetMode::Replace, libc::E2BIG),
        ] {
            assert_eq!(
                fs.setxattr(&cx, &mut scope, file.ino, name, &vec![0x49; size], mode)
                    .unwrap_err()
                    .to_errno(),
                errno,
            );
        }
        assert_eq!(io_counts(&fresh), counts);
        fs.setxattr(
            &cx,
            &mut scope,
            file.ino,
            "user.value",
            &vec![0x49; 65_536],
            XattrSetMode::Replace,
        )
        .unwrap();
        assert_eq!(
            fs.getxattr(&cx, file.ino, "user.value").unwrap(),
            Some(vec![0x49; 65_536]),
        );
        assert!(
            fs.removexattr(&cx, &mut scope, file.ino, "user.value")
                .unwrap(),
        );
        assert_eq!(fs.getxattr(&cx, file.ino, "user.value").unwrap(), None);
        let token = fs.last_durable_token().unwrap().unwrap();
        drop(fs);
        let cold: Vec<_> = fresh
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let mut reopened = open_engine_on_devices(
            &cx,
            &cold,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        let directory = private_xattr_directory(&cx, &reopened, 4).unwrap();
        assert!(
            file_range_head(&cx, &reopened)
                .list(&cx, directory)
                .unwrap()
                .is_empty(),
        );
        reopened
            .unlink_entry(&cx, &dataset, 2, b"hello.txt", false, timestamp)
            .into_result()
            .unwrap();
        assert!(
            native_zpl_file_slot(&cx, &reopened, &cold[0], &dataset, directory).is_none(),
        );
        assert_eq!(
            file_range_head(&cx, &reopened)
                .open_snapshot(&cx, b"large-xattr")
                .unwrap()
                .getxattr(&cx, 4, "user.value")
                .unwrap(),
            Some(vec![0x73; 65_536]),
        );
        assert_pool_scrub_and_allocation_clean(
            &cx,
            &cold,
            POOL_GUID,
            Some(reopened.committed_slot()),
        );
    }
}

#[test]
fn sa_xattr_fallback_honors_the_packed_list_boundary_without_evicting_other_values() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_112,
        nanos: 0,
    };
    let first = vec![0x3A; 32_768];
    let (mut engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            hello_sa_xattrs: BTreeMap::from([("user.a".to_owned(), first.clone())]),
            hello_sa_xattrs_in_spill: true,
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    // Two six-byte names add 76 XDR bytes. The highest representable packed
    // length is 65,532; one more payload byte requires alignment to 65,536.
    for (length, packed, private) in [
        (32_688, 65_532, false),
        (32_689, 65_536, true),
        (32_688, 65_532, false),
    ] {
        let second = vec![0x4B; length];
        assert_eq!(
            fixture_sa_xattrs(&BTreeMap::from([
                ("user.a".to_owned(), first.clone()),
                ("user.b".to_owned(), second.clone()),
            ]))
            .len(),
            packed,
        );
        engine
            .set_xattr(
                &cx,
                &dataset,
                4,
                "user.b",
                &second,
                ffs_zfs::ZfsXattrSetMode::Auto,
                timestamp,
            )
            .into_result()
            .unwrap();
        let mut head = file_range_head(&cx, &engine);
        assert_eq!(head.getxattr(&cx, 4, "user.a").unwrap(), Some(first.clone()));
        assert_eq!(head.getxattr(&cx, 4, "user.b").unwrap(), Some(second));
        let directory = private_xattr_directory(&cx, &engine, 4);
        let entries =
            directory.map_or_else(Vec::new, |directory| head.list(&cx, directory).unwrap());
        assert_eq!(entries.len(), usize::from(private));
        if private {
            assert_eq!(entries[0].name, b"user.b");
        }
    }
    engine
        .remove_xattr(&cx, &dataset, 4, "user.b", timestamp)
        .into_result()
        .unwrap();
    assert_eq!(file_range_head(&cx, &engine).listxattr(&cx, 4).unwrap(), ["user.a"]);
    assert_pool_scrub_and_allocation_clean(
        &cx,
        &devices,
        POOL_GUID,
        Some(engine.committed_slot()),
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn sa_xattr_fallback_preserves_retained_private_owners_and_retires_all_aliases() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_113,
        nanos: 17,
    };
    let (mut engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            ashift: 12,
            project_accounting: true,
            additional_write_features: vec![(b"org.zfsonlinux:project_quota", 1)],
            deadlist_mode: DeadlistMode::NativeDeadlist,
            auxiliary_ownership: Some((4, AuxiliaryOwnership::XattrDirectory)),
            auxiliary_xattr_owner_ids: Some((2001, 3001)),
            auxiliary_xattr_names: Some((b"retained", Some(b"user.retained"))),
            hello_sa_xattrs: BTreeMap::from([
                ("user.retained".to_owned(), b"SA preferred".to_vec()),
                ("retained".to_owned(), b"SA compatibility shadow".to_vec()),
                ("user.keep".to_owned(), b"untouched".to_vec()),
            ]),
            ..PoolFixtureSpec::default()
        },
    );
    let before = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
    let removed = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 14);
    let retained = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 15);
    let original_metadata = Metadata::legacy(retained.bonus(), retained.order()).unwrap();
    let replacement = vec![0x5C; 65_536];
    let (_, token) = engine
        .set_xattr(
            &cx,
            &dataset,
            4,
            "user.retained",
            &replacement,
            ffs_zfs::ZfsXattrSetMode::Replace,
            timestamp,
        )
        .into_result()
        .unwrap();
    let current = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 15);
    let metadata = Metadata::legacy(current.bonus(), current.order()).unwrap();
    assert_eq!(
        (metadata.uid, metadata.gid, metadata.generation),
        (2001, 3001, original_metadata.generation),
    );
    assert_eq!(metadata.parent, 13);
    assert_eq!(metadata.mode, original_metadata.mode);
    assert_eq!(&current.bonus()[176..264], &retained.bonus()[176..264]);
    assert!(native_zpl_file_slot(&cx, &engine, &devices[0], &dataset, 14).is_none());
    let after = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
    let delta = i128::from(current.used_bytes())
        - i128::from(retained.used_bytes())
        - i128::from(removed.used_bytes())
        - DNODE_BYTES as i128;
    for (index, owner) in [(0, b"7d1".as_slice()), (1, b"bb9".as_slice())] {
        let count = [b"obj-".as_slice(), owner].concat();
        assert_eq!(
            i128::from(after[index][owner]),
            i128::from(before[index][owner]) + delta,
        );
        assert_eq!(after[index][&count], before[index][&count] - 1);
    }
    assert_eq!(
        after[2][b"obj-0".as_slice()],
        before[2][b"obj-0".as_slice()] - 1,
    );
    drop(engine);
    let fresh: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::fresh_from_durable)
        .collect();
    let mut reopened = open_engine_on_devices(
        &cx,
        &fresh,
        default_write_opts(POOL_GUID, token.published_slot()),
    )
    .unwrap();
    let mut head = file_range_head(&cx, &reopened);
    let entries = head.list(&cx, 13).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        (entries[0].name.as_slice(), entries[0].object),
        (b"user.retained".as_slice(), 15),
    );
    assert_eq!(head.getxattr(&cx, 4, "user.retained").unwrap(), Some(replacement));
    assert_eq!(
        head.getxattr(&cx, 4, "user.keep").unwrap(),
        Some(b"untouched".to_vec()),
    );
    assert_eq!(
        head.open_snapshot(&cx, b"before")
            .unwrap()
            .getxattr(&cx, 4, "user.retained")
            .unwrap(),
        Some(b"SA preferred".to_vec()),
    );
    reopened
        .set_xattr(
            &cx,
            &dataset,
            4,
            "user.retained",
            b"small again",
            ffs_zfs::ZfsXattrSetMode::Replace,
            timestamp,
        )
        .into_result()
        .unwrap();
    assert!(native_zpl_file_slot(&cx, &reopened, &fresh[0], &dataset, 15).is_none());
    reopened
        .remove_xattr(&cx, &dataset, 4, "user.retained", timestamp)
        .into_result()
        .unwrap();
    let mut head = file_range_head(&cx, &reopened);
    assert_eq!(head.getxattr(&cx, 4, "user.retained").unwrap(), None);
    assert_eq!(head.listxattr(&cx, 4).unwrap(), ["user.keep"]);
    assert!(head.list(&cx, 13).unwrap().is_empty());
    assert_pool_scrub_and_allocation_clean(
        &cx,
        &fresh,
        POOL_GUID,
        Some(reopened.committed_slot()),
    );
}

#[test]
fn sa_xattr_fallback_refuses_private_flag_inheritance_and_quota_failures_before_writes() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_114,
        nanos: 0,
    };
    let value = vec![0x68; 65_536];
    for (object, flags, errno) in [
        (4, 2, libc::EOPNOTSUPP),
        (4, 0x0000_0010_0000_0000, libc::EPERM),
        (14, 1 | 0x0000_0010_0000_0000, libc::EPERM),
        (14, 1 | 0x0000_0040_0000_0000, libc::EPERM),
    ] {
        let (mut engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_flags: BTreeMap::from([(object, flags)]),
                auxiliary_ownership: (object == 14)
                    .then_some((4, AuxiliaryOwnership::XattrDirectory)),
                hello_sa_xattrs: BTreeMap::from([(
                    "user.retained".to_owned(),
                    b"old SA".to_vec(),
                )]),
                ..PoolFixtureSpec::default()
            },
        );
        assert_native_write_refused(&mut engine, &devices, errno, |writer| {
            writer.set_xattr(
                &cx,
                &dataset,
                4,
                "user.retained",
                &value,
                ffs_zfs::ZfsXattrSetMode::Replace,
                timestamp,
            )
        });
        assert_eq!(
            file_range_head(&cx, &engine)
                .getxattr(&cx, 4, "user.retained")
                .unwrap(),
            Some(b"old SA".to_vec()),
        );
    }
    let (mut engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            user_accounting: true,
            owner_quota_objects: vec![(b"userobjquota@", 11)],
            hello_sa_xattrs: BTreeMap::from([(
                "user.retained".to_owned(),
                b"old SA".to_vec(),
            )]),
            ..PoolFixtureSpec::default()
        },
    );
    assert_native_write_refused(&mut engine, &devices, libc::EDQUOT, |writer| {
        writer.set_xattr(
            &cx,
            &dataset,
            4,
            "user.retained",
            &value,
            ffs_zfs::ZfsXattrSetMode::Replace,
            timestamp,
        )
    });
    assert!(private_xattr_directory(&cx, &engine, 4).is_none());
    assert_eq!(
        file_range_head(&cx, &engine)
            .getxattr(&cx, 4, "user.retained")
            .unwrap(),
        Some(b"old SA".to_vec()),
    );
}

#[test]
fn sa_xattr_fallback_nounlink_preserves_overwrite_but_refuses_migration_and_removal() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_115,
        nanos: 0,
    };
    let value = vec![0x63; 65_536];
    let (mut engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            auxiliary_ownership: Some((4, AuxiliaryOwnership::XattrDirectory)),
            zpl_flags: BTreeMap::from([(14, 1 | 0x0000_0020_0000_0000)]),
            hello_sa_xattrs: BTreeMap::from([(
                "user.retained".to_owned(),
                b"SA shadow".to_vec(),
            )]),
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    engine
        .set_xattr(
            &cx,
            &dataset,
            4,
            "user.retained",
            &value,
            ffs_zfs::ZfsXattrSetMode::Replace,
            timestamp,
        )
        .into_result()
        .unwrap();
    let retained = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 14);
    let metadata = Metadata::legacy(retained.bonus(), retained.order()).unwrap();
    assert_eq!(metadata.flags, 1 | 0x0000_0020_0000_0000);
    for replacement in [Some(b"small SA value".as_slice()), None] {
        assert_native_write_refused(&mut engine, &devices, libc::EPERM, |writer| {
            if let Some(replacement) = replacement {
                writer.set_xattr(
                    &cx,
                    &dataset,
                    4,
                    "user.retained",
                    replacement,
                    ffs_zfs::ZfsXattrSetMode::Replace,
                    timestamp,
                )
            } else {
                writer.remove_xattr(&cx, &dataset, 4, "user.retained", timestamp)
            }
        });
    }
    assert_eq!(
        file_range_head(&cx, &engine)
            .getxattr(&cx, 4, "user.retained")
            .unwrap(),
        Some(value),
    );
    let after = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 14);
    assert_eq!(after.pointers(), retained.pointers());
    assert_eq!(after.bonus(), retained.bonus());
    assert_pool_scrub_and_allocation_clean(
        &cx,
        &devices,
        POOL_GUID,
        Some(engine.committed_slot()),
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn sa_xattr_fallback_inherits_native_project_owners_and_enforces_their_quota() {
    const PROJECT_FLAGS: u64 = 0x0000_C000_0000_0000;
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_117,
        nanos: 37,
    };
    let (mut engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            ashift: 12,
            mirror_width: 2,
            project_accounting: true,
            sa_project_id: Some(42),
            zpl_flags: BTreeMap::from([(4, 0x0000_4000_0000_0000)]),
            additional_write_features: vec![(b"org.zfsonlinux:project_quota", 1)],
            owner_quota_objects: vec![(b"projectobjquota@", 12)],
            owner_quota_entries: BTreeMap::from([(12, vec![(b"2a".as_slice(), 3)])]),
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let before = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
    assert_eq!(before[2][b"obj-2a".as_slice()], 1);
    let value = vec![0x4D; 65_536];
    engine
        .set_xattr(
            &cx,
            &dataset,
            4,
            "user.first",
            &value,
            ffs_zfs::ZfsXattrSetMode::Create,
            timestamp,
        )
        .into_result()
        .unwrap();
    let directory = private_xattr_directory(&cx, &engine, 4).unwrap();
    let mut head = file_range_head(&cx, &engine);
    let entries = head.list(&cx, directory).unwrap();
    assert_eq!(entries.len(), 1);
    for object in [directory, entries[0].object] {
        let node = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, object);
        assert_eq!(node.bonus_type(), 44);
        // The native quota reader requires PROJID at payload offset 128,
        // following the eight-byte SA header, even with a split parent layout.
        assert_eq!(node.order().u64(node.bonus(), 136).unwrap(), 42);
        let metadata = head.stat(&cx, object).unwrap().0;
        assert_eq!(metadata.flags & PROJECT_FLAGS, PROJECT_FLAGS);
        assert_eq!(metadata.flags & 1, 1);
    }
    let after = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
    assert_eq!(after[2][b"obj-2a".as_slice()], 3);
    assert_eq!(after[2][b"obj-0".as_slice()], before[2][b"obj-0".as_slice()]);
    assert_native_write_refused(&mut engine, &devices, libc::EDQUOT, |writer| {
        writer.set_xattr(
            &cx,
            &dataset,
            4,
            "user.next",
            &value,
            ffs_zfs::ZfsXattrSetMode::Create,
            timestamp,
        )
    });
    engine
        .create_snapshot(&cx, &dataset, b"project-xattrs", timestamp)
        .into_result()
        .unwrap();
    engine
        .set_xattr(
            &cx,
            &dataset,
            4,
            "user.first",
            b"small",
            ffs_zfs::ZfsXattrSetMode::Replace,
            timestamp,
        )
        .into_result()
        .unwrap();
    assert_eq!(
        native_accounting_snapshot(&cx, &engine, &devices[0]).1[2][b"obj-2a".as_slice()],
        2,
    );
    // The retained private directory, rather than a fresh parent projection,
    // must supply the project for the next new value object.
    let (_, token) = engine
        .set_xattr(
            &cx,
            &dataset,
            4,
            "user.next",
            &value,
            ffs_zfs::ZfsXattrSetMode::Create,
            timestamp,
        )
        .into_result()
        .unwrap();
    assert_eq!(private_xattr_directory(&cx, &engine, 4), Some(directory));
    let entries = file_range_head(&cx, &engine).list(&cx, directory).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, b"user.next");
    let node = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, entries[0].object);
    assert_eq!(node.bonus_type(), 44);
    assert_eq!(node.order().u64(node.bonus(), 136).unwrap(), 42);
    drop(engine);
    let fresh: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::fresh_from_durable)
        .collect();
    let mut reopened = open_engine_on_devices(
        &cx,
        &fresh,
        default_write_opts(POOL_GUID, token.published_slot()),
    )
    .unwrap();
    let mut head = file_range_head(&cx, &reopened);
    assert_eq!(head.getxattr(&cx, 4, "user.next").unwrap(), Some(value.clone()));
    assert_eq!(head.getxattr(&cx, 4, "user.first").unwrap(), Some(b"small".to_vec()));
    assert_eq!(
        native_accounting_snapshot(&cx, &reopened, &fresh[0]).1[2][b"obj-2a".as_slice()],
        3,
    );
    reopened
        .unlink_entry(&cx, &dataset, 2, b"hello.txt", false, timestamp)
        .into_result()
        .unwrap();
    let usage = native_accounting_snapshot(&cx, &reopened, &fresh[0]).1;
    assert_eq!(usage[2].get(b"obj-2a".as_slice()).copied().unwrap_or(0), 0);
    assert_eq!(usage[2].get(b"2a".as_slice()).copied().unwrap_or(0), 0);
    assert_eq!(
        file_range_head(&cx, &reopened)
            .open_snapshot(&cx, b"project-xattrs")
            .unwrap()
            .getxattr(&cx, 4, "user.first")
            .unwrap(),
        Some(value),
    );
    assert_pool_scrub_and_allocation_clean(
        &cx,
        &fresh,
        POOL_GUID,
        Some(reopened.committed_slot()),
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn sa_xattr_fallback_persistence_cuts_publish_both_stores_atomically() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_116,
        nanos: 21,
    };
    for to_directory in [true, false] {
        let (mut seed, seed_devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                ashift: 12,
                mirror_width: 2,
                project_accounting: true,
                additional_write_features: vec![(b"org.zfsonlinux:project_quota", 1)],
                deadlist_mode: DeadlistMode::NativeDeadlist,
                hello_sa_xattrs: BTreeMap::from([
                    ("user.value".to_owned(), b"old SA value".to_vec()),
                    ("user.keep".to_owned(), b"untouched".to_vec()),
                ]),
                hello_sa_xattrs_in_spill: true,
                ..PoolFixtureSpec::default()
            },
        );
        let old = if to_directory {
            b"old SA value".to_vec()
        } else {
            let value = vec![0x46; 65_536];
            seed.set_xattr(
                &cx,
                &dataset,
                4,
                "user.value",
                &value,
                ffs_zfs::ZfsXattrSetMode::Replace,
                timestamp,
            )
            .into_result()
            .unwrap();
            value
        };
        seed.create_snapshot(&cx, &dataset, b"migration-base", timestamp)
            .into_result()
            .unwrap();
        let base_slot = seed.committed_slot();
        let base_txg = seed.committed_txg();
        let before = native_accounting_snapshot(&cx, &seed, &seed_devices[0]).1;
        let original = native_zpl_file_dnode(&cx, &seed, &seed_devices[0], &dataset, 4);
        let images: Vec<_> = seed_devices
            .iter()
            .map(FaultableMemberDevice::durable_snapshot)
            .collect();
        drop(seed);
        drop(seed_devices);
        let replacement = if to_directory {
            vec![0x57; 65_536]
        } else {
            b"new SA value".to_vec()
        };
        for stage in 0..6_u8 {
            let devices: Vec<_> = images
                .iter()
                .cloned()
                .map(FaultableMemberDevice::new)
                .collect();
            let mut engine =
                open_engine_on_devices(&cx, &devices, default_write_opts(POOL_GUID, base_slot))
                    .unwrap();
            let tripped = Arc::new(AtomicBool::new(false));
            let observed = Arc::clone(&tripped);
            engine.with_fault_hook(move |event| {
                if matches!(
                    (stage, event.stage),
                    (0, ZfsPersistenceStage::ChildBlocksWrite { .. })
                        | (1, ZfsPersistenceStage::DatasetMetadataBarrier { .. })
                        | (2, ZfsPersistenceStage::MosSpaceMapBarrier { .. })
                        | (3, ZfsPersistenceStage::MosRootBarrier { .. })
                        | (4, ZfsPersistenceStage::UberblockWrite { label: 2, .. })
                        | (5, ZfsPersistenceStage::BeforeAcknowledge)
                ) {
                    observed.store(true, Ordering::SeqCst);
                    Err(FfsError::Cancelled)
                } else {
                    Ok(())
                }
            });
            let outcome = engine.set_xattr(
                &cx,
                &dataset,
                4,
                "user.value",
                &replacement,
                ffs_zfs::ZfsXattrSetMode::Replace,
                timestamp,
            );
            assert!(
                tripped.load(Ordering::SeqCst),
                "missed direction={to_directory} cut={stage}",
            );
            let committed = stage >= 4;
            let slot = match outcome {
                ZfsTxOutcome::NotCommitted(FfsError::Cancelled) if !committed => base_slot,
                ZfsTxOutcome::Uncertain {
                    target_txg,
                    target_slot,
                    ..
                } if stage == 4 => {
                    assert_eq!(target_txg, base_txg + 1);
                    assert!(engine.requires_recovery());
                    target_slot
                }
                ZfsTxOutcome::Committed { value: 4, token } if stage == 5 => token.published_slot(),
                other => panic!("unexpected direction={to_directory} cut={stage}: {other:?}"),
            };
            drop(engine);
            let fresh: Vec<_> = devices
                .iter()
                .map(FaultableMemberDevice::fresh_from_durable)
                .collect();
            let mut options = default_write_opts(POOL_GUID, slot);
            options.reconcile_torn_uberblocks = stage == 4;
            let recovered = open_engine_on_devices(&cx, &fresh, options).unwrap();
            assert_eq!(recovered.committed_txg(), base_txg + u64::from(committed));
            let mut head = file_range_head(&cx, &recovered);
            assert_eq!(
                head.getxattr(&cx, 4, "user.value").unwrap(),
                Some(if committed {
                    replacement.clone()
                } else {
                    old.clone()
                }),
            );
            assert_eq!(
                head.getxattr(&cx, 4, "user.keep").unwrap(),
                Some(b"untouched".to_vec()),
            );
            assert_eq!(head.listxattr(&cx, 4).unwrap(), ["user.keep", "user.value"]);
            assert_eq!(head.read(&cx, 4, 0, 8192).unwrap(), b"SNAPDATA".repeat(512));
            let node = native_zpl_file_dnode(&cx, &recovered, &fresh[0], &dataset, 4);
            assert_eq!(node.pointers(), original.pointers());
            assert_eq!(node.bonus_type(), 44);
            let directory = private_xattr_directory(&cx, &recovered, 4);
            assert_eq!(directory.is_some(), !to_directory || committed);
            let entries =
                directory.map_or_else(Vec::new, |directory| head.list(&cx, directory).unwrap());
            let private = if to_directory { committed } else { !committed };
            assert_eq!(entries.len(), usize::from(private));
            if private {
                assert_eq!(entries[0].name, b"user.value");
                assert_eq!(entries[0].metadata.size, 65_536);
            }
            let after = native_accounting_snapshot(&cx, &recovered, &fresh[0]).1;
            for index in [0, 1] {
                let delta = if !committed {
                    0
                } else if to_directory {
                    2
                } else {
                    -1
                };
                assert_eq!(
                    i128::from(after[index][b"obj-3e8".as_slice()]),
                    i128::from(before[index][b"obj-3e8".as_slice()]) + delta,
                );
            }
            assert_eq!(
                head.open_snapshot(&cx, b"migration-base")
                    .unwrap()
                    .getxattr(&cx, 4, "user.value")
                    .unwrap(),
                Some(old.clone()),
            );
            assert_pool_scrub_and_allocation_clean(
                &cx,
                &fresh,
                POOL_GUID,
                Some(recovered.committed_slot()),
            );
        }
    }
}

#[test]
fn sa_xattr_fallback_uses_the_existing_private_directory_project_policy() {
    const PROJINHERIT: u64 = 0x0000_4000_0000_0000;
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_118,
        nanos: 0,
    };
    for (directory_project, inherits) in [(17, true), (17, false), (0, true)] {
        let (mut engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                project_accounting: true,
                additional_write_features: vec![(b"org.zfsonlinux:project_quota", 1)],
                auxiliary_ownership: Some((4, AuxiliaryOwnership::XattrDirectory)),
                directory_projects: BTreeMap::from([(13, directory_project)]),
                zpl_flags: BTreeMap::from([(13, 1 | if inherits { PROJINHERIT } else { 0 })]),
                deadlist_mode: DeadlistMode::NativeDeadlist,
                ..PoolFixtureSpec::default()
            },
        );
        let before = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
        let old_value = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 14);
        let value = vec![0x2D; 65_536];
        let (_, token) = engine
            .set_xattr(
                &cx,
                &dataset,
                4,
                "user.next",
                &value,
                ffs_zfs::ZfsXattrSetMode::Create,
                timestamp,
            )
            .into_result()
            .unwrap();
        let mut head = file_range_head(&cx, &engine);
        let entry = head
            .list(&cx, 13)
            .unwrap()
            .into_iter()
            .find(|entry| entry.name == b"user.next")
            .unwrap();
        let node = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, entry.object);
        let project = if inherits { directory_project } else { 0 };
        if inherits {
            assert_eq!(node.bonus_type(), 44);
            assert_eq!(node.order().u64(node.bonus(), 136).unwrap(), project);
            assert_ne!(entry.metadata.flags & PROJINHERIT, 0);
        } else {
            assert_eq!(node.bonus_type(), 17);
            assert_eq!(entry.metadata.flags & PROJINHERIT, 0);
        }
        let after = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
        let key = format!("obj-{project:x}").into_bytes();
        assert_eq!(
            after[2].get(&key).copied().unwrap_or(0),
            before[2].get(&key).copied().unwrap_or(0) + 1,
        );
        let unchanged = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 14);
        assert_eq!(unchanged.bonus(), old_value.bonus());
        assert_eq!(unchanged.pointers(), old_value.pointers());
        drop(engine);
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let reopened = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        let mut head = file_range_head(&cx, &reopened);
        assert_eq!(head.getxattr(&cx, 4, "user.next").unwrap(), Some(value));
        assert_eq!(
            head.getxattr(&cx, 4, "user.retained").unwrap(),
            Some(b"private value survives namespace changes".to_vec()),
        );
        assert_eq!(
            head.open_snapshot(&cx, b"before")
                .unwrap()
                .getxattr(&cx, 4, "user.next")
                .unwrap(),
            None,
        );
        assert_pool_scrub_and_allocation_clean(
            &cx,
            &fresh,
            POOL_GUID,
            Some(reopened.committed_slot()),
        );
    }
}

#[test]
fn sa_xattr_migration_retires_native_aliases_and_accounts_for_their_actual_owners() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_000_980,
        nanos: 73,
    };
    for (first_name, second_name, shadow) in [
        (b"user.retained".as_slice(), None, false),
        (b"retained".as_slice(), None, false),
        (
            b"retained".as_slice(),
            Some(b"user.retained".as_slice()),
            true,
        ),
    ] {
        for remove in [false, true] {
            let mut inline = BTreeMap::from([("user.keep".to_owned(), b"untouched".to_vec())]);
            if shadow {
                inline.insert("user.retained".to_owned(), b"SA preferred".to_vec());
                inline.insert("retained".to_owned(), b"SA fallback".to_vec());
            }
            let (mut engine, devices) = writer_fixture(
                &cx,
                &PoolFixtureSpec {
                    mirror_width: 2,
                    ashift: 12,
                    project_accounting: true,
                    additional_write_features: vec![(b"org.zfsonlinux:project_quota", 1)],
                    deadlist_mode: DeadlistMode::NativeDeadlist,
                    auxiliary_ownership: Some((4, AuxiliaryOwnership::XattrDirectory)),
                    auxiliary_xattr_owner_ids: Some((2001, 3001)),
                    auxiliary_xattr_names: Some((first_name, second_name)),
                    hello_sa_xattrs: inline,
                    ..PoolFixtureSpec::default()
                },
            );
            let before = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
            let original_node = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, 4);
            let retired_objects = if second_name.is_some() { 2 } else { 1 };
            let retired_bytes: u64 = (14..14 + retired_objects)
                .map(|object| {
                    native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, object).used_bytes()
                        + DNODE_BYTES as u64
                })
                .sum();
            let replacement = vec![0x6B; 3000];
            let outcome = if remove {
                engine.remove_xattr(&cx, &dataset, 4, "user.retained", timestamp)
            } else {
                engine.set_xattr(
                    &cx,
                    &dataset,
                    4,
                    "user.retained",
                    &replacement,
                    ffs_zfs::ZfsXattrSetMode::Replace,
                    timestamp,
                )
            };
            let (_, token) = outcome.into_result().unwrap();
            assert_eq!(token.committed_txg(), INITIAL_TXG + 1);
            let after = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
            for (index, owner) in [(0, b"7d1".as_slice()), (1, b"bb9".as_slice())] {
                let count_key = [b"obj-".as_slice(), owner].concat();
                assert_eq!(
                    after[index].get(owner).copied().unwrap_or(0),
                    before[index][owner] - retired_bytes,
                );
                assert_eq!(
                    after[index].get(&count_key).copied().unwrap_or(0),
                    before[index][&count_key] - retired_objects,
                );
            }
            assert_eq!(
                after[2][b"obj-0".as_slice()],
                before[2][b"obj-0".as_slice()] - retired_objects,
            );
            drop(engine);
            let fresh: Vec<_> = devices
                .iter()
                .map(FaultableMemberDevice::fresh_from_durable)
                .collect();
            let mut reopened = open_engine_on_devices(
                &cx,
                &fresh,
                default_write_opts(POOL_GUID, token.published_slot()),
            )
            .unwrap();
            let owner = native_zpl_file_dnode(&cx, &reopened, &fresh[0], &dataset, 4);
            assert_eq!(owner.pointers(), original_node.pointers());
            let directory = native_zpl_file_dnode(&cx, &reopened, &fresh[0], &dataset, 13);
            let metadata = Metadata::legacy(directory.bonus(), directory.order()).unwrap();
            assert_eq!((metadata.parent, metadata.links, metadata.size), (4, 2, 2));
            assert_eq!(metadata.times[1], timestamp);
            let mut head = file_range_head(&cx, &reopened);
            assert_eq!(
                head.getxattr(&cx, 4, "user.retained").unwrap(),
                (!remove).then_some(replacement),
            );
            assert_eq!(
                head.getxattr(&cx, 4, "user.keep").unwrap(),
                Some(b"untouched".to_vec()),
            );
            assert_eq!(head.read(&cx, 4, 0, 8192).unwrap(), b"SNAPDATA".repeat(512));
            assert_eq!(head.stat(&cx, 4).unwrap().0.times[2], timestamp);
            for object in 14..14 + retired_objects {
                assert!(
                    native_zpl_file_slot(&cx, &reopened, &fresh[0], &dataset, object).is_none()
                );
            }
            let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
            assert_eq!(
                snapshot.getxattr(&cx, 4, "user.retained").unwrap(),
                Some(if shadow {
                    b"SA preferred".to_vec()
                } else {
                    b"private value survives namespace changes".to_vec()
                }),
            );
            // Removing the migrated SA value cannot reveal a stale directory alias.
            if !remove {
                reopened
                    .remove_xattr(&cx, &dataset, 4, "user.retained", timestamp)
                    .into_result()
                    .unwrap();
                let mut head = file_range_head(&cx, &reopened);
                assert_eq!(head.getxattr(&cx, 4, "user.retained").unwrap(), None);
                assert_eq!(head.listxattr(&cx, 4).unwrap(), ["user.keep"]);
            }
            assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, None);
        }
    }
}

#[test]
fn sa_xattr_migration_fsops_preserves_unrelated_private_values_and_native_errors() {
    use ffs_core::XattrSetMode;

    let cx = Cx::for_testing();
    let (engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            auxiliary_ownership: Some((4, AuxiliaryOwnership::CapabilityXattr)),
            auxiliary_capability_with_retained_value: true,
            ..PoolFixtureSpec::default()
        },
    );
    let capability_before =
        native_zpl_file_dnode(&cx, &engine, &devices[0], &[b"data".to_vec()], 14);
    let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
    let file = lookup(&fs, &cx, ROOT, "hello.txt");
    let original = read(&fs, &cx, file.ino);
    let mut scope = RequestScope::empty();
    let before = io_counts(&devices);
    for (name, mode, errno) in [
        ("user.retained", XattrSetMode::Create, libc::EEXIST),
        ("user.absent", XattrSetMode::Replace, libc::ENODATA),
        ("security.capability", XattrSetMode::Set, libc::EOPNOTSUPP),
        ("user.security.capability", XattrSetMode::Set, libc::EINVAL),
        ("user.trusted.secret", XattrSetMode::Set, libc::EINVAL),
        (
            "user.system.posix_acl_access",
            XattrSetMode::Set,
            libc::EINVAL,
        ),
        ("user.freebsd:acl", XattrSetMode::Set, libc::EINVAL),
        ("user.user.retained", XattrSetMode::Set, libc::EINVAL),
    ] {
        assert_eq!(
            fs.setxattr(&cx, &mut scope, file.ino, name, b"refused", mode)
                .unwrap_err()
                .to_errno(),
            errno,
        );
    }
    assert!(
        !fs.removexattr(&cx, &mut scope, file.ino, "user.absent")
            .unwrap()
    );
    assert_eq!(io_counts(&devices), before);
    fs.setxattr(
        &cx,
        &mut scope,
        file.ino,
        "user.retained",
        b"replacement",
        XattrSetMode::Replace,
    )
    .unwrap();
    assert_eq!(
        fs.getxattr(&cx, file.ino, "user.retained").unwrap(),
        Some(b"replacement".to_vec()),
    );
    assert_eq!(read(&fs, &cx, file.ino), original);
    assert!(
        fs.removexattr(&cx, &mut scope, file.ino, "user.retained")
            .unwrap()
    );
    assert_eq!(fs.getxattr(&cx, file.ino, "user.retained").unwrap(), None);
    let token = fs.last_durable_token().unwrap().unwrap();
    drop(fs);
    let reopened = open_engine_on_devices(
        &cx,
        &devices,
        default_write_opts(POOL_GUID, token.published_slot()),
    )
    .unwrap();
    let mut head = file_range_head(&cx, &reopened);
    assert!(head.has_file_capabilities(&cx, 4).unwrap());
    let capability_after =
        native_zpl_file_dnode(&cx, &reopened, &devices[0], &[b"data".to_vec()], 14);
    assert_eq!(capability_after.pointers(), capability_before.pointers());
    assert_eq!(capability_after.bonus(), capability_before.bonus());
    assert!(native_zpl_file_slot(&cx, &reopened, &devices[0], &[b"data".to_vec()], 15).is_none());
    assert_eq!(
        head.open_snapshot(&cx, b"before")
            .unwrap()
            .getxattr(&cx, 4, "user.retained")
            .unwrap(),
        Some(b"private value survives namespace changes".to_vec()),
    );
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, Some(token.published_slot()));
}

#[test]
fn sa_xattr_migration_rejects_unowned_or_malformed_private_graphs_without_writes() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_000_981,
        nanos: 0,
    };
    for fault in [
        XattrOwnershipFault::DirectoryRootAlias,
        XattrOwnershipFault::ValueRootAlias,
        XattrOwnershipFault::DirectoryParent,
        XattrOwnershipFault::DirectorySize,
        XattrOwnershipFault::ValueLinks,
        XattrOwnershipFault::DuplicateValue,
        XattrOwnershipFault::ValueExternalAcl,
        XattrOwnershipFault::OversizedValue,
    ] {
        let (mut engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                deadlist_mode: DeadlistMode::NativeDeadlist,
                auxiliary_ownership: Some((4, AuxiliaryOwnership::XattrDirectory)),
                auxiliary_xattr_fault: Some(fault),
                hello_sa_xattrs: BTreeMap::from([(
                    "user.retained".to_owned(),
                    b"SA shadow".to_vec(),
                )]),
                ..PoolFixtureSpec::default()
            },
        );
        let errno = if matches!(
            fault,
            XattrOwnershipFault::ValueExternalAcl | XattrOwnershipFault::OversizedValue
        ) {
            libc::EOPNOTSUPP
        } else {
            libc::EIO
        };
        let before: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::durable_snapshot)
            .collect();
        let large = vec![0x7A; 65_536];
        for value in [b"new".as_slice(), large.as_slice()] {
            assert_native_write_refused(&mut engine, &devices, errno, |writer| {
                writer.set_xattr(
                    &cx,
                    &dataset,
                    4,
                    "user.retained",
                    value,
                    ffs_zfs::ZfsXattrSetMode::Replace,
                    timestamp,
                )
            });
        }
        assert_native_write_refused(&mut engine, &devices, errno, |writer| {
            writer.remove_xattr(&cx, &dataset, 4, "user.retained", timestamp)
        });
        for (device, original) in devices.iter().zip(before) {
            assert_eq!(device.durable_snapshot(), original, "{fault:?}");
        }
    }
}

#[test]
fn sa_xattr_migration_persistence_cuts_keep_value_and_private_retirement_atomic() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_715_000_982,
        nanos: 0,
    };
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        mirror_width: 2,
        deadlist_mode: DeadlistMode::NativeDeadlist,
        auxiliary_ownership: Some((4, AuxiliaryOwnership::XattrDirectory)),
        auxiliary_xattr_names: Some((b"retained", Some(b"user.retained"))),
        hello_sa_xattrs: BTreeMap::from([("user.keep".to_owned(), b"preserved".to_vec())]),
        ..PoolFixtureSpec::default()
    });
    for remove in [false, true] {
        for stage in 0..6_u8 {
            let devices: Vec<_> = built
                .members
                .iter()
                .cloned()
                .map(FaultableMemberDevice::new)
                .collect();
            let mut engine = open_engine_on_devices(
                &cx,
                &devices,
                default_write_opts(POOL_GUID, built.initial_slot),
            )
            .unwrap();
            let tripped = Arc::new(AtomicBool::new(false));
            let observed = Arc::clone(&tripped);
            engine.with_fault_hook(move |event| {
                if matches!(
                    (stage, event.stage),
                    (0, ZfsPersistenceStage::ChildBlocksWrite { .. })
                        | (1, ZfsPersistenceStage::DatasetMetadataBarrier { .. })
                        | (2, ZfsPersistenceStage::MosSpaceMapBarrier { .. })
                        | (3, ZfsPersistenceStage::MosRootBarrier { .. })
                        | (4, ZfsPersistenceStage::UberblockWrite { label: 2, .. })
                        | (5, ZfsPersistenceStage::BeforeAcknowledge)
                ) {
                    observed.store(true, Ordering::SeqCst);
                    Err(FfsError::Cancelled)
                } else {
                    Ok(())
                }
            });
            let outcome = if remove {
                engine.remove_xattr(&cx, &dataset, 4, "user.retained", timestamp)
            } else {
                engine.set_xattr(
                    &cx,
                    &dataset,
                    4,
                    "user.retained",
                    b"new SA value",
                    ffs_zfs::ZfsXattrSetMode::Replace,
                    timestamp,
                )
            };
            assert!(tripped.load(Ordering::SeqCst), "missed xattr cut {stage}");
            let committed = stage >= 4;
            let slot = match outcome {
                ZfsTxOutcome::NotCommitted(FfsError::Cancelled) if !committed => built.initial_slot,
                ZfsTxOutcome::Uncertain {
                    target_txg,
                    target_slot,
                    ..
                } if stage == 4 => {
                    assert_eq!(target_txg, INITIAL_TXG + 1);
                    assert!(engine.requires_recovery());
                    target_slot
                }
                ZfsTxOutcome::Committed { value: 4, token } if stage == 5 => token.published_slot(),
                other => panic!("unexpected xattr cut {stage}: {other:?}"),
            };
            drop(engine);
            let fresh: Vec<_> = devices
                .iter()
                .map(FaultableMemberDevice::fresh_from_durable)
                .collect();
            let mut options = default_write_opts(POOL_GUID, slot);
            options.reconcile_torn_uberblocks = stage == 4;
            let recovered = open_engine_on_devices(&cx, &fresh, options).unwrap();
            assert_eq!(
                recovered.committed_txg(),
                INITIAL_TXG + u64::from(committed)
            );
            let mut head = file_range_head(&cx, &recovered);
            let expected = if committed {
                (!remove).then_some(b"new SA value".to_vec())
            } else {
                Some(b"private value survives namespace changes".to_vec())
            };
            assert_eq!(head.getxattr(&cx, 4, "user.retained").unwrap(), expected);
            assert_eq!(
                head.getxattr(&cx, 4, "user.keep").unwrap(),
                Some(b"preserved".to_vec()),
            );
            for object in [14, 15] {
                assert_eq!(
                    native_zpl_file_slot(&cx, &recovered, &fresh[0], &dataset, object).is_some(),
                    !committed,
                );
            }
            assert_eq!(
                head.read(&cx, 4, 0, 8192).unwrap(),
                built.snap_hello_expected
            );
            let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
            assert_eq!(
                snapshot.getxattr(&cx, 4, "user.retained").unwrap(),
                Some(b"private value survives namespace changes".to_vec()),
            );
            assert_pool_scrub_and_allocation_clean(
                &cx,
                &fresh,
                POOL_GUID,
                Some(recovered.committed_slot()),
            );
        }
    }
}

#[test]
fn statfs_excludes_other_datasets_reservations_after_reopen() {
    use ffs_zfs::ZfsPropertySetValue::Number;

    let cx = Cx::for_testing();
    let (mut engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let data = vec![b"data".to_vec()];
    let peer = vec![b"data".to_vec(), b"peer".to_vec()];
    engine
        .create_dataset(
            &cx,
            &data,
            b"peer",
            &[],
            Timestamp {
                seconds: 1_720_100_000,
                nanos: 0,
            },
        )
        .into_result()
        .unwrap();
    let reservation = 2 * 1024 * 1024;
    let refreservation = 512 * 1024;
    for (name, limit) in [
        ("reservation", reservation),
        ("refreservation", refreservation),
    ] {
        engine
            .set_property(&cx, &peer, name, Number(limit))
            .into_result()
            .unwrap();
    }
    let mut mos = engine.open_read_objects(&cx).unwrap();
    let row = mos
        .datasets(&cx)
        .unwrap()
        .into_iter()
        .find(|dataset| dataset.components == peer)
        .unwrap();
    let head = mos.object(&cx, row.head_object).unwrap();
    let dir = mos.object(&cx, row.directory_object).unwrap();
    let unique = head.order().u64(head.bonus(), 96).unwrap();
    let used = dir.order().u64(dir.bonus(), 40).unwrap();
    assert!(unique < refreservation && used < reservation);
    let reserved = (refreservation - unique) + (reservation - used);
    let slot = engine.committed_slot();
    drop(engine);

    // Parent file growth cannot spend a child's head or directory promises.
    // The reserving dataset itself can draw on both.
    for (target, unavailable) in [(data, reserved), (peer, 0)] {
        let durable: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let reopened =
            open_engine_on_devices(&cx, &durable, default_write_opts(POOL_GUID, slot)).unwrap();
        let available = reopened.free_bytes() - unavailable;
        let fs = ZfsFs::with_writer(&cx, reopened, target).unwrap();
        let stats = fs.statfs(&cx, &mut RequestScope::empty(), ROOT).unwrap();
        assert_eq!(
            stats.blocks_available,
            available / u64::from(stats.fragment_size)
        );
        assert_eq!(stats.blocks_free, stats.blocks_available);
    }
}
