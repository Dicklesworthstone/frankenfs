//! Clean native reopen recovery, without claiming arbitrary storage-cut recovery.

use super::*;
use ffs_ondisk::fat::FatKind;

fn read_only_mount(args: &ImageArgs) -> FatFs {
    let cx = Cx::for_testing();
    FatFs::new(&cx, args.open(&cx).unwrap(), 1000, 1000).unwrap()
}

fn assert_private_namespace(fs: &FatFs, args: &ImageArgs) {
    let cx = Cx::for_testing();
    let mut scope = RequestScope::empty();
    for name in ["FFSORPHN", "ffsorphn"] {
        expect_errno(
            fs.lookup(&cx, &mut scope, ROOT, OsStr::new(name)),
            libc::ENOENT,
        );
    }
    assert!(
        !fs.readdir(&cx, &mut scope, ROOT, 0)
            .unwrap()
            .iter()
            .any(|entry| entry.name.eq_ignore_ascii_case(b"FFSORPHN"))
    );
    let private = locked(&fs.lifetime).unwrap().orphans.unwrap().0;
    expect_errno(fs.getattr(&cx, &mut scope, private), libc::ENOENT);
    expect_errno(fs.read(&cx, &mut scope, private, 0, 16), libc::ENOENT);
    expect_errno(fs.readdir(&cx, &mut scope, private, 0), libc::ENOENT);
    if fs.writable {
        let before = std::fs::read(&args.image).unwrap();
        expect_errno(
            fs.create(
                &cx,
                &mut scope,
                private,
                OsStr::new("USER.BIN"),
                0o644,
                1000,
                1000,
            ),
            libc::ENOENT,
        );
        expect_errno(
            fs.mkdir(
                &cx,
                &mut scope,
                private,
                OsStr::new("USERDIR"),
                0o755,
                1000,
                1000,
            ),
            libc::ENOENT,
        );
        expect_errno(
            fs.setattr(
                &cx,
                &mut scope,
                private,
                &SetAttrRequest {
                    mode: Some(0o777),
                    ..Default::default()
                },
            ),
            libc::ENOENT,
        );
        assert_eq!(std::fs::read(&args.image).unwrap(), before);
    }
}

fn owner_entry(fs: &FatFs) -> Entry {
    let cx = Cx::for_testing();
    let directory = fs.volume.owned_orphan_directory(&cx).unwrap().unwrap();
    fs.volume
        .lookup(&cx, directory.directory().unwrap(), "OWNER.FFS")
        .unwrap()
}

#[test]
fn clean_reopen_reclaims_owned_multicluster_file_and_preserves_user_prefixes() {
    for kind in ["fat16", "fat32"] {
        let (_directory, args, fs) = fixture(kind);
        let cx = Cx::for_testing();
        let mut scope = RequestScope::empty();
        let ordinary = create(&fs, ROOT, "F0000000.DEL", b"ordinary user file");
        let user_directory = mkdir(&fs, ROOT, "F0000001.DEL");
        create(&fs, user_directory, "KEEP.BIN", b"ordinary user directory");
        let free_with_users = clean(&fs);
        let cluster = fs.volume.geometry.cluster_bytes() as usize;
        let mut expected = vec![0x53; 3 * cluster + 17];
        let held = create(&fs, ROOT, "HELD.BIN", &expected);
        let handle = open(&fs, held);
        fs.unlink(&cx, &mut scope, ROOT, OsStr::new("HELD.BIN"))
            .unwrap();
        assert_eq!(clean(&fs), free_with_users - 4 - 2);
        assert_private_namespace(&fs, &args);
        fs.write(&cx, &mut scope, held, 9, b"after unlink").unwrap();
        expected[9..21].copy_from_slice(b"after unlink");
        fs.fsync(&cx, &mut scope, held, handle, false).unwrap();
        assert_eq!(read(&fs, held), expected);
        assert_eq!(read(&fs, ordinary), b"ordinary user file");
        assert_eq!(fs.getattr(&cx, &mut scope, held).unwrap().nlink, 0);
        let container = fs.volume.owned_orphan_directory(&cx).unwrap().unwrap();
        let children = fs.volume.list(&cx, container.directory().unwrap()).unwrap();
        assert_eq!(children.len(), 2, "one owner marker and one retained file");
        let native = children
            .iter()
            .find(|entry| entry.native.short_name != *b"OWNER   FFS")
            .unwrap();
        let chain = fs.volume.file_chain(&cx, native).unwrap();
        assert_eq!(chain.clusters.len(), 4);
        assert_eq!(
            fs.volume.read(&cx, &chain, 0, expected.len()).unwrap(),
            expected
        );
        let before_read_only = std::fs::read(&args.image).unwrap();
        // Successful, synchronized native mutations followed by losing the
        // process's handles. No device-power-loss behavior is assumed here.
        drop(fs);

        let read_only = read_only_mount(&args);
        assert_private_namespace(&read_only, &args);
        assert!(
            read_only
                .volume
                .owned_orphan_directory(&cx)
                .unwrap()
                .is_some()
        );
        assert_eq!(clean(&read_only), free_with_users - 4 - 2);
        assert_eq!(std::fs::read(&args.image).unwrap(), before_read_only);
        drop(read_only);

        let reopened = mount(&args);
        assert_eq!(clean(&reopened), free_with_users);
        assert!(
            reopened
                .volume
                .owned_orphan_directory(&cx)
                .unwrap()
                .is_none()
        );
        expect_errno(
            reopened.lookup(&cx, &mut scope, ROOT, OsStr::new("HELD.BIN")),
            libc::ENOENT,
        );
        let ordinary = reopened
            .lookup(&cx, &mut scope, ROOT, OsStr::new("F0000000.DEL"))
            .unwrap();
        assert_eq!(read(&reopened, ordinary.ino), b"ordinary user file");
        let directory = reopened
            .lookup(&cx, &mut scope, ROOT, OsStr::new("F0000001.DEL"))
            .unwrap();
        let child = reopened
            .lookup(&cx, &mut scope, directory.ino, OsStr::new("KEEP.BIN"))
            .unwrap();
        assert_eq!(read(&reopened, child.ino), b"ordinary user directory");
        let after_cleanup = std::fs::read(&args.image).unwrap();
        drop(reopened);
        let again = mount(&args);
        assert_eq!(clean(&again), free_with_users);
        assert_eq!(std::fs::read(&args.image).unwrap(), after_cleanup);
    }
}

#[test]
fn marker_only_completed_creation_is_hidden_read_only_and_reclaimed_on_clean_reopen() {
    for kind in ["fat16", "fat32"] {
        let (_directory, args, fs) = fixture(kind);
        let cx = Cx::for_testing();
        let free = clean(&fs);
        let directory = fs
            .volume
            .ensure_orphan_directory(&cx, crate::filesystem::now_unix_secs())
            .unwrap();
        assert_eq!(
            fs.volume
                .list(&cx, directory.directory().unwrap())
                .unwrap()
                .len(),
            1
        );
        assert_eq!(clean(&fs), free - 2);
        let before = std::fs::read(&args.image).unwrap();
        // Models process loss after container publication, before the first
        // retained object moves into it. The native operation completed.
        drop(fs);
        let read_only = read_only_mount(&args);
        assert_private_namespace(&read_only, &args);
        assert_eq!(std::fs::read(&args.image).unwrap(), before);
        drop(read_only);
        let reopened = mount(&args);
        assert_eq!(clean(&reopened), free);
        assert!(
            reopened
                .volume
                .list(&cx, Directory::Root)
                .unwrap()
                .is_empty()
        );
        let after = std::fs::read(&args.image).unwrap();
        drop(reopened);
        let again = mount(&args);
        assert_eq!(clean(&again), free);
        assert_eq!(std::fs::read(&args.image).unwrap(), after);
    }
}

#[test]
fn clean_native_move_recovers_without_runtime_registry_publication() {
    for kind in ["fat16", "fat32"] {
        let (_directory, args, fs) = fixture(kind);
        let cx = Cx::for_testing();
        let free = clean(&fs);
        let cluster = fs.volume.geometry.cluster_bytes() as usize;
        let held = create(&fs, ROOT, "HELD.BIN", &vec![0x6B; 2 * cluster + 1]);
        open(&fs, held);
        fs.volume
            .ensure_orphan_directory(&cx, crate::filesystem::now_unix_secs())
            .unwrap();
        rename_in_volume(
            &cx,
            &fs.volume,
            "/HELD.BIN",
            "/FFSORPHN/F0000000.DEL",
            false,
        )
        .unwrap();
        assert!(locked(&fs.lifetime).unwrap().retained.is_empty());
        assert_eq!(clean(&fs), free - 3 - 2);
        // The native move finished, but the process never published its new
        // inode path or retention registry. Recovery must use persisted state.
        drop(fs);
        let reopened = mount(&args);
        assert_eq!(clean(&reopened), free);
        assert!(
            reopened
                .volume
                .list(&cx, Directory::Root)
                .unwrap()
                .is_empty()
        );
        assert!(
            reopened
                .volume
                .owned_orphan_directory(&cx)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn maximum_depth_source_overwrites_pinned_empty_target_without_false_private_depth_refusal() {
    const SOURCE: &str = "Source directory with several native name slots";
    const TARGET: &str = "Held target";
    let (_directory, args, fs) = fixture("fat16");
    let cx = Cx::for_testing();
    let mut scope = RequestScope::empty();
    let source = mkdir(&fs, ROOT, SOURCE);
    let nested = crate::reader::MAX_PATH_COMPONENTS - 2;
    let mut leaf_parent = source;
    for _ in 0..nested {
        leaf_parent = mkdir(&fs, leaf_parent, "P");
    }
    let payload = b"source payload at the native path limit";
    let leaf = create(&fs, leaf_parent, "LEAF.BIN", payload);
    let held = mkdir(&fs, ROOT, TARGET);
    for ino in [source, held] {
        assert!(
            fs.node(&cx, ino)
                .unwrap()
                .entry
                .unwrap()
                .native
                .long_name
                .is_some()
        );
    }
    let pins = pin_directory(&fs, held);
    let free = clean(&fs);
    let suffix = format!("{}/LEAF.BIN", "/P".repeat(nested));
    let old_path = format!("/{SOURCE}{suffix}");
    assert_eq!(
        old_path.split('/').filter(|part| !part.is_empty()).count(),
        256
    );
    let original = fs.volume.resolve(&cx, &old_path).unwrap().unwrap();
    let original_chain = fs.volume.file_chain(&cx, &original).unwrap();
    assert_eq!(
        fs.volume
            .read(&cx, &original_chain, 0, payload.len())
            .unwrap(),
        payload
    );

    // The source remains at root depth after overwrite. Only the empty pinned
    // target moves into private storage; preflighting the deep source at that
    // private destination would invent a 257th component and refuse it.
    fs.rename(
        &cx,
        &mut scope,
        ROOT,
        OsStr::new(SOURCE),
        ROOT,
        OsStr::new(TARGET),
    )
    .unwrap();
    expect_errno(
        fs.lookup(&cx, &mut scope, ROOT, OsStr::new(SOURCE)),
        libc::ENOENT,
    );
    assert_eq!(
        fs.lookup(&cx, &mut scope, ROOT, OsStr::new(TARGET))
            .unwrap()
            .ino,
        source
    );
    assert_eq!(read(&fs, leaf), payload);
    assert_held_directory(&fs, held, ROOT);
    fs.fsyncdir(&cx, &mut scope, held, 0, false).unwrap();
    fs.setattr(
        &cx,
        &mut scope,
        held,
        &SetAttrRequest {
            mode: Some(0o555),
            ..Default::default()
        },
    )
    .unwrap();
    assert_held_directory(&fs, held, ROOT);
    assert_eq!(fs.getattr(&cx, &mut scope, held).unwrap().perm, 0o555);
    assert_eq!(clean(&fs), free - 2);
    let new_path = format!("/{TARGET}{suffix}");
    let moved = fs.volume.resolve(&cx, &new_path).unwrap().unwrap();
    assert_eq!(moved.native.first_cluster, original.native.first_cluster);
    assert_eq!(
        fs.volume.file_chain(&cx, &moved).unwrap().clusters,
        original_chain.clusters
    );
    pins.store(0, Ordering::SeqCst);
    assert!(fs.finalize_unlinked_inode(&cx, &mut scope, held).unwrap());
    expect_errno(fs.getattr(&cx, &mut scope, held), libc::ENOENT);
    assert!(fs.volume.owned_orphan_directory(&cx).unwrap().is_none());
    assert_eq!(
        clean(&fs),
        free + 1,
        "only the displaced empty directory is reclaimed"
    );
    assert_eq!(read(&fs, leaf), payload);
    drop(fs);

    let reopened = mount(&args);
    let moved = reopened.volume.resolve(&cx, &new_path).unwrap().unwrap();
    let chain = reopened.volume.file_chain(&cx, &moved).unwrap();
    assert_eq!(chain.clusters, original_chain.clusters);
    assert_eq!(
        reopened.volume.read(&cx, &chain, 0, payload.len()).unwrap(),
        payload
    );
    assert_eq!(clean(&reopened), free + 1);
}

#[test]
fn private_retention_keeps_open_file_io_and_removed_directory_parent_identity() {
    for kind in ["fat16", "fat32"] {
        let (_directory, args, fs) = fixture(kind);
        let cx = Cx::for_testing();
        let mut scope = RequestScope::empty();
        let parent = mkdir(&fs, ROOT, "PARENT");
        create(&fs, parent, "KEEP.BIN", b"named child");
        let free_with_users = clean(&fs);
        let held = create(&fs, parent, "HELD.BIN", b"open data");
        let handle = open(&fs, held);
        let removed = mkdir(&fs, parent, "REMOVED");
        let pins = pin_directory(&fs, removed);
        fs.unlink(&cx, &mut scope, parent, OsStr::new("HELD.BIN"))
            .unwrap();
        fs.rmdir(&cx, &mut scope, parent, OsStr::new("REMOVED"))
            .unwrap();
        assert_private_namespace(&fs, &args);
        assert_held_directory(&fs, removed, parent);
        fs.rename(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("PARENT"),
            ROOT,
            OsStr::new("MOVED"),
        )
        .unwrap();
        assert_held_directory(&fs, removed, parent);
        let cluster = u64::from(fs.volume.geometry.cluster_bytes());
        fs.write(&cx, &mut scope, held, cluster * 2, b"tail")
            .unwrap();
        fs.setattr(
            &cx,
            &mut scope,
            held,
            &SetAttrRequest {
                size: Some(cluster + 7),
                ..Default::default()
            },
        )
        .unwrap();
        let mut expected = b"open data".to_vec();
        expected.resize(cluster as usize + 7, 0);
        assert_eq!(read(&fs, held), expected);
        fs.fsync(&cx, &mut scope, held, handle, false).unwrap();
        release(&fs, held, handle).unwrap();
        expect_errno(fs.getattr(&cx, &mut scope, held), libc::ENOENT);
        assert!(fs.volume.owned_orphan_directory(&cx).unwrap().is_some());
        assert_held_directory(&fs, removed, parent);
        pins.store(0, Ordering::SeqCst);
        assert!(
            fs.finalize_unlinked_inode(&cx, &mut scope, removed)
                .unwrap()
        );
        assert!(fs.volume.owned_orphan_directory(&cx).unwrap().is_none());
        assert_eq!(clean(&fs), free_with_users);
        let kept = fs
            .lookup(&cx, &mut scope, parent, OsStr::new("KEEP.BIN"))
            .unwrap();
        assert_eq!(read(&fs, kept.ino), b"named child");
    }
}

#[test]
fn unowned_container_collision_preserves_user_entries_and_refuses_before_writes() {
    for kind in ["fat16", "fat32"] {
        let (_directory, args, fs) = fixture(kind);
        let cx = Cx::for_testing();
        let mut scope = RequestScope::empty();
        let directory = mkdir(&fs, ROOT, "FFSORPHN");
        create(&fs, directory, "OWNER.FFS", b"ordinary owner-looking file");
        create(
            &fs,
            directory,
            "F0000000.DEL",
            b"user data inside user directory",
        );
        let held = create(&fs, ROOT, "HELD.BIN", b"still named");
        open(&fs, held);
        let before = std::fs::read(&args.image).unwrap();
        expect_errno(
            fs.unlink(&cx, &mut scope, ROOT, OsStr::new("HELD.BIN")),
            libc::EEXIST,
        );
        assert_eq!(read(&fs, held), b"still named");
        assert_eq!(std::fs::read(&args.image).unwrap(), before);
        drop(fs);
        let reopened = mount(&args);
        let directory = reopened
            .lookup(&cx, &mut scope, ROOT, OsStr::new("FFSORPHN"))
            .unwrap();
        let child = reopened
            .lookup(&cx, &mut scope, directory.ino, OsStr::new("F0000000.DEL"))
            .unwrap();
        assert_eq!(
            read(&reopened, child.ino),
            b"user data inside user directory"
        );
        reopened.flush_on_destroy(&cx).unwrap();
        assert_eq!(std::fs::read(&args.image).unwrap(), before);
        clean(&reopened);
    }
}

#[test]
fn exhausted_volume_legacy_retention_stays_ordinary_on_reopen() {
    let (_directory, args, fs) = fixture("fat16");
    let cx = Cx::for_testing();
    let mut scope = RequestScope::empty();
    create(&fs, ROOT, "F0000000.DEL", b"ordinary user file");
    let held = create(&fs, ROOT, "HELD.BIN", b"legacy retained data");
    let filler = create(&fs, ROOT, "FILLER.BIN", &[]);
    let free = clean(&fs);
    let cluster = u64::from(fs.volume.geometry.cluster_bytes());
    fs.fallocate(&cx, &mut scope, filler, 0, free * cluster, 0)
        .unwrap();
    assert_eq!(clean(&fs), 0);
    open(&fs, held);
    fs.unlink(&cx, &mut scope, ROOT, OsStr::new("HELD.BIN"))
        .unwrap();
    let recovery = fs.node(&cx, held).unwrap().entry.unwrap().name().unwrap();
    assert_ne!(recovery, "F0000000.DEL");
    assert!(fs.volume.owned_orphan_directory(&cx).unwrap().is_none());
    assert_eq!(read(&fs, held), b"legacy retained data");
    assert_eq!(clean(&fs), 0);
    let before = std::fs::read(&args.image).unwrap();
    drop(fs);
    let reopened = mount(&args);
    let survivor = reopened
        .lookup(&cx, &mut scope, ROOT, OsStr::new(&recovery))
        .unwrap();
    assert_eq!(read(&reopened, survivor.ino), b"legacy retained data");
    let ordinary = reopened
        .lookup(&cx, &mut scope, ROOT, OsStr::new("F0000000.DEL"))
        .unwrap();
    assert_eq!(read(&reopened, ordinary.ino), b"ordinary user file");
    reopened.flush_on_destroy(&cx).unwrap();
    assert_eq!(clean(&reopened), 0);
    assert_eq!(std::fs::read(&args.image).unwrap(), before);
}

#[test]
fn full_private_directory_without_free_clusters_keeps_unlink_and_overwrite_available() {
    for kind in ["fat16", "fat32"] {
        let (_directory, _args, fs) = fixture(kind);
        let cx = Cx::for_testing();
        let mut scope = RequestScope::empty();
        let cluster = u64::from(fs.volume.geometry.cluster_bytes());
        // One cluster has native '.'/'..' and OWNER.FFS entries. Fill every
        // remaining slot using real retained files, without allocating data.
        let capacity = cluster as usize / 32 - 3;
        let mut owned = Vec::new();
        for number in 0..capacity {
            let name = format!("R{number:07}.BIN");
            let ino = create(&fs, ROOT, &name, &[]);
            let handle = open(&fs, ino);
            fs.unlink(&cx, &mut scope, ROOT, OsStr::new(&name)).unwrap();
            owned.push((ino, handle));
        }
        let container = fs.volume.owned_orphan_directory(&cx).unwrap().unwrap();
        let private = container.directory().unwrap();
        assert_eq!(fs.volume.directory_size(&cx, private).unwrap(), cluster);
        assert_eq!(fs.volume.list(&cx, private).unwrap().len(), capacity + 1);
        let unlinked = create(&fs, ROOT, "UNLINK.BIN", b"overflow unlink");
        let displaced = create(&fs, ROOT, "TARGET.BIN", b"overflow target");
        let source = create(&fs, ROOT, "SOURCE.BIN", b"replacement source");
        let filler = create(&fs, ROOT, "FILLER.BIN", &[]);
        let free = clean(&fs);
        fs.fallocate(&cx, &mut scope, filler, 0, free * cluster, 0)
            .unwrap();
        assert_eq!(clean(&fs), 0);
        let unlink_handle = open(&fs, unlinked);
        let target_handle = open(&fs, displaced);
        fs.unlink(&cx, &mut scope, ROOT, OsStr::new("UNLINK.BIN"))
            .unwrap();
        fs.rename(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("SOURCE.BIN"),
            ROOT,
            OsStr::new("TARGET.BIN"),
        )
        .unwrap();
        assert_eq!(read(&fs, unlinked), b"overflow unlink");
        assert_eq!(read(&fs, displaced), b"overflow target");
        assert_eq!(read(&fs, source), b"replacement source");
        assert_eq!(fs.getattr(&cx, &mut scope, unlinked).unwrap().nlink, 0);
        assert_eq!(fs.getattr(&cx, &mut scope, displaced).unwrap().nlink, 0);
        assert_eq!(fs.volume.directory_size(&cx, private).unwrap(), cluster);
        assert_eq!(fs.volume.list(&cx, private).unwrap().len(), capacity + 1);
        assert_eq!(clean(&fs), 0);
        for (ino, handle) in owned {
            release(&fs, ino, handle).unwrap();
        }
        assert!(fs.volume.owned_orphan_directory(&cx).unwrap().is_none());
        assert_eq!(
            clean(&fs),
            2,
            "idle container reclaimed while legacy pins remain"
        );
        assert_eq!(read(&fs, unlinked), b"overflow unlink");
        assert_eq!(read(&fs, displaced), b"overflow target");
        release(&fs, unlinked, unlink_handle).unwrap();
        release(&fs, displaced, target_handle).unwrap();
        assert_eq!(clean(&fs), 4, "both legacy data allocations also reclaimed");
        assert_eq!(read(&fs, source), b"replacement source");
    }
}

#[test]
fn corrupt_or_foreign_owner_marker_never_authorizes_reclamation() {
    for kind in ["fat16", "fat32"] {
        for foreign_volume_identity in [false, true] {
            let (_directory, args, fs) = fixture(kind);
            let cx = Cx::for_testing();
            let mut scope = RequestScope::empty();
            let held = create(&fs, ROOT, "HELD.BIN", b"must survive invalid ownership");
            open(&fs, held);
            fs.unlink(&cx, &mut scope, ROOT, OsStr::new("HELD.BIN"))
                .unwrap();
            let retained_name = fs.node(&cx, held).unwrap().entry.unwrap().name().unwrap();
            let marker = owner_entry(&fs);
            if foreign_volume_identity {
                // The sentinel remains intact while the native volume serial
                // changes consistently in every boot copy. This is a clean
                // volume whose ownership record belongs to a different ID.
                let serial_at = match fs.volume.geometry.kind() {
                    FatKind::Fat16 => 39,
                    FatKind::Fat32 => 67,
                };
                let mut serial = [0; 4];
                fs.volume
                    .device
                    .read_exact_at(&cx, ByteOffset(serial_at), &mut serial)
                    .unwrap();
                serial[0] ^= 0x5A;
                for sector in std::iter::once(0_u16).chain(fs.volume.geometry.backup_boot_sector())
                {
                    let offset = u64::from(sector) * u64::from(fs.volume.geometry.sector_bytes());
                    fs.volume
                        .device
                        .write_all_at(&cx, ByteOffset(offset + serial_at), &serial)
                        .unwrap();
                }
            } else {
                let chain = fs.volume.file_chain(&cx, &marker).unwrap();
                let offset = fs
                    .volume
                    .geometry
                    .cluster_offset(chain.clusters[0])
                    .unwrap();
                fs.volume
                    .device
                    .write_all_at(&cx, ByteOffset(offset), b"X")
                    .unwrap();
            }
            fs.volume.device.sync(&cx).unwrap();
            assert!(fs.volume.owned_orphan_directory(&cx).unwrap().is_none());
            let free = clean(&fs);
            let before = std::fs::read(&args.image).unwrap();
            drop(fs);
            let reopened = mount(&args);
            let directory = reopened
                .lookup(&cx, &mut scope, ROOT, OsStr::new("FFSORPHN"))
                .unwrap();
            let child = reopened
                .lookup(&cx, &mut scope, directory.ino, OsStr::new(&retained_name))
                .unwrap();
            assert_eq!(
                read(&reopened, child.ino),
                b"must survive invalid ownership"
            );
            reopened.flush_on_destroy(&cx).unwrap();
            assert_eq!(clean(&reopened), free);
            assert_eq!(std::fs::read(&args.image).unwrap(), before);
        }
    }
}

#[test]
fn unexpected_user_child_in_owned_container_refuses_cleanup_without_partial_reclamation() {
    for kind in ["fat16", "fat32"] {
        let (_directory, args, fs) = fixture(kind);
        let cx = Cx::for_testing();
        fs.volume
            .ensure_orphan_directory(&cx, crate::filesystem::now_unix_secs())
            .unwrap();
        crate::reader::replacement::create_in_volume(
            &cx,
            &fs.volume,
            "/FFSORPHN/USER.TXT",
            b"foreign writer data",
            crate::filesystem::now_unix_secs(),
            false,
        )
        .unwrap();
        clean(&fs);
        let before = std::fs::read(&args.image).unwrap();
        drop(fs);
        let volume = crate::reader::replacement::open_volume(&cx, &args, true).unwrap();
        let error = FatFs::new_with_mode(&cx, volume, 1000, 1000, true)
            .err()
            .expect("unowned child must refuse recovery");
        assert!(error.to_string().contains("unowned child"), "{error}");
        assert_eq!(std::fs::read(&args.image).unwrap(), before);
    }
}

#[test]
fn owned_container_does_not_bypass_dirty_volume_admission() {
    for kind in ["fat16", "fat32"] {
        let (_directory, args, fs) = fixture(kind);
        let cx = Cx::for_testing();
        let mut scope = RequestScope::empty();
        let held = create(&fs, ROOT, "HELD.BIN", b"dirty-volume survivor");
        open(&fs, held);
        fs.unlink(&cx, &mut scope, ROOT, OsStr::new("HELD.BIN"))
            .unwrap();
        assert!(fs.volume.owned_orphan_directory(&cx).unwrap().is_some());
        let state_at = match fs.volume.geometry.kind() {
            FatKind::Fat16 => 37,
            FatKind::Fat32 => 65,
        };
        fs.volume
            .device
            .write_all_at(&cx, ByteOffset(state_at), &[1])
            .unwrap();
        fs.volume.device.sync(&cx).unwrap();
        let before = std::fs::read(&args.image).unwrap();
        drop(fs);
        for writable in [false, true] {
            let error = crate::reader::replacement::open_volume(&cx, &args, writable)
                .err()
                .expect("dirty volume must remain unadmitted");
            assert!(error.to_string().contains("dirty FAT volume"), "{error}");
            assert_eq!(std::fs::read(&args.image).unwrap(), before);
        }
    }
}
