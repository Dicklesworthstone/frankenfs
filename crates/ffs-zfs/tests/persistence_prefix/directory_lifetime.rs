//! Inode lifetime over the real native TXG engine and faultable media.
//! Transport pins are explicit model inputs; these are not FUSE or OpenZFS runs.

use super::*;

type DirectoryPins = Arc<Mutex<BTreeMap<InodeNumber, u64>>>;

fn directory_pins(fs: &ZfsFs) -> DirectoryPins {
    let pins = Arc::new(Mutex::new(BTreeMap::new()));
    let observed = Arc::clone(&pins);
    fs.install_open_handle_oracle(Arc::new(move |ino| {
        observed.lock().unwrap().get(&ino).copied().unwrap_or(0)
    }));
    pins
}

fn mkdir(fs: &ZfsFs, cx: &Cx, parent: InodeNumber, name: &str) -> InodeAttr {
    fs.mkdir(
        cx,
        &mut RequestScope::empty(),
        parent,
        OsStr::new(name),
        0o750,
        0,
        0,
    )
    .unwrap()
}

fn assert_removed_directory(fs: &ZfsFs, cx: &Cx, inode: InodeNumber, parent: InodeNumber) {
    let mut scope = RequestScope::empty();
    let attr = fs.getattr(cx, &mut scope, inode).unwrap();
    assert_eq!(
        (attr.kind, attr.nlink, attr.size),
        (FileType::Directory, 0, 2)
    );
    assert_eq!(lookup(fs, cx, inode, ".").ino, inode);
    assert_eq!(lookup(fs, cx, inode, "..").ino, parent);
    let rows = fs.readdir(cx, &mut scope, inode, 0).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!((rows[0].name.as_slice(), rows[0].ino), (&b"."[..], inode));
    assert_eq!((rows[1].name.as_slice(), rows[1].ino), (&b".."[..], parent));
    fs.fsyncdir(cx, &mut scope, inode, 0, false).unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn removed_directories_pin_former_ancestors_until_the_last_transport_reference() {
    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    for zpl_version in [4, 5] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                mirror_width: 2,
                user_accounting: true,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                image_bytes: 24 * 1024 * 1024,
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
        let pins = directory_pins(&fs);
        let parent = lookup(&fs, &cx, ROOT, "sub");
        let middle = mkdir(&fs, &cx, parent.ino, "middle");
        let child = mkdir(&fs, &cx, middle.ino, "child");
        pins.lock().unwrap().insert(child.ino, 2);
        fs.create_snapshot(&cx, b"directories").unwrap();
        let mut scope = RequestScope::empty();
        for (dir, name) in [(middle.ino, "child"), (parent.ino, "middle"), (ROOT, "sub")] {
            fs.rmdir(&cx, &mut scope, dir, OsStr::new(name)).unwrap();
        }
        assert_eq!(
            fs.lookup(&cx, &mut scope, ROOT, OsStr::new("sub"))
                .unwrap_err()
                .to_errno(),
            libc::ENOENT
        );
        assert_removed_directory(&fs, &cx, child.ino, middle.ino);
        assert_removed_directory(&fs, &cx, middle.ino, parent.ino);
        assert_removed_directory(&fs, &cx, parent.ino, ROOT);
        let replacement = mkdir(&fs, &cx, ROOT, "sub");
        assert_ne!(replacement.ino, parent.ino);
        let source = lookup(&fs, &cx, ROOT, "hello.txt");
        let before = io_counts(&devices);
        for removed in [child.ino, middle.ino, parent.ino] {
            assert_eq!(
                fs.create(&cx, &mut scope, removed, OsStr::new("new"), 0o600, 0, 0)
                    .unwrap_err()
                    .to_errno(),
                libc::ENOENT
            );
            assert_eq!(
                fs.mkdir(&cx, &mut scope, removed, OsStr::new("new"), 0o700, 0, 0)
                    .unwrap_err()
                    .to_errno(),
                libc::ENOENT
            );
            assert_eq!(
                fs.link(&cx, &mut scope, source.ino, removed, OsStr::new("new"))
                    .unwrap_err()
                    .to_errno(),
                libc::ENOENT
            );
            assert_eq!(
                fs.rename(
                    &cx,
                    &mut scope,
                    ROOT,
                    OsStr::new("hello.txt"),
                    removed,
                    OsStr::new("new")
                )
                .unwrap_err()
                .to_errno(),
                libc::ENOENT
            );
        }
        assert_eq!(io_counts(&devices), before);
        // Replacing an installed oracle cannot discard outstanding references.
        fs.install_open_handle_oracle(Arc::new(|_| 0));
        pins.lock().unwrap().insert(child.ino, 1);
        assert!(
            !fs.finalize_unlinked_inode(&cx, &mut scope, child.ino)
                .unwrap()
        );
        assert!(
            !fs.finalize_unlinked_inode(&cx, &mut scope, parent.ino)
                .unwrap()
        );
        fs.sync_fs(&cx, &mut scope).unwrap();
        assert_removed_directory(&fs, &cx, child.ino, middle.ino);
        pins.lock().unwrap().remove(&child.ino);
        assert!(
            fs.finalize_unlinked_inode(&cx, &mut scope, child.ino)
                .unwrap()
        );
        for old in [child, middle, parent] {
            assert!(fs.getattr(&cx, &mut scope, old.ino).is_err());
            assert!(
                !fs.finalize_unlinked_inode(&cx, &mut scope, old.ino)
                    .unwrap()
            );
        }
        assert_eq!(lookup(&fs, &cx, ROOT, "sub").ino, replacement.ino);
        let control = lookup(&fs, &cx, ROOT, ".zfs");
        let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
        let historical = lookup(&fs, &cx, snapshots.ino, "directories");
        let historical_parent = lookup(&fs, &cx, historical.ino, "sub");
        let historical_middle = lookup(&fs, &cx, historical_parent.ino, "middle");
        assert_eq!(lookup(&fs, &cx, historical_middle.ino, "child").nlink, 2);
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
        assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap().len(), 0);
        assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, None);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn rename_replacement_preserves_removed_directory_and_restart_reaps_only_its_ownership() {
    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    for zpl_version in [4, 5] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                mirror_width: 2,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                image_bytes: 24 * 1024 * 1024,
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
        let pins = directory_pins(&fs);
        let target = lookup(&fs, &cx, ROOT, "sub");
        pins.lock().unwrap().insert(target.ino, 1);
        let source = mkdir(&fs, &cx, ROOT, "source");
        let data = create(&fs, &cx, source.ino, "payload");
        let mut scope = RequestScope::empty();
        fs.write(&cx, &mut scope, data.ino, 0, b"moved directory contents")
            .unwrap();
        fs.setxattr(
            &cx,
            &mut scope,
            target.ino,
            "user.marker",
            b"retained directory",
            ffs_core::vfs::XattrSetMode::Set,
        )
        .unwrap();
        fs.create_snapshot(&cx, b"before-replacement").unwrap();
        fs.rename(
            &cx,
            &mut scope,
            ROOT,
            OsStr::new("source"),
            ROOT,
            OsStr::new("sub"),
        )
        .unwrap();
        assert_eq!(lookup(&fs, &cx, ROOT, "sub").ino, source.ino);
        assert_eq!(read(&fs, &cx, data.ino), b"moved directory contents");
        assert_removed_directory(&fs, &cx, target.ino, ROOT);
        assert_eq!(
            fs.getxattr(&cx, target.ino, "user.marker")
                .unwrap()
                .unwrap(),
            b"retained directory"
        );
        let token = fs.last_durable_token().unwrap().unwrap();
        drop(fs); // Process restart loses mount pins, but not the native queue.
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
        assert_eq!(pending[0].generation, target.generation);
        let old_object = pending[0].object;
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        assert_eq!(head.stat(&cx, old_object).unwrap().0.links, 0);
        assert!(head.list(&cx, old_object).unwrap().is_empty());
        let fs = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
        let current = lookup(&fs, &cx, ROOT, "sub");
        assert_eq!(
            read(&fs, &cx, lookup(&fs, &cx, current.ino, "payload").ino),
            b"moved directory contents"
        );
        let control = lookup(&fs, &cx, ROOT, ".zfs");
        let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
        let snapshot = lookup(&fs, &cx, snapshots.ino, "before-replacement");
        let old = lookup(&fs, &cx, snapshot.ino, "sub");
        assert_eq!(old.nlink, 2);
        assert_eq!(
            fs.getxattr(&cx, old.ino, "user.marker").unwrap().unwrap(),
            b"retained directory"
        );
        let cleanup = fs.last_durable_token().unwrap().unwrap();
        assert!(cleanup.committed_txg() > token.committed_txg());
        drop(fs);
        let engine = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, cleanup.published_slot()),
        )
        .unwrap();
        assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap().len(), 0);
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        assert!(head.stat(&cx, old_object).is_err());
        assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, None);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn native_directory_retention_refuses_stale_nonempty_and_removed_parent_mutations() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_000,
        nanos: 31,
    };
    for zpl_version in [4, 5] {
        let (mut engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                ..PoolFixtureSpec::default()
            },
        );
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        let object = head.resolve(&cx, b"/sub").unwrap();
        let identity = ZfsUnlinkedObject {
            object,
            generation: head.stat(&cx, object).unwrap().0.generation,
        };
        let stale = ZfsUnlinkedObject {
            generation: identity.generation + 1,
            ..identity
        };
        let file = head.resolve(&cx, b"/hello.txt").unwrap();
        let file_identity = ZfsUnlinkedObject {
            object: file,
            generation: head.stat(&cx, file).unwrap().0.generation,
        };
        assert_native_write_refused(&mut engine, &devices, libc::ESTALE, |writer| {
            writer.unlink_open_directory(&cx, &dataset, 2, b"sub", stale, timestamp)
        });
        assert_native_write_refused(&mut engine, &devices, libc::ENOTDIR, |writer| {
            writer.unlink_open_directory(&cx, &dataset, 2, b"hello.txt", file_identity, timestamp)
        });
        assert_native_write_refused(&mut engine, &devices, libc::EISDIR, |writer| {
            writer.unlink_open_file(&cx, &dataset, 2, b"sub", identity, timestamp)
        });
        assert_native_write_refused(&mut engine, &devices, libc::ENOENT, |writer| {
            writer.reap_unlinked_file(&cx, &dataset, identity)
        });
        engine
            .create_file(
                &cx,
                &dataset,
                object,
                b"child",
                0o600,
                0,
                0,
                timestamp,
                ZfsDataChecksum::Inherit,
            )
            .into_result()
            .unwrap();
        assert_native_write_refused(&mut engine, &devices, libc::ENOTEMPTY, |writer| {
            writer.unlink_open_directory(&cx, &dataset, 2, b"sub", identity, timestamp)
        });
        engine
            .unlink_entry(&cx, &dataset, object, b"child", false, timestamp)
            .into_result()
            .unwrap();
        let (child_object, _) = engine
            .mkdir(&cx, &dataset, object, b"held", 0o700, 0, 0, timestamp)
            .into_result()
            .unwrap();
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        let child = ZfsUnlinkedObject {
            object: child_object,
            generation: head.stat(&cx, child_object).unwrap().0.generation,
        };
        engine
            .unlink_open_directory(&cx, &dataset, object, b"held", child, timestamp)
            .into_result()
            .unwrap();
        let (replacement, _) = engine
            .mkdir(&cx, &dataset, 2, b"replacement", 0o700, 0, 0, timestamp)
            .into_result()
            .unwrap();
        // A native caller must retain the parent, even without a mount oracle.
        assert_native_write_refused(&mut engine, &devices, libc::EBUSY, |writer| {
            writer.unlink_entry(&cx, &dataset, 2, b"sub", true, timestamp)
        });
        assert_native_write_refused(&mut engine, &devices, libc::EBUSY, |writer| {
            writer.rename_entry(
                &cx,
                &dataset,
                2,
                b"replacement",
                2,
                b"sub",
                Some(replacement),
                timestamp,
            )
        });
        engine
            .unlink_open_directory(&cx, &dataset, 2, b"sub", identity, timestamp)
            .into_result()
            .unwrap();
        assert_eq!(
            engine.pending_unlinks(&cx, &dataset).unwrap(),
            vec![child, identity]
        );
        assert_native_write_refused(&mut engine, &devices, libc::ENOENT, |writer| {
            writer.create_file(
                &cx,
                &dataset,
                object,
                b"new",
                0o600,
                0,
                0,
                timestamp,
                ZfsDataChecksum::Inherit,
            )
        });
        assert_native_write_refused(&mut engine, &devices, libc::ENOENT, |writer| {
            writer.mkdir(&cx, &dataset, object, b"new", 0o700, 0, 0, timestamp)
        });
        assert_native_write_refused(&mut engine, &devices, libc::ENOENT, |writer| {
            writer.link_entry(&cx, &dataset, file, object, b"new", timestamp)
        });
        assert_native_write_refused(&mut engine, &devices, libc::ENOENT, |writer| {
            writer.rename_entry(
                &cx,
                &dataset,
                2,
                b"hello.txt",
                object,
                b"new",
                Some(file),
                timestamp,
            )
        });
        assert_native_write_refused(&mut engine, &devices, libc::ESTALE, |writer| {
            writer.reap_unlinked_file(&cx, &dataset, stale)
        });
        assert_native_write_refused(&mut engine, &devices, libc::EBUSY, |writer| {
            writer.reap_unlinked_file(&cx, &dataset, identity)
        });
        engine
            .reap_unlinked_file(&cx, &dataset, child)
            .into_result()
            .unwrap();
        engine
            .reap_unlinked_file(&cx, &dataset, identity)
            .into_result()
            .unwrap();
        assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap().len(), 0);
        assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn restart_reaps_nested_directory_orphans_in_child_first_order() {
    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_002,
        nanos: 61,
    };
    for zpl_version in [4, 5] {
        let (mut engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                mirror_width: 2,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                ..PoolFixtureSpec::default()
            },
        );
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        let parent_object = head.resolve(&cx, b"/sub").unwrap();
        let parent = ZfsUnlinkedObject {
            object: parent_object,
            generation: head.stat(&cx, parent_object).unwrap().0.generation,
        };
        let (child_object, _) = engine
            .mkdir(
                &cx,
                &dataset,
                parent_object,
                b"child",
                0o700,
                0,
                0,
                timestamp,
            )
            .into_result()
            .unwrap();
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        let child = ZfsUnlinkedObject {
            object: child_object,
            generation: head.stat(&cx, child_object).unwrap().0.generation,
        };
        engine
            .unlink_open_directory(&cx, &dataset, parent_object, b"child", child, timestamp)
            .into_result()
            .unwrap();
        let (_, token) = engine
            .unlink_open_directory(&cx, &dataset, 2, b"sub", parent, timestamp)
            .into_result()
            .unwrap();
        assert_eq!(
            engine.pending_unlinks(&cx, &dataset).unwrap(),
            vec![child, parent]
        );
        assert_native_write_refused(&mut engine, &devices, libc::EBUSY, |writer| {
            writer.reap_unlinked_file(&cx, &dataset, parent)
        });
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        assert_eq!(
            head.stat(&cx, child_object).unwrap().0.parent,
            parent_object
        );
        assert_eq!(head.stat(&cx, parent_object).unwrap().0.links, 0);
        drop(engine);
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
            engine.pending_unlinks(&cx, &dataset).unwrap(),
            vec![child, parent]
        );
        let fs = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
        let cleanup = fs.last_durable_token().unwrap().unwrap();
        assert_eq!(cleanup.committed_txg(), token.committed_txg() + 2);
        assert_eq!(
            fs.lookup(&cx, &mut RequestScope::empty(), ROOT, OsStr::new("sub"))
                .unwrap_err()
                .to_errno(),
            libc::ENOENT,
        );
        drop(fs);
        let engine = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, cleanup.published_slot()),
        )
        .unwrap();
        assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap().len(), 0);
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        assert!(head.stat(&cx, child_object).is_err());
        assert!(head.stat(&cx, parent_object).is_err());
        let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
        assert_eq!(snapshot.stat(&cx, parent_object).unwrap().0.links, 2);
        assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, None);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn directory_orphan_persistence_cuts_keep_queue_namespace_and_snapshots_consistent() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_001,
        nanos: 47,
    };
    for reaping in [false, true] {
        let (mut seed, seed_devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                mirror_width: 2,
                user_accounting: true,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                ..PoolFixtureSpec::default()
            },
        );
        let mut head = seed
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        let object = head.resolve(&cx, b"/sub").unwrap();
        let identity = ZfsUnlinkedObject {
            object,
            generation: head.stat(&cx, object).unwrap().0.generation,
        };
        if reaping {
            seed.unlink_open_directory(&cx, &dataset, 2, b"sub", identity, timestamp)
                .into_result()
                .unwrap();
        }
        let initial_slot = seed.committed_slot();
        let initial_txg = seed.committed_txg();
        let initial: Vec<_> = seed_devices
            .iter()
            .map(FaultableMemberDevice::durable_snapshot)
            .collect();
        drop(seed);
        let operation = |engine: &mut ZfsTransactionEngine| {
            if reaping {
                engine.reap_unlinked_file(&cx, &dataset, identity)
            } else {
                engine.unlink_open_directory(&cx, &dataset, 2, b"sub", identity, timestamp)
            }
        };
        let probe_devices: Vec<_> = initial
            .iter()
            .cloned()
            .map(FaultableMemberDevice::new)
            .collect();
        let mut probe = open_engine_on_devices(
            &cx,
            &probe_devices,
            default_write_opts(POOL_GUID, initial_slot),
        )
        .unwrap();
        let (_, token) = operation(&mut probe).into_result().unwrap();
        let events = probe.persistence_events().to_vec();
        let first_publish = events
            .iter()
            .find(|event| matches!(event.stage, ZfsPersistenceStage::UberblockWrite { .. }))
            .unwrap()
            .seq;
        let acknowledged = events
            .iter()
            .find(|event| event.stage == ZfsPersistenceStage::BeforeAcknowledge)
            .unwrap()
            .seq;
        for cut in events {
            for reorder in [false, true] {
                let devices: Vec<_> = initial
                    .iter()
                    .cloned()
                    .map(FaultableMemberDevice::new)
                    .collect();
                let mut engine = open_engine_on_devices(
                    &cx,
                    &devices,
                    default_write_opts(POOL_GUID, initial_slot),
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
                let outcome = operation(&mut engine);
                if sequence <= first_publish {
                    assert!(
                        matches!(outcome, ZfsTxOutcome::NotCommitted(_)),
                        "{reaping} {:?}",
                        cut.stage
                    );
                } else if sequence < acknowledged {
                    assert!(
                        matches!(outcome, ZfsTxOutcome::Uncertain { .. }),
                        "{reaping} {:?}",
                        cut.stage
                    );
                } else {
                    assert!(outcome.is_committed(), "{reaping} {:?}", cut.stage);
                }
                drop(engine);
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
                let mut mos = Pool::from_leaves(leaves)
                    .unwrap()
                    .import_objects(&cx, Some(POOL_GUID))
                    .unwrap();
                assert!([initial_txg, initial_txg + 1].contains(&mos.txg));
                let published = mos.txg == initial_txg + 1;
                if sequence <= first_publish {
                    assert!(!published);
                }
                if sequence >= acknowledged {
                    assert!(published);
                }
                let mut head = mos.zpl(&cx, &dataset).unwrap();
                let removed = reaping || published;
                assert_eq!(
                    matches!(head.resolve(&cx, b"/sub"), Err(FfsError::NotFound(_))),
                    removed
                );
                if reaping && published {
                    assert!(head.stat(&cx, object).is_err());
                } else {
                    let metadata = head.stat(&cx, object).unwrap().0;
                    assert_eq!(
                        (metadata.links, metadata.size, metadata.parent),
                        (if removed { 0 } else { 2 }, 2, 2)
                    );
                    assert!(head.list(&cx, object).unwrap().is_empty());
                }
                let mut snapshot = head.open_snapshot(&cx, b"before").unwrap();
                assert_eq!(snapshot.stat(&cx, object).unwrap().0.links, 2);
                assert!(snapshot.list(&cx, object).unwrap().is_empty());
                assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
                let slot = if published {
                    token.published_slot()
                } else {
                    initial_slot
                };
                let mut options = default_write_opts(POOL_GUID, slot);
                options.reconcile_torn_uberblocks = true;
                let recovered = open_engine_on_devices(&cx, &devices, options).unwrap();
                assert_eq!(
                    recovered.pending_unlinks(&cx, &dataset).unwrap(),
                    if reaping == published {
                        Vec::new()
                    } else {
                        vec![identity]
                    },
                );
            }
        }
    }
}

struct LifetimeNode {
    name: &'static str,
    attr: InodeAttr,
    kind: Kind,
    native_rdev: u64,
    target: Option<Vec<u8>>,
}

fn lifetime_nodes(fs: &ZfsFs, cx: &Cx) -> Vec<LifetimeNode> {
    let mut scope = RequestScope::empty();
    let mut nodes = Vec::new();
    for (name, target) in [
        ("held-inline", vec![0xff; 56]),
        ("held-blocks", vec![b'x'; 4095]),
    ] {
        let attr = fs
            .symlink(
                cx,
                &mut scope,
                ROOT,
                OsStr::new(name),
                Path::new(OsStr::from_bytes(&target)),
                1234,
                5678,
            )
            .unwrap();
        assert_eq!(attr.blocks == 0, target.len() <= 56);
        nodes.push(LifetimeNode {
            name,
            attr,
            kind: Kind::Symlink,
            native_rdev: 0,
            target: Some(target),
        });
    }
    for (name, mode, rdev, kind, native_rdev) in [
        ("held-pipe", 0o010_640, u32::MAX, Kind::Fifo, 0),
        ("held-socket", 0o140_640, u32::MAX, Kind::Socket, 0),
        (
            "held-char",
            0o020_640,
            0x1230_0845,
            Kind::CharDevice,
            0x0081_2345,
        ),
        (
            "held-block",
            0o060_640,
            u32::MAX,
            Kind::BlockDevice,
            0xffff_ffff,
        ),
    ] {
        let attr = fs
            .mknod(
                cx,
                &mut scope,
                ROOT,
                OsStr::new(name),
                mode,
                rdev,
                1234,
                5678,
            )
            .unwrap();
        nodes.push(LifetimeNode {
            name,
            attr,
            kind,
            native_rdev,
            target: None,
        });
    }
    for node in &mut nodes {
        // Force private xattr ownership for both legacy and SA objects.
        fs.setxattr(
            cx,
            &mut scope,
            node.attr.ino,
            "user.lifetime",
            &vec![0xA7; 33 * 1024],
            ffs_core::vfs::XattrSetMode::Set,
        )
        .unwrap();
        node.attr = fs.getattr(cx, &mut scope, node.attr.ino).unwrap();
    }
    nodes
}

fn assert_lifetime_node(
    fs: &ZfsFs,
    cx: &Cx,
    node: &LifetimeNode,
    ino: InodeNumber,
    links: u32,
    expected_perm: u16,
) {
    let mut scope = RequestScope::empty();
    let attr = fs.getattr(cx, &mut scope, ino).unwrap();
    assert_eq!(
        (attr.kind, attr.nlink, attr.rdev),
        (node.attr.kind, links, node.attr.rdev)
    );
    assert_eq!(
        (
            attr.generation,
            attr.size,
            attr.perm,
            attr.uid,
            attr.gid,
            attr.crtime
        ),
        (
            node.attr.generation,
            node.attr.size,
            expected_perm,
            node.attr.uid,
            node.attr.gid,
            node.attr.crtime,
        )
    );
    assert_eq!(
        fs.getxattr(cx, ino, "user.lifetime").unwrap().unwrap(),
        vec![0xA7; 33 * 1024]
    );
    if let Some(target) = &node.target {
        assert_eq!(fs.readlink(cx, &mut scope, ino).unwrap(), *target);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn symlinks_and_special_nodes_survive_final_unlink_until_last_transport_reference() {
    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    for zpl_version in [4, 5] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                mirror_width: 2,
                with_sa_spill: zpl_version == 5,
                user_accounting: true,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                image_bytes: 32 * 1024 * 1024,
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
        let pins = directory_pins(&fs);
        let nodes = lifetime_nodes(&fs, &cx);
        let mut scope = RequestScope::empty();
        for node in &nodes {
            // A published dentry or O_PATH reference need not have a backend OPEN.
            pins.lock().unwrap().insert(node.attr.ino, 2);
            let alias = format!("alias-{}", node.name);
            let linked = fs
                .link(&cx, &mut scope, node.attr.ino, ROOT, OsStr::new(&alias))
                .unwrap();
            assert_eq!((linked.ino, linked.nlink), (node.attr.ino, 2));
            fs.unlink(&cx, &mut scope, ROOT, OsStr::new(node.name))
                .unwrap();
            assert_lifetime_node(&fs, &cx, node, node.attr.ino, 1, node.attr.perm);
            let before = io_counts(&devices);
            assert!(
                !fs.finalize_unlinked_inode(&cx, &mut scope, node.attr.ino)
                    .unwrap()
            );
            assert_eq!(io_counts(&devices), before);

            fs.unlink(&cx, &mut scope, ROOT, OsStr::new(&alias))
                .unwrap();
            assert_lifetime_node(&fs, &cx, node, node.attr.ino, 0, node.attr.perm);
            assert_eq!(
                fs.lookup(&cx, &mut scope, ROOT, OsStr::new(&alias))
                    .unwrap_err()
                    .to_errno(),
                libc::ENOENT
            );
            let replacement = create(&fs, &cx, ROOT, node.name);
            assert_ne!(replacement.ino, node.attr.ino);
            fs.write(&cx, &mut scope, replacement.ino, 0, b"replacement survives")
                .unwrap();
            assert_lifetime_node(&fs, &cx, node, node.attr.ino, 0, node.attr.perm);

            pins.lock().unwrap().insert(node.attr.ino, 1);
            let before = io_counts(&devices);
            assert!(
                !fs.finalize_unlinked_inode(&cx, &mut scope, node.attr.ino)
                    .unwrap()
            );
            assert_eq!(io_counts(&devices), before);
            pins.lock().unwrap().remove(&node.attr.ino);
            let cancelled = Cx::for_testing();
            cancelled.set_cancel_requested(true);
            assert!(matches!(
                fs.finalize_unlinked_inode(&cancelled, &mut scope, node.attr.ino),
                Err(FfsError::Cancelled)
            ));
            assert_eq!(io_counts(&devices), before);
            assert_lifetime_node(&fs, &cx, node, node.attr.ino, 0, node.attr.perm);
            assert!(
                fs.finalize_unlinked_inode(&cx, &mut scope, node.attr.ino)
                    .unwrap()
            );
            assert!(fs.getattr(&cx, &mut scope, node.attr.ino).is_err());
            assert!(
                !fs.finalize_unlinked_inode(&cx, &mut scope, node.attr.ino)
                    .unwrap()
            );
            assert_eq!(lookup(&fs, &cx, ROOT, node.name).ino, replacement.ino);
            assert_eq!(read(&fs, &cx, replacement.ino), b"replacement survives");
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
        assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap().len(), 0);
        assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, None);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn replaced_symlinks_and_special_nodes_restart_reap_without_losing_snapshots() {
    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    for zpl_version in [4, 5] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                mirror_width: 2,
                with_sa_spill: zpl_version == 5,
                user_accounting: true,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                image_bytes: 32 * 1024 * 1024,
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
        let pins = directory_pins(&fs);
        let nodes = lifetime_nodes(&fs, &cx);
        fs.create_snapshot(&cx, b"before-node-replacement").unwrap();
        let mut scope = RequestScope::empty();
        for node in &nodes {
            pins.lock().unwrap().insert(node.attr.ino, 1);
            let source_name = format!("source-{}", node.name);
            let source = create(&fs, &cx, ROOT, &source_name);
            fs.write(&cx, &mut scope, source.ino, 0, b"new name owner")
                .unwrap();
            fs.rename(
                &cx,
                &mut scope,
                ROOT,
                OsStr::new(&source_name),
                ROOT,
                OsStr::new(node.name),
            )
            .unwrap();
            assert_eq!(lookup(&fs, &cx, ROOT, node.name).ino, source.ino);
            assert_eq!(read(&fs, &cx, source.ino), b"new name owner");
            assert_lifetime_node(&fs, &cx, node, node.attr.ino, 0, node.attr.perm);
        }
        let token = fs.last_durable_token().unwrap().unwrap();
        drop(fs); // A process restart loses transport pins, not native orphan records.
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let mut engine = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, token.published_slot()),
        )
        .unwrap();
        let pending = engine.pending_unlinks(&cx, &dataset).unwrap();
        assert_eq!(pending.len(), nodes.len());
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        let mut historical = head.open_snapshot(&cx, b"before-node-replacement").unwrap();
        for node in &nodes {
            let object = historical
                .resolve(&cx, format!("/{}", node.name).as_bytes())
                .unwrap();
            let identity = pending
                .iter()
                .find(|identity| identity.object == object)
                .unwrap();
            let metadata = head.stat(&cx, identity.object).unwrap().0;
            assert_eq!(
                (
                    metadata.kind,
                    metadata.links,
                    metadata.rdev,
                    metadata.generation
                ),
                (node.kind, 0, node.native_rdev, node.attr.generation)
            );
            if let Some(target) = &node.target {
                assert_eq!(head.readlink(&cx, identity.object).unwrap(), *target);
            }
            let stale = ZfsUnlinkedObject {
                generation: identity.generation + 1,
                ..*identity
            };
            assert_native_write_refused(&mut engine, &fresh, libc::ESTALE, |writer| {
                writer.reap_unlinked_file(&cx, &dataset, stale)
            });
        }
        let fs = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
        let control = lookup(&fs, &cx, ROOT, ".zfs");
        let snapshots = lookup(&fs, &cx, control.ino, "snapshot");
        let historical = lookup(&fs, &cx, snapshots.ino, "before-node-replacement");
        for node in &nodes {
            let current = lookup(&fs, &cx, ROOT, node.name);
            assert_eq!(current.kind, FileType::RegularFile);
            assert_eq!(read(&fs, &cx, current.ino), b"new name owner");
            let old = lookup(&fs, &cx, historical.ino, node.name);
            assert_lifetime_node(&fs, &cx, node, old.ino, 1, node.attr.perm & !0o222);
        }
        let cleanup = fs.last_durable_token().unwrap().unwrap();
        assert_eq!(
            cleanup.committed_txg(),
            token.committed_txg() + u64::try_from(nodes.len()).unwrap()
        );
        drop(fs);
        let engine = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(POOL_GUID, cleanup.published_slot()),
        )
        .unwrap();
        assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap().len(), 0);
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        for identity in pending {
            assert!(head.stat(&cx, identity.object).is_err());
        }
        assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, None);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn symlink_orphan_persistence_cuts_preserve_target_device_and_snapshot_ownership() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_720_200_003,
        nanos: 83,
    };
    let target = vec![0xff; 4095];
    for reaping in [false, true] {
        let (mut seed, seed_devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version: 5,
                mirror_width: 2,
                with_sa_spill: true,
                user_accounting: true,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                image_bytes: 24 * 1024 * 1024,
                ..PoolFixtureSpec::default()
            },
        );
        let (object, _) = seed
            .create_symlink(
                &cx,
                &dataset,
                2,
                b"held",
                &target,
                1234,
                5678,
                timestamp,
                ZfsDataChecksum::Inherit,
            )
            .into_result()
            .unwrap();
        let (device_object, _) = seed
            .create_special_file(
                &cx,
                &dataset,
                2,
                b"device",
                0o020_640,
                0x0081_2345,
                1234,
                5678,
                timestamp,
            )
            .into_result()
            .unwrap();
        seed.create_snapshot(&cx, &dataset, b"node-ownership", timestamp)
            .into_result()
            .unwrap();
        let mut head = seed
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        let identity = ZfsUnlinkedObject {
            object,
            generation: head.stat(&cx, object).unwrap().0.generation,
        };
        let stale = ZfsUnlinkedObject {
            generation: identity.generation + 1,
            ..identity
        };
        assert_native_write_refused(&mut seed, &seed_devices, libc::ESTALE, |writer| {
            writer.unlink_open_file(&cx, &dataset, 2, b"held", stale, timestamp)
        });
        if reaping {
            seed.unlink_open_file(&cx, &dataset, 2, b"held", identity, timestamp)
                .into_result()
                .unwrap();
        }
        let initial_slot = seed.committed_slot();
        let initial_txg = seed.committed_txg();
        let initial: Vec<_> = seed_devices
            .iter()
            .map(FaultableMemberDevice::durable_snapshot)
            .collect();
        drop(head);
        drop(seed);
        drop(seed_devices);
        let operation = |engine: &mut ZfsTransactionEngine| {
            if reaping {
                engine.reap_unlinked_file(&cx, &dataset, identity)
            } else {
                engine.unlink_open_file(&cx, &dataset, 2, b"held", identity, timestamp)
            }
        };
        let probe_devices: Vec<_> = initial
            .iter()
            .cloned()
            .map(FaultableMemberDevice::new)
            .collect();
        let mut probe = open_engine_on_devices(
            &cx,
            &probe_devices,
            default_write_opts(POOL_GUID, initial_slot),
        )
        .unwrap();
        let (_, token) = operation(&mut probe).into_result().unwrap();
        let events = probe.persistence_events().to_vec();
        let first_publish = events
            .iter()
            .find(|event| matches!(event.stage, ZfsPersistenceStage::UberblockWrite { .. }))
            .unwrap()
            .seq;
        let acknowledged = events
            .iter()
            .find(|event| event.stage == ZfsPersistenceStage::BeforeAcknowledge)
            .unwrap()
            .seq;
        drop(probe);
        drop(probe_devices);
        for cut in events {
            for reorder in [false, true] {
                let devices: Vec<_> = initial
                    .iter()
                    .cloned()
                    .map(FaultableMemberDevice::new)
                    .collect();
                let mut engine = open_engine_on_devices(
                    &cx,
                    &devices,
                    default_write_opts(POOL_GUID, initial_slot),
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
                let outcome = operation(&mut engine);
                if sequence <= first_publish {
                    assert!(
                        matches!(outcome, ZfsTxOutcome::NotCommitted(_)),
                        "{reaping} {:?}",
                        cut.stage
                    );
                } else if sequence < acknowledged {
                    assert!(
                        matches!(outcome, ZfsTxOutcome::Uncertain { .. }),
                        "{reaping} {:?}",
                        cut.stage
                    );
                } else {
                    assert!(outcome.is_committed(), "{reaping} {:?}", cut.stage);
                }
                drop(engine);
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
                let mut mos = Pool::from_leaves(leaves)
                    .unwrap()
                    .import_objects(&cx, Some(POOL_GUID))
                    .unwrap();
                assert!([initial_txg, initial_txg + 1].contains(&mos.txg));
                let published = mos.txg == initial_txg + 1;
                if sequence <= first_publish {
                    assert!(!published);
                }
                if sequence >= acknowledged {
                    assert!(published);
                }
                let mut head = mos.zpl(&cx, &dataset).unwrap();
                let removed = reaping || published;
                let resolved = head.resolve(&cx, b"/held");
                if removed {
                    assert!(matches!(resolved, Err(FfsError::NotFound(_))));
                } else {
                    assert_eq!(resolved.unwrap(), object);
                }
                if reaping && published {
                    assert!(head.stat(&cx, object).is_err());
                } else {
                    let metadata = head.stat(&cx, object).unwrap().0;
                    assert_eq!(
                        (
                            metadata.kind,
                            metadata.links,
                            metadata.size,
                            metadata.generation
                        ),
                        (
                            Kind::Symlink,
                            u64::from(!removed),
                            4095,
                            identity.generation
                        )
                    );
                    assert_eq!(head.readlink(&cx, object).unwrap(), target);
                }
                // Reclaiming the old symlink cannot free a sibling's native device metadata.
                assert_eq!(head.resolve(&cx, b"/device").unwrap(), device_object);
                let device = head.stat(&cx, device_object).unwrap().0;
                assert_eq!(
                    (device.kind, device.links, device.rdev),
                    (Kind::CharDevice, 1, 0x0081_2345)
                );
                let mut snapshot = head.open_snapshot(&cx, b"node-ownership").unwrap();
                assert_eq!(snapshot.stat(&cx, object).unwrap().0.links, 1);
                assert_eq!(snapshot.readlink(&cx, object).unwrap(), target);
                assert_eq!(
                    snapshot.stat(&cx, device_object).unwrap().0.rdev,
                    0x0081_2345
                );
                assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
                let slot = if published {
                    token.published_slot()
                } else {
                    initial_slot
                };
                let mut options = default_write_opts(POOL_GUID, slot);
                options.reconcile_torn_uberblocks = true;
                let recovered = open_engine_on_devices(&cx, &devices, options).unwrap();
                assert_eq!(
                    recovered.pending_unlinks(&cx, &dataset).unwrap(),
                    if reaping == published {
                        Vec::new()
                    } else {
                        vec![identity]
                    },
                );
            }
        }
    }
}
