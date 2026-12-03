//! Anonymous native ZPL files: birth, first link, open lifetime and crash recovery.
//! Constructed native pool images are checked again through cold object-set reads.

use super::super::creation_project;
use super::*;
use ffs_ondisk::zfs_zpl::acl::{AceKind, Principal};

const TMP_TIME: Timestamp = Timestamp {
    seconds: 1_715_000_750,
    nanos: 23,
};

fn unnamed(fs: &ZfsFs, cx: &Cx, parent: InodeNumber, flags: i32) -> (InodeAttr, u64, u32) {
    fs.tmpfile_with_flags(
        cx,
        &mut RequestScope::empty(),
        parent,
        0o640,
        1234,
        5678,
        flags | libc::O_TMPFILE,
    )
    .unwrap()
}

#[test]
#[allow(clippy::too_many_lines)]
fn tmpfile_fsops_keeps_anonymous_io_and_publishes_only_on_link() {
    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    for zpl_version in [4, 5] {
        let (engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                zpl_version,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                ..PoolFixtureSpec::default()
            },
        );
        let fs = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
        let mut scope = RequestScope::empty();
        let parent = fs
            .mkdir(&cx, &mut scope, ROOT, OsStr::new("stage"), 0o2750, 42, 789)
            .unwrap();
        let (file, handle, open_flags) = unnamed(&fs, &cx, parent.ino, libc::O_RDWR);
        assert_ne!(handle, 0);
        assert_eq!(open_flags, 0);
        assert_eq!(
            (file.kind, file.nlink, file.size),
            (FileType::RegularFile, 0, 0)
        );
        assert_eq!((file.perm, file.uid, file.gid), (0o640, 1234, 789));
        let after = fs.getattr(&cx, &mut scope, parent.ino).unwrap();
        assert_eq!(
            (after.size, after.nlink, after.mtime, after.ctime),
            (parent.size, parent.nlink, parent.mtime, parent.ctime)
        );
        assert_eq!(
            fs.readdir(&cx, &mut scope, parent.ino, 0).unwrap().len(),
            2,
            "anonymous birth must not publish a name"
        );

        // The real backend handle protects birth even before FUSE publishes
        // its first lookup reference, including periodic background cleanup.
        fs.sync_fs(&cx, &mut scope).unwrap();
        assert!(
            !fs.finalize_unlinked_inode(&cx, &mut scope, file.ino)
                .unwrap()
        );
        fs.write(&cx, &mut scope, file.ino, 5, b"staged payload")
            .unwrap();
        let expected = [vec![0; 5], b"staged payload".to_vec()].concat();
        assert_eq!(read(&fs, &cx, file.ino), expected);
        fs.fsync(&cx, &mut scope, file.ino, handle, false).unwrap();
        assert_eq!(
            fs.fsync(&cx, &mut scope, file.ino, handle + 1, false)
                .unwrap_err()
                .to_errno(),
            libc::EBADF
        );

        let before = io_counts(&devices);
        assert_eq!(
            fs.link(&cx, &mut scope, file.ino, ROOT, OsStr::new("hello.txt"))
                .unwrap_err()
                .to_errno(),
            libc::EEXIST
        );
        assert_eq!(io_counts(&devices), before);
        assert_eq!(fs.getattr(&cx, &mut scope, file.ino).unwrap().nlink, 0);
        let linked = fs
            .link(&cx, &mut scope, file.ino, parent.ino, OsStr::new("ready"))
            .unwrap();
        assert_eq!(
            (linked.ino, linked.generation, linked.nlink),
            (file.ino, file.generation, 1)
        );
        assert_eq!(lookup(&fs, &cx, parent.ino, "ready").ino, file.ino);
        let alias = fs
            .link(&cx, &mut scope, file.ino, ROOT, OsStr::new("alias"))
            .unwrap();
        assert_eq!(alias.nlink, 2);
        release(&fs, &cx, file.ino, handle);
        assert!(
            !fs.finalize_unlinked_inode(&cx, &mut scope, file.ino)
                .unwrap()
        );
        assert_eq!(read(&fs, &cx, file.ino), expected);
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
        assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap(), Vec::new());
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        let object = head.resolve(&cx, b"/stage/ready").unwrap();
        assert_eq!(head.resolve(&cx, b"/alias").unwrap(), object);
        assert_eq!(head.stat(&cx, object).unwrap().0.links, 2);
        assert_eq!(head.read(&cx, object, 0, 4096).unwrap(), expected);
        assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, None);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn tmpfile_exclusive_and_final_references_control_reclamation() {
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
    let refs = Arc::new(Mutex::new(BTreeMap::<InodeNumber, u64>::new()));
    let observed = Arc::clone(&refs);
    fs.install_open_handle_oracle(Arc::new(move |ino| {
        observed.lock().unwrap().get(&ino).copied().unwrap_or(0)
    }));
    let (file, handle, _) = unnamed(&fs, &cx, ROOT, libc::O_RDWR | libc::O_EXCL);
    let before = io_counts(&devices);
    assert_eq!(
        fs.link(&cx, &mut scope, file.ino, ROOT, OsStr::new("forbidden"))
            .unwrap_err()
            .to_errno(),
        libc::ENOENT
    );
    assert_eq!(io_counts(&devices), before);
    fs.write(&cx, &mut scope, file.ino, 0, b"held after release")
        .unwrap();
    refs.lock().unwrap().insert(file.ino, 1);
    release(&fs, &cx, file.ino, handle);
    assert_eq!(read(&fs, &cx, file.ino), b"held after release");
    assert!(
        !fs.finalize_unlinked_inode(&cx, &mut scope, file.ino)
            .unwrap()
    );
    refs.lock().unwrap().remove(&file.ino);
    assert!(
        fs.finalize_unlinked_inode(&cx, &mut scope, file.ino)
            .unwrap()
    );
    assert!(fs.getattr(&cx, &mut scope, file.ino).is_err());

    // Attribute-only callers own a reference until explicit finalization.
    let plain = fs.tmpfile(&cx, &mut scope, ROOT, 0o600, 42, 43).unwrap();
    fs.sync_fs(&cx, &mut scope).unwrap();
    assert_eq!(fs.getattr(&cx, &mut scope, plain.ino).unwrap().nlink, 0);
    assert!(
        fs.finalize_unlinked_inode(&cx, &mut scope, plain.ino)
            .unwrap()
    );

    // Publishing a tmpfile consumes its special linkability. A later unlink
    // must obey ordinary open-unlinked semantics and never resurrect it.
    let (published, handle, _) = unnamed(&fs, &cx, ROOT, libc::O_RDWR);
    fs.link(&cx, &mut scope, published.ino, ROOT, OsStr::new("once"))
        .unwrap();
    fs.unlink(&cx, &mut scope, ROOT, OsStr::new("once"))
        .unwrap();
    let before = io_counts(&devices);
    assert_eq!(
        fs.link(&cx, &mut scope, published.ino, ROOT, OsStr::new("again"))
            .unwrap_err()
            .to_errno(),
        libc::ENOENT
    );
    assert_eq!(io_counts(&devices), before);
    release(&fs, &cx, published.ino, handle);
    assert!(fs.getattr(&cx, &mut scope, published.ino).is_err());
    let replacement = create(&fs, &cx, ROOT, "replacement");
    assert_ne!(replacement.ino, published.ino);
    assert_ne!(replacement.generation, published.generation);
    assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
}

#[test]
fn tmpfile_cold_mount_reaps_abandoned_data_and_retains_snapshot_blocks() {
    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    let (engine, devices) = writer_fixture(
        &cx,
        &PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            user_accounting: true,
            ..PoolFixtureSpec::default()
        },
    );
    let fs = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
    let mut scope = RequestScope::empty();
    let (file, _handle, _) = unnamed(&fs, &cx, ROOT, libc::O_RDWR);
    let payload = b"snapshot owns anonymous data".repeat(128);
    fs.write(&cx, &mut scope, file.ino, 0, &payload).unwrap();
    fs.setxattr(
        &cx,
        &mut scope,
        file.ino,
        "user.private",
        b"anonymous xattr",
        ffs_core::vfs::XattrSetMode::Create,
    )
    .unwrap();
    fs.create_snapshot(&cx, b"anonymous").unwrap();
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
    let pending = engine.pending_unlinks(&cx, &dataset).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].generation, file.generation);
    let recovered = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
    let token = recovered.last_durable_token().unwrap().unwrap();
    drop(recovered);
    let mut engine = open_engine_on_devices(
        &cx,
        &fresh,
        default_write_opts(POOL_GUID, token.published_slot()),
    )
    .unwrap();
    assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap(), Vec::new());
    let mut head = engine
        .open_read_objects(&cx)
        .unwrap()
        .zpl(&cx, &dataset)
        .unwrap();
    assert!(matches!(
        head.stat(&cx, pending[0].object),
        Err(FfsError::NotFound(_))
    ));
    let mut snapshot = head.open_snapshot(&cx, b"anonymous").unwrap();
    assert_eq!(snapshot.stat(&cx, pending[0].object).unwrap().0.links, 0);
    assert_eq!(
        snapshot.read(&cx, pending[0].object, 0, 8192).unwrap(),
        payload
    );
    assert_eq!(
        snapshot
            .getxattr(&cx, pending[0].object, "user.private")
            .unwrap(),
        Some(b"anonymous xattr".to_vec())
    );
    let (replacement, _) = engine
        .mkdir(&cx, &dataset, 2, b"reused", 0o700, 1234, 5678, TMP_TIME)
        .into_result()
        .unwrap();
    assert_eq!(replacement, pending[0].object);
    assert_native_write_refused(&mut engine, &fresh, libc::ESTALE, |writer| {
        writer.link_tmpfile(&cx, &dataset, pending[0], 2, b"stale", TMP_TIME)
    });
    assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, None);
}

#[test]
#[allow(clippy::too_many_lines)]
fn tmpfile_native_acl_project_and_generation_survive_cold_link_publication() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    for (order, spilled) in [(Endian::Little, false), (Endian::Big, true)] {
        let mut spec = creation_project::inherited_acl_spec(order, spilled);
        // Root and /sub are separate project trees; publication cannot silently
        // transfer the anonymous file into the root's different project.
        spec.zpl_flags.insert(2, 1 << 46);
        let (mut engine, devices) = writer_fixture(&cx, &spec);
        let baseline = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        let parent = head.stat(&cx, 6).unwrap().0;
        let (object, token) = engine
            .create_tmpfile(
                &cx,
                &dataset,
                6,
                0o666,
                1000,
                1000,
                TMP_TIME,
                ZfsDataChecksum::Fletcher4,
            )
            .into_result()
            .unwrap();
        let mut head = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        let metadata = head.stat(&cx, object).unwrap().0;
        assert_eq!(head.stat(&cx, 6).unwrap().0, parent);
        assert_eq!((metadata.links, metadata.mode & 0o7777), (0, 0o644));
        assert_eq!(
            metadata.flags & ((1 << 46) | (1 << 47)),
            (1 << 46) | (1 << 47)
        );
        let identity = ZfsUnlinkedObject {
            object,
            generation: metadata.generation,
        };
        assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap(), [identity]);
        let (acl, has_spill) = creation_project::stored_acl(
            &cx,
            &mut engine.open_read_objects(&cx).unwrap(),
            &devices[0],
            object,
        );
        assert_eq!(has_spill, spilled);
        assert_eq!(acl.aces()[0].principal, Principal::User(77));
        assert_eq!(acl.aces()[0].kind, AceKind::Deny);
        assert_eq!(acl.aces()[0].access_mask, 0x22);
        assert!(!acl.has_inheritable_aces());
        let node = native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, object);
        let charged = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
        for (dimension, owner) in [b"3e8".as_slice(), b"3e8".as_slice(), b"2a".as_slice()]
            .into_iter()
            .enumerate()
        {
            assert_eq!(
                charged[dimension][owner],
                baseline[dimension][owner] + node.used_bytes() + 512
            );
            let count = [b"obj-".as_slice(), owner].concat();
            assert_eq!(charged[dimension][&count], baseline[dimension][&count] + 1);
        }
        assert_native_write_refused(&mut engine, &devices, libc::ENOENT, |writer| {
            writer.link_entry(&cx, &dataset, object, 6, b"ordinary", TMP_TIME)
        });
        assert_native_write_refused(&mut engine, &devices, libc::EXDEV, |writer| {
            writer.link_tmpfile(&cx, &dataset, identity, 2, b"wrong-project", TMP_TIME)
        });
        assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap(), [identity]);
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
        let stale = ZfsUnlinkedObject {
            generation: identity.generation + 1,
            ..identity
        };
        assert_native_write_refused(&mut reopened, &fresh, libc::ESTALE, |writer| {
            writer.link_tmpfile(&cx, &dataset, stale, 6, b"stale", TMP_TIME)
        });
        reopened
            .link_tmpfile(&cx, &dataset, identity, 6, b"ready", TMP_TIME)
            .into_result()
            .unwrap();
        assert_eq!(reopened.pending_unlinks(&cx, &dataset).unwrap(), Vec::new());
        let mut head = reopened
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &dataset)
            .unwrap();
        assert_eq!(head.resolve(&cx, b"/sub/ready").unwrap(), object);
        let published = head.stat(&cx, object).unwrap().0;
        assert_eq!(published.links, 1);
        assert_eq!(published.generation, identity.generation);
        assert_eq!(published.mode, metadata.mode);
        assert_eq!(
            creation_project::stored_acl(
                &cx,
                &mut reopened.open_read_objects(&cx).unwrap(),
                &fresh[0],
                object,
            )
            .0,
            acl
        );
        assert_pool_scrub_and_allocation_clean(&cx, &fresh, POOL_GUID, None);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn tmpfile_all_six_owner_quotas_charge_birth_and_release_reclaimed_capacity() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let base = PoolFixtureSpec {
        deadlist_mode: DeadlistMode::NativeDeadlist,
        project_accounting: true,
        additional_write_features: vec![(b"org.zfsonlinux:project_quota", 1)],
        ..PoolFixtureSpec::default()
    };
    let baseline = {
        let (engine, devices) = writer_fixture(&cx, &base);
        native_accounting_snapshot(&cx, &engine, &devices[0]).1
    };
    let keys: [&[u8]; 6] = [
        b"userquota@",
        b"groupquota@",
        b"projectquota@",
        b"userobjquota@",
        b"groupobjquota@",
        b"projectobjquota@",
    ];
    for (index, key) in keys.into_iter().enumerate() {
        let dimension = index % 3;
        let owner = if dimension == 2 {
            b"0".as_slice()
        } else {
            b"3e8".as_slice()
        };
        let usage_key = if index < 3 {
            owner.to_vec()
        } else {
            [b"obj-".as_slice(), owner].concat()
        };
        let limit = baseline[dimension][&usage_key] + if index < 3 { 512 } else { 1 };
        let (mut engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                owner_quota_objects: vec![(key, 11)],
                owner_quota_entries: BTreeMap::from([(11, vec![(owner, limit)])]),
                ..base.clone()
            },
        );
        let create = |writer: &mut ZfsTransactionEngine| {
            writer.create_tmpfile(
                &cx,
                &dataset,
                2,
                0o600,
                1000,
                1000,
                TMP_TIME,
                ZfsDataChecksum::Fletcher4,
            )
        };
        let (object, _) = create(&mut engine).into_result().unwrap();
        let identity = engine.pending_unlinks(&cx, &dataset).unwrap()[0];
        assert_eq!(identity.object, object);
        let charged = native_accounting_snapshot(&cx, &engine, &devices[0]).1;
        assert_eq!(charged[dimension][&usage_key], limit);
        assert_native_write_refused(&mut engine, &devices, libc::EDQUOT, create);
        assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap(), [identity]);
        engine
            .reap_unlinked_file(&cx, &dataset, identity)
            .into_result()
            .unwrap();
        assert_eq!(
            native_accounting_snapshot(&cx, &engine, &devices[0]).1,
            baseline
        );
        let (replacement, _) = create(&mut engine).into_result().unwrap();
        assert_eq!(replacement, object);
        assert_native_write_refused(&mut engine, &devices, libc::ESTALE, |writer| {
            writer.link_tmpfile(&cx, &dataset, identity, 2, b"reused-stale", TMP_TIME)
        });
        assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn tmpfile_failed_staging_and_postcommit_cancel_preserve_handle_and_link_state() {
    for linking in [false, true] {
        let cx = Cx::for_testing();
        let request = Cx::for_testing();
        let (mut engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                deadlist_mode: DeadlistMode::NativeDeadlist,
                ..PoolFixtureSpec::default()
            },
        );
        let fail = Arc::new(AtomicBool::new(false));
        let fail_next = Arc::clone(&fail);
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_at_ack = Arc::clone(&cancel);
        let cancelled = request.clone();
        engine.with_fault_hook(move |event| {
            if matches!(event.stage, ZfsPersistenceStage::ChildBlocksWrite { .. })
                && fail_next.swap(false, Ordering::SeqCst)
            {
                return Err(FfsError::Cancelled);
            }
            if event.stage == ZfsPersistenceStage::BeforeAcknowledge
                && cancel_at_ack.swap(false, Ordering::SeqCst)
            {
                cancelled.cancel_with(
                    asupersync::types::CancelKind::User,
                    Some("temporary-file TXG committed before its reply"),
                );
            }
            Ok(())
        });
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        for flags in [libc::O_RDONLY, libc::O_ACCMODE, libc::O_RDWR | libc::O_PATH] {
            let before = io_counts(&devices);
            assert_eq!(
                fs.tmpfile_with_flags(
                    &cx,
                    &mut RequestScope::empty(),
                    ROOT,
                    0o600,
                    0,
                    0,
                    flags | libc::O_TMPFILE,
                )
                .unwrap_err()
                .to_errno(),
                libc::EINVAL
            );
            assert_eq!(io_counts(&devices), before);
        }
        let existing = linking.then(|| unnamed(&fs, &cx, ROOT, libc::O_RDWR));
        let operation = |context: &Cx| {
            if let Some((ref file, handle, _)) = existing {
                fs.link(
                    context,
                    &mut RequestScope::empty(),
                    file.ino,
                    ROOT,
                    OsStr::new("ready"),
                )
                .map(|attr| (attr, handle))
            } else {
                fs.tmpfile_with_flags(
                    context,
                    &mut RequestScope::empty(),
                    ROOT,
                    0o600,
                    0,
                    0,
                    libc::O_TMPFILE | libc::O_RDWR,
                )
                .map(|(attr, handle, _)| (attr, handle))
            }
        };
        let previous = fs.last_durable_token().unwrap();
        let before = io_counts(&devices);
        fail.store(true, Ordering::SeqCst);
        assert!(matches!(operation(&cx), Err(FfsError::Cancelled)));
        assert_eq!(fs.last_durable_token().unwrap(), previous);
        assert_eq!(io_counts(&devices), before);
        assert!(matches!(
            fs.lookup(&cx, &mut RequestScope::empty(), ROOT, OsStr::new("ready")),
            Err(FfsError::NotFound(_))
        ));
        if let Some((ref file, _, _)) = existing {
            assert_eq!(
                fs.getattr(&cx, &mut RequestScope::empty(), file.ino)
                    .unwrap()
                    .nlink,
                0
            );
        }
        cancel.store(true, Ordering::SeqCst);
        let (file, handle) = operation(&request).unwrap();
        assert_ne!(handle, 0);
        assert!(request.checkpoint().is_err());
        assert!(!cancel.load(Ordering::SeqCst));
        assert_eq!(file.nlink, u32::from(linking));
        fs.sync_fs(&cx, &mut RequestScope::empty()).unwrap();
        if linking {
            assert_eq!(lookup(&fs, &cx, ROOT, "ready").ino, file.ino);
        } else {
            assert!(
                !fs.finalize_unlinked_inode(&cx, &mut RequestScope::empty(), file.ino,)
                    .unwrap()
            );
        }
        release(&fs, &cx, file.ino, handle);
        assert_eq!(
            fs.getattr(&cx, &mut RequestScope::empty(), file.ino)
                .is_ok(),
            linking
        );
        assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn tmpfile_birth_and_link_persistence_cuts_keep_queue_and_namespace_atomic() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    for linking in [false, true] {
        let (mut seed, seed_devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                mirror_width: 2,
                deadlist_mode: DeadlistMode::NativeDeadlist,
                user_accounting: true,
                ..PoolFixtureSpec::default()
            },
        );
        let retained = if linking {
            let (object, token) = seed
                .create_tmpfile(
                    &cx,
                    &dataset,
                    2,
                    0o600,
                    1000,
                    1000,
                    TMP_TIME,
                    ZfsDataChecksum::Fletcher4,
                )
                .into_result()
                .unwrap();
            seed.write_file_data(
                &cx,
                &dataset,
                object,
                0,
                b"anonymous durable bytes",
                TMP_TIME,
                ZfsDataChecksum::Fletcher4,
            )
            .into_result()
            .unwrap();
            seed.create_snapshot(&cx, &dataset, b"anonymous", TMP_TIME)
                .into_result()
                .unwrap();
            Some(ZfsUnlinkedObject {
                object,
                generation: token.committed_txg(),
            })
        } else {
            None
        };
        let initial_slot = seed.committed_slot();
        let initial_txg = seed.committed_txg();
        let initial: Vec<_> = seed_devices
            .iter()
            .map(FaultableMemberDevice::durable_snapshot)
            .collect();
        drop(seed);
        let operation = |engine: &mut ZfsTransactionEngine| {
            if let Some(identity) = retained {
                engine.link_tmpfile(&cx, &dataset, identity, 2, b"published", TMP_TIME)
            } else {
                engine.create_tmpfile(
                    &cx,
                    &dataset,
                    2,
                    0o600,
                    1000,
                    1000,
                    TMP_TIME,
                    ZfsDataChecksum::Fletcher4,
                )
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
        let (object, token) = operation(&mut probe).into_result().unwrap();
        let identity = retained.unwrap_or_else(|| ZfsUnlinkedObject {
            object,
            generation: token.committed_txg(),
        });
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
                        "{linking} {:?}",
                        cut.stage
                    );
                } else if sequence < acknowledged {
                    assert!(
                        matches!(outcome, ZfsTxOutcome::Uncertain { .. }),
                        "{linking} {:?}",
                        cut.stage
                    );
                } else {
                    assert!(outcome.is_committed(), "{linking} {:?}", cut.stage);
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
                let named = head.resolve(&cx, b"/published");
                if linking && published {
                    assert_eq!(named.unwrap(), object);
                } else {
                    assert!(matches!(named, Err(FfsError::NotFound(_))));
                }
                if linking || published {
                    let metadata = head.stat(&cx, object).unwrap().0;
                    assert_eq!(metadata.generation, identity.generation);
                    assert_eq!(metadata.links, u64::from(linking && published));
                } else {
                    assert!(matches!(head.stat(&cx, object), Err(FfsError::NotFound(_))));
                }
                if linking {
                    assert_eq!(
                        head.read(&cx, object, 0, 4096).unwrap(),
                        b"anonymous durable bytes"
                    );
                    let mut snapshot = head.open_snapshot(&cx, b"anonymous").unwrap();
                    assert_eq!(snapshot.stat(&cx, object).unwrap().0.links, 0);
                    assert_eq!(
                        snapshot.read(&cx, object, 0, 4096).unwrap(),
                        b"anonymous durable bytes"
                    );
                }
                let mut options = default_write_opts(
                    POOL_GUID,
                    if published {
                        token.published_slot()
                    } else {
                        initial_slot
                    },
                );
                options.reconcile_torn_uberblocks = true;
                let recovered = open_engine_on_devices(&cx, &devices, options).unwrap();
                assert_eq!(
                    recovered.pending_unlinks(&cx, &dataset).unwrap(),
                    if linking == published {
                        Vec::new()
                    } else {
                        vec![identity]
                    }
                );
                assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
            }
        }
    }
}

#[test]
fn tmpfile_admission_refuses_readonly_immutable_full_and_nondirectory_parents() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    for (spec, errno) in [
        (
            PoolFixtureSpec {
                root_properties: vec![(b"readonly", 1)],
                ..PoolFixtureSpec::default()
            },
            libc::EROFS,
        ),
        (
            PoolFixtureSpec {
                zpl_flags: BTreeMap::from([(2, 1 << 36)]),
                ..PoolFixtureSpec::default()
            },
            libc::EPERM,
        ),
        (
            PoolFixtureSpec {
                image_bytes: DATA_OFFSET + (1 << SLAB_SHIFT) + 2 * LABEL_BYTES,
                preallocate_nearly_full: true,
                ..PoolFixtureSpec::default()
            },
            libc::ENOSPC,
        ),
    ] {
        let (mut engine, devices) = writer_fixture(&cx, &spec);
        let before: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::durable_snapshot)
            .collect();
        assert_native_write_refused(&mut engine, &devices, errno, |writer| {
            writer.create_tmpfile(
                &cx,
                &dataset,
                2,
                0o600,
                1000,
                1000,
                TMP_TIME,
                ZfsDataChecksum::Fletcher4,
            )
        });
        if errno != libc::EROFS {
            assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap(), Vec::new());
        }
        for (device, bytes) in devices.iter().zip(before) {
            assert_eq!(device.durable_snapshot(), bytes);
        }
    }
    let (mut engine, devices) = writer_fixture(&cx, &PoolFixtureSpec::default());
    assert_native_write_refused(&mut engine, &devices, libc::ENOTDIR, |writer| {
        writer.create_tmpfile(
            &cx,
            &dataset,
            4,
            0o600,
            1000,
            1000,
            TMP_TIME,
            ZfsDataChecksum::Fletcher4,
        )
    });
}

#[test]
#[allow(clippy::too_many_lines)]
fn tmpfile_openzfs_zdb_checks_unnamed_linked_and_cold_reclaimed_native_images() {
    let Some((zdb, ld_path)) = discover_zdb() else {
        assert!(
            !require_oracles_enabled(),
            "FFS_REQUIRE_ORACLES=1 set, but zdb was not found"
        );
        eprintln!(
            "SKIP|suite=ffs-zfs::persistence_prefix|test=tmpfile_openzfs_zdb_checks_unnamed_linked_and_cold_reclaimed_native_images|reason=missing_zdb"
        );
        return;
    };
    let cx = Cx::for_testing();
    let dataset = vec![b"data".to_vec()];
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("tmpfile_pool.img");
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        pool_name: "ffstmpfilepool".to_owned(),
        member_path_override: Some(image.to_string_lossy().into_owned()),
        image_bytes: 64 * 1024 * 1024,
        deadlist_mode: DeadlistMode::NativeDeadlist,
        user_accounting: true,
        ..PoolFixtureSpec::default()
    });
    std::fs::write(&image, &built.members[0]).unwrap();
    let mut engine = ZfsTransactionEngine::open_files(
        &cx,
        &[image.as_path()],
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    let (object, born) = engine
        .create_tmpfile(
            &cx,
            &dataset,
            2,
            0o600,
            1000,
            1000,
            TMP_TIME,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let identity = ZfsUnlinkedObject {
        object,
        generation: born.committed_txg(),
    };
    let payload = b"native anonymous publication".repeat(256);
    engine
        .write_file_data(
            &cx,
            &dataset,
            object,
            0,
            &payload,
            TMP_TIME,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    engine
        .create_snapshot(&cx, &dataset, b"anonymous", TMP_TIME)
        .into_result()
        .unwrap();
    assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap(), [identity]);
    run_zdb_check(
        &zdb,
        ld_path.as_deref(),
        dir.path(),
        "ffstmpfilepool",
        &image,
    );
    engine
        .link_tmpfile(&cx, &dataset, identity, 2, b"published", TMP_TIME)
        .into_result()
        .unwrap();
    assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap(), Vec::new());
    let (abandoned, _) = engine
        .create_tmpfile(
            &cx,
            &dataset,
            2,
            0o600,
            1000,
            1000,
            TMP_TIME,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let (_, token) = engine
        .write_file_data(
            &cx,
            &dataset,
            abandoned,
            0,
            b"reclaim after crash",
            TMP_TIME,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    run_zdb_check(
        &zdb,
        ld_path.as_deref(),
        dir.path(),
        "ffstmpfilepool",
        &image,
    );
    drop(engine);
    let engine = ZfsTransactionEngine::open_files(
        &cx,
        &[image.as_path()],
        default_write_opts(built.pool_guid, token.published_slot()),
    )
    .unwrap();
    let fs = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
    assert_eq!(
        read(&fs, &cx, lookup(&fs, &cx, ROOT, "published").ino),
        payload
    );
    let token = fs.last_durable_token().unwrap().unwrap();
    drop(fs);
    let engine = ZfsTransactionEngine::open_files(
        &cx,
        &[image.as_path()],
        default_write_opts(built.pool_guid, token.published_slot()),
    )
    .unwrap();
    assert_eq!(engine.pending_unlinks(&cx, &dataset).unwrap(), Vec::new());
    let mut head = engine
        .open_read_objects(&cx)
        .unwrap()
        .zpl(&cx, &dataset)
        .unwrap();
    assert!(matches!(
        head.stat(&cx, abandoned),
        Err(FfsError::NotFound(_))
    ));
    let mut snapshot = head.open_snapshot(&cx, b"anonymous").unwrap();
    assert_eq!(snapshot.stat(&cx, object).unwrap().0.links, 0);
    assert_eq!(snapshot.read(&cx, object, 0, 8192).unwrap(), payload);
    run_zdb_check(
        &zdb,
        ld_path.as_deref(),
        dir.path(),
        "ffstmpfilepool",
        &image,
    );
}

#[test]
fn tmpfile_cancelled_finalization_consumes_linkability_and_allows_cleanup_retry() {
    let cx = Cx::for_testing();
    for with_handle in [false, true] {
        let (mut engine, devices) = writer_fixture(
            &cx,
            &PoolFixtureSpec {
                deadlist_mode: DeadlistMode::NativeDeadlist,
                ..PoolFixtureSpec::default()
            },
        );
        let fail = Arc::new(AtomicBool::new(false));
        let fail_once = Arc::clone(&fail);
        engine.with_fault_hook(move |event| {
            if event.operation == "reap_unlinked"
                && matches!(event.stage, ZfsPersistenceStage::ChildBlocksWrite { .. })
                && fail_once.swap(false, Ordering::SeqCst)
            {
                return Err(FfsError::Cancelled);
            }
            Ok(())
        });
        let fs = ZfsFs::with_writer(&cx, engine, vec![b"data".to_vec()]).unwrap();
        let mut scope = RequestScope::empty();
        let (file, handle) = if with_handle {
            let (attr, handle, _) = unnamed(&fs, &cx, ROOT, libc::O_RDWR);
            (attr, Some(handle))
        } else {
            (
                fs.tmpfile(&cx, &mut scope, ROOT, 0o600, 0, 0).unwrap(),
                None,
            )
        };
        fs.write(&cx, &mut scope, file.ino, 0, b"retained until reap")
            .unwrap();
        let previous = fs.last_durable_token().unwrap();
        let before = io_counts(&devices);
        fail.store(true, Ordering::SeqCst);
        let finalized = if let Some(handle) = handle {
            fs.release(
                &cx,
                &mut scope,
                ReleaseRequest {
                    ino: file.ino,
                    fh: handle,
                    flags: libc::O_RDWR | libc::O_TMPFILE,
                    lock_owner: None,
                    flush: false,
                },
            )
        } else {
            fs.finalize_unlinked_inode(&cx, &mut scope, file.ino)
                .map(|_| ())
        };
        assert!(matches!(finalized, Err(FfsError::Cancelled)));
        assert_eq!(fs.last_durable_token().unwrap(), previous);
        assert_eq!(io_counts(&devices), before);
        assert_eq!(read(&fs, &cx, file.ino), b"retained until reap");
        assert_eq!(
            fs.link(&cx, &mut scope, file.ino, ROOT, OsStr::new("too-late"))
                .unwrap_err()
                .to_errno(),
            libc::ENOENT
        );
        // The closed reference is consumed even when reclamation was
        // cancelled; periodic cleanup must now retry both API forms.
        fs.sync_fs(&cx, &mut scope).unwrap();
        assert!(fs.getattr(&cx, &mut scope, file.ino).is_err());
        assert_pool_scrub_and_allocation_clean(&cx, &devices, POOL_GUID, None);
    }
}
