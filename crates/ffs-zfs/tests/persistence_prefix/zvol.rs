//! Native writable ZVOL lifecycle, DMU indirect shrink, persistence-prefix crash-cut,
//! exclusive volume-manager lease/epoch invalidation, and safe-Rust NBD frontend tests.

use super::*;
use ffs_zfs::{
    NbdServerConfig, ZfsPropertySetValue, ZfsVolumeManager, ZfsZvolCreateOptions, ZfsZvolNbdClient,
    ZfsZvolNbdServer, ZvolAckKind, ZvolSyncPolicy,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

fn assert_zvol_and_pool_clean(
    cx: &Cx,
    devs: &[FaultableMemberDevice],
    pool_guid: u64,
    slot: usize,
    zvol_dataset: Option<&[Vec<u8>]>,
) {
    let _ = assert_pool_scrub_and_allocation_clean(cx, devs, pool_guid, Some(slot));
    if let Some(ds) = zvol_dataset {
        let leaves: Vec<Leaf> = devs
            .iter()
            .cloned()
            .map(|d| {
                let len = d.len_bytes();
                Leaf::from_device(cx, Box::new(d), 0, len).unwrap()
            })
            .collect();
        let pool = Pool::from_leaves(leaves).unwrap();
        let mut mos = pool.objects(cx, 0, slot, pool_guid).unwrap();
        let zvol = mos.zvol(cx, ds, None).unwrap();
        let scrub = zvol.scrub(cx, ScrubLimits::default()).unwrap();
        assert!(scrub.is_clean(), "ZVOL scrub reported errors: {scrub:?}");
    }
}

fn assert_zvol_data_checksum(
    cx: &Cx,
    engine: &ZfsTransactionEngine,
    devices: &[FaultableMemberDevice],
    dataset: &[Vec<u8>],
    expected: u8,
) {
    // This fixture helper reads the native DMU object slot independently of
    // the ZPL/ZVOL frontend; object 1 is the volume data dnode.
    let node = native_zpl_file_dnode(cx, engine, &devices[0], dataset, 1);
    assert_eq!(node.checksum_type(), 0, "inherited checksum was pinned");
    let pointers = native_plain_leaf_pointers(&devices[0], &node);
    assert_ne!(pointers, Vec::new());
    for pointer in pointers {
        assert_eq!(pointer.checksum_type(), expected);
    }
}

#[test]
fn zvol_rollback_restores_capacity_sparse_sectors_and_identity_after_reopen() {
    let cx = Cx::for_testing();
    let parent = [b"data".to_vec()];
    let volume = [b"data".to_vec(), b"disk".to_vec()];
    let (mut engine, devices) = file_range_fixture(
        &cx,
        &PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let opts = ZfsZvolCreateOptions {
        volsize: 16_384,
        volblocksize: 4096,
        ..ZfsZvolCreateOptions::default()
    };
    let (created, _) = engine
        .zvol_create(&cx, &parent, b"disk", &opts)
        .into_result()
        .unwrap();
    let checksum = ZfsDataChecksum::Inherit;
    engine
        .zvol_snapshot(&cx, &volume, b"empty", opts.timestamp)
        .into_result()
        .unwrap();
    engine
        .zvol_write_at(&cx, &volume, 0, &[0x51; 512], checksum)
        .into_result()
        .unwrap();
    engine
        .zvol_write_at(&cx, &volume, 15_872, &[0xb3; 512], checksum)
        .into_result()
        .unwrap();
    engine
        .zvol_snapshot(&cx, &volume, b"saved", opts.timestamp)
        .into_result()
        .unwrap();
    engine
        .zvol_resize(&cx, &volume, 8192)
        .into_result()
        .unwrap();
    engine
        .zvol_write_at(&cx, &volume, 0, &[0xa7; 8192], checksum)
        .into_result()
        .unwrap();
    assert_native_write_refused(&mut engine, &devices, libc::EEXIST, |writer| {
        writer.rollback_dataset(&cx, &volume, b"empty")
    });
    let (head, token) = engine
        .rollback_dataset(&cx, &volume, b"saved")
        .into_result()
        .unwrap();
    assert_eq!(head, created.head_object);
    drop(engine);
    let durable: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::fresh_from_durable)
        .collect();
    let reopened = open_engine_on_devices(
        &cx,
        &durable,
        default_write_opts(created.pool_guid, token.published_slot()),
    )
    .unwrap();
    let info = reopened.zvol_info(&cx, &volume, None).unwrap();
    assert_eq!(info.dataset_guid, created.dataset_guid);
    assert_eq!(info.volsize, created.volsize);
    let mut expected = vec![0; 16_384];
    expected[..512].fill(0x51);
    expected[15_872..].fill(0xb3);
    for view in [None, Some(b"saved".as_slice())] {
        let mut data = vec![0xff; expected.len()];
        reopened
            .zvol_read_at(&cx, &volume, view, 0, &mut data)
            .unwrap();
        assert_eq!(data, expected);
    }
    let mut empty = vec![0xff; expected.len()];
    reopened
        .zvol_read_at(&cx, &volume, Some(b"empty"), 0, &mut empty)
        .unwrap();
    assert!(empty.iter().all(|&byte| byte == 0));
    assert_zvol_and_pool_clean(
        &cx,
        &durable,
        created.pool_guid,
        token.published_slot(),
        Some(&volume),
    );
}

#[test]
fn zvol_manager_rollback_preserves_writeback_and_revokes_only_replaced_head_sessions() {
    let cx = Cx::for_testing();
    let (engine, devices) = file_range_fixture(
        &cx,
        &PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let manager = ZfsVolumeManager::new(engine);
    let volume = [b"data".to_vec(), b"disk".to_vec()];
    let opts = ZfsZvolCreateOptions {
        volsize: 8192,
        volblocksize: 4096,
        ..ZfsZvolCreateOptions::default()
    };
    let (created, _) = manager
        .zvol_create(&cx, &volume[..1], &volume[1], &opts)
        .into_result()
        .unwrap();
    let writer = || {
        manager
            .open_writable_session(
                &cx,
                &volume,
                ZvolSyncPolicy::FlushBarrier,
                true,
                ZfsDataChecksum::Inherit,
            )
            .unwrap()
    };
    {
        let mut session = writer();
        session.write_at(&cx, 0, &[0x51; 512], true).unwrap();
    }
    manager
        .zvol_snapshot(&cx, &volume, b"saved", opts.timestamp)
        .into_result()
        .unwrap();
    let saved = manager
        .open_readonly_session(&cx, &volume, Some(b"saved"))
        .unwrap();
    manager
        .zvol_resize(&cx, &volume, 16384)
        .into_result()
        .unwrap();
    let head = manager.open_readonly_session(&cx, &volume, None).unwrap();
    let mut session = writer();
    session.write_at(&cx, 0, &[0xa7; 512], false).unwrap();
    let write_counts = || {
        devices
            .iter()
            .map(FaultableMemberDevice::write_calls)
            .collect::<Vec<_>>()
    };
    let before = (manager.committed_txg().unwrap(), write_counts());
    assert!(matches!(
        manager.zvol_rollback(&cx, &volume, b"saved"),
        ZfsTxOutcome::NotCommitted(FfsError::RequestRejected {
            errno: libc::EBUSY,
            ..
        })
    ));
    assert_eq!((manager.committed_txg().unwrap(), write_counts()), before);
    let mut sector = [0; 512];
    session.read_at(&cx, 0, &mut sector).unwrap();
    assert_eq!(sector, [0xa7; 512]);
    session.flush(&cx).unwrap();
    assert!(
        manager
            .zvol_rollback(&cx, &volume, b"missing")
            .is_not_committed()
    );
    head.read_at(&cx, 0, &mut sector).unwrap();
    assert_eq!(sector, [0xa7; 512]);

    let (object, token) = manager
        .zvol_rollback(&cx, &volume, b"saved")
        .into_result()
        .unwrap();
    assert_eq!(object, created.head_object);
    assert_eq!(token.published_slot(), manager.committed_slot().unwrap());
    assert_eq!(
        session
            .write_at(&cx, 0, &[0xee; 512], true)
            .unwrap_err()
            .to_errno(),
        libc::ESTALE
    );
    assert_eq!(
        head.read_at(&cx, 0, &mut sector).unwrap_err().to_errno(),
        libc::ESTALE
    );
    saved.read_at(&cx, 0, &mut sector).unwrap();
    assert_eq!(sector, [0x51; 512]);
    drop(session);
    let restored = writer();
    assert_eq!(restored.volsize(), 8192);
    restored.read_at(&cx, 0, &mut sector).unwrap();
    assert_eq!(sector, [0x51; 512]);
}

#[test]
fn live_clones_share_snapshot_bytes_and_pin_a_deferred_origin_until_last_close() {
    let cx = Cx::for_testing();
    let (engine, devices) = file_range_fixture(
        &cx,
        &PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let manager = ZfsVolumeManager::new(engine);
    let parent = [b"data".to_vec()];
    let origin = [parent[0].clone(), b"disk".to_vec()];
    let first = [parent[0].clone(), b"first".to_vec()];
    let last = [parent[0].clone(), b"last".to_vec()];
    let opts = ZfsZvolCreateOptions {
        volsize: 8192,
        volblocksize: 4096,
        ..ZfsZvolCreateOptions::default()
    };
    manager
        .zvol_create(&cx, &parent, &origin[1], &opts)
        .into_result()
        .unwrap();
    let writer = |dataset: &[Vec<u8>]| {
        manager
            .open_writable_session(
                &cx,
                dataset,
                ZvolSyncPolicy::FlushBarrier,
                true,
                ZfsDataChecksum::Inherit,
            )
            .unwrap()
    };
    let mut head = writer(&origin);
    head.write_at(&cx, 0, &[0x31; 512], true).unwrap();
    manager
        .zvol_snapshot(&cx, &origin, b"base", opts.timestamp)
        .into_result()
        .unwrap();
    head.write_at(&cx, 0, &[0x92; 512], false).unwrap();
    let snapshot = || {
        manager
            .open_readonly_session(&cx, &origin, Some(b"base"))
            .unwrap()
    };
    let pinned = snapshot();
    for clone in [&first, &last] {
        manager
            .zvol_clone(
                &cx,
                &origin,
                b"base",
                &parent,
                &clone[1],
                &[],
                opts.timestamp,
            )
            .into_result()
            .unwrap();
    }
    let mut fork = writer(&last);
    let mut sector = [0; 512];
    fork.read_at(&cx, 0, &mut sector).unwrap();
    assert_eq!(sector, [0x31; 512]);
    fork.write_at(&cx, 0, &[0xa5; 512], true).unwrap();
    pinned.read_at(&cx, 0, &mut sector).unwrap();
    assert_eq!(sector, [0x31; 512]);
    head.read_at(&cx, 0, &mut sector).unwrap();
    assert_eq!(sector, [0x92; 512]);
    drop(fork);
    drop(pinned);
    manager
        .zvol_destroy_snapshot(&cx, &origin, b"base", true)
        .into_result()
        .unwrap();
    let pinned = snapshot();
    manager.zvol_destroy(&cx, &first).into_result().unwrap();
    let write_counts = || {
        devices
            .iter()
            .map(FaultableMemberDevice::write_calls)
            .collect::<Vec<_>>()
    };
    let before = (manager.committed_txg().unwrap(), write_counts());
    assert!(matches!(
        manager.zvol_destroy(&cx, &last),
        ZfsTxOutcome::NotCommitted(FfsError::RequestRejected {
            errno: libc::EBUSY,
            ..
        })
    ));
    assert_eq!(before, (manager.committed_txg().unwrap(), write_counts()));
    pinned.read_at(&cx, 0, &mut sector).unwrap();
    assert_eq!(sector, [0x31; 512]);
    let reopened = manager.open_readonly_session(&cx, &last, None).unwrap();
    reopened.read_at(&cx, 0, &mut sector).unwrap();
    assert_eq!(sector, [0xa5; 512]);
    drop(reopened);
    drop(pinned);
    manager.zvol_destroy(&cx, &last).into_result().unwrap();
    head.flush(&cx).unwrap();
    let durable: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::fresh_from_durable)
        .collect();
    let slot = manager.committed_slot().unwrap();
    let cold = open_engine_on_devices(&cx, &durable, default_write_opts(POOL_GUID, slot)).unwrap();
    assert!(cold.zvol_info(&cx, &origin, Some(b"base")).is_err());
    for clone in [&first, &last] {
        assert!(cold.zvol_info(&cx, clone, None).is_err());
    }
    cold.zvol_read_at(&cx, &origin, None, 0, &mut sector)
        .unwrap();
    assert_eq!(sector, [0x92; 512]);
    assert_pool_scrub_and_allocation_clean(&cx, &durable, POOL_GUID, Some(slot));
}

#[test]
fn zvol_snapshot_rename_and_destroy_respect_individual_view_leases() {
    let cx = Cx::for_testing();
    let (engine, devices) = file_range_fixture(
        &cx,
        &PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        },
    );
    let manager = ZfsVolumeManager::new(engine);
    let volume = [b"data".to_vec(), b"disk".to_vec()];
    let opts = ZfsZvolCreateOptions {
        volsize: 8192,
        volblocksize: 4096,
        ..ZfsZvolCreateOptions::default()
    };
    manager
        .zvol_create(&cx, &volume[..1], &volume[1], &opts)
        .into_result()
        .unwrap();
    let mut writer = manager
        .open_writable_session(
            &cx,
            &volume,
            ZvolSyncPolicy::FlushBarrier,
            true,
            ZfsDataChecksum::Inherit,
        )
        .unwrap();
    writer.write_at(&cx, 0, &[0x61; 512], true).unwrap();
    for name in [b"first".as_slice(), b"second"] {
        manager
            .zvol_snapshot(&cx, &volume, name, opts.timestamp)
            .into_result()
            .unwrap();
    }
    let open = |name: &[u8]| manager.open_readonly_session(&cx, &volume, Some(name));
    let held = open(b"first").unwrap();
    let id = held.dataset_guid();
    let other = open(b"second").unwrap();
    writer.write_at(&cx, 0, &[0xb2; 512], false).unwrap();
    let write_counts = || {
        devices
            .iter()
            .map(FaultableMemberDevice::write_calls)
            .collect::<Vec<_>>()
    };
    let before = (manager.committed_txg().unwrap(), write_counts());
    for attempt in [
        manager.zvol_rename_snapshot(&cx, &volume, b"first", b"renamed"),
        manager.zvol_destroy_snapshot(&cx, &volume, b"first", true),
    ] {
        assert!(matches!(
            attempt,
            ZfsTxOutcome::NotCommitted(FfsError::RequestRejected {
                errno: libc::EBUSY,
                ..
            })
        ));
    }
    assert_eq!((manager.committed_txg().unwrap(), write_counts()), before);
    drop(held);
    manager
        .zvol_rename_snapshot(&cx, &volume, b"first", b"renamed")
        .into_result()
        .unwrap();
    assert!(open(b"first").is_err());
    let renamed = open(b"renamed").unwrap();
    assert_eq!(renamed.dataset_guid(), id);
    let mut sector = [0; 512];
    renamed.read_at(&cx, 0, &mut sector).unwrap();
    assert_eq!(sector, [0x61; 512]);
    drop(renamed);
    manager
        .zvol_destroy_snapshot(&cx, &volume, b"renamed", false)
        .into_result()
        .unwrap();
    assert!(open(b"renamed").is_err());
    other.read_at(&cx, 0, &mut sector).unwrap();
    assert_eq!(sector, [0x61; 512]);
    writer.read_at(&cx, 0, &mut sector).unwrap();
    assert_eq!(sector, [0xb2; 512]);
    writer.flush(&cx).unwrap();

    let durable: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::fresh_from_durable)
        .collect();
    let cold = open_engine_on_devices(
        &cx,
        &durable,
        default_write_opts(POOL_GUID, manager.committed_slot().unwrap()),
    )
    .unwrap();
    assert!(cold.zvol_info(&cx, &volume, Some(b"renamed")).is_err());
    cold.zvol_read_at(&cx, &volume, None, 0, &mut sector)
        .unwrap();
    assert_eq!(sector, [0xb2; 512]);
    cold.zvol_read_at(&cx, &volume, Some(b"second"), 0, &mut sector)
        .unwrap();
    assert_eq!(sector, [0x61; 512]);
}

#[test]
fn zvol_writes_resolve_native_checksum_property_sources() {
    const CHECKSUM: &[u8] = b"checksum";
    const RECEIVED: &[u8] = b"checksum$recvd";
    const INHERIT: &[u8] = b"checksum$inherit";
    const SHA512: &[u8] = b"org.illumos:sha512";
    let cases = [
        (vec![], vec![], 7_u8),
        (vec![(CHECKSUM, 1)], vec![], 7),
        (vec![(CHECKSUM, 8)], vec![], 8),
        (vec![(CHECKSUM, 7)], vec![(CHECKSUM, 8)], 8),
        (vec![(CHECKSUM, 8)], vec![(CHECKSUM, 7)], 7),
        (vec![(CHECKSUM, 7)], vec![(RECEIVED, 8)], 8),
        (vec![(CHECKSUM, 8)], vec![(RECEIVED, 7), (INHERIT, 1)], 8),
        (vec![(CHECKSUM, 8)], vec![(CHECKSUM, 7), (RECEIVED, 8)], 7),
        (vec![(CHECKSUM, 6)], vec![], 6),
        (vec![(CHECKSUM, 11)], vec![], 11),
    ];
    let cx = Cx::for_testing();
    let parent = [b"data".to_vec()];
    let dataset = [b"data".to_vec(), b"checksummed".to_vec()];
    for (root_properties, data_properties, expected_checksum) in cases {
        let built = build_clean_zfs_pool(&PoolFixtureSpec {
            deadlist_mode: DeadlistMode::NativeDeadlist,
            root_properties,
            data_properties,
            additional_read_features: if expected_checksum == 11 {
                vec![(SHA512, 0)]
            } else {
                Vec::new()
            },
            ..PoolFixtureSpec::default()
        });
        let devices: Vec<_> = built
            .members
            .into_iter()
            .map(FaultableMemberDevice::new)
            .collect();
        let mut engine = open_engine_on_devices(
            &cx,
            &devices,
            default_write_opts(built.pool_guid, built.initial_slot),
        )
        .unwrap();
        engine
            .zvol_create(
                &cx,
                &parent,
                b"checksummed",
                &ZfsZvolCreateOptions {
                    volsize: 32_768,
                    volblocksize: 4096,
                    ..ZfsZvolCreateOptions::default()
                },
            )
            .into_result()
            .unwrap();
        if expected_checksum == 11 {
            assert_native_dataset_feature(&cx, &engine, &dataset, SHA512, false, 0);
        }
        let mut expected = vec![0x63; 16_384];
        engine
            .zvol_write_at(&cx, &dataset, 0, &expected, ZfsDataChecksum::Inherit)
            .into_result()
            .unwrap();
        assert_zvol_data_checksum(&cx, &engine, &devices, &dataset, expected_checksum);
        // Sector RMW and partial-block TRIM must keep the inherited policy too.
        engine
            .zvol_write_at(&cx, &dataset, 512, &[0x92; 512], ZfsDataChecksum::Inherit)
            .into_result()
            .unwrap();
        expected[512..1024].fill(0x92);
        engine
            .zvol_discard(&cx, &dataset, 1536, 512, ZfsDataChecksum::Inherit)
            .into_result()
            .unwrap();
        expected[1536..2048].fill(0);
        assert_zvol_data_checksum(&cx, &engine, &devices, &dataset, expected_checksum);
        engine
            .zvol_batch_apply(
                &cx,
                &dataset,
                &BTreeMap::from([(1, Some(vec![0xa5; 4096])), (3, None)]),
                ZfsDataChecksum::Inherit,
            )
            .into_result()
            .unwrap();
        expected[4096..8192].fill(0xa5);
        expected[12288..].fill(0);
        assert_zvol_data_checksum(&cx, &engine, &devices, &dataset, expected_checksum);
        engine
            .zvol_resize(&cx, &dataset, 8192)
            .into_result()
            .unwrap();
        expected.truncate(8192);
        let slot = engine.committed_slot();
        drop(engine);
        let durable: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let reopened =
            open_engine_on_devices(&cx, &durable, default_write_opts(built.pool_guid, slot))
                .unwrap();
        let mut actual = vec![0; expected.len()];
        reopened
            .zvol_read_at(&cx, &dataset, None, 0, &mut actual)
            .unwrap();
        assert_eq!(actual, expected);
        assert_zvol_data_checksum(&cx, &reopened, &durable, &dataset, expected_checksum);
        if expected_checksum == 11 {
            assert_native_dataset_feature(&cx, &reopened, &dataset, SHA512, true, 1);
        }
        assert_zvol_and_pool_clean(&cx, &durable, built.pool_guid, slot, Some(&dataset));
    }
}

#[test]
fn zvol_checksum_inheritance_tracks_property_changes_and_session_flushes() {
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        zvol_orders: Some((Endian::Little, Endian::Little)),
        root_properties: vec![(b"checksum", 8)],
        ..PoolFixtureSpec::default()
    });
    let devices: Vec<_> = built
        .members
        .into_iter()
        .map(FaultableMemberDevice::new)
        .collect();
    let mut engine = open_engine_on_devices(
        &cx,
        &devices,
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    engine
        .zvol_write_at(&cx, &dataset, 0, &[0x51; 512], ZfsDataChecksum::Inherit)
        .into_result()
        .unwrap();
    assert_zvol_data_checksum(&cx, &engine, &devices, &dataset, 8);
    engine
        .set_property(&cx, &dataset, "checksum", ZfsPropertySetValue::Number(6))
        .into_result()
        .unwrap();
    let manager = ZfsVolumeManager::new(engine);
    let mut session = manager
        .open_writable_session(
            &cx,
            &dataset,
            ZvolSyncPolicy::FlushBarrier,
            true,
            ZfsDataChecksum::Inherit,
        )
        .unwrap();
    let (ack, receipt) = session.write_at(&cx, 0, &[0x82; 1024], false).unwrap();
    assert_eq!(ack, ZvolAckKind::StagedVolatile);
    assert!(receipt.is_none());
    let (ack, receipt) = session.flush(&cx).unwrap();
    assert_eq!(ack, ZvolAckKind::DurableTxg);
    assert!(receipt.tx_published);
    drop(session);
    engine = manager.into_engine().unwrap();
    assert_zvol_data_checksum(&cx, &engine, &devices, &dataset, 6);
    engine
        .inherit_property(&cx, &dataset, "checksum")
        .into_result()
        .unwrap();
    let manager = ZfsVolumeManager::new(engine);
    let mut session = manager
        .open_writable_session(
            &cx,
            &dataset,
            ZvolSyncPolicy::Always,
            true,
            ZfsDataChecksum::Inherit,
        )
        .unwrap();
    assert_eq!(
        session.write_at(&cx, 0, &[0xb3; 1024], false).unwrap().0,
        ZvolAckKind::DurableTxg
    );
    assert_eq!(
        session.discard_with_fua(&cx, 512, 512, true).unwrap().0,
        ZvolAckKind::DurableTxg
    );
    drop(session);
    engine = manager.into_engine().unwrap();
    assert_zvol_data_checksum(&cx, &engine, &devices, &dataset, 8);
    let slot = engine.committed_slot();
    drop(engine);
    let durable: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::fresh_from_durable)
        .collect();
    let reopened =
        open_engine_on_devices(&cx, &durable, default_write_opts(built.pool_guid, slot)).unwrap();
    let mut actual = [0; 1024];
    reopened
        .zvol_read_at(&cx, &dataset, None, 0, &mut actual)
        .unwrap();
    assert_eq!(actual[..512], [0xb3; 512]);
    assert_eq!(actual[512..], [0; 512]);
    assert_zvol_data_checksum(&cx, &reopened, &durable, &dataset, 8);
    assert_zvol_and_pool_clean(&cx, &durable, built.pool_guid, slot, Some(&dataset));
}

#[test]
fn zvol_inherited_sha512_data_and_feature_ownership_publish_together() {
    const SHA512: &[u8] = b"org.illumos:sha512";
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec()];
    for cut in 0..3 {
        let built = build_clean_zfs_pool(&PoolFixtureSpec {
            zvol_orders: Some((Endian::Little, Endian::Little)),
            root_properties: vec![(b"checksum", 11)],
            additional_read_features: vec![(SHA512, 0)],
            ..PoolFixtureSpec::default()
        });
        let device = FaultableMemberDevice::new(built.members[0].clone());
        let mut engine = open_engine_on_devices(
            &cx,
            std::slice::from_ref(&device),
            default_write_opts(built.pool_guid, built.initial_slot),
        )
        .unwrap();
        let tripped = Arc::new(AtomicBool::new(false));
        let hook_tripped = Arc::clone(&tripped);
        engine.with_fault_hook(move |event| {
            let at_cut = match cut {
                0 => matches!(event.stage, ZfsPersistenceStage::ChildBlocksBarrier { .. }),
                1 => matches!(event.stage, ZfsPersistenceStage::MosRootBarrier { .. }),
                _ => matches!(
                    event.stage,
                    ZfsPersistenceStage::UberblockWrite { label: 2, .. }
                ),
            };
            if at_cut && !hook_tripped.swap(true, Ordering::SeqCst) {
                return Err(FfsError::Io(std::io::Error::other(
                    "checksum publication cut",
                )));
            }
            Ok(())
        });
        let outcome =
            engine.zvol_write_at(&cx, &dataset, 0, &[0x91; 512], ZfsDataChecksum::Inherit);
        assert!(tripped.load(Ordering::SeqCst), "cut {cut} was not executed");
        let published = cut == 2;
        let slot = match outcome {
            ZfsTxOutcome::NotCommitted(_) if !published => built.initial_slot,
            ZfsTxOutcome::Uncertain { target_slot, .. } if published => target_slot,
            other => panic!("unexpected outcome at cut {cut}: {other:?}"),
        };
        drop(engine);
        let fresh = device.fresh_from_durable();
        assert_eq!(
            assert_pool_scrub_and_allocation_clean(
                &cx,
                std::slice::from_ref(&fresh),
                built.pool_guid,
                None,
            ),
            INITIAL_TXG + u64::from(published)
        );
        let mut opts = default_write_opts(built.pool_guid, slot);
        opts.reconcile_torn_uberblocks = published;
        let reopened = open_engine_on_devices(&cx, std::slice::from_ref(&fresh), opts).unwrap();
        let mut actual = [0; 512];
        reopened
            .zvol_read_at(&cx, &dataset, None, 0, &mut actual)
            .unwrap();
        assert_eq!(actual, [if published { 0x91 } else { 0x6a }; 512]);
        assert_zvol_data_checksum(
            &cx,
            &reopened,
            std::slice::from_ref(&fresh),
            &dataset,
            if published { 11 } else { 7 },
        );
        assert_native_dataset_feature(
            &cx,
            &reopened,
            &dataset,
            SHA512,
            published,
            u64::from(published),
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn zvol_lifecycle_create_rmw_discard_shrink_snapshot_clone_destroy_and_properties() {
    let cx = Cx::for_testing();
    let ts = Timestamp {
        seconds: 1_726_000_000,
        nanos: 0,
    };

    for (mirror_width, ashift, volblocksize) in [(1, 9, 4096_u32), (2, 12, 16_384_u32)] {
        let built = build_clean_zfs_pool(&PoolFixtureSpec {
            mirror_width,
            ashift,
            image_bytes: 24 * 1024 * 1024,
            deadlist_mode: DeadlistMode::NativeDeadlist,
            ..PoolFixtureSpec::default()
        });
        let devices: Vec<_> = built
            .members
            .into_iter()
            .map(FaultableMemberDevice::new)
            .collect();
        let mut engine = open_engine_on_devices(
            &cx,
            &devices,
            default_write_opts(built.pool_guid, built.initial_slot),
        )
        .unwrap();
        let parent_ds = vec![b"data".to_vec()];
        let vol_ds = vec![b"data".to_vec(), b"disk0".to_vec()];

        // 1. Thick-provisioned ZVOL exceeding pool capacity fails upfront (`NoSpace`).
        let oos = engine.zvol_create(
            &cx,
            &parent_ds,
            b"too_big",
            &ZfsZvolCreateOptions {
                volsize: 64 * 1024 * 1024,
                volblocksize,
                sparse: false,
                initial_props: Vec::new(),
                timestamp: ts,
            },
        );
        assert!(matches!(oos, ZfsTxOutcome::NotCommitted(FfsError::NoSpace)));

        // 2. Create thick-provisioned ZVOL (`refreservation = volsize`) with valid ZVOL props.
        let initial_volsize = 512 * 1024;
        let (created, tok) = engine
            .zvol_create(
                &cx,
                &parent_ds,
                b"disk0",
                &ZfsZvolCreateOptions {
                    volsize: initial_volsize,
                    volblocksize,
                    sparse: false,
                    initial_props: vec![
                        ("snapdev".to_owned(), ZfsPropertySetValue::Number(1)),
                        ("sync".to_owned(), ZfsPropertySetValue::Number(1)),
                        ("logbias".to_owned(), ZfsPropertySetValue::Number(1)),
                        ("volthreading".to_owned(), ZfsPropertySetValue::Number(1)),
                        (
                            "app:tier".to_owned(),
                            ZfsPropertySetValue::Text(b"nvme".to_vec()),
                        ),
                    ],
                    timestamp: ts,
                },
            )
            .into_result()
            .expect("zvol_create");
        assert_eq!(created.volsize, initial_volsize);
        assert_eq!(created.volblocksize, volblocksize as usize);
        assert!(!created.readonly);
        assert_zvol_and_pool_clean(
            &cx,
            &devices,
            built.pool_guid,
            tok.published_slot(),
            Some(&vol_ds),
        );

        // 3. Cannot nest a child dataset, ZVOL, or clone beneath a ZVOL (`EINVAL`).
        for bad_child in [
            engine.create_dataset(&cx, &vol_ds, b"sub", &[], ts),
            engine
                .zvol_create(
                    &cx,
                    &vol_ds,
                    b"subvol",
                    &ZfsZvolCreateOptions {
                        volsize: u64::from(volblocksize) * 4,
                        volblocksize,
                        sparse: true,
                        initial_props: Vec::new(),
                        timestamp: ts,
                    },
                )
                .into_result()
                .map_or_else(ZfsTxOutcome::NotCommitted, |(i, t)| {
                    ZfsTxOutcome::Committed {
                        value: i.head_object,
                        token: t,
                    }
                }),
        ] {
            assert!(matches!(
                bad_child,
                ZfsTxOutcome::NotCommitted(FfsError::RequestRejected {
                    errno: libc::EINVAL,
                    ..
                })
            ));
        }

        // 4. Reject filesystem-only and immutable `volblocksize` properties on ZVOL.
        for bad_prop in ["quota", "refquota", "recordsize", "atime", "volblocksize"] {
            let res =
                engine.set_property(&cx, &vol_ds, bad_prop, ZfsPropertySetValue::Number(16_384));
            assert!(
                matches!(
                    res,
                    ZfsTxOutcome::NotCommitted(FfsError::RequestRejected {
                        errno: libc::EINVAL,
                        ..
                    })
                ),
                "expected EINVAL setting {bad_prop} on ZVOL"
            );
        }

        // 5. Reject zvol_destroy / zvol_snapshot on a ZPL filesystem dataset.
        assert!(matches!(
            engine.zvol_destroy(&cx, &parent_ds),
            ZfsTxOutcome::NotCommitted(FfsError::RequestRejected {
                errno: libc::EINVAL,
                ..
            })
        ));
        assert!(matches!(
            engine.zvol_snapshot(&cx, &parent_ds, b"bad", ts),
            ZfsTxOutcome::NotCommitted(FfsError::RequestRejected {
                errno: libc::EINVAL,
                ..
            })
        ));

        // 6. Sparse read returns zeros; destination buffer preserved on out-of-bounds / unaligned error!
        let mut buf = vec![0xAA_u8; 1024];
        assert!(
            engine
                .zvol_read_at(&cx, &vol_ds, None, 13, &mut buf)
                .is_err()
        );
        assert!(buf.iter().all(|&b| b == 0xAA));
        assert!(
            engine
                .zvol_read_at(&cx, &vol_ds, None, initial_volsize - 512, &mut buf)
                .is_err()
        );
        assert!(buf.iter().all(|&b| b == 0xAA));
        engine
            .zvol_read_at(&cx, &vol_ds, None, 0, &mut buf)
            .unwrap();
        assert!(buf.iter().all(|&b| b == 0));

        // 7. Sub-volblocksize 512B RMW write + cross-block SHA-256 write.
        let sector_a = vec![0x5A_u8; 512];
        let (rcpt1, _) = engine
            .zvol_write_at(&cx, &vol_ds, 512, &sector_a, ZfsDataChecksum::Fletcher4)
            .into_result()
            .unwrap();
        assert!(rcpt1.tx_published && rcpt1.token.is_some());

        let cross_off = u64::from(volblocksize) - 512;
        let cross_len = (volblocksize as usize) * 2 + 1024;
        let cross_data: Vec<u8> = (0..cross_len)
            .map(|i| ((i * 13 + 7) & 0xFF) as u8)
            .collect();
        let (rcpt2, _) = engine
            .zvol_write_at(
                &cx,
                &vol_ds,
                cross_off,
                &cross_data,
                ZfsDataChecksum::Sha256,
            )
            .into_result()
            .unwrap();
        assert!(rcpt2.committed_txg > rcpt1.committed_txg);

        let mut verify_sector = vec![0_u8; 1024];
        engine
            .zvol_read_at(&cx, &vol_ds, None, 0, &mut verify_sector)
            .unwrap();
        assert_eq!(&verify_sector[..512], &vec![0_u8; 512][..]);
        assert_eq!(&verify_sector[512..], &sector_a[..]);

        let mut verify_cross = vec![0_u8; cross_len];
        engine
            .zvol_read_at(&cx, &vol_ds, None, cross_off, &mut verify_cross)
            .unwrap();
        assert_eq!(verify_cross, cross_data);

        let used_before_discard = engine
            .zvol_info(&cx, &vol_ds, None)
            .unwrap()
            .dnode_used_bytes;
        assert!(used_before_discard > 0);

        // 8. Snapshot before discard/overwrite/shrink, then clone from snapshot.
        let (_, snap_tok) = engine
            .zvol_snapshot(&cx, &vol_ds, b"vsnap1", ts)
            .into_result()
            .unwrap();
        assert_zvol_and_pool_clean(
            &cx,
            &devices,
            built.pool_guid,
            snap_tok.published_slot(),
            Some(&vol_ds),
        );

        // 9. Discard one full volblocksize + partial tail; verify zeroed reads while snapshot preserves old bytes.
        let discard_start = u64::from(volblocksize);
        let discard_len = u64::from(volblocksize) + 512;
        let (_, disc_tok) = engine
            .zvol_discard(
                &cx,
                &vol_ds,
                discard_start,
                discard_len,
                ZfsDataChecksum::Fletcher4,
            )
            .into_result()
            .unwrap();
        assert_zvol_and_pool_clean(
            &cx,
            &devices,
            built.pool_guid,
            disc_tok.published_slot(),
            Some(&vol_ds),
        );
        let mut head_after_disc = vec![0xFF_u8; discard_len as usize];
        engine
            .zvol_read_at(&cx, &vol_ds, None, discard_start, &mut head_after_disc)
            .unwrap();
        assert!(head_after_disc.iter().all(|&b| b == 0));

        // Snapshot still returns exact pre-discard bytes!
        let mut snap_cross = vec![0_u8; cross_len];
        engine
            .zvol_read_at(&cx, &vol_ds, Some(b"vsnap1"), cross_off, &mut snap_cross)
            .unwrap();
        assert_eq!(snap_cross, cross_data);

        // 10. Clone ZVOL from `@vsnap1`, mutate clone, resize original ZVOL grow -> shrink.
        let clone_ds = vec![b"data".to_vec(), b"disk0_clone".to_vec()];
        engine
            .create_clone(&cx, &vol_ds, b"vsnap1", &parent_ds, b"disk0_clone", &[], ts)
            .into_result()
            .unwrap();
        let mut clone_read = vec![0_u8; cross_len];
        engine
            .zvol_read_at(&cx, &clone_ds, None, cross_off, &mut clone_read)
            .unwrap();
        assert_eq!(clone_read, cross_data);
        let clone_sector = vec![0xC3_u8; 512];
        engine
            .zvol_write_at(&cx, &clone_ds, 0, &clone_sector, ZfsDataChecksum::Fletcher4)
            .into_result()
            .unwrap();

        // Grow then shrink original ZVOL.
        engine
            .zvol_resize(&cx, &vol_ds, initial_volsize * 2)
            .into_result()
            .unwrap();
        assert_eq!(
            engine.zvol_info(&cx, &vol_ds, None).unwrap().volsize,
            initial_volsize * 2
        );
        let shrunk_size = u64::from(volblocksize) * 2;
        let (_, shrink_tok) = engine
            .zvol_resize(&cx, &vol_ds, shrunk_size)
            .into_result()
            .unwrap();
        assert_eq!(
            engine.zvol_info(&cx, &vol_ds, None).unwrap().volsize,
            shrunk_size
        );
        assert_zvol_and_pool_clean(
            &cx,
            &devices,
            built.pool_guid,
            shrink_tok.published_slot(),
            Some(&vol_ds),
        );

        // 11. Readonly ZVOL refuses write/discard/resize with ReadOnly.
        engine
            .set_property(&cx, &vol_ds, "readonly", ZfsPropertySetValue::Number(1))
            .into_result()
            .unwrap();
        assert!(matches!(
            engine.zvol_write_at(&cx, &vol_ds, 0, &sector_a, ZfsDataChecksum::Fletcher4),
            ZfsTxOutcome::NotCommitted(FfsError::ReadOnly)
        ));
        assert!(matches!(
            engine.zvol_discard(&cx, &vol_ds, 0, 512, ZfsDataChecksum::Fletcher4),
            ZfsTxOutcome::NotCommitted(FfsError::ReadOnly)
        ));
        assert!(matches!(
            engine.zvol_resize(&cx, &vol_ds, shrunk_size * 2),
            ZfsTxOutcome::NotCommitted(FfsError::ReadOnly)
        ));
        engine
            .set_property(&cx, &vol_ds, "readonly", ZfsPropertySetValue::Number(0))
            .into_result()
            .unwrap();

        // 12. Destroy clone, snapshot, and original ZVOL — verify zero leaked blocks!
        engine.zvol_destroy(&cx, &clone_ds).into_result().unwrap();
        engine
            .destroy_snapshot(&cx, &vol_ds, b"vsnap1", false)
            .into_result()
            .unwrap();
        let (_, destroy_tok) = engine.zvol_destroy(&cx, &vol_ds).into_result().unwrap();
        assert_zvol_and_pool_clean(
            &cx,
            &devices,
            built.pool_guid,
            destroy_tok.published_slot(),
            None,
        );
    }
}

#[test]
fn zvol_shrink_retires_boundary_indirect_pointers_and_large_blocks_feature_refcount() {
    let cx = Cx::for_testing();
    let ts = Timestamp {
        seconds: 1_726_100_000,
        nanos: 0,
    };
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        image_bytes: 24 * 1024 * 1024,
        ashift: 9,
        ..PoolFixtureSpec::default()
    });
    let devices: Vec<_> = built
        .members
        .into_iter()
        .map(FaultableMemberDevice::new)
        .collect();
    let mut engine = open_engine_on_devices(
        &cx,
        &devices,
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    let parent_ds = vec![b"data".to_vec()];
    let vol_ds = vec![b"data".to_vec(), b"indirect_vol".to_vec()];

    // volblocksize = 512B, volsize = 256 * 512B = 128 KiB -> writing block 200 forces levels = 2!
    engine
        .zvol_create(
            &cx,
            &parent_ds,
            b"indirect_vol",
            &ZfsZvolCreateOptions {
                volsize: 256 * 512,
                volblocksize: 512,
                sparse: true,
                initial_props: Vec::new(),
                timestamp: ts,
            },
        )
        .into_result()
        .unwrap();

    // Write block 0, block 5, block 150, block 200 (multi-level indirect block!).
    for bid in [0_u64, 5, 150, 200] {
        let blk = vec![(bid as u8).wrapping_add(1); 512];
        engine
            .zvol_write_at(&cx, &vol_ds, bid * 512, &blk, ZfsDataChecksum::Fletcher4)
            .into_result()
            .unwrap();
    }
    // Block-aligned shrink with EMPTY dirty_leaves to 8 * 512B = 4096B (max_block = 7).
    // Must COW the level-1 boundary indirect block, zero slots > 7, and retire blocks 150 & 200!
    let (_, shrink_tok) = engine
        .zvol_resize(&cx, &vol_ds, 8 * 512)
        .into_result()
        .unwrap();
    assert_zvol_and_pool_clean(
        &cx,
        &devices,
        built.pool_guid,
        shrink_tok.published_slot(),
        Some(&vol_ds),
    );
    let mut check0 = vec![0_u8; 512];
    let mut check5 = vec![0_u8; 512];
    engine
        .zvol_read_at(&cx, &vol_ds, None, 0, &mut check0)
        .unwrap();
    engine
        .zvol_read_at(&cx, &vol_ds, None, 5 * 512, &mut check5)
        .unwrap();
    assert_eq!(check0, vec![1_u8; 512]);
    assert_eq!(check5, vec![6_u8; 512]);

    // Without `org.open-zfs:large_blocks` enabled on the pool, 256K volblocksize refuses cleanly!
    let lb_denied = engine.zvol_create(
        &cx,
        &parent_ds,
        b"bigblk_denied",
        &ZfsZvolCreateOptions {
            volsize: 1024 * 1024,
            volblocksize: 262_144,
            sparse: true,
            initial_props: Vec::new(),
            timestamp: ts,
        },
    );
    assert!(matches!(
        lb_denied,
        ZfsTxOutcome::NotCommitted(FfsError::UnsupportedFeature(_))
    ));

    // With `org.open-zfs:large_blocks` enabled, verify refcount 0 -> 1 -> 2 -> 1 -> 0!
    let lb_built = build_clean_zfs_pool(&PoolFixtureSpec {
        image_bytes: 24 * 1024 * 1024,
        ashift: 9,
        additional_read_features: vec![(b"org.open-zfs:large_blocks", 0)],
        ..PoolFixtureSpec::default()
    });
    let lb_devs: Vec<_> = lb_built
        .members
        .into_iter()
        .map(FaultableMemberDevice::new)
        .collect();
    let mut lb_eng = open_engine_on_devices(
        &cx,
        &lb_devs,
        default_write_opts(lb_built.pool_guid, lb_built.initial_slot),
    )
    .unwrap();
    let lb_ds = vec![b"data".to_vec(), b"bigblk_vol".to_vec()];
    let (_, lb_tok) = lb_eng
        .zvol_create(
            &cx,
            &parent_ds,
            b"bigblk_vol",
            &ZfsZvolCreateOptions {
                volsize: 1024 * 1024,
                volblocksize: 262_144,
                sparse: true,
                initial_props: Vec::new(),
                timestamp: ts,
            },
        )
        .into_result()
        .unwrap();
    assert_zvol_and_pool_clean(
        &cx,
        &lb_devs,
        lb_built.pool_guid,
        lb_tok.published_slot(),
        Some(&lb_ds),
    );
    lb_eng
        .zvol_snapshot(&cx, &lb_ds, b"s_lb", ts)
        .into_result()
        .unwrap();
    {
        let mut mos = lb_eng.open_read_objects(&cx).unwrap();
        let rf = mos.zap(&cx, 10).unwrap();
        let lb = rf
            .iter()
            .find(|e| e.name == b"org.open-zfs:large_blocks")
            .unwrap();
        assert_eq!(lb.value, 2);
    }
    lb_eng
        .destroy_snapshot(&cx, &lb_ds, b"s_lb", false)
        .into_result()
        .unwrap();
    let (_, lb_del_tok) = lb_eng.zvol_destroy(&cx, &lb_ds).into_result().unwrap();
    {
        let mut mos = lb_eng.open_read_objects(&cx).unwrap();
        let rf = mos.zap(&cx, 10).unwrap();
        let lb = rf
            .iter()
            .find(|e| e.name == b"org.open-zfs:large_blocks")
            .unwrap();
        assert_eq!(lb.value, 0);
    }
    assert_zvol_and_pool_clean(
        &cx,
        &lb_devs,
        lb_built.pool_guid,
        lb_del_tok.published_slot(),
        None,
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn zvol_persistence_prefix_fault_cuts_across_all_stages() {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum CrashState {
        NotCommitted,
        UncertainPredecessor,
        UncertainTarget,
    }

    let cx = Cx::for_testing();
    let ts = Timestamp {
        seconds: 1_726_200_000,
        nanos: 0,
    };
    let parent_ds = vec![b"data".to_vec()];
    let vol_ds = vec![b"data".to_vec(), b"cut_vol".to_vec()];
    let new_vol_ds = vec![b"data".to_vec(), b"cut_new".to_vec()];

    // Build a pool with an existing populated ZVOL so we can fault-cut write, discard, resize, destroy.
    let base_built = build_clean_zfs_pool(&PoolFixtureSpec {
        image_bytes: 20 * 1024 * 1024,
        ashift: 9,
        ..PoolFixtureSpec::default()
    });
    let base_dev = FaultableMemberDevice::new(base_built.members[0].clone());
    let (pre_slot, pre_txg) = {
        let mut eng = open_engine_on_devices(
            &cx,
            std::slice::from_ref(&base_dev),
            default_write_opts(base_built.pool_guid, base_built.initial_slot),
        )
        .unwrap();
        eng.zvol_create(
            &cx,
            &parent_ds,
            b"cut_vol",
            &ZfsZvolCreateOptions {
                volsize: 256 * 1024,
                volblocksize: 4096,
                sparse: true,
                initial_props: Vec::new(),
                timestamp: ts,
            },
        )
        .into_result()
        .unwrap();
        let (_, tok) = eng
            .zvol_write_at(
                &cx,
                &vol_ds,
                0,
                &vec![0x33_u8; 16_384],
                ZfsDataChecksum::Fletcher4,
            )
            .into_result()
            .unwrap();
        (tok.published_slot(), tok.committed_txg())
    };
    let base_snapshot = base_dev.durable_snapshot();

    type ZvolStageSpec = (&'static str, fn(&ZfsPersistenceStage) -> bool, CrashState);
    let stages: Vec<ZvolStageSpec> = vec![
        (
            "ChildBlocksWrite",
            |s| matches!(s, ZfsPersistenceStage::ChildBlocksWrite { .. }),
            CrashState::NotCommitted,
        ),
        (
            "ChildBlocksBarrier",
            |s| matches!(s, ZfsPersistenceStage::ChildBlocksBarrier { .. }),
            CrashState::NotCommitted,
        ),
        (
            "DatasetMetadataWrite",
            |s| matches!(s, ZfsPersistenceStage::DatasetMetadataWrite { .. }),
            CrashState::NotCommitted,
        ),
        (
            "DatasetMetadataBarrier",
            |s| matches!(s, ZfsPersistenceStage::DatasetMetadataBarrier { .. }),
            CrashState::NotCommitted,
        ),
        (
            "MosSpaceMapWrite",
            |s| matches!(s, ZfsPersistenceStage::MosSpaceMapWrite { .. }),
            CrashState::NotCommitted,
        ),
        (
            "MosRootWrite",
            |s| matches!(s, ZfsPersistenceStage::MosRootWrite { .. }),
            CrashState::NotCommitted,
        ),
        (
            "UberblockWriteWave2",
            |s| matches!(s, ZfsPersistenceStage::UberblockWrite { label: 2, .. }),
            CrashState::UncertainTarget,
        ),
        (
            "UberblockBarrierWave1",
            |s| matches!(s, ZfsPersistenceStage::UberblockBarrier { wave: 1, .. }),
            CrashState::UncertainPredecessor,
        ),
    ];

    for op in ["create", "write", "discard", "resize_shrink", "destroy"] {
        for &(stage_name, matcher, expected_state) in &stages {
            let dev = FaultableMemberDevice::new(base_snapshot.clone());
            let mut eng = open_engine_on_devices(
                &cx,
                std::slice::from_ref(&dev),
                default_write_opts(base_built.pool_guid, pre_slot),
            )
            .unwrap();
            let tripped = Arc::new(AtomicBool::new(false));
            let tripped_hook = Arc::clone(&tripped);
            eng.with_fault_hook(move |ev| {
                if matcher(&ev.stage) && !tripped_hook.swap(true, Ordering::SeqCst) {
                    return Err(FfsError::Io(std::io::Error::other(format!(
                        "injected cut at {stage_name}"
                    ))));
                }
                Ok(())
            });

            let outcome: ZfsTxOutcome<u64> = match op {
                "create" => match eng.zvol_create(
                    &cx,
                    &parent_ds,
                    b"cut_new",
                    &ZfsZvolCreateOptions {
                        volsize: 64 * 1024,
                        volblocksize: 4096,
                        sparse: true,
                        initial_props: Vec::new(),
                        timestamp: ts,
                    },
                ) {
                    ZfsTxOutcome::Committed { value, token } => ZfsTxOutcome::Committed {
                        value: value.head_object,
                        token,
                    },
                    ZfsTxOutcome::NotCommitted(e) => ZfsTxOutcome::NotCommitted(e),
                    ZfsTxOutcome::Uncertain {
                        reason,
                        target_txg,
                        target_slot,
                    } => ZfsTxOutcome::Uncertain {
                        reason,
                        target_txg,
                        target_slot,
                    },
                },
                "write" => match eng.zvol_write_at(
                    &cx,
                    &vol_ds,
                    512,
                    &vec![0x77_u8; 512],
                    ZfsDataChecksum::Fletcher4,
                ) {
                    ZfsTxOutcome::Committed { token, .. } => {
                        ZfsTxOutcome::Committed { value: 512, token }
                    }
                    ZfsTxOutcome::NotCommitted(e) => ZfsTxOutcome::NotCommitted(e),
                    ZfsTxOutcome::Uncertain {
                        reason,
                        target_txg,
                        target_slot,
                    } => ZfsTxOutcome::Uncertain {
                        reason,
                        target_txg,
                        target_slot,
                    },
                },
                "discard" => {
                    match eng.zvol_discard(&cx, &vol_ds, 0, 4096, ZfsDataChecksum::Fletcher4) {
                        ZfsTxOutcome::Committed { token, .. } => {
                            ZfsTxOutcome::Committed { value: 4096, token }
                        }
                        ZfsTxOutcome::NotCommitted(e) => ZfsTxOutcome::NotCommitted(e),
                        ZfsTxOutcome::Uncertain {
                            reason,
                            target_txg,
                            target_slot,
                        } => ZfsTxOutcome::Uncertain {
                            reason,
                            target_txg,
                            target_slot,
                        },
                    }
                }
                "resize_shrink" => eng.zvol_resize(&cx, &vol_ds, 8192),
                "destroy" => eng.zvol_destroy(&cx, &vol_ds),
                _ => unreachable!(),
            };

            if !tripped.load(Ordering::SeqCst) {
                // `destroy` has no `ChildBlocks` bucket writes, so those hooks won't fire.
                assert!(outcome.is_committed());
                continue;
            }

            let crashed = dev.fresh_from_durable();
            let is_uncertain = expected_state != CrashState::NotCommitted;
            let published = expected_state == CrashState::UncertainTarget;
            let expected_txg = pre_txg + u64::from(published);
            let recovered_slot = if is_uncertain {
                let ZfsTxOutcome::Uncertain {
                    target_txg,
                    target_slot,
                    ..
                } = outcome
                else {
                    panic!("{op} cut at {stage_name} must report Uncertain");
                };
                assert!(eng.requires_recovery());
                assert_eq!(target_txg, pre_txg + 1, "{op} cut at {stage_name}");
                if published {
                    // The first wave reached its barrier before the second wave's write hook.
                    target_slot
                } else {
                    // Hooks run before their I/O. At the first wave's barrier hook, both
                    // new Uberblocks are still volatile and disappear on this crash.
                    let mut absent_opts = default_write_opts(base_built.pool_guid, target_slot);
                    absent_opts.reconcile_torn_uberblocks = true;
                    assert!(
                        matches!(
                            open_engine_on_devices(
                                &cx,
                                std::slice::from_ref(&crashed),
                                absent_opts,
                            ),
                            Err(FfsError::Corruption { detail, .. })
                                if detail == "explicitly selected (label, slot) does not contain a valid Uberblock"
                        ),
                        "{op} cut at {stage_name} must reject the absent target slot"
                    );
                    pre_slot
                }
            } else {
                assert!(
                    matches!(outcome, ZfsTxOutcome::NotCommitted(_)),
                    "{op} cut at {stage_name} must report NotCommitted"
                );
                pre_slot
            };

            // Native import must independently select exactly the durable root before
            // explicit writer reconciliation heals any split label copies.
            assert_eq!(
                assert_pool_scrub_and_allocation_clean(
                    &cx,
                    std::slice::from_ref(&crashed),
                    base_built.pool_guid,
                    None,
                ),
                expected_txg,
                "{op} cut at {stage_name} recovered the wrong native root"
            );
            let mut opts = default_write_opts(base_built.pool_guid, recovered_slot);
            opts.reconcile_torn_uberblocks = is_uncertain;
            let recovered = open_engine_on_devices(&cx, std::slice::from_ref(&crashed), opts)
                .unwrap_or_else(|error| panic!("{op} cut at {stage_name}: {error:?}"));
            assert_eq!(recovered.committed_txg(), expected_txg);
            assert_eq!(recovered.committed_slot(), recovered_slot);

            let destroyed = published && op == "destroy";
            if destroyed {
                assert!(matches!(
                    recovered.zvol_info(&cx, &vol_ds, None),
                    Err(FfsError::NotFound(_))
                ));
            } else {
                let size = if published && op == "resize_shrink" {
                    8192
                } else {
                    256 * 1024
                };
                let info = recovered.zvol_info(&cx, &vol_ds, None).unwrap();
                assert_eq!(info.volsize, size, "{op} cut at {stage_name}");
                assert_eq!(info.volblocksize, 4096);
                let mut expected = vec![0_u8; size as usize];
                let initialized = expected.len().min(16_384);
                expected[..initialized].fill(0x33);
                if published && op == "write" {
                    expected[512..1024].fill(0x77);
                } else if published && op == "discard" {
                    expected[..4096].fill(0);
                }
                let mut check = vec![0xAA_u8; expected.len()];
                recovered
                    .zvol_read_at(&cx, &vol_ds, None, 0, &mut check)
                    .unwrap();
                assert_eq!(check, expected, "{op} cut at {stage_name}");
            }
            assert_zvol_and_pool_clean(
                &cx,
                std::slice::from_ref(&crashed),
                base_built.pool_guid,
                recovered_slot,
                (!destroyed).then_some(vol_ds.as_slice()),
            );

            if published && op == "create" {
                let info = recovered.zvol_info(&cx, &new_vol_ds, None).unwrap();
                assert_eq!(info.volsize, 64 * 1024);
                assert_eq!(info.volblocksize, 4096);
                let mut check = vec![0xAA_u8; 64 * 1024];
                recovered
                    .zvol_read_at(&cx, &new_vol_ds, None, 0, &mut check)
                    .unwrap();
                assert!(check.iter().all(|&byte| byte == 0));
                assert_zvol_and_pool_clean(
                    &cx,
                    std::slice::from_ref(&crashed),
                    base_built.pool_guid,
                    recovered_slot,
                    Some(&new_vol_ds),
                );
            } else {
                assert!(matches!(
                    recovered.zvol_info(&cx, &new_vol_ds, None),
                    Err(FfsError::NotFound(_))
                ));
            }
        }
    }
}

#[test]
fn zvol_volume_manager_enforces_exclusive_leases_and_epoch_invalidation() {
    let cx = Cx::for_testing();
    let ts = Timestamp {
        seconds: 1_726_300_000,
        nanos: 0,
    };
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        image_bytes: 16 * 1024 * 1024,
        ashift: 9,
        ..PoolFixtureSpec::default()
    });
    let devices: Vec<_> = built
        .members
        .into_iter()
        .map(FaultableMemberDevice::new)
        .collect();
    let engine = open_engine_on_devices(
        &cx,
        &devices,
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    let mgr = ZfsVolumeManager::new(engine);
    let parent_ds = vec![b"data".to_vec()];
    let vol_ds = vec![b"data".to_vec(), b"leased".to_vec()];

    let (info, _) = mgr
        .zvol_create(
            &cx,
            &parent_ds,
            b"leased",
            &ZfsZvolCreateOptions {
                volsize: 64 * 1024,
                volblocksize: 4096,
                sparse: true,
                initial_props: Vec::new(),
                timestamp: ts,
            },
        )
        .into_result()
        .unwrap();

    let mut s1 = mgr
        .open_writable_session(
            &cx,
            &vol_ds,
            ZvolSyncPolicy::Always,
            true,
            ZfsDataChecksum::Fletcher4,
        )
        .unwrap();

    // Second writable open fails with EBUSY.
    assert!(matches!(
        mgr.open_writable_session(
            &cx,
            &vol_ds,
            ZvolSyncPolicy::Always,
            true,
            ZfsDataChecksum::Fletcher4,
        ),
        Err(FfsError::RequestRejected {
            errno: libc::EBUSY,
            ..
        })
    ));

    // Destroy while open fails with EBUSY.
    assert!(matches!(
        mgr.zvol_destroy(&cx, &vol_ds),
        ZfsTxOutcome::NotCommitted(FfsError::RequestRejected {
            errno: libc::EBUSY,
            ..
        })
    ));

    // Resize bumps epoch -> s1 immediately fails closed with ESTALE!
    mgr.zvol_resize(&cx, &vol_ds, 128 * 1024)
        .into_result()
        .unwrap();
    let mut buf = [0_u8; 512];
    assert!(matches!(
        s1.read_at(&cx, 0, &mut buf),
        Err(FfsError::RequestRejected {
            errno: libc::ESTALE,
            ..
        })
    ));
    assert!(matches!(
        s1.write_at(&cx, 0, &buf, false),
        Err(FfsError::RequestRejected {
            errno: libc::ESTALE,
            ..
        })
    ));
    drop(s1);

    // Fresh session after drop succeeds; explicit revoke_handles invalidates it too.
    let mut s2 = mgr
        .open_writable_session(
            &cx,
            &vol_ds,
            ZvolSyncPolicy::Always,
            true,
            ZfsDataChecksum::Fletcher4,
        )
        .unwrap();
    mgr.revoke_handles(info.dataset_guid).unwrap();
    assert!(matches!(
        s2.flush(&cx),
        Err(FfsError::RequestRejected {
            errno: libc::ESTALE,
            ..
        })
    ));
    drop(s2);

    // Now destroy succeeds and `into_engine` releases cleanly.
    mgr.zvol_destroy(&cx, &vol_ds).into_result().unwrap();
    let _engine = mgr.into_engine().unwrap();
}

struct ZvolWritebackLifecycleFixture {
    manager: ZfsVolumeManager,
    device: FaultableMemberDevice,
    pool_guid: u64,
    dataset: Vec<Vec<u8>>,
}

const WRITEBACK_LIFECYCLE_TIME: Timestamp = Timestamp {
    seconds: 1_726_400_010,
    nanos: 0,
};

fn zvol_writeback_lifecycle_fixture(cx: &Cx) -> ZvolWritebackLifecycleFixture {
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        image_bytes: 20 * 1024 * 1024,
        ashift: 9,
        ..PoolFixtureSpec::default()
    });
    let device = FaultableMemberDevice::new(built.members[0].clone());
    let engine = open_engine_on_devices(
        cx,
        std::slice::from_ref(&device),
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    let manager = ZfsVolumeManager::new(engine);
    let dataset = vec![b"data".to_vec(), b"writeback-lifecycle".to_vec()];
    manager
        .zvol_create(
            cx,
            &dataset[..1],
            &dataset[1],
            &ZfsZvolCreateOptions {
                volsize: 64 * 1024,
                volblocksize: 4096,
                sparse: true,
                initial_props: Vec::new(),
                timestamp: WRITEBACK_LIFECYCLE_TIME,
            },
        )
        .into_result()
        .unwrap();
    ZvolWritebackLifecycleFixture {
        manager,
        device,
        pool_guid: built.pool_guid,
        dataset,
    }
}

fn assert_zvol_writeback_blocks_lifecycle(cx: &Cx, fixture: &ZvolWritebackLifecycleFixture) {
    let counts = || {
        let media = fixture.device.state.lock().unwrap();
        (media.write_calls, media.sync_calls)
    };
    let before = (
        fixture.manager.committed_txg().unwrap(),
        fixture.manager.committed_slot().unwrap(),
        counts(),
        blake3::hash(&fixture.device.durable_snapshot()),
    );
    // Even a same-size resize currently revokes the handle on success.
    for size in [32 * 1024, 64 * 1024, 128 * 1024] {
        assert!(matches!(
            fixture.manager.zvol_resize(cx, &fixture.dataset, size),
            ZfsTxOutcome::NotCommitted(FfsError::RequestRejected {
                errno: libc::EBUSY,
                ..
            })
        ));
    }
    assert!(matches!(
        fixture
            .manager
            .zvol_snapshot(cx, &fixture.dataset, b"unflushed", WRITEBACK_LIFECYCLE_TIME,),
        ZfsTxOutcome::NotCommitted(FfsError::RequestRejected {
            errno: libc::EBUSY,
            ..
        })
    ));
    assert_eq!(
        (
            fixture.manager.committed_txg().unwrap(),
            fixture.manager.committed_slot().unwrap(),
            counts(),
            blake3::hash(&fixture.device.durable_snapshot()),
        ),
        before
    );
    assert_eq!(
        fixture
            .manager
            .zvol_info(cx, &fixture.dataset, None)
            .unwrap()
            .volsize,
        64 * 1024
    );
    assert!(matches!(
        fixture
            .manager
            .zvol_info(cx, &fixture.dataset, Some(b"unflushed")),
        Err(FfsError::NotFound(_))
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn zvol_writeback_lifecycle_refuses_resize_and_snapshot_until_flush() {
    let cx = Cx::for_testing();
    let fixture = zvol_writeback_lifecycle_fixture(&cx);
    let mut session = fixture
        .manager
        .open_writable_session(
            &cx,
            &fixture.dataset,
            ZvolSyncPolicy::FlushBarrier,
            true,
            ZfsDataChecksum::Fletcher4,
        )
        .unwrap();
    session.write_at(&cx, 0, &[0x34; 8192], true).unwrap();
    let (ack, receipt) = session.write_at(&cx, 512, &[0xA6; 512], false).unwrap();
    assert_eq!(ack, ZvolAckKind::StagedVolatile);
    assert!(receipt.is_none());
    session.discard(&cx, 4096, 4096).unwrap();
    assert_zvol_writeback_blocks_lifecycle(&cx, &fixture);
    let mut expected = [0x34; 8192];
    expected[512..1024].fill(0xA6);
    expected[4096..].fill(0);
    let mut visible = [0xFF; 8192];
    session.read_at(&cx, 0, &mut visible).unwrap();
    assert_eq!(visible, expected);
    assert!(session.has_staged_writes());

    // Pending data is scoped to this volume, not a global manager barrier.
    let other = vec![b"data".to_vec(), b"independent".to_vec()];
    fixture
        .manager
        .zvol_create(
            &cx,
            &other[..1],
            &other[1],
            &ZfsZvolCreateOptions {
                volsize: 64 * 1024,
                volblocksize: 4096,
                sparse: true,
                initial_props: Vec::new(),
                timestamp: WRITEBACK_LIFECYCLE_TIME,
            },
        )
        .into_result()
        .unwrap();
    fixture
        .manager
        .zvol_resize(&cx, &other, 128 * 1024)
        .into_result()
        .unwrap();
    fixture
        .manager
        .zvol_snapshot(&cx, &other, b"independent", WRITEBACK_LIFECYCLE_TIME)
        .into_result()
        .unwrap();
    assert_zvol_writeback_blocks_lifecycle(&cx, &fixture);

    let (ack, _) = session.flush(&cx).unwrap();
    assert_eq!(ack, ZvolAckKind::DurableTxg);
    assert!(!session.has_staged_writes());
    fixture
        .manager
        .zvol_snapshot(&cx, &fixture.dataset, b"flushed", WRITEBACK_LIFECYCLE_TIME)
        .into_result()
        .unwrap();
    fixture
        .manager
        .zvol_resize(&cx, &fixture.dataset, 128 * 1024)
        .into_result()
        .unwrap();
    assert!(matches!(
        session.read_at(&cx, 0, &mut visible),
        Err(FfsError::RequestRejected {
            errno: libc::ESTALE,
            ..
        })
    ));
    drop(session);

    let slot = fixture.manager.committed_slot().unwrap();
    let fresh = fixture.device.fresh_from_durable();
    let reopened = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&fresh),
        default_write_opts(fixture.pool_guid, slot),
    )
    .unwrap();
    for snapshot in [None, Some(&b"flushed"[..])] {
        visible.fill(0xFF);
        reopened
            .zvol_read_at(&cx, &fixture.dataset, snapshot, 0, &mut visible)
            .unwrap();
        assert_eq!(visible, expected);
    }
    assert_zvol_and_pool_clean(
        &cx,
        std::slice::from_ref(&fresh),
        fixture.pool_guid,
        slot,
        Some(&fixture.dataset),
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn zvol_writeback_lifecycle_preserves_holes_and_ownership_after_failed_fua() {
    let cx = Cx::for_testing();
    let fixture = zvol_writeback_lifecycle_fixture(&cx);
    let mut session = fixture
        .manager
        .open_writable_session(
            &cx,
            &fixture.dataset,
            ZvolSyncPolicy::FlushBarrier,
            true,
            ZfsDataChecksum::Fletcher4,
        )
        .unwrap();
    session.write_at(&cx, 4096, &[0x43; 4096], true).unwrap();
    // A hole-only cache has no data payload but still owns accepted work.
    session.discard(&cx, 4096, 4096).unwrap();
    assert_zvol_writeback_blocks_lifecycle(&cx, &fixture);
    fixture.device.set_fault(DeviceFault::FailWriteOnCall {
        call_index: fixture.device.write_calls(),
    });
    assert!(matches!(
        session.write_at(&cx, 0, &[0x71; 512], true),
        Err(FfsError::Io(_))
    ));
    fixture.device.set_fault(DeviceFault::None);
    assert_zvol_writeback_blocks_lifecycle(&cx, &fixture);
    let mut observed = [0xFF; 4096];
    session.read_at(&cx, 4096, &mut observed).unwrap();
    assert_eq!(observed, [0; 4096]);
    let cancelled = Cx::for_testing();
    cancelled.cancel_with(
        asupersync::types::CancelKind::User,
        Some("keep pending writeback"),
    );
    assert!(matches!(
        session.flush(&cancelled),
        Err(FfsError::Cancelled)
    ));
    assert_zvol_writeback_blocks_lifecycle(&cx, &fixture);
    session.flush(&cx).unwrap();
    assert!(!session.has_staged_writes());

    // A failed FUA on an empty cache must not leave a phantom busy marker.
    fixture.device.set_fault(DeviceFault::FailWriteOnCall {
        call_index: fixture.device.write_calls(),
    });
    assert!(matches!(
        session.write_at(&cx, 0, &[0x82; 512], true),
        Err(FfsError::Io(_))
    ));
    fixture.device.set_fault(DeviceFault::None);
    assert!(!session.has_staged_writes());
    fixture
        .manager
        .zvol_snapshot(
            &cx,
            &fixture.dataset,
            b"after-failure",
            WRITEBACK_LIFECYCLE_TIME,
        )
        .into_result()
        .unwrap();

    // A successful FUA must clear the marker for older staged writes as well.
    session.write_at(&cx, 0, &[0x19; 512], false).unwrap();
    assert_zvol_writeback_blocks_lifecycle(&cx, &fixture);
    session.write_at(&cx, 512, &[0x2A; 512], true).unwrap();
    assert!(!session.has_staged_writes());
    fixture
        .manager
        .zvol_snapshot(
            &cx,
            &fixture.dataset,
            b"after-fua",
            WRITEBACK_LIFECYCLE_TIME,
        )
        .into_result()
        .unwrap();
    fixture
        .manager
        .zvol_resize(&cx, &fixture.dataset, 128 * 1024)
        .into_result()
        .unwrap();
    let slot = fixture.manager.committed_slot().unwrap();
    assert_zvol_and_pool_clean(
        &cx,
        std::slice::from_ref(&fixture.device),
        fixture.pool_guid,
        slot,
        Some(&fixture.dataset),
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn zvol_writeback_lifecycle_discard_and_drop_release_only_the_writer() {
    let cx = Cx::for_testing();
    let fixture = zvol_writeback_lifecycle_fixture(&cx);
    let mut writer = fixture
        .manager
        .open_writable_session(
            &cx,
            &fixture.dataset,
            ZvolSyncPolicy::FlushBarrier,
            true,
            ZfsDataChecksum::Fletcher4,
        )
        .unwrap();
    let mut observer = fixture
        .manager
        .open_readonly_session(&cx, &fixture.dataset, None)
        .unwrap();
    writer.write_at(&cx, 0, &[0x63; 512], false).unwrap();
    observer.discard_staged_volatile();
    assert_zvol_writeback_blocks_lifecycle(&cx, &fixture);
    drop(observer);
    assert_zvol_writeback_blocks_lifecycle(&cx, &fixture);

    writer.discard_staged_volatile();
    assert!(!writer.has_staged_writes());
    fixture
        .manager
        .zvol_snapshot(
            &cx,
            &fixture.dataset,
            b"discarded",
            WRITEBACK_LIFECYCLE_TIME,
        )
        .into_result()
        .unwrap();
    let mut read_buf = [0xFF; 512];
    writer.read_at(&cx, 0, &mut read_buf).unwrap();
    assert_eq!(read_buf, [0; 512]);

    // Explicit revocation is allowed, but does not masquerade as a flush.
    writer.write_at(&cx, 0, &[0x74; 512], false).unwrap();
    fixture
        .manager
        .revoke_handles(writer.dataset_guid())
        .unwrap();
    assert!(matches!(
        writer.flush(&cx),
        Err(FfsError::RequestRejected {
            errno: libc::ESTALE,
            ..
        })
    ));
    assert_zvol_writeback_blocks_lifecycle(&cx, &fixture);
    writer.discard_staged_volatile();
    fixture
        .manager
        .zvol_snapshot(
            &cx,
            &fixture.dataset,
            b"revoked-discard",
            WRITEBACK_LIFECYCLE_TIME,
        )
        .into_result()
        .unwrap();
    drop(writer);

    // Dropping the actual writer explicitly abandons its volatile cache.
    let mut writer = fixture
        .manager
        .open_writable_session(
            &cx,
            &fixture.dataset,
            ZvolSyncPolicy::FlushBarrier,
            true,
            ZfsDataChecksum::Fletcher4,
        )
        .unwrap();
    writer.write_at(&cx, 0, &[0x85; 512], false).unwrap();
    assert_zvol_writeback_blocks_lifecycle(&cx, &fixture);
    drop(writer);
    fixture
        .manager
        .zvol_snapshot(&cx, &fixture.dataset, b"dropped", WRITEBACK_LIFECYCLE_TIME)
        .into_result()
        .unwrap();
    fixture
        .manager
        .zvol_resize(&cx, &fixture.dataset, 128 * 1024)
        .into_result()
        .unwrap();
    let reopened = fixture
        .manager
        .open_readonly_session(&cx, &fixture.dataset, None)
        .unwrap();
    reopened.read_at(&cx, 0, &mut read_buf).unwrap();
    assert_eq!(read_buf, [0; 512]);
    let slot = fixture.manager.committed_slot().unwrap();
    assert_zvol_and_pool_clean(
        &cx,
        std::slice::from_ref(&fixture.device),
        fixture.pool_guid,
        slot,
        Some(&fixture.dataset),
    );
}

#[test]
fn zvol_failed_fua_requests_restore_prior_writeback_data_and_holes() {
    let cx = Cx::for_testing();
    let mut built = build_clean_zfs_pool(&PoolFixtureSpec {
        image_bytes: 20 * 1024 * 1024,
        ashift: 9,
        ..PoolFixtureSpec::default()
    });
    let device = FaultableMemberDevice::new(built.members.remove(0));
    let mut engine = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&device),
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    let interrupt_publication = Arc::new(AtomicBool::new(false));
    let trigger = Arc::clone(&interrupt_publication);
    engine.with_fault_hook(move |event| {
        if matches!(event.stage, ZfsPersistenceStage::UberblockBarrier { .. })
            && trigger.swap(false, Ordering::SeqCst)
        {
            return Err(FfsError::Io(std::io::Error::other("uncertain publication")));
        }
        Ok(())
    });
    let manager = ZfsVolumeManager::new(engine);
    let dataset = [b"data".to_vec(), b"writeback".to_vec()];
    manager
        .zvol_create(
            &cx,
            &dataset[..1],
            b"writeback",
            &ZfsZvolCreateOptions {
                volsize: 64 * 1024,
                volblocksize: 4096,
                sparse: true,
                initial_props: Vec::new(),
                timestamp: Timestamp {
                    seconds: 1_726_400_000,
                    nanos: 0,
                },
            },
        )
        .into_result()
        .unwrap();
    let mut session = manager
        .open_writable_session(
            &cx,
            &dataset,
            ZvolSyncPolicy::FlushBarrier,
            true,
            ZfsDataChecksum::Fletcher4,
        )
        .unwrap();
    // Seed a durable block, then mask it with an acknowledged volatile discard.
    session.write_at(&cx, 4096, &[0x43; 4096], true).unwrap();
    session.discard(&cx, 4096, 4096).unwrap();
    session.write_at(&cx, 0, &[0x51; 4096], false).unwrap();
    let mut expected = vec![0; 3 * 4096];
    expected[..4096].fill(0x51);
    let original_txg = manager.committed_txg().unwrap();
    for trim in [false, true] {
        device.set_fault(DeviceFault::FailWriteOnCall {
            call_index: device.write_calls(),
        });
        let outcome = if trim {
            session.discard_with_fua(&cx, 0, 3 * 4096, true)
        } else {
            session.write_at(&cx, 0, &[0x92; 3 * 4096], true)
        };
        assert!(matches!(outcome, Err(FfsError::Io(_))));
        assert_eq!(manager.committed_txg().unwrap(), original_txg);
        let mut observed = vec![0xFF; expected.len()];
        session.read_at(&cx, 0, &mut observed).unwrap();
        assert_eq!(observed, expected);
    }
    device.set_fault(DeviceFault::None);
    session.flush(&cx).unwrap();
    let fresh = device.fresh_from_durable();
    let reopened = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&fresh),
        default_write_opts(built.pool_guid, manager.committed_slot().unwrap()),
    )
    .unwrap();
    let mut persisted = vec![0xFF; expected.len()];
    reopened
        .zvol_read_at(&cx, &dataset, None, 0, &mut persisted)
        .unwrap();
    assert_eq!(persisted, expected);

    // Once an uberblock write has escaped, volatile writes cannot safely be ACKed.
    interrupt_publication.store(true, Ordering::SeqCst);
    assert!(session.write_at(&cx, 0, &[0x71; 4096], true).is_err());
    assert!(session.write_at(&cx, 0, &[0x82; 512], false).is_err());
    assert!(session.discard(&cx, 4096, 4096).is_err());
    assert!(session.read_at(&cx, 0, &mut persisted).is_err());
    assert!(session.flush(&cx).is_err());
}

#[test]
#[allow(clippy::too_many_lines)]
fn zvol_oversized_trim_preserves_writeback_and_nbd_framing() {
    let cx = Cx::for_testing();
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        image_bytes: 20 * 1024 * 1024,
        ashift: 9,
        ..PoolFixtureSpec::default()
    });
    let device = FaultableMemberDevice::new(built.members[0].clone());
    let engine = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&device),
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    let manager = ZfsVolumeManager::new(engine);
    let dataset = [b"data".to_vec(), b"bounded-trim".to_vec()];
    manager
        .zvol_create(
            &cx,
            &dataset[..1],
            b"bounded-trim",
            &ZfsZvolCreateOptions {
                volsize: 64 * 1024 * 1024,
                volblocksize: 4096,
                sparse: true,
                initial_props: Vec::new(),
                timestamp: Timestamp {
                    seconds: 1_736_500_002,
                    nanos: 0,
                },
            },
        )
        .into_result()
        .unwrap();
    let mut session = manager
        .open_writable_session(
            &cx,
            &dataset,
            ZvolSyncPolicy::FlushBarrier,
            true,
            ZfsDataChecksum::Fletcher4,
        )
        .unwrap();
    session.write_at(&cx, 0, &[0x65; 4096], false).unwrap();
    session.discard(&cx, 4096, 4096).unwrap();
    let before_txg = manager.committed_txg().unwrap();
    let before_writes = device.write_calls();
    let oversized = 16 * 1024 * 1024 + 512;
    for fua in [false, true] {
        assert!(matches!(
            session.discard_with_fua(&cx, 0, oversized, fua),
            Err(FfsError::RequestRejected {
                errno: libc::EINVAL,
                ..
            })
        ));
    }
    let mut expected = vec![0; 8192];
    expected[..4096].fill(0x65);
    let mut visible = vec![0; expected.len()];
    session.read_at(&cx, 0, &mut visible).unwrap();
    assert_eq!(visible, expected);
    assert_eq!(manager.committed_txg().unwrap(), before_txg);
    assert_eq!(device.write_calls(), before_writes);

    let temp = tempfile::tempdir().unwrap();
    let socket = temp.path().join("bounded-trim.sock");
    let mut server = ZfsZvolNbdServer::bind_session_unix(
        &socket,
        session,
        NbdServerConfig {
            export_name: "bounded-trim".to_owned(),
            once: true,
        },
    )
    .unwrap();
    let worker = thread::spawn(move || server.serve(&Cx::for_testing()));
    let client = ZfsZvolNbdClient::connect_unix(&cx, &socket, "bounded-trim").unwrap();
    for fua in [false, true] {
        assert!(matches!(
            client.trim_with_fua(&cx, 0, oversized, fua),
            Err(FfsError::RequestRejected {
                errno: libc::EINVAL,
                ..
            })
        ));
        client.read_at(&cx, 0, &mut visible).unwrap();
        assert_eq!(visible, expected);
    }
    assert_eq!(manager.committed_txg().unwrap(), before_txg);
    assert_eq!(device.write_calls(), before_writes);
    client.flush(&cx).unwrap();
    client.disconnect(&cx).unwrap();
    let audit = worker.join().unwrap().unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|entry| { entry.cmd == "TRIM" && entry.ack_kind == ZvolAckKind::Rejected })
            .count(),
        2
    );

    let fresh = device.fresh_from_durable();
    let recovered = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&fresh),
        default_write_opts(built.pool_guid, manager.committed_slot().unwrap()),
    )
    .unwrap();
    recovered
        .zvol_read_at(&cx, &dataset, None, 0, &mut visible)
        .unwrap();
    assert_eq!(visible, expected);
}

#[test]
#[allow(clippy::too_many_lines)]
fn zvol_nbd_unix_tcp_always_readonly_flush_barrier_and_revocation() {
    let cx = Cx::for_testing();
    let ts = Timestamp {
        seconds: 1_726_400_000,
        nanos: 0,
    };
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        image_bytes: 20 * 1024 * 1024,
        ashift: 9,
        ..PoolFixtureSpec::default()
    });
    let dev = FaultableMemberDevice::new(built.members[0].clone());
    let engine = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&dev),
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    let mgr = ZfsVolumeManager::new(engine);
    let parent_ds = vec![b"data".to_vec()];
    let vol_ds = vec![b"data".to_vec(), b"nbd0".to_vec()];

    let (vol_info, _) = mgr
        .zvol_create(
            &cx,
            &parent_ds,
            b"nbd0",
            &ZfsZvolCreateOptions {
                volsize: 256 * 1024,
                volblocksize: 4096,
                sparse: true,
                initial_props: Vec::new(),
                timestamp: ts,
            },
        )
        .into_result()
        .unwrap();

    let tmp = tempfile::tempdir().unwrap();

    // 1. Unix socket NBD with ZvolSyncPolicy::Always + framing verification + ByteDevice impl.
    let sock_always = tmp.path().join("zvol-always.sock");
    let sess = mgr
        .open_writable_session(
            &cx,
            &vol_ds,
            ZvolSyncPolicy::Always,
            true,
            ZfsDataChecksum::Fletcher4,
        )
        .unwrap();
    let mut server = ZfsZvolNbdServer::bind_session_unix(
        &sock_always,
        sess,
        NbdServerConfig {
            export_name: "data/nbd0".to_owned(),
            once: false,
        },
    )
    .unwrap();
    let srv_cx = Cx::for_testing();
    let srv_cx_stop = srv_cx.clone();
    let handle = thread::spawn(move || server.serve(&srv_cx));

    assert_eq!(
        ZfsZvolNbdClient::list_exports_unix(&cx, &sock_always).unwrap(),
        vec!["data/nbd0".to_owned()]
    );
    assert!(matches!(
        ZfsZvolNbdClient::connect_unix(&cx, &sock_always, "data/wrong"),
        Err(FfsError::NotFound(_))
    ));

    let client = ZfsZvolNbdClient::connect_unix(&cx, &sock_always, "data/nbd0").unwrap();
    assert_eq!(client.info().size_bytes, 256 * 1024);
    assert_eq!(client.info().min_block_bytes, 512);
    assert_eq!(client.info().preferred_block_bytes, 4096);
    assert!(!client.info().is_read_only());
    assert!(
        client.info().supports_flush()
            && client.info().supports_fua()
            && client.info().supports_trim()
    );

    // Rejected unaligned WRITE must drain its 512B payload so framing stays intact!
    let sector = vec![0xAB_u8; 512];
    assert!(client.write_at(&cx, 13, &sector, false).is_err());

    // Subsequent writes, FUA write, TRIM, FLUSH, and ByteDevice reads on SAME connection succeed!
    client.write_at(&cx, 512, &sector, false).unwrap();
    let blk_data = vec![0xCD_u8; 8192];
    client.write_at(&cx, 4096, &blk_data, true).unwrap();
    client.trim(&cx, 4096, 4096).unwrap();
    client.flush(&cx).unwrap();

    let mut check = vec![0_u8; 12_288];
    client
        .read_exact_at(&cx, ByteOffset(0), &mut check)
        .unwrap();
    assert_eq!(&check[..512], &vec![0_u8; 512][..]);
    assert_eq!(&check[512..1024], &sector[..]);
    assert_eq!(&check[4096..8192], &vec![0_u8; 4096][..]);
    assert_eq!(&check[8192..12_288], &vec![0xCD_u8; 4096][..]);
    client.disconnect(&cx).unwrap();

    srv_cx_stop.cancel_with(asupersync::types::CancelKind::User, Some("done"));
    let audit = handle.join().unwrap().unwrap();
    assert!(audit.iter().any(|e| {
        e.cmd == "WRITE" && e.ack_kind == ZvolAckKind::DurableTxg && e.token.is_some()
    }));

    // Verify snapshot + strictly read-only TCP NBD export (`NBD_EPERM` draining payload).
    mgr.zvol_snapshot(&cx, &vol_ds, b"s1", ts)
        .into_result()
        .unwrap();
    let snap_slot = mgr.committed_slot().unwrap();
    let ro_dev = dev.fresh_from_durable();
    let ro_leaf = Leaf::from_device(&cx, Box::new(ro_dev), 0, dev.len_bytes()).unwrap();
    let mut ro_mos = ro_leaf.objects(&cx, 0, snap_slot, built.pool_guid).unwrap();
    let ro_zvol = ro_mos.zvol(&cx, &vol_ds, Some(b"s1")).unwrap();
    let mut ro_srv = ZfsZvolNbdServer::bind_readonly_tcp(
        "127.0.0.1:0",
        ro_zvol,
        NbdServerConfig {
            export_name: "data/nbd0@s1".to_owned(),
            once: true,
        },
    )
    .unwrap();
    let ro_addr = ro_srv.local_tcp_addr().unwrap().unwrap();
    let ro_cx = Cx::for_testing();
    let ro_handle = thread::spawn(move || ro_srv.serve(&ro_cx));

    let ro_client = ZfsZvolNbdClient::connect_tcp(&cx, ro_addr, "data/nbd0@s1").unwrap();
    assert!(ro_client.info().is_read_only());
    assert!(matches!(
        ro_client.write_at(&cx, 512, &vec![0xEE_u8; 512], false),
        Err(FfsError::ReadOnly)
    ));
    let mut ro_read = vec![0_u8; 512];
    ro_client.read_at(&cx, 512, &mut ro_read).unwrap();
    assert_eq!(ro_read, sector);
    ro_client.disconnect(&cx).unwrap();
    let ro_audit = ro_handle.join().unwrap().unwrap();
    assert!(
        ro_audit
            .iter()
            .any(|e| e.cmd == "WRITE" && e.nbd_error == ffs_zfs::zvol_nbd::NBD_EPERM)
    );

    // 2. `ZvolSyncPolicy::FlushBarrier`: disconnect without FLUSH drops uncommitted writes cleanly!
    let sock_fb = tmp.path().join("zvol-fb.sock");
    let fb_sess = mgr
        .open_writable_session(
            &cx,
            &vol_ds,
            ZvolSyncPolicy::FlushBarrier,
            true,
            ZfsDataChecksum::Fletcher4,
        )
        .unwrap();
    let mut fb_srv = ZfsZvolNbdServer::bind_session_unix(
        &sock_fb,
        fb_sess,
        NbdServerConfig {
            export_name: "data/nbd0".to_owned(),
            once: false,
        },
    )
    .unwrap();
    let fb_cx = Cx::for_testing();
    let fb_cx_stop = fb_cx.clone();
    let fb_handle = thread::spawn(move || fb_srv.serve(&fb_cx));

    // Client 1 writes without FUA/FLUSH, observes read-your-own-writes, then disconnects!
    let c1 = ZfsZvolNbdClient::connect_unix(&cx, &sock_fb, "data/nbd0").unwrap();
    let volatile_pat = vec![0x99_u8; 512];
    c1.write_at(&cx, 16_384, &volatile_pat, false).unwrap();
    let mut ryow = vec![0_u8; 512];
    c1.read_at(&cx, 16_384, &mut ryow).unwrap();
    assert_eq!(ryow, volatile_pat);
    c1.disconnect(&cx).unwrap();

    // Client 2 reconnects: uncommitted volatile writes MUST be gone (zeros)!
    let c2 = ZfsZvolNbdClient::connect_unix(&cx, &sock_fb, "data/nbd0").unwrap();
    let mut after_drop = vec![0xFF_u8; 512];
    c2.read_at(&cx, 16_384, &mut after_drop).unwrap();
    assert_eq!(after_drop, vec![0_u8; 512]);
    // Now write + explicit FLUSH -> durable!
    let durable_pat = vec![0x42_u8; 512];
    c2.write_at(&cx, 16_384, &durable_pat, false).unwrap();
    c2.flush(&cx).unwrap();

    // A FUA TRIM commits the preceding staged write and its discarded sector.
    let trim_base = 32_768;
    c2.write_at(&cx, trim_base, &[0x75; 4096], false).unwrap();
    c2.trim_with_fua(&cx, trim_base + 512, 512, true).unwrap();

    // Live epoch revocation while client is connected -> next request fails closed (`NBD_EIO`)!
    mgr.revoke_handles(vol_info.dataset_guid).unwrap();
    assert!(c2.read_at(&cx, 16_384, &mut after_drop).is_err());
    c2.disconnect(&cx).unwrap();

    fb_cx_stop.cancel_with(asupersync::types::CancelKind::User, Some("done"));
    let fb_audit = fb_handle.join().unwrap().unwrap();
    assert!(fb_audit.iter().any(|e| {
        e.cmd == "WRITE" && e.ack_kind == ZvolAckKind::StagedVolatile && e.token.is_none()
    }));
    assert!(fb_audit.iter().any(|e| {
        e.cmd == "FLUSH" && e.ack_kind == ZvolAckKind::DurableTxg && e.token.is_some()
    }));
    assert!(fb_audit.iter().any(|e| {
        e.cmd == "TRIM" && e.fua && e.ack_kind == ZvolAckKind::DurableTxg && e.token.is_some()
    }));

    // Fresh reopen from durable snapshot proves flushed pattern survived and scrub/allocation are clean!
    let final_slot = mgr.committed_slot().unwrap();
    let fresh = dev.fresh_from_durable();
    let reopened = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&fresh),
        default_write_opts(built.pool_guid, final_slot),
    )
    .unwrap();
    let mut persisted = vec![0_u8; 512];
    reopened
        .zvol_read_at(&cx, &vol_ds, None, 16_384, &mut persisted)
        .unwrap();
    assert_eq!(persisted, durable_pat);
    let mut trimmed = [0_u8; 4096];
    reopened
        .zvol_read_at(&cx, &vol_ds, None, trim_base, &mut trimmed)
        .unwrap();
    let mut expected = [0x75; 4096];
    expected[512..1024].fill(0);
    assert_eq!(trimmed, expected);
    assert_zvol_and_pool_clean(
        &cx,
        std::slice::from_ref(&fresh),
        built.pool_guid,
        final_slot,
        Some(&vol_ds),
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn nbd_no_hole_commits_pending_writes_and_allocates_compressed_zvol_sectors() {
    const BLOCK: usize = 4096;
    let cx = Cx::for_testing();
    let dataset = [b"data".to_vec(), b"zeros".to_vec()];
    let (mut engine, devices) = file_range_fixture(
        &cx,
        &PoolFixtureSpec {
            image_bytes: 20 * 1024 * 1024,
            ashift: 9,
            ..PoolFixtureSpec::default()
        },
    );
    let (info, _) = engine
        .zvol_create(
            &cx,
            &dataset[..1],
            b"zeros",
            &ZfsZvolCreateOptions {
                volsize: 5 * 4096,
                volblocksize: 4096,
                sparse: true,
                ..ZfsZvolCreateOptions::default()
            },
        )
        .into_result()
        .unwrap();
    engine
        .set_property(&cx, &dataset, "compression", ZfsPropertySetValue::Number(3))
        .into_result()
        .unwrap();
    let manager = ZfsVolumeManager::new(engine);
    let session = manager
        .open_writable_session(
            &cx,
            &dataset,
            ZvolSyncPolicy::FlushBarrier,
            true,
            ZfsDataChecksum::Fletcher4,
        )
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("zeros.sock");
    let mut server = ZfsZvolNbdServer::bind_session_unix(
        &socket,
        session,
        NbdServerConfig {
            export_name: "zeros".to_owned(),
            once: true,
        },
    )
    .unwrap();
    let worker = thread::spawn(move || server.serve(&Cx::for_testing()));
    let client = ZfsZvolNbdClient::connect_unix(&cx, &socket, "zeros").unwrap();
    let initial_txg = manager.committed_txg().unwrap();
    client.write_at(&cx, 0, &[0x41; BLOCK], false).unwrap();
    client.write_at(&cx, 8192, &[0x52; BLOCK], false).unwrap();
    client.write_at(&cx, 12_288, &[0x63; BLOCK], false).unwrap();
    assert_eq!(manager.committed_txg().unwrap(), initial_txg);

    // The middle block was sparse. Both edge blocks contain acknowledged, staged bytes.
    client.write_zeroes_no_hole(&cx, 512, 8192, true).unwrap();
    assert_eq!(manager.committed_txg().unwrap(), initial_txg + 1);
    client
        .write_zeroes_no_hole(&cx, 16_384, 4096, false)
        .unwrap();
    assert_eq!(manager.committed_txg().unwrap(), initial_txg + 2);
    client.disconnect(&cx).unwrap();
    let audit = worker.join().unwrap().unwrap();
    for fua in [true, false] {
        assert!(audit.iter().any(|e| {
            e.cmd == "WRITE_ZEROES"
                && e.fua == fua
                && e.ack_kind == ZvolAckKind::DurableTxg
                && e.token.is_some()
        }));
    }

    let fresh = devices[0].fresh_from_durable();
    let reopened = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&fresh),
        default_write_opts(info.pool_guid, manager.committed_slot().unwrap()),
    )
    .unwrap();
    let mut actual = vec![0xFF; 5 * BLOCK];
    reopened
        .zvol_read_at(&cx, &dataset, None, 0, &mut actual)
        .unwrap();
    let mut expected = vec![0; 5 * BLOCK];
    expected[..512].fill(0x41);
    expected[2 * BLOCK + 512..3 * BLOCK].fill(0x52);
    expected[3 * BLOCK..4 * BLOCK].fill(0x63);
    assert_eq!(actual, expected);

    let node = native_zpl_file_dnode(&cx, &reopened, &fresh, &dataset, 1);
    let pointers = native_plain_leaf_pointers(&fresh, &node);
    assert_eq!(pointers.len(), 5);
    for index in [0, 1, 2, 4] {
        let pointer = &pointers[index];
        assert_eq!(pointer.compression(), 2, "block {index}");
        assert_eq!(pointer.logical_bytes(), BLOCK);
        assert_eq!(pointer.physical_bytes(), BLOCK);
        assert!(bp_allocated_bytes(pointer) >= 4096);
    }
    assert_eq!(pointers[3].compression(), 3, "unrelated staged block");
    assert!(pointers[3].physical_bytes() < BLOCK);
}
