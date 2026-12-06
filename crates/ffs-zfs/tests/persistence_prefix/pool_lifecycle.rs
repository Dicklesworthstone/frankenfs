//! Native OpenZFS `zfs-2.4.0` resumable pool lifecycle integration & fault-cut tests:
//! - `create` -> `import` -> `export` + strict foreign-hostid & MMP refusal (ZERO mutation).
//! - `attach` (leaf -> mirror) -> `offline`/`online` (redundancy floor enforced) ->
//!   `spare` add/remove -> `replace` -> `detach` (last-replica refusal).
//! - Resumable MOS `"scan"` `scrub_start`/`scrub_resume`/`scrub_cancel` +
//!   `resilver_start`/`resilver_resume`, healing injected mirror corruption across
//!   pause + concurrent foreground ZPL writes + `ScanHealWrite` fault cuts.
//! - Resumable `trim_pool` persisting `"vdev_trim_progress"` across both discard-capable
//!   and `EOPNOTSUPP` devices.
//! - Pool `checkpoint_create` -> deferred pre-checkpoint frees -> monotonic
//!   `import_rewind_to_checkpoint` + `checkpoint_discard` + `CheckpointUberblockWrite` cuts.

use super::*;
use ffs_ondisk::zfs::scan::{DslScanFunc, DslScanState};
use ffs_zfs::{
    AllocClass, ZfsCreateVdevKind, ZfsCreateVdevSpec, ZfsPoolCreateSpec, ZfsScanLimits,
    create_pool_on_devices, export_pool_leaves, import_pool_leaves,
};
use std::collections::BTreeSet;

/// In-memory test `ByteDevice` that erases discarded bytes and records each
/// range so preservation is checked against destructive device behavior.
#[derive(Clone)]
struct DiscardTrackingDevice {
    inner: FaultableMemberDevice,
    discarded: Arc<Mutex<Vec<(u64, u64)>>>,
}

impl DiscardTrackingDevice {
    fn new(size_bytes: usize) -> Self {
        Self {
            inner: FaultableMemberDevice::new(vec![0_u8; size_bytes]),
            discarded: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn discarded_ranges(&self) -> Vec<(u64, u64)> {
        self.discarded.lock().unwrap().clone()
    }
}

impl ByteDevice for DiscardTrackingDevice {
    fn len_bytes(&self) -> u64 {
        self.inner.len_bytes()
    }

    fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, buf: &mut [u8]) -> Result<()> {
        self.inner.read_exact_at(cx, offset, buf)
    }

    fn write_all_at(&self, cx: &Cx, offset: ByteOffset, buf: &[u8]) -> Result<()> {
        self.inner.write_all_at(cx, offset, buf)
    }

    fn sync(&self, cx: &Cx) -> Result<()> {
        self.inner.sync(cx)
    }

    fn begin_durability_commit(&self, cx: &Cx) -> Result<()> {
        self.inner.begin_durability_commit(cx)
    }

    fn complete_durability_commit(&self) {
        self.inner.complete_durability_commit();
    }

    fn abort_durability_commit(&self) {
        self.inner.abort_durability_commit();
    }

    fn supports_discard(&self) -> bool {
        true
    }

    fn discard(&self, cx: &Cx, offset: ByteOffset, len: u64) -> Result<()> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        let start = usize::try_from(offset.0).map_err(|_| FfsError::NoSpace)?;
        let count = usize::try_from(len).map_err(|_| FfsError::NoSpace)?;
        let end = start.checked_add(count).ok_or(FfsError::NoSpace)?;
        let mut state = self.inner.state.lock().unwrap();
        if end > state.durable.len() {
            return Err(FfsError::NoSpace);
        }
        if state.protection_depth == 0 {
            state.unprotected_io += 1;
        }
        // Model the strongest destructive device behavior: freed sectors become
        // zero immediately, even if the subsequent progress TXG never commits.
        state.durable[start..end].fill(0);
        for pending in &mut state.volatile {
            let pending_start = usize::try_from(pending.offset).unwrap();
            let pending_end = pending_start + pending.bytes.len();
            let overlap_start = start.max(pending_start);
            let overlap_end = end.min(pending_end);
            if overlap_start < overlap_end {
                pending.bytes[overlap_start - pending_start..overlap_end - pending_start].fill(0);
            }
        }
        self.discarded.lock().unwrap().push((offset.0, len));
        Ok(())
    }
}

fn boxed_trim_devices(devices: &[DiscardTrackingDevice]) -> Vec<Box<dyn ByteDevice>> {
    devices
        .iter()
        .cloned()
        .map(|device| Box::new(device) as Box<dyn ByteDevice>)
        .collect()
}

fn open_trim_engine(
    cx: &Cx,
    devices: &[DiscardTrackingDevice],
    pool_guid: u64,
    slot: usize,
) -> ZfsTransactionEngine {
    ZfsTransactionEngine::from_devices(
        cx,
        boxed_trim_devices(devices),
        default_write_opts(pool_guid, slot),
    )
    .unwrap()
}

fn assert_trimmed_pool_file(
    cx: &Cx,
    devices: &[DiscardTrackingDevice],
    pool_guid: u64,
    slot: usize,
    expected: &[u8],
) {
    // Reopen only durable bytes. Cached reads cannot hide a destructive discard.
    let durable: Vec<_> = devices
        .iter()
        .map(|device| device.inner.fresh_from_durable())
        .collect();
    let engine = open_engine_on_devices(cx, &durable, default_write_opts(pool_guid, slot)).unwrap();
    let mut mos = engine.open_read_objects(cx).unwrap();
    assert_eq!(
        read_zpl_bytes(cx, &mut mos, &[], b"/keep.bin", expected.len()).unwrap(),
        expected
    );
    assert_pool_scrub_and_allocation_clean(cx, &durable, pool_guid, Some(slot));
}

fn leaf_from_dev(cx: &Cx, dev: &FaultableMemberDevice) -> Leaf {
    let len = dev.len_bytes();
    Leaf::from_device(cx, Box::new(dev.clone()), 0, len).unwrap()
}

fn read_zpl_bytes(
    cx: &Cx,
    mos: &mut ffs_zfs::Objects,
    dataset: &[Vec<u8>],
    path: &[u8],
    len: usize,
) -> Result<Vec<u8>> {
    let mut zpl = mos.zpl(cx, dataset)?;
    let obj = zpl.resolve(cx, path)?;
    zpl.read(cx, obj, 0, len)
}

#[test]
#[allow(clippy::too_many_lines)]
fn fresh_pool_legacy_root_initializes_plain_and_encrypted_child_sa_schemas() {
    use ffs_ondisk::zfs::crypto::ZioEncrypt;
    use ffs_zfs::{ZfsEncryptionCreateOptions, ZfsKeyMaterial};

    let cx = Cx::for_testing();
    let pool_guid = 0x5A15_0000_0000_0001;
    let device = FaultableMemberDevice::new(vec![0; 16 * 1024 * 1024]);
    let created = create_pool_on_devices(
        &cx,
        vec![Box::new(device.clone())],
        &ZfsPoolCreateSpec::single_leaf("fresh_sa", pool_guid),
    )
    .unwrap();
    let mut engine = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&device),
        default_write_opts(pool_guid, created.initial_slot),
    )
    .unwrap();
    let parent_nodes: Vec<_> = [3, 4, 5]
        .into_iter()
        .map(|object| {
            native_zpl_file_dnode(&cx, &engine, &device, &[], object)
                .encode()
                .unwrap()
        })
        .collect();
    assert_eq!(
        native_zpl_file_dnode(&cx, &engine, &device, &[], 5).bonus_type(),
        17,
        "real pool creation must exercise the legacy-root/SA-schema combination"
    );
    let timestamp = Timestamp {
        seconds: 1_736_500_001,
        nanos: 19,
    };
    let plain = vec![b"plain".to_vec()];
    let vault = vec![b"vault".to_vec()];
    let key = ZfsKeyMaterial::Raw([0x7B; 32]);
    engine
        .create_dataset(&cx, &[], b"plain", &[], timestamp)
        .into_result()
        .unwrap();
    engine
        .create_encrypted_dataset(
            &cx,
            &[],
            b"vault",
            &[],
            &ZfsEncryptionCreateOptions {
                suite: ZioEncrypt::Aes256Gcm,
                key_material: Some(key.clone()),
                keylocation: Some(b"prompt".to_vec()),
                pbkdf2_iters: None,
                extra_entropy: b"fresh-pool-sa-root".to_vec(),
            },
            timestamp,
        )
        .into_result()
        .unwrap();
    let plain_root = native_zpl_file_dnode(&cx, &engine, &device, &plain, 3);
    assert_eq!(plain_root.bonus_type(), 44);
    assert_eq!(&plain_root.bonus()[..4], &[0x5a, 0x50, 0x2f, 0]);
    assert!(u16::from_le_bytes(plain_root.bonus()[4..6].try_into().unwrap()) & 1023 >= 2);
    for (object, kind) in [(8, 45), (9, 46), (10, 47)] {
        assert_eq!(
            native_zpl_file_dnode(&cx, &engine, &device, &plain, object).object_type(),
            kind
        );
    }

    let slot = engine.committed_slot();
    drop(engine);
    let durable = device.fresh_from_durable();
    let mut reopened = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&durable),
        default_write_opts(pool_guid, slot),
    )
    .unwrap();
    assert!(matches!(
        reopened.open_read_objects(&cx).unwrap().zpl(&cx, &vault),
        Err(FfsError::PermissionDenied)
    ));
    let before = durable.durable_snapshot();
    let writes = durable.write_calls();
    assert!(
        reopened
            .load_key(&cx, &vault, &ZfsKeyMaterial::Raw([0x7C; 32]))
            .is_err()
    );
    assert!(matches!(
        reopened.open_read_objects(&cx).unwrap().zpl(&cx, &vault),
        Err(FfsError::PermissionDenied)
    ));
    reopened.load_key(&cx, &vault, &key).unwrap();
    assert_eq!(durable.write_calls(), writes);
    assert_eq!(durable.durable_snapshot(), before);

    let mut files = Vec::new();
    for (dataset, payload) in [
        (&plain, b"fresh plain child data".as_slice()),
        (&vault, b"fresh encrypted child data".as_slice()),
    ] {
        // Opening from durable bytes reconstructs the actual registration and
        // layout ZAPs; an unpersisted new layout cannot decode this SA root.
        let mut mos = reopened.open_read_objects(&cx).unwrap();
        let mut zpl = mos.zpl(&cx, dataset).unwrap();
        assert_eq!(zpl.version, 5);
        let root = zpl.root;
        let metadata = zpl.stat(&cx, root).unwrap().0;
        assert_eq!(metadata.kind, Kind::Directory);
        assert_eq!(metadata.mode, 0o040_755);
        assert_eq!(
            (metadata.parent, metadata.links, metadata.size),
            (root, 2, 2)
        );
        assert_eq!((metadata.uid, metadata.gid), (0, 0));
        assert_eq!(metadata.times, [timestamp; 4]);
        let (file, _) = reopened
            .create_file(
                &cx,
                dataset,
                root,
                b"after-reopen",
                0o600,
                1000,
                1000,
                timestamp,
                ZfsDataChecksum::Sha256,
            )
            .into_result()
            .unwrap();
        reopened
            .write_file_data(
                &cx,
                dataset,
                file,
                0,
                payload,
                timestamp,
                ZfsDataChecksum::Sha256,
            )
            .into_result()
            .unwrap();
        files.push((dataset.to_vec(), file, payload.to_vec()));
    }

    let slot = reopened.committed_slot();
    drop(reopened);
    let durable = durable.fresh_from_durable();
    let reopened = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&durable),
        default_write_opts(pool_guid, slot),
    )
    .unwrap();
    reopened.load_key(&cx, &vault, &key).unwrap();
    let mut mos = reopened.open_read_objects(&cx).unwrap();
    for (dataset, file, expected) in files {
        let mut zpl = mos.zpl(&cx, &dataset).unwrap();
        assert_eq!(zpl.resolve(&cx, b"/after-reopen").unwrap(), file);
        assert_eq!(
            zpl.read(&cx, file, 0, expected.len() + 1).unwrap(),
            expected
        );
        assert!(zpl.scrub(&cx, ScrubLimits::default()).unwrap().is_clean());
    }
    assert!(mos.scrub(&cx, ScrubLimits::default()).unwrap().is_clean());
    let allocation = mos.allocation(&cx, AllocationLimits::default()).unwrap();
    assert_eq!(
        allocation.allocated_bytes + allocation.free_bytes,
        allocation.mapped_bytes
    );
    for (object, before) in [3, 4, 5].into_iter().zip(parent_nodes) {
        assert_eq!(
            native_zpl_file_dnode(&cx, &reopened, &durable, &[], object)
                .encode()
                .unwrap(),
            before,
            "child creation must preserve the parent's empty SA schema and legacy root"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn encrypted_child_without_sa_schema_refuses_before_writes_and_legacy_creation_still_works() {
    use ffs_ondisk::zfs::crypto::ZioEncrypt;
    use ffs_zfs::{ZfsEncryptionCreateOptions, ZfsKeyMaterial};

    let cx = Cx::for_testing();
    let (mut engine, devices) = file_range_fixture(
        &cx,
        &PoolFixtureSpec {
            zpl_version: 4,
            additional_read_features: vec![
                (b"com.datto:encryption", 0),
                (b"com.datto:bookmark_v2", 0),
            ],
            additional_write_features: vec![(b"com.delphix:bookmarks", 0)],
            ..PoolFixtureSpec::default()
        },
    );
    let parent = [b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_736_500_002,
        nanos: 0,
    };
    let before = devices[0].durable_snapshot();
    let writes = devices[0].write_calls();
    let outcome = engine.create_encrypted_dataset(
        &cx,
        &parent,
        b"vault",
        &[],
        &ZfsEncryptionCreateOptions {
            suite: ZioEncrypt::Aes256Gcm,
            key_material: Some(ZfsKeyMaterial::Raw([0x7B; 32])),
            keylocation: Some(b"prompt".to_vec()),
            pbkdf2_iters: None,
            extra_entropy: b"legacy-parent-encryption-refusal".to_vec(),
        },
        timestamp,
    );
    assert!(
        matches!(outcome, ZfsTxOutcome::NotCommitted(FfsError::UnsupportedFeature(ref detail))
            if detail.contains("SA-enabled ZPL parent")),
        "{outcome:?}"
    );
    assert_eq!(devices[0].write_calls(), writes);
    assert_eq!(devices[0].durable_snapshot(), before);
    assert!(!engine.requires_recovery());
    engine
        .create_dataset(&cx, &parent, b"legacy", &[], timestamp)
        .into_result()
        .unwrap();
    let dataset = [b"data".to_vec(), b"legacy".to_vec()];
    let root = engine
        .open_read_objects(&cx)
        .unwrap()
        .zpl(&cx, &dataset)
        .unwrap()
        .root;
    assert_eq!(
        native_zpl_file_dnode(&cx, &engine, &devices[0], &dataset, root).bonus_type(),
        17
    );
    let (file, _) = engine
        .create_file(
            &cx,
            &dataset,
            root,
            b"kept",
            0o644,
            0,
            0,
            timestamp,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    engine
        .write_file_data(
            &cx,
            &dataset,
            file,
            0,
            b"legacy child remains writable",
            timestamp,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let slot = engine.committed_slot();
    drop(engine);
    let durable = devices[0].fresh_from_durable();
    let reopened = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&durable),
        default_write_opts(POOL_GUID, slot),
    )
    .unwrap();
    let mut mos = reopened.open_read_objects(&cx).unwrap();
    assert_eq!(
        read_zpl_bytes(&cx, &mut mos, &dataset, b"/kept", 64).unwrap(),
        b"legacy child remains writable"
    );
    assert!(
        mos.zpl(&cx, &dataset)
            .unwrap()
            .scrub(&cx, ScrubLimits::default())
            .unwrap()
            .is_clean()
    );
}

#[test]
fn pool_create_export_import_and_strict_foreign_hostid_mmp_refusal() {
    let cx = Cx::for_testing();
    let pool_guid = 0x1100_2200_3300_4400_u64;
    let dev = FaultableMemberDevice::new(vec![0_u8; 12 * 1024 * 1024]);
    let spec = ZfsPoolCreateSpec::single_leaf("lifecycle_pool", pool_guid);
    let rep = create_pool_on_devices(&cx, vec![Box::new(dev.clone())], &spec).unwrap();
    assert!(rep.exported);

    // Clean import (`state = 1 -> 0`) owned by hostid `0x4646_5331`.
    let leaves = vec![leaf_from_dev(&cx, &dev)];
    let imp = import_pool_leaves(&cx, &leaves, pool_guid, 0x4646_5331, "host-a").unwrap();
    assert_eq!(imp.state, 0);

    // Negative control 1: foreign hostid MUST be refused on active pool with ZERO mutation!
    let active_snap = dev.durable_snapshot();
    assert!(
        import_pool_leaves(&cx, &leaves, pool_guid, 0xDEAD_BEEF, "host-b").is_err(),
        "foreign hostid must never force-import an active pool"
    );
    assert!(
        export_pool_leaves(&cx, &leaves, pool_guid, 0xDEAD_BEEF, "host-b").is_err(),
        "foreign hostid must never force-export an active pool"
    );
    assert!(
        ZfsTransactionEngine::from_devices(
            &cx,
            vec![Box::new(dev.clone())],
            default_write_opts(pool_guid, rep.initial_slot),
        )
        .is_err(),
        "native TXG writer must refuse active (state=0) pool"
    );
    assert_eq!(dev.durable_snapshot(), active_snap);

    // Clean export by owning hostid (`state = 0 -> 1`) succeeds.
    let exp = export_pool_leaves(&cx, &leaves, pool_guid, 0x4646_5331, "host-a").unwrap();
    assert_eq!(exp.state, 1);

    // Negative control 2: MMP/multihost-enabled pool is strictly refused with ZERO mutation!
    let mmp_built = build_clean_zfs_pool(&PoolFixtureSpec {
        multihost_label: true,
        active_mmp_uberblock: true,
        ..PoolFixtureSpec::default()
    });
    let mmp_dev = FaultableMemberDevice::new(mmp_built.members[0].clone());
    let mmp_before = mmp_dev.durable_snapshot();
    let mmp_leaves = vec![leaf_from_dev(&cx, &mmp_dev)];
    assert!(
        import_pool_leaves(&cx, &mmp_leaves, mmp_built.pool_guid, 0x4646_5331, "host-a").is_err(),
        "MMP-enabled pool must refuse import"
    );
    assert_eq!(mmp_dev.durable_snapshot(), mmp_before);
}

#[test]
#[allow(clippy::too_many_lines)]
fn pool_attach_replace_detach_online_offline_and_spare_lifecycle() {
    let cx = Cx::for_testing();
    let ts = Timestamp {
        seconds: 1_735_002_000,
        nanos: 0,
    };
    let pool_guid = 0xAAAA_BBBB_CCCC_DDDD_u64;
    let dev0 = FaultableMemberDevice::new(vec![0_u8; 12 * 1024 * 1024]);
    let rep = create_pool_on_devices(
        &cx,
        vec![Box::new(dev0.clone())],
        &ZfsPoolCreateSpec::single_leaf("mirror_life", pool_guid),
    )
    .unwrap();
    let mut engine = ZfsTransactionEngine::from_devices(
        &cx,
        vec![Box::new(dev0.clone())],
        default_write_opts(pool_guid, rep.initial_slot),
    )
    .unwrap();

    // Seed file on single-leaf pool.
    let (fid, _) = engine
        .create_file(
            &cx,
            &[],
            5,
            b"hello.txt",
            0o644,
            0,
            0,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let payload = b"mirror-lifecycle-verified-payload\n";
    engine
        .write_file_data(&cx, &[], fid, 0, payload, ts, ZfsDataChecksum::Fletcher4)
        .into_result()
        .unwrap();

    // Negative control: cannot detach or offline sole remaining leaf!
    assert!(engine.detach_member(&cx, 0).is_not_committed());
    assert!(engine.set_member_offline(&cx, 0, true).is_not_committed());

    // 1. Attach dev1 -> promotes single leaf to 2-way mirror!
    let dev1 = FaultableMemberDevice::new(vec![0_u8; 12 * 1024 * 1024]);
    let (att_rep, att_tok) = engine
        .attach_member(&cx, leaf_from_dev(&cx, &dev1))
        .into_result()
        .expect("attach_member must promote leaf to 2-way mirror");
    assert_eq!(att_rep.member_count, 2);

    // Verify 2-way mirror reads cleanly from BOTH leaves!
    let mirror_pool =
        Pool::from_leaves(vec![leaf_from_dev(&cx, &dev0), leaf_from_dev(&cx, &dev1)]).unwrap();
    let mut mos = mirror_pool
        .objects(&cx, 0, att_tok.published_slot(), pool_guid)
        .unwrap();
    assert_eq!(
        read_zpl_bytes(&cx, &mut mos, &[], b"/hello.txt", payload.len()).unwrap(),
        payload
    );

    // 2. Offline member 1 -> succeeds; offlining member 0 too -> REFUSED (redundancy floor)!
    engine
        .set_member_offline(&cx, 1, true)
        .into_result()
        .expect("offlining 1 of 2 mirror children must succeed");
    assert!(
        engine.set_member_offline(&cx, 0, true).is_not_committed(),
        "offlining last remaining healthy mirror replica must be refused"
    );
    engine
        .set_member_offline(&cx, 1, false)
        .into_result()
        .expect("onlining member 1 must succeed");

    // 3. Hot spare add & remove without perturbing guid_sum!
    let gsum_before = att_rep.guid_sum;
    let (sp_add, _) = engine
        .manage_spare(&cx, 0x9999_8888_7777_6666, true)
        .into_result()
        .expect("add hot spare");
    assert_eq!(sp_add.guid_sum, gsum_before);
    let (sp_rem, _) = engine
        .manage_spare(&cx, 0x9999_8888_7777_6666, false)
        .into_result()
        .expect("remove hot spare");
    assert_eq!(sp_rem.guid_sum, gsum_before);

    // 4. Replace member 1 with fresh dev2!
    let dev2 = FaultableMemberDevice::new(vec![0_u8; 12 * 1024 * 1024]);
    let (rep_res, rep_tok) = engine
        .replace_member(&cx, 1, leaf_from_dev(&cx, &dev2))
        .into_result()
        .expect("replace_member must resilver onto replacement");
    assert_eq!(rep_res.member_count, 2);
    let replaced_pool =
        Pool::from_leaves(vec![leaf_from_dev(&cx, &dev0), leaf_from_dev(&cx, &dev2)]).unwrap();
    let mut rep_mos = replaced_pool
        .objects(&cx, 0, rep_tok.published_slot(), pool_guid)
        .unwrap();
    assert_eq!(
        read_zpl_bytes(&cx, &mut rep_mos, &[], b"/hello.txt", payload.len()).unwrap(),
        payload
    );

    // 5. Detach member 1 -> demotes cleanly back to single leaf (`dev0`), then detaching 0 is refused!
    let (det_rep, det_tok) = engine
        .detach_member(&cx, 1)
        .into_result()
        .expect("detach redundant mirror child");
    assert_eq!(det_rep.member_count, 1);
    assert!(
        engine.detach_member(&cx, 0).is_not_committed(),
        "detaching sole remaining leaf must be refused"
    );
    let solo_pool = Pool::from_leaves(vec![leaf_from_dev(&cx, &dev0)]).unwrap();
    let mut solo_mos = solo_pool
        .objects(&cx, 0, det_tok.published_slot(), pool_guid)
        .unwrap();
    assert_eq!(
        read_zpl_bytes(&cx, &mut solo_mos, &[], b"/hello.txt", payload.len()).unwrap(),
        payload
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn resumable_scrub_heals_mirror_damage_across_pause_and_foreground_write() {
    let cx = Cx::for_testing();
    let ts = Timestamp {
        seconds: 1_735_003_000,
        nanos: 0,
    };
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        mirror_width: 2,
        ashift: 12,
        image_bytes: 16 * 1024 * 1024,
        ..PoolFixtureSpec::default()
    });
    let devs: Vec<_> = built
        .members
        .into_iter()
        .map(FaultableMemberDevice::new)
        .collect();
    let mut engine = open_engine_on_devices(
        &cx,
        &devs,
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();

    // Write a 4 KiB file with a unique canary pattern onto the 2-way mirror, then corrupt member 1!
    let (fid, _) = engine
        .create_file(
            &cx,
            &[b"data".to_vec()],
            2,
            b"heal_me.bin",
            0o644,
            0,
            0,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let mut payload = Vec::with_capacity(4096);
    for i in 0..256_u32 {
        payload.extend_from_slice(&format!("HEAL_BLK_{i:06x}\n").as_bytes()[..16]);
    }
    let (_, tok) = engine
        .write_file_data(
            &cx,
            &[b"data".to_vec()],
            fid,
            0,
            &payload,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();

    // Locate the exact 4 KiB physical block of `heal_me.bin` on member 1 and flip bytes!
    let m1_snap = devs[1].durable_snapshot();
    let data_start = usize::try_from(DATA_OFFSET).unwrap();
    let corrupt_off = (data_start..m1_snap.len().saturating_sub(4096))
        .step_by(4096)
        .find(|&off| m1_snap[off..off + 4096] == payload)
        .expect("locate heal_me.bin physical block on mirror member 1")
        as u64;
    let mut corrupted = payload;
    corrupted[0] ^= 0xFF;
    corrupted[512] ^= 0xAA;
    devs[1]
        .write_all_at(&cx, ByteOffset(corrupt_off), &corrupted)
        .unwrap();
    devs[1].sync(&cx).unwrap();

    // 1. Start bounded scrub chunk (`max_blocks_per_txg = 3`) -> pauses mid-pool in MOS `"scan"`!
    let (chunk1, _) = engine
        .scrub_start(
            &cx,
            ZfsScanLimits {
                max_blocks_per_txg: 3,
            },
        )
        .into_result()
        .expect("scrub_start chunk 1");
    assert!(!chunk1.completed);
    let persisted = engine.scan_status(&cx).unwrap().expect("MOS scan present");
    assert_eq!(persisted.func, DslScanFunc::Scrub);
    assert_eq!(persisted.state, DslScanState::Scanning);

    // 2. Interleave a concurrent foreground ZPL write while scrub is paused!
    let (fg_id, _) = engine
        .create_file(
            &cx,
            &[b"data".to_vec()],
            2,
            b"concurrent.txt",
            0o644,
            0,
            0,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    engine
        .write_file_data(
            &cx,
            &[b"data".to_vec()],
            fg_id,
            0,
            b"written-mid-scrub",
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();

    // 3. Resume scrub to completion -> MUST heal member 1's corrupted block on disk!
    let mut total_repaired = chunk1.repaired_blocks;
    let mut iters = 0_usize;
    loop {
        let (rep, _) = engine
            .scrub_resume(
                &cx,
                ZfsScanLimits {
                    max_blocks_per_txg: 16,
                },
            )
            .into_result()
            .expect("scrub_resume");
        total_repaired += rep.repaired_blocks;
        iters += 1;
        if rep.completed {
            assert_eq!(rep.state, DslScanState::Finished as u64);
            assert_eq!(rep.unrecoverable_errors, 0);
            break;
        }
        assert!(iters < 64, "resumable scrub failed to finish");
    }
    assert!(
        total_repaired >= 1,
        "scrub must heal injected mirror member corruption"
    );

    // Verify member 0 and member 1 raw bytes at `corrupt_off` are now 100% identical!
    let mut m0_bytes = vec![0_u8; 4096];
    let mut m1_bytes = vec![0_u8; 4096];
    devs[0]
        .read_exact_at(&cx, ByteOffset(corrupt_off), &mut m0_bytes)
        .unwrap();
    devs[1]
        .read_exact_at(&cx, ByteOffset(corrupt_off), &mut m1_bytes)
        .unwrap();
    assert_eq!(
        m0_bytes, m1_bytes,
        "scrub failed to heal mirror member 1 on disk"
    );

    // 4. Test scrub_cancel and TXG-filtered resilver_start / resilver_resume!
    let (s_part, _) = engine
        .scrub_start(
            &cx,
            ZfsScanLimits {
                max_blocks_per_txg: 1,
            },
        )
        .into_result()
        .unwrap();
    assert!(!s_part.completed);
    let (canceled, _) = engine.scrub_cancel(&cx).into_result().unwrap();
    assert_eq!(canceled.state, DslScanState::Canceled as u64);

    let (res_rep, _) = engine
        .resilver_start(
            &cx,
            tok.committed_txg(),
            ZfsScanLimits {
                max_blocks_per_txg: 1024,
            },
        )
        .into_result()
        .expect("TXG-filtered resilver");
    assert_eq!(res_rep.func, DslScanFunc::Resilver as u64);
    assert!(res_rep.completed);
}

#[test]
fn resumable_pool_trim_persists_cursor_and_reports_eopnotsupp_cleanly() {
    let cx = Cx::for_testing();
    let pool_guid = 0x7711_7722_7733_7744_u64;

    // Case A: Discard-capable device receives real free-extent discard() ranges & resumes cursor!
    let trim_dev = DiscardTrackingDevice::new(12 * 1024 * 1024);
    let rep = create_pool_on_devices(
        &cx,
        vec![Box::new(trim_dev.clone())],
        &ZfsPoolCreateSpec::single_leaf("trim_ok_pool", pool_guid),
    )
    .unwrap();
    let mut engine = ZfsTransactionEngine::from_devices(
        &cx,
        vec![Box::new(trim_dev.clone())],
        default_write_opts(pool_guid, rep.initial_slot),
    )
    .unwrap();

    let (t1, _) = engine
        .trim_pool(&cx, 1, false)
        .into_result()
        .expect("trim chunk 1");
    assert_eq!(t1.supported_members, 1);
    assert_eq!(t1.unsupported_members, 0);
    assert!(t1.ranges_trimmed >= 1);
    assert!(t1.bytes_trimmed > 0);
    assert_ne!(trim_dev.discarded_ranges().len(), 0);

    let mut cur_done = t1.completed;
    let mut loops = 0_usize;
    while !cur_done {
        let (tn, _) = engine
            .trim_pool(&cx, 4, false)
            .into_result()
            .expect("trim resume");
        cur_done = tn.completed;
        loops += 1;
        assert!(loops < 32);
    }

    // Case B: Non-discard device (`FaultableMemberDevice::supports_discard() == false`)
    // cleanly reports `unsupported_members == 1` without weakening durability!
    let plain_dev = FaultableMemberDevice::new(vec![0_u8; 12 * 1024 * 1024]);
    let rep2 = create_pool_on_devices(
        &cx,
        vec![Box::new(plain_dev.clone())],
        &ZfsPoolCreateSpec::single_leaf("trim_nosup_pool", pool_guid + 1),
    )
    .unwrap();
    let mut engine2 = ZfsTransactionEngine::from_devices(
        &cx,
        vec![Box::new(plain_dev)],
        default_write_opts(pool_guid + 1, rep2.initial_slot),
    )
    .unwrap();
    let (nosup, _) = engine2
        .trim_pool(&cx, 16, false)
        .into_result()
        .expect("trim on non-discard device must report cleanly");
    assert_eq!(nosup.supported_members, 0);
    assert_eq!(nosup.unsupported_members, 1);
    assert!(nosup.completed);
}

#[test]
#[allow(clippy::too_many_lines)]
fn pool_trim_preserves_live_data_on_single_mirror_and_raidz() {
    let ts = Timestamp {
        seconds: 1_735_006_000,
        nanos: 0,
    };
    for (kind, members) in [
        (ZfsCreateVdevKind::Leaf, 1),
        (ZfsCreateVdevKind::Mirror { width: 2 }, 2),
        (
            ZfsCreateVdevKind::Raidz {
                parity: 1,
                width: 3,
            },
            3,
        ),
        (
            ZfsCreateVdevKind::Raidz {
                parity: 2,
                width: 4,
            },
            4,
        ),
        (
            ZfsCreateVdevKind::Raidz {
                parity: 3,
                width: 5,
            },
            5,
        ),
    ] {
        let cx = Cx::for_testing();
        let pool_guid = 0x7711_7700_0000_0000 + u64::try_from(members).unwrap();
        let mut devices: Vec<_> = (0..members)
            .map(|_| DiscardTrackingDevice::new(12 * 1024 * 1024 + 128 * 1024))
            .collect();
        let mut spec = ZfsPoolCreateSpec::single_leaf("trim_data_pool", pool_guid);
        spec.vdevs[0].kind = kind;
        let created = create_pool_on_devices(&cx, boxed_trim_devices(&devices), &spec).unwrap();
        // Physical supply order is independent of the native mirror/RAIDZ IDs.
        devices.rotate_left(1);
        let mut engine = open_trim_engine(&cx, &devices, pool_guid, created.initial_slot);
        let root = engine
            .open_read_objects(&cx)
            .unwrap()
            .zpl(&cx, &[])
            .unwrap()
            .root;
        let kept: Vec<_> = (0..512 * 1024)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        for (name, bytes) in [
            (b"erase.bin".as_slice(), vec![0x51; 512 * 1024]),
            (b"keep.bin".as_slice(), kept.clone()),
        ] {
            let (object, _) = engine
                .create_file(
                    &cx,
                    &[],
                    root,
                    name,
                    0o600,
                    0,
                    0,
                    ts,
                    ZfsDataChecksum::Fletcher4,
                )
                .into_result()
                .unwrap();
            engine
                .write_file_data(&cx, &[], object, 0, &bytes, ts, ZfsDataChecksum::Fletcher4)
                .into_result()
                .unwrap();
        }
        // A large early free extent overlaps later live RAIDZ physical rows if
        // logical top-level offsets are incorrectly broadcast to every child.
        engine
            .unlink_entry(&cx, &[], root, b"erase.bin", false, ts)
            .into_result()
            .unwrap();
        let unprotected: Vec<_> = devices
            .iter()
            .map(|device| device.inner.state.lock().unwrap().unprotected_io)
            .collect();
        let (report, token) = engine.trim_pool(&cx, 256, true).into_result().unwrap();
        assert!(report.completed);
        assert_eq!(report.supported_members, members);
        assert_eq!(report.unsupported_members, 0);
        assert!(report.bytes_trimmed > 0);
        let mut actual_bytes = 0;
        let mut actual_ranges = 0;
        for (index, device) in devices.iter().enumerate() {
            for (offset, len) in device.discarded_ranges() {
                assert!(offset >= DATA_OFFSET);
                assert!(offset + len <= label_offsets(device.len_bytes()).unwrap()[2]);
                assert!(len > 0 && len.is_multiple_of(4096));
                actual_ranges += 1;
                actual_bytes += len;
            }
            let state = device.inner.state.lock().unwrap();
            assert_eq!(state.protection_depth, 0);
            assert_eq!(state.unprotected_io, unprotected[index]);
        }
        assert_eq!(report.ranges_trimmed, actual_ranges);
        assert_eq!(report.bytes_trimmed, actual_bytes);
        assert_trimmed_pool_file(&cx, &devices, pool_guid, token.published_slot(), &kept);
    }
}

#[test]
fn pool_trim_routes_only_to_the_allocators_vdev_when_devices_are_shuffled() {
    let cx = Cx::for_testing();
    let pool_guid = 0x7711_7700_0000_0100;
    let devices = vec![
        DiscardTrackingDevice::new(12 * 1024 * 1024),
        DiscardTrackingDevice::new(12 * 1024 * 1024),
    ];
    let mut spec = ZfsPoolCreateSpec::single_leaf("trim_domain_pool", pool_guid);
    spec.vdevs.push(ZfsCreateVdevSpec {
        kind: ZfsCreateVdevKind::Leaf,
        alloc_class: AllocClass::Normal,
    });
    let created = create_pool_on_devices(&cx, boxed_trim_devices(&devices), &spec).unwrap();
    let canary_at = DATA_OFFSET + 4 * 1024 * 1024;
    let canary = vec![0x9D; 4096];
    devices[1]
        .write_all_at(&cx, ByteOffset(canary_at), &canary)
        .unwrap();
    devices[1].sync(&cx).unwrap();
    let supplied = [devices[1].clone(), devices[0].clone()];
    let mut engine = open_trim_engine(&cx, &supplied, pool_guid, created.initial_slot);
    let (report, _) = engine.trim_pool(&cx, 256, true).into_result().unwrap();
    assert!(report.completed);
    assert_eq!(report.supported_members, 1);
    assert_ne!(devices[0].discarded_ranges(), [] as [(u64, u64); 0]);
    assert_eq!(devices[1].discarded_ranges(), [] as [(u64, u64); 0]);
    let mut observed = vec![0; canary.len()];
    devices[1]
        .read_exact_at(&cx, ByteOffset(canary_at), &mut observed)
        .unwrap();
    assert_eq!(observed, canary);
}

#[test]
fn pool_trim_refuses_draid_and_uncertain_writers_before_discard() {
    let cx = Cx::for_testing();
    let pool_guid = 0x7711_7700_0000_0200;
    let devices: Vec<_> = (0..4)
        .map(|_| DiscardTrackingDevice::new(12 * 1024 * 1024))
        .collect();
    let mut spec = ZfsPoolCreateSpec::single_leaf("trim_draid_pool", pool_guid);
    spec.vdevs[0].kind = ZfsCreateVdevKind::Draid {
        ndata: 2,
        nparity: 1,
        children: 4,
        nspares: 1,
        ngroups: 1,
    };
    let created = create_pool_on_devices(&cx, boxed_trim_devices(&devices), &spec).unwrap();
    let mut engine = open_trim_engine(&cx, &devices, pool_guid, created.initial_slot);
    let before: Vec<_> = devices
        .iter()
        .map(|device| device.inner.durable_snapshot())
        .collect();
    let writes: Vec<_> = devices
        .iter()
        .map(|device| device.inner.write_calls())
        .collect();
    assert!(engine.trim_pool(&cx, 256, true).is_not_committed());
    for (index, device) in devices.iter().enumerate() {
        assert_eq!(device.discarded_ranges(), [] as [(u64, u64); 0]);
        assert_eq!(device.inner.durable_snapshot(), before[index]);
        assert_eq!(device.inner.write_calls(), writes[index]);
    }

    let plain_guid = pool_guid + 1;
    let plain = vec![DiscardTrackingDevice::new(12 * 1024 * 1024)];
    let created = create_pool_on_devices(
        &cx,
        boxed_trim_devices(&plain),
        &ZfsPoolCreateSpec::single_leaf("trim_uncertain_pool", plain_guid),
    )
    .unwrap();
    let mut engine = open_trim_engine(&cx, &plain, plain_guid, created.initial_slot);
    let root = engine
        .open_read_objects(&cx)
        .unwrap()
        .zpl(&cx, &[])
        .unwrap()
        .root;
    engine.with_fault_hook(|event| {
        if matches!(
            event.stage,
            ZfsPersistenceStage::UberblockBarrier { wave: 1, .. }
        ) {
            return Err(FfsError::Cancelled);
        }
        Ok(())
    });
    let result = engine.create_file(
        &cx,
        &[],
        root,
        b"uncertain.bin",
        0o600,
        0,
        0,
        Timestamp {
            seconds: 1_735_006_100,
            nanos: 0,
        },
        ZfsDataChecksum::Fletcher4,
    );
    assert!(matches!(result, ZfsTxOutcome::Uncertain { .. }));
    assert!(engine.requires_recovery());
    engine.clear_fault_hook();
    // This is an allowed device outcome: the newer root reached media even
    // though the owner retains its predecessor allocator after an uncertain ack.
    plain[0].inner.state.lock().unwrap().crash_flush_volatile();
    let durable = plain[0].inner.durable_snapshot();
    let writes = plain[0].inner.write_calls();
    assert!(engine.trim_pool(&cx, 256, true).is_not_committed());
    assert_eq!(plain[0].discarded_ranges(), [] as [(u64, u64); 0]);
    assert_eq!(plain[0].inner.write_calls(), writes);
    assert_eq!(plain[0].inner.durable_snapshot(), durable);
}

#[test]
#[allow(clippy::too_many_lines)]
fn pool_trim_cancellation_retry_preserves_checkpoint_owned_data() {
    let cx = Cx::for_testing();
    let pool_guid = 0x7711_7700_0000_0300;
    let devices = vec![DiscardTrackingDevice::new(12 * 1024 * 1024)];
    let created = create_pool_on_devices(
        &cx,
        boxed_trim_devices(&devices),
        &ZfsPoolCreateSpec::single_leaf("trim_checkpoint_pool", pool_guid),
    )
    .unwrap();
    let mut engine = open_trim_engine(&cx, &devices, pool_guid, created.initial_slot);
    let root = engine
        .open_read_objects(&cx)
        .unwrap()
        .zpl(&cx, &[])
        .unwrap()
        .root;
    let ts = Timestamp {
        seconds: 1_735_006_200,
        nanos: 0,
    };
    let (object, _) = engine
        .create_file(
            &cx,
            &[],
            root,
            b"keep.bin",
            0o600,
            0,
            0,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let original = vec![0x31; 256 * 1024];
    engine
        .write_file_data(
            &cx,
            &[],
            object,
            0,
            &original,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    engine.checkpoint_create(&cx).into_result().unwrap();
    let changed = vec![0xE3; original.len()];
    engine
        .write_file_data(
            &cx,
            &[],
            object,
            0,
            &changed,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    assert!(
        engine
            .checkpoint_status(&cx)
            .unwrap()
            .unwrap()
            .deferred_free_bytes
            > 0
    );
    let before_slot = engine.committed_slot();

    let cancelled = Cx::for_testing();
    cancelled.cancel_with(asupersync::types::CancelKind::User, Some("before TRIM"));
    assert!(engine.trim_pool(&cancelled, 256, true).is_not_committed());
    assert!(engine.trim_pool(&cx, 0, true).is_not_committed());
    assert_eq!(devices[0].discarded_ranges(), [] as [(u64, u64); 0]);

    engine.with_fault_hook(|event| {
        if matches!(event.stage, ZfsPersistenceStage::MosSpaceMapWrite { .. }) {
            return Err(FfsError::Cancelled);
        }
        Ok(())
    });
    assert!(matches!(
        engine.trim_pool(&cx, 256, true),
        ZfsTxOutcome::NotCommitted(FfsError::Cancelled)
    ));
    assert_ne!(devices[0].discarded_ranges(), [] as [(u64, u64); 0]);
    assert_eq!(engine.committed_slot(), before_slot);
    assert_eq!(devices[0].inner.state.lock().unwrap().protection_depth, 0);
    engine.clear_fault_hook();

    let durable = devices[0].inner.fresh_from_durable();
    let reopened = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&durable),
        default_write_opts(pool_guid, before_slot),
    )
    .unwrap();
    assert_eq!(
        read_zpl_bytes(
            &cx,
            &mut reopened.open_read_objects(&cx).unwrap(),
            &[],
            b"/keep.bin",
            changed.len()
        )
        .unwrap(),
        changed
    );
    // Failed progress publication leaves the old cursor reusable. Reissuing
    // the exact free-range scan must remain harmless and commit its new cursor.
    let (report, token) = engine.trim_pool(&cx, 256, false).into_result().unwrap();
    assert!(report.completed);
    let rewind_device = devices[0].inner.fresh_from_durable();
    let (_, rewind_token) = ZfsTransactionEngine::import_rewind_to_checkpoint(
        &cx,
        vec![leaf_from_dev(&cx, &rewind_device)],
        default_write_opts(pool_guid, token.published_slot()),
    )
    .unwrap()
    .into_result()
    .unwrap();
    let restored = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&rewind_device),
        default_write_opts(pool_guid, rewind_token.published_slot()),
    )
    .unwrap();
    assert_eq!(
        read_zpl_bytes(
            &cx,
            &mut restored.open_read_objects(&cx).unwrap(),
            &[],
            b"/keep.bin",
            original.len()
        )
        .unwrap(),
        original,
        "TRIM must retain blocks still owned by the native checkpoint"
    );
}

#[test]
fn checkpoint_metadata_retirements_survive_reopen_and_discard() {
    let cx = Cx::for_testing();
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        ashift: 12,
        ..PoolFixtureSpec::default()
    });
    let dev = FaultableMemberDevice::new(built.members[0].clone());
    let mut engine = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&dev),
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    let (created, token) = engine.checkpoint_create(&cx).into_result().unwrap();
    let before = engine.checkpoint_status(&cx).unwrap().unwrap();
    assert!(before.deferred_free_bytes > 0);
    assert_eq!(created, before);

    // The first checkpoint TXG already retires its predecessor's MOS root,
    // DNODE table, feature records and space maps. Every one must be durable in
    // the deferred-free record before the checkpoint is acknowledged.
    let reopened_dev = FaultableMemberDevice::new(dev.durable_snapshot());
    let mut reopened = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&reopened_dev),
        default_write_opts(built.pool_guid, token.published_slot()),
    )
    .unwrap();
    assert_eq!(
        reopened.checkpoint_status(&cx).unwrap().unwrap(),
        before,
        "reopening must retain all deferred metadata reclamation authority"
    );

    // Restart must not change how much storage discarding the checkpoint
    // reclaims. Compare independent engines over identical durable bytes.
    let (live_discard, live_token) = engine.checkpoint_discard(&cx).into_result().unwrap();
    let (reopened_discard, reopened_token) =
        reopened.checkpoint_discard(&cx).into_result().unwrap();
    assert_eq!(reopened_discard, live_discard);
    assert_eq!(live_discard.deferred_free_bytes, before.deferred_free_bytes);
    assert_eq!(reopened_token.committed_txg(), live_token.committed_txg());
    assert_eq!(reopened_dev.durable_snapshot(), dev.durable_snapshot());
}

#[test]
#[allow(clippy::too_many_lines)]
fn checkpoint_foreground_frees_preserve_scan_and_trim_state_after_restart() {
    let cx = Cx::for_testing();
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        ashift: 12,
        ..PoolFixtureSpec::default()
    });
    let dev = FaultableMemberDevice::new(built.members[0].clone());
    let mut engine = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&dev),
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    let ts = Timestamp {
        seconds: 1_735_004_000,
        nanos: 0,
    };
    let parent = vec![b"data".to_vec()];
    let mut dataset = None;
    for index in 0..4 {
        let name = format!("child{index}").into_bytes();
        let (head, _) = engine
            .create_dataset(&cx, &parent, &name, &[], ts)
            .into_result()
            .unwrap();
        if head / (DNODE_BLOCK_BYTES / DNODE_BYTES) as u64 == 1 {
            dataset = Some(vec![b"data".to_vec(), name]);
            break;
        }
    }
    // Regression for the old contains_key(&1) test: dirty-map keys identify
    // DNODE-table blocks, not MOS object numbers. This head lives in block 1.
    let dataset = dataset.expect("fixture must exercise MOS DNODE-table block 1");
    // A newly created dataset has its own root identity. Object 2 belongs to
    // its native delete queue, even though the seed dataset uses 2 for ROOT.
    let root = {
        let mut mos = engine.open_read_objects(&cx).unwrap();
        mos.zpl(&cx, &dataset).unwrap().resolve(&cx, b"/").unwrap()
    };
    let (file, _) = engine
        .create_file(
            &cx,
            &dataset,
            root,
            b"data.bin",
            0o644,
            0,
            0,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    engine
        .write_file_data(
            &cx,
            &dataset,
            file,
            0,
            &vec![0x51; 40_960],
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    engine.checkpoint_create(&cx).into_result().unwrap();
    let original_checkpoint = engine.checkpoint_status(&cx).unwrap().unwrap();
    let changed = vec![0xA3; 40_960];
    engine
        .write_file_data(
            &cx,
            &dataset,
            file,
            0,
            &changed,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let before = engine.checkpoint_status(&cx).unwrap().unwrap();
    assert!(before.deferred_free_bytes > original_checkpoint.deferred_free_bytes);

    // Both operations edit MOS directory object 1 while checkpoint bookkeeping
    // edits the same object. All entries must survive the same native TXG.
    let (report, _) = engine
        .scrub_start(
            &cx,
            ZfsScanLimits {
                max_blocks_per_txg: 1,
            },
        )
        .into_result()
        .unwrap();
    assert!(report.checkpoint_only_blocks_excluded);
    let scan = engine.scan_status(&cx).unwrap().unwrap();
    assert_eq!(scan.state, DslScanState::Scanning);
    engine.trim_pool(&cx, 4, false).into_result().unwrap();
    let slot = engine.committed_slot();
    let expected_checkpoint = engine.checkpoint_status(&cx).unwrap().unwrap();
    let mut mos = engine.open_read_objects(&cx).unwrap();
    let expected_directory = mos.zap_values(&cx, 1).unwrap();
    let trim = expected_directory
        .iter()
        .find(|row| row.name == b"vdev_trim_progress")
        .expect("trim progress must be persisted")
        .values
        .clone();

    let restarted_dev = FaultableMemberDevice::new(dev.durable_snapshot());
    let mut restarted = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&restarted_dev),
        default_write_opts(built.pool_guid, slot),
    )
    .unwrap();
    assert_eq!(
        restarted.checkpoint_status(&cx).unwrap().unwrap(),
        expected_checkpoint
    );
    assert_eq!(restarted.scan_status(&cx).unwrap().unwrap(), scan);
    let mut mos = restarted.open_read_objects(&cx).unwrap();
    let directory = mos.zap_values(&cx, 1).unwrap();
    assert_eq!(
        directory
            .iter()
            .find(|row| row.name == b"vdev_trim_progress")
            .unwrap()
            .values,
        trim
    );
    assert_eq!(
        read_zpl_bytes(&cx, &mut mos, &dataset, b"/data.bin", changed.len()).unwrap(),
        changed
    );
    let (discarded, _) = restarted.checkpoint_discard(&cx).into_result().unwrap();
    assert_eq!(
        discarded.deferred_free_bytes,
        expected_checkpoint.deferred_free_bytes
    );
    assert_eq!(restarted.scan_status(&cx).unwrap().unwrap(), scan);
    let (report, _) = restarted
        .scrub_resume(&cx, ZfsScanLimits::default())
        .into_result()
        .unwrap();
    assert!(report.completed);
    assert!(!report.checkpoint_only_blocks_excluded);
    assert_pool_scrub_and_allocation_clean(&cx, &[restarted_dev], built.pool_guid, None);
}

#[test]
#[allow(clippy::too_many_lines)]
fn pool_checkpoint_create_deferred_free_rewind_discard_and_crash_cuts() {
    let cx = Cx::for_testing();
    let ts = Timestamp {
        seconds: 1_735_004_000,
        nanos: 0,
    };
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        mirror_width: 1,
        ashift: 12,
        image_bytes: 16 * 1024 * 1024,
        ..PoolFixtureSpec::default()
    });
    let dev = FaultableMemberDevice::new(built.members[0].clone());
    let mut engine = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&dev),
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();

    // Seed pre-checkpoint file (`before.txt`).
    let (fid, _) = engine
        .create_file(
            &cx,
            &[b"data".to_vec()],
            2,
            b"before.txt",
            0o644,
            0,
            0,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let before_bytes = b"pre-checkpoint-immutable-truth\n";
    let (_, pre_tok) = engine
        .write_file_data(
            &cx,
            &[b"data".to_vec()],
            fid,
            0,
            before_bytes,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();

    // Negative control: discarding when no checkpoint exists is refused!
    assert!(engine.checkpoint_discard(&cx).is_not_committed());

    // 1. Create pool-wide checkpoint!
    let (ckpt_info, _) = engine
        .checkpoint_create(&cx)
        .into_result()
        .expect("checkpoint_create");
    assert!(ckpt_info.active);
    assert_eq!(ckpt_info.checkpoint_txg, pre_tok.committed_txg());

    // Negative control: creating a second checkpoint while active is refused!
    assert!(engine.checkpoint_create(&cx).is_not_committed());

    // 2. Perform post-checkpoint writes & overwrite `before.txt` -> retires pre-checkpoint blocks
    //    into deferred checkpoint space (`vdev_checkpoint_sm`) instead of overwriting them!
    engine
        .write_file_data(
            &cx,
            &[b"data".to_vec()],
            fid,
            0,
            b"POST-CHECKPOINT-MUTATED-BYTES!!\n",
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let (after_id, _) = engine
        .create_file(
            &cx,
            &[b"data".to_vec()],
            2,
            b"after.txt",
            0o644,
            0,
            0,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let (_, post_tok) = engine
        .write_file_data(
            &cx,
            &[b"data".to_vec()],
            after_id,
            0,
            b"only-exists-after-checkpoint",
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();

    let status = engine
        .checkpoint_status(&cx)
        .unwrap()
        .expect("checkpoint active");
    assert!(
        status.deferred_free_bytes > 0,
        "pre-checkpoint frees must be deferred"
    );

    // Clone durable media for BOTH rewind and discard verification paths!
    let post_ckpt_bytes = dev.durable_snapshot();

    // Path A: Monotonic Rewind (`import_rewind_to_checkpoint`) restores pre-checkpoint world!
    let rewind_dev = FaultableMemberDevice::new(post_ckpt_bytes.clone());
    let (rw_rep, rw_tok) = ZfsTransactionEngine::import_rewind_to_checkpoint(
        &cx,
        vec![leaf_from_dev(&cx, &rewind_dev)],
        default_write_opts(built.pool_guid, post_tok.published_slot()),
    )
    .expect("import_rewind_to_checkpoint must succeed")
    .into_result()
    .expect("rewind must commit");
    assert_eq!(rw_rep.rewound_to_txg, pre_tok.committed_txg());
    assert_eq!(rw_rep.published_txg, post_tok.committed_txg() + 1);

    let rw_pool = Pool::from_leaves(vec![leaf_from_dev(&cx, &rewind_dev)]).unwrap();
    let mut rw_mos = rw_pool
        .objects(&cx, 0, rw_tok.published_slot(), built.pool_guid)
        .unwrap();
    assert_eq!(
        read_zpl_bytes(
            &cx,
            &mut rw_mos,
            &[b"data".to_vec()],
            b"/before.txt",
            before_bytes.len(),
        )
        .unwrap(),
        before_bytes,
        "rewound pool must restore exact pre-checkpoint file bytes"
    );
    assert!(
        read_zpl_bytes(&cx, &mut rw_mos, &[b"data".to_vec()], b"/after.txt", 16).is_err(),
        "post-checkpoint file must disappear after checkpoint rewind"
    );

    // Path B: Reopen fresh engine on post-checkpoint snapshot & discard checkpoint!
    let discard_dev = FaultableMemberDevice::new(post_ckpt_bytes);
    let mut discard_engine = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&discard_dev),
        default_write_opts(built.pool_guid, post_tok.published_slot()),
    )
    .unwrap();
    let (disc_info, disc_tok) = discard_engine
        .checkpoint_discard(&cx)
        .into_result()
        .expect("checkpoint_discard after reopen must reclaim deferred frees");
    assert!(!disc_info.active);
    assert!(
        disc_info.deferred_free_bytes > 0,
        "discard must reclaim deferred pre-checkpoint bytes persisted across reopen"
    );
    assert!(discard_engine.checkpoint_status(&cx).unwrap().is_none());

    let disc_pool = Pool::from_leaves(vec![leaf_from_dev(&cx, &discard_dev)]).unwrap();
    let mut disc_mos = disc_pool
        .objects(&cx, 0, disc_tok.published_slot(), built.pool_guid)
        .unwrap();
    assert_eq!(
        read_zpl_bytes(&cx, &mut disc_mos, &[b"data".to_vec()], b"/after.txt", 28).unwrap(),
        b"only-exists-after-checkpoint"
    );

    // Negative control: cancelled Cx fails closed without committing!
    let cancel_cx = Cx::for_testing();
    cancel_cx.cancel_with(asupersync::types::CancelKind::User, Some("test-cancel"));
    assert!(
        discard_engine
            .checkpoint_create(&cancel_cx)
            .is_not_committed()
    );
}

#[test]
fn created_pool_root_dataset_tracks_used_breakdown_across_writes_and_snapshots() {
    let cx = Cx::for_testing();
    let ts = Timestamp {
        seconds: 1_735_005_000,
        nanos: 0,
    };
    let dev = FaultableMemberDevice::new(vec![0_u8; 64 * 1024 * 1024]);
    let pool_guid = 0x5A46_535F_524F_4F54;
    let spec = ZfsPoolCreateSpec::single_leaf("rootbrk", pool_guid);
    let rep = create_pool_on_devices(&cx, vec![Box::new(dev.clone())], &spec)
        .expect("create 64 MiB single-leaf pool");
    let mut engine = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&dev),
        default_write_opts(pool_guid, rep.initial_slot),
    )
    .expect("open freshly formatted pool");

    let read_dir_breakdown = |eng: &ZfsTransactionEngine, dir_obj: u64| -> (u64, u64, u64, u64) {
        let mut mos = eng.open_read_objects(&cx).unwrap();
        let dn = mos.object(&cx, dir_obj).unwrap();
        let ord = dn.order();
        let b = dn.bonus();
        let used = ord.u64(b, 40).unwrap();
        let flags = ord.u64(b, 96).unwrap();
        let head = ord.u64(b, 104).unwrap();
        let snap = ord.u64(b, 112).unwrap();
        (used, flags, head, snap)
    };

    let (init_used, init_flags, init_head, init_snap) = read_dir_breakdown(&engine, 2);
    assert_ne!(
        init_flags & 0x1,
        0,
        "newly created root dsl_dir must set DD_FLAG_USED_BREAKDOWN"
    );
    assert!(init_used > 0, "root dataset must account initial ZPL bytes");
    assert_eq!(
        init_head, init_used,
        "initial DD_USED_HEAD must equal dd_used_bytes"
    );
    assert_eq!(init_snap, 0);

    let root_dir = 5_u64;
    let (fid, _) = engine
        .create_file(
            &cx,
            &[],
            root_dir,
            b"payload.bin",
            0o644,
            0,
            0,
            ts,
            ZfsDataChecksum::Sha256,
        )
        .into_result()
        .expect("create root dataset file");
    let payload_v1: Vec<u8> = (0_u32..4096)
        .flat_map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    engine
        .write_file_data(&cx, &[], fid, 0, &payload_v1, ts, ZfsDataChecksum::Sha256)
        .into_result()
        .expect("write 16 KiB to root dataset");
    engine
        .create_snapshot(&cx, &[], b"snap1", ts)
        .into_result()
        .expect("snapshot root dataset");
    // Overwrite and shrink to exercise negative `ref_delta` against DD_USED_HEAD
    // while retaining the pre-snapshot blocks in DD_USED_SNAP.
    engine
        .write_file_data(
            &cx,
            &[],
            fid,
            0,
            b"tiny-after-snap",
            ts,
            ZfsDataChecksum::Sha256,
        )
        .into_result()
        .expect("overwrite root file after snapshot");
    engine
        .truncate_file(&cx, &[], fid, 15, ts, ZfsDataChecksum::Sha256)
        .into_result()
        .expect("truncate root file after snapshot");

    let (post_used, post_flags, post_head, post_snap) = read_dir_breakdown(&engine, 2);
    assert_ne!(post_flags & 0x1, 0);
    assert!(
        post_snap > 0,
        "retained pre-snapshot blocks must move into DD_USED_SNAP"
    );
    assert_eq!(
        post_head + post_snap,
        post_used,
        "root dsl_dir breakdown must sum to dd_used_bytes"
    );
    let mos = engine.open_read_objects(&cx).unwrap();
    assert!(mos.scrub(&cx, ScrubLimits::default()).unwrap().is_clean());
    let _ = mos
        .allocation(&cx, AllocationLimits::default())
        .expect("clean allocation after root dataset breakdown updates");
}

#[test]
#[allow(clippy::too_many_lines)]
fn clone_with_own_snapshot_cow_of_origin_block_preserves_head_and_snap_breakdown() {
    let cx = Cx::for_testing();
    let ts = Timestamp {
        seconds: 1_735_006_000,
        nanos: 0,
    };
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        mirror_width: 1,
        ashift: 12,
        image_bytes: 32 * 1024 * 1024,
        ..PoolFixtureSpec::default()
    });
    let dev = FaultableMemberDevice::new(built.members[0].clone());
    let mut engine = open_engine_on_devices(
        &cx,
        std::slice::from_ref(&dev),
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .expect("open clean pool");

    let data_ds = vec![b"data".to_vec()];
    let clone_ds = vec![b"data".to_vec(), b"fork".to_vec()];

    // Seed a 64 KiB file in origin dataset `data`, then snapshot `data@origin`.
    let (origin_fid, _) = engine
        .create_file(
            &cx,
            &data_ds,
            2,
            b"origin.bin",
            0o644,
            0,
            0,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .expect("create origin.bin");
    let big_origin: Vec<u8> = (0_u32..16_384)
        .flat_map(|i| {
            i.wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223)
                .to_le_bytes()
        })
        .collect();
    engine
        .write_file_data(
            &cx,
            &data_ds,
            origin_fid,
            0,
            &big_origin,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .expect("write 64 KiB origin.bin");
    engine
        .create_snapshot(&cx, &data_ds, b"origin", ts)
        .into_result()
        .expect("snapshot data@origin");

    // Clone `data@origin` -> `data/fork`, add a small 4 KiB clone-owned file,
    // and take the clone's OWN snapshot `data/fork@c1` (`prev_snap_obj != dd_origin_obj`).
    engine
        .create_clone(&cx, &data_ds, b"origin", &data_ds, b"fork", &[], ts)
        .into_result()
        .expect("create_clone data/fork");
    let (clone_fid, _) = engine
        .create_file(
            &cx,
            &clone_ds,
            2,
            b"clone_only.bin",
            0o644,
            0,
            0,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .expect("create clone_only.bin");
    engine
        .write_file_data(
            &cx,
            &clone_ds,
            clone_fid,
            0,
            &vec![0xAB; 4096],
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .expect("write clone_only.bin");
    engine
        .create_snapshot(&cx, &clone_ds, b"c1", ts)
        .into_result()
        .expect("snapshot data/fork@c1");

    let clone_dir_obj = {
        let mut mos = engine.open_read_objects(&cx).unwrap();
        let root_dd = mos.object(&cx, 2).unwrap();
        let root_cz = root_dd.order().u64(root_dd.bonus(), 32).unwrap();
        let parent_dir_obj = mos
            .zap(&cx, root_cz)
            .unwrap()
            .into_iter()
            .find(|e| e.name == b"data")
            .unwrap()
            .value;
        let parent_dir_dnode = mos.object(&cx, parent_dir_obj).unwrap();
        let parent_child_zap = parent_dir_dnode
            .order()
            .u64(parent_dir_dnode.bonus(), 32)
            .unwrap();
        mos.zap(&cx, parent_child_zap)
            .unwrap()
            .into_iter()
            .find(|e| e.name == b"fork")
            .unwrap()
            .value
    };

    let read_clone_breakdown = |eng: &ZfsTransactionEngine| -> (u64, u64, u64, u64) {
        let mut mos = eng.open_read_objects(&cx).unwrap();
        let dn = mos.object(&cx, clone_dir_obj).unwrap();
        let ord = dn.order();
        let b = dn.bonus();
        (
            ord.u64(b, 40).unwrap(),
            ord.u64(b, 96).unwrap(),
            ord.u64(b, 104).unwrap(),
            ord.u64(b, 112).unwrap(),
        )
    };

    let (used_at_c1, flags_at_c1, head_at_c1, snap_at_c1) = read_clone_breakdown(&engine);
    assert_ne!(flags_at_c1 & 0x1, 0);
    assert_eq!(snap_at_c1, 0);
    assert_eq!(head_at_c1, used_at_c1);
    assert!(
        used_at_c1 > 0 && used_at_c1 < u64::try_from(big_origin.len()).unwrap(),
        "clone bytes at c1 ({used_at_c1}) must be strictly smaller than 64 KiB origin file so retiring origin.bin would underflow DD_USED_HEAD if misattributed"
    );

    // Now COW & delete the 64 KiB origin file (birth <= origin_txg) AFTER `clone@c1`,
    // and also overwrite the 4 KiB clone-owned file (origin_txg < birth <= c1_txg).
    // Previously `stage_head_space` debited the 64 KiB origin block from `DD_USED_HEAD`
    // (causing underflow) and misattributed it to `DD_USED_SNAP`.
    engine
        .write_file_data(
            &cx,
            &clone_ds,
            origin_fid,
            0,
            b"shrunk-origin",
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .expect("COW origin.bin in clone after own snapshot");
    engine
        .truncate_file(
            &cx,
            &clone_ds,
            origin_fid,
            13,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .expect("truncate origin.bin in clone after own snapshot");
    engine
        .unlink_entry(&cx, &clone_ds, 2, b"origin.bin", false, ts)
        .into_result()
        .expect("unlink origin.bin in clone after own snapshot");
    engine
        .write_file_data(
            &cx,
            &clone_ds,
            clone_fid,
            0,
            &vec![0xCD; 4096],
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .expect("overwrite clone_only.bin after c1");

    let (used_with_c1, flags_with_c1, head_with_c1, snap_with_c1) = read_clone_breakdown(&engine);
    assert_ne!(flags_with_c1 & 0x1, 0);
    assert_eq!(
        head_with_c1 + snap_with_c1,
        used_with_c1,
        "clone DD_USED_HEAD + DD_USED_SNAP must equal dd_used_bytes"
    );
    assert!(
        snap_with_c1 > 0 && snap_with_c1 <= used_at_c1,
        "clone DD_USED_SNAP ({snap_with_c1}) must hold only clone@c1's own retired blocks (<= used_at_c1={used_at_c1}), not the 64 KiB origin file"
    );

    // Destroying `data/fork@c1` must return `DD_USED_SNAP` cleanly to 0 while
    // keeping origin's `data@origin` blocks intact.
    engine
        .destroy_snapshot(&cx, &clone_ds, b"c1", false)
        .into_result()
        .expect("destroy data/fork@c1");
    let (used_after, _, head_after, snap_after) = read_clone_breakdown(&engine);
    assert_eq!(
        snap_after, 0,
        "destroying the clone's sole snapshot must drain DD_USED_SNAP to exactly 0"
    );
    assert_eq!(head_after, used_after);

    let mut mos = engine.open_read_objects(&cx).unwrap();
    let mut origin_snap = mos.zpl_snapshot(&cx, &data_ds, b"origin").unwrap();
    assert_eq!(
        origin_snap
            .read(&cx, origin_fid, 0, big_origin.len())
            .unwrap(),
        big_origin,
        "origin@origin payload must remain byte-identical"
    );
    assert!(mos.scrub(&cx, ScrubLimits::default()).unwrap().is_clean());
    let _ = mos
        .allocation(&cx, AllocationLimits::default())
        .expect("clean allocation after clone snapshot destroy");
}

fn scan_routing_fixture(
    cx: &Cx,
    pool_guid: u64,
    kinds: Vec<ZfsCreateVdevKind>,
) -> (Vec<FaultableMemberDevice>, ZfsTransactionEngine) {
    let count: usize = kinds
        .iter()
        .map(|kind| match kind {
            ZfsCreateVdevKind::Leaf => 1,
            ZfsCreateVdevKind::Mirror { width } | ZfsCreateVdevKind::Raidz { width, .. } => *width,
            ZfsCreateVdevKind::Draid { children, .. } => *children,
        })
        .sum();
    let mut devices: Vec<_> = (0..count)
        .map(|_| FaultableMemberDevice::new(vec![0_u8; 12 * 1024 * 1024]))
        .collect();
    let boxed = devices
        .iter()
        .cloned()
        .map(|device| Box::new(device) as Box<dyn ByteDevice>)
        .collect();
    let created = create_pool_on_devices(
        cx,
        boxed,
        &ZfsPoolCreateSpec {
            pool_name: "scan_routes".to_owned(),
            pool_guid,
            ashift: 12,
            hostid: 0x4646_5331,
            hostname: "frankenfs-test".to_owned(),
            vdevs: kinds
                .into_iter()
                .map(|kind| ZfsCreateVdevSpec {
                    kind,
                    alloc_class: AllocClass::Normal,
                })
                .collect(),
            spare_count: 0,
            exported: true,
        },
    )
    .unwrap();
    // Native column IDs deliberately disagree with every supplied index.
    devices.rotate_right(1);
    let engine = open_engine_on_devices(
        cx,
        &devices,
        default_write_opts(pool_guid, created.initial_slot),
    )
    .unwrap();
    (devices, engine)
}

fn write_scan_routing_file(
    cx: &Cx,
    engine: &mut ZfsTransactionEngine,
) -> (Vec<u8>, Vec<(usize, u64, usize)>) {
    let mut random = 0x63A4_15B7_3972_8EC1_u64;
    let payload: Vec<u8> = (0..24_613)
        .map(|_| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            random.to_le_bytes()[0]
        })
        .collect();
    let timestamp = Timestamp {
        seconds: 1_735_050_000,
        nanos: 0,
    };
    let root = {
        let mut mos = engine.open_read_objects(cx).unwrap();
        mos.zpl(cx, &[]).unwrap().resolve(cx, b"/").unwrap()
    };
    let (file, _) = engine
        .create_file(
            cx,
            &[],
            root,
            b"scan.bin",
            0o644,
            0,
            0,
            timestamp,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let trace_start = engine.persistence_events().len();
    engine
        .write_file_data(
            cx,
            &[],
            file,
            0,
            &payload,
            timestamp,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let writes: Vec<_> = engine.persistence_events()[trace_start..]
        .iter()
        .filter_map(|event| match event.stage {
            ZfsPersistenceStage::ChildBlocksWrite { member_index } if event.bytes > 0 => {
                Some((member_index, event.offset, event.bytes))
            }
            _ => None,
        })
        .collect();
    assert!(
        !writes.is_empty(),
        "fixture must contain real native data blocks"
    );
    (payload, writes)
}

fn assert_scan_routing_reopen(
    cx: &Cx,
    devices: &[FaultableMemberDevice],
    pool_guid: u64,
    slot: usize,
    payload: &[u8],
) {
    let mut durable: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::fresh_from_durable)
        .collect();
    durable.reverse();
    let reopened = open_engine_on_devices(cx, &durable, default_write_opts(pool_guid, slot))
        .expect("scrub must leave a natively reopenable pool in another member order");
    let mut mos = reopened.open_read_objects(cx).unwrap();
    assert_eq!(
        read_zpl_bytes(cx, &mut mos, &[], b"/scan.bin", payload.len()).unwrap(),
        payload
    );
    assert!(mos.scrub(cx, ScrubLimits::default()).unwrap().is_clean());
    mos.allocation(cx, AllocationLimits::default()).unwrap();
}

#[test]
fn scrub_and_resilver_preserve_other_vdev_data_while_healing_native_mirror() {
    let cx = Cx::for_testing();
    for mirrored in [false, true] {
        let pool_guid = 0x5CA1_0001_0000_0000 + u64::from(mirrored);
        let kind = if mirrored {
            ZfsCreateVdevKind::Mirror { width: 2 }
        } else {
            ZfsCreateVdevKind::Leaf
        };
        let (devices, mut engine) =
            scan_routing_fixture(&cx, pool_guid, vec![kind, ZfsCreateVdevKind::Leaf]);
        let (payload, data_writes) = write_scan_routing_file(&cx, &mut engine);
        let &(member, offset, count) = data_writes.first().unwrap();
        assert_ne!(member, 0, "the unrelated vdev is supplied first");
        let mut original = vec![0_u8; count];
        devices[member]
            .read_exact_at(&cx, ByteOffset(offset), &mut original)
            .unwrap();

        // The same physical offset belongs to a different top-level allocation
        // domain. An incorrect pool-wide mirror repair destroys this canary.
        devices[0]
            .write_all_at(&cx, ByteOffset(offset), &vec![0xD3; count])
            .unwrap();
        devices[0].sync(&cx).unwrap();
        let unrelated_before = devices[0].durable_snapshot();
        let data_region = usize::try_from(DATA_OFFSET).unwrap()
            ..usize::try_from(label_offsets(devices[0].len_bytes()).unwrap()[2]).unwrap();

        for resilver in [false, true] {
            if mirrored {
                let mut damaged = original.clone();
                damaged[0] ^= 0xA5;
                devices[member]
                    .write_all_at(&cx, ByteOffset(offset), &damaged)
                    .unwrap();
                devices[member].sync(&cx).unwrap();
            }
            let unprotected: Vec<_> = devices
                .iter()
                .map(|device| device.state.lock().unwrap().unprotected_io)
                .collect();
            let trace_start = engine.persistence_events().len();
            let outcome = if resilver {
                engine.resilver_start(&cx, 0, ZfsScanLimits::default())
            } else {
                engine.scrub_start(&cx, ZfsScanLimits::default())
            };
            let (report, token) = outcome.into_result().unwrap();
            assert!(report.completed);
            assert_eq!(report.unrecoverable_errors, 0);
            assert_eq!(report.repair_unavailable_blocks, 0);
            assert_eq!(report.repaired_blocks > 0, mirrored);
            assert_eq!(
                &devices[0].durable_snapshot()[data_region.clone()],
                &unrelated_before[data_region.clone()],
                "scrub and resilver may not rewrite another vdev's allocation domain"
            );
            for event in &engine.persistence_events()[trace_start..] {
                if let ZfsPersistenceStage::ScanHealWrite { member_index } = event.stage {
                    assert_ne!(member_index, 0);
                }
            }
            let mut healed = vec![0_u8; count];
            devices[member]
                .read_exact_at(&cx, ByteOffset(offset), &mut healed)
                .unwrap();
            assert_eq!(healed, original);
            for (index, device) in devices.iter().enumerate() {
                let state = device.state.lock().unwrap();
                assert_eq!(state.unprotected_io, unprotected[index]);
                assert_eq!(state.protection_depth, 0);
            }
            assert_scan_routing_reopen(&cx, &devices, pool_guid, token.published_slot(), &payload);
        }
    }
}

#[test]
fn scrub_repairs_shuffled_raidz_and_draid_columns_in_native_child_order() {
    let cx = Cx::for_testing();
    for parity in 1..=3 {
        for distributed in [false, true] {
            let pool_guid =
                0x5CA1_0002_0000_0000 + 2 * u64::try_from(parity).unwrap() + u64::from(distributed);
            let kind = if distributed {
                ZfsCreateVdevKind::Draid {
                    ndata: 2,
                    nparity: parity,
                    children: parity + 3,
                    nspares: 1,
                    ngroups: 1,
                }
            } else {
                ZfsCreateVdevKind::Raidz {
                    parity,
                    width: parity + 2,
                }
            };
            let (devices, mut engine) = scan_routing_fixture(&cx, pool_guid, vec![kind]);
            let (payload, data_writes) = write_scan_routing_file(&cx, &mut engine);
            let expected: Vec<_> = data_writes
                .iter()
                .map(|&(member, offset, bytes)| {
                    let mut raw = vec![0_u8; bytes];
                    devices[member]
                        .read_exact_at(&cx, ByteOffset(offset), &mut raw)
                        .unwrap();
                    (member, offset, raw)
                })
                .collect();
            let (member, offset, original) = &expected[0];
            let mut damaged = original.clone();
            damaged[0] ^= 0xA7;
            devices[*member]
                .write_all_at(&cx, ByteOffset(*offset), &damaged)
                .unwrap();
            devices[*member].sync(&cx).unwrap();

            let (report, token) = engine
                .scrub_start(&cx, ZfsScanLimits::default())
                .into_result()
                .unwrap();
            assert!(report.completed);
            assert_eq!(report.unrecoverable_errors, 0);
            assert_eq!(report.repair_unavailable_blocks, 0);
            assert!(report.repaired_blocks > 0);
            for (member, offset, original) in expected {
                let mut raw = vec![0_u8; original.len()];
                devices[member]
                    .read_exact_at(&cx, ByteOffset(offset), &mut raw)
                    .unwrap();
                assert_eq!(
                    raw, original,
                    "native parity/data columns must be preserved"
                );
            }
            assert_scan_routing_reopen(&cx, &devices, pool_guid, token.published_slot(), &payload);
        }
    }
}

#[test]
fn scan_repair_faults_require_reopen_without_publishing_finished() {
    let cx = Cx::for_testing();
    // Stop before the repair barrier, cancel at that boundary, and fail a later
    // MOS write after the repaired bytes are already durable.
    for cut in 0_u64..3 {
        let pool_guid = 0x5CA1_0003_0000_0000 + cut;
        let (devices, mut engine) =
            scan_routing_fixture(&cx, pool_guid, vec![ZfsCreateVdevKind::Mirror { width: 2 }]);
        let (payload, data_writes) = write_scan_routing_file(&cx, &mut engine);
        let &(member, offset, count) = data_writes.first().unwrap();
        let mut original = vec![0_u8; count];
        devices[member]
            .read_exact_at(&cx, ByteOffset(offset), &mut original)
            .unwrap();
        let mut damaged = original.clone();
        damaged[0] ^= 0xBC;
        devices[member]
            .write_all_at(&cx, ByteOffset(offset), &damaged)
            .unwrap();
        devices[member].sync(&cx).unwrap();
        let previous_slot = engine.committed_slot();
        let previous_txg = engine.committed_txg();
        let previous_scan = engine.scan_status(&cx).unwrap();
        let trace_start = engine.persistence_events().len();
        engine.with_fault_hook(move |event| {
            let stop = if cut == 2 {
                matches!(event.stage, ZfsPersistenceStage::MosRootWrite { .. })
            } else {
                matches!(event.stage, ZfsPersistenceStage::ScanHealBarrier { .. })
            };
            if stop {
                if cut == 1 {
                    Err(FfsError::Cancelled)
                } else {
                    Err(FfsError::Io(std::io::Error::other(
                        "injected scan repair durability cut",
                    )))
                }
            } else {
                Ok(())
            }
        });

        let outcome = engine.scrub_start(&cx, ZfsScanLimits::default());
        assert!(outcome.is_not_committed());
        if cut == 1 {
            assert!(matches!(
                outcome,
                ZfsTxOutcome::NotCommitted(FfsError::Cancelled)
            ));
        }
        assert!(engine.requires_recovery());
        assert_eq!(engine.committed_txg(), previous_txg);
        assert_eq!(engine.committed_slot(), previous_slot);
        assert_eq!(engine.scan_status(&cx).unwrap(), previous_scan);
        let events = &engine.persistence_events()[trace_start..];
        assert!(
            events
                .iter()
                .any(|event| { matches!(event.stage, ZfsPersistenceStage::ScanHealWrite { .. }) })
        );
        assert!(
            events.iter().any(|event| {
                matches!(event.stage, ZfsPersistenceStage::ScanHealBarrier { .. })
            })
        );
        if cut == 2 {
            assert!(
                events.iter().any(|event| {
                    matches!(event.stage, ZfsPersistenceStage::MosRootWrite { .. })
                })
            );
        }
        assert!(!events.iter().any(|event| {
            matches!(
                event.stage,
                ZfsPersistenceStage::UberblockWrite { .. } | ZfsPersistenceStage::AckPublished
            )
        }));

        engine.clear_fault_hook();
        let after_failure: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::durable_snapshot)
            .collect();
        let trace_end = engine.persistence_events().len();
        assert!(
            engine
                .scrub_start(&cx, ZfsScanLimits::default())
                .is_not_committed()
        );
        assert_eq!(engine.persistence_events().len(), trace_end);
        for (device, durable) in devices.iter().zip(&after_failure) {
            assert_eq!(&device.durable_snapshot(), durable);
            assert_eq!(device.state.lock().unwrap().protection_depth, 0);
        }
        drop(engine);

        let durable: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let mut reopened =
            open_engine_on_devices(&cx, &durable, default_write_opts(pool_guid, previous_slot))
                .unwrap();
        let mut mos = reopened.open_read_objects(&cx).unwrap();
        assert_eq!(
            read_zpl_bytes(&cx, &mut mos, &[], b"/scan.bin", payload.len()).unwrap(),
            payload
        );
        let (report, token) = reopened
            .scrub_start(&cx, ZfsScanLimits::default())
            .into_result()
            .unwrap();
        assert!(report.completed);
        assert_eq!(report.unrecoverable_errors, 0);
        assert_eq!(report.repaired_blocks > 0, cut != 2);
        assert_scan_routing_reopen(&cx, &durable, pool_guid, token.published_slot(), &payload);
    }
}

#[test]
fn scan_checksum_failures_remain_reported_without_poisoning_or_false_healing() {
    let cx = Cx::for_testing();
    let pool_guid = 0x5CA1_0004_0000_0000;
    let (devices, mut engine) =
        scan_routing_fixture(&cx, pool_guid, vec![ZfsCreateVdevKind::Mirror { width: 2 }]);
    let (_, data_writes) = write_scan_routing_file(&cx, &mut engine);
    let &(_, offset, count) = data_writes.first().unwrap();
    let mut original = vec![0_u8; count];
    devices[0]
        .read_exact_at(&cx, ByteOffset(offset), &mut original)
        .unwrap();
    let mut damaged = original;
    damaged[0] ^= 0xDA;
    for device in &devices {
        device
            .write_all_at(&cx, ByteOffset(offset), &damaged)
            .unwrap();
        device.sync(&cx).unwrap();
    }
    let trace_start = engine.persistence_events().len();
    let (report, _) = engine
        .scrub_start(&cx, ZfsScanLimits::default())
        .into_result()
        .unwrap();
    assert!(report.completed);
    assert!(report.unrecoverable_errors > 0);
    assert_eq!(report.repaired_blocks, 0);
    assert_eq!(report.repair_unavailable_blocks, 0);
    assert!(!engine.requires_recovery());
    assert!(
        !engine.persistence_events()[trace_start..]
            .iter()
            .any(|event| matches!(event.stage, ZfsPersistenceStage::ScanHealWrite { .. }))
    );
    for device in &devices {
        let mut raw = vec![0_u8; count];
        device
            .read_exact_at(&cx, ByteOffset(offset), &mut raw)
            .unwrap();
        assert_eq!(raw, damaged);
        assert_eq!(device.state.lock().unwrap().protection_depth, 0);
    }
    let scan = engine.scan_status(&cx).unwrap().unwrap();
    assert_eq!(scan.state, DslScanState::Finished);
    assert_eq!(scan.errors, report.unrecoverable_errors);
}

fn scan_inventory_read_block(device: &FaultableMemberDevice, bp: &BlockPointer) -> Vec<u8> {
    let image = device.durable_snapshot();
    let dva = bp.regular_dvas().unwrap()[0];
    let start = usize::try_from(DATA_OFFSET + dva.offset).unwrap();
    bp.verify_physical(&image[start..start + bp.physical_bytes()])
        .unwrap();
    bp.decode(&image[start..start + bp.physical_bytes()])
        .unwrap()
}

fn scan_inventory_dataset_root(
    cx: &Cx,
    engine: &ZfsTransactionEngine,
    device: &FaultableMemberDevice,
    dataset: &[Vec<u8>],
    snapshot: Option<&[u8]>,
) -> (u64, BlockPointer, ObjectSet) {
    let mut mos = engine.open_read_objects(cx).unwrap();
    let object = if let Some(snapshot) = snapshot {
        mos.snapshots(cx, dataset)
            .unwrap()
            .into_iter()
            .find(|entry| entry.name == snapshot)
            .unwrap()
            .object
    } else {
        mos.datasets(cx)
            .unwrap()
            .into_iter()
            .find(|entry| entry.components == dataset)
            .unwrap()
            .head_object
    };
    let node = mos.object(cx, object).unwrap();
    let root = BlockPointer::parse(&node.bonus()[128..256], node.order()).unwrap();
    let os = ObjectSet::parse(
        &scan_inventory_read_block(device, &root),
        root.payload_order(),
    )
    .unwrap();
    (object, root, os)
}

#[test]
fn scan_inventory_heals_snapshot_only_payloads_after_live_rewrite() {
    let cx = Cx::for_testing();
    for resilver in [false, true] {
        let built = build_clean_zfs_pool(&PoolFixtureSpec {
            mirror_width: 2,
            ashift: 12,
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
        let dataset = vec![b"data".to_vec()];
        let timestamp = Timestamp {
            seconds: 1_735_060_000,
            nanos: 0,
        };
        let before: Vec<u8> = (0..16_384_u32)
            .map(|index| {
                index
                    .wrapping_mul(73)
                    .wrapping_add(index >> 5)
                    .to_le_bytes()[0]
            })
            .collect();
        let (file, _) = engine
            .create_file(
                &cx,
                &dataset,
                2,
                b"retained.bin",
                0o644,
                0,
                0,
                timestamp,
                ZfsDataChecksum::Fletcher4,
            )
            .into_result()
            .unwrap();
        engine
            .write_file_data(
                &cx,
                &dataset,
                file,
                0,
                &before,
                timestamp,
                ZfsDataChecksum::Fletcher4,
            )
            .into_result()
            .unwrap();
        let node = native_zpl_file_slot(&cx, &engine, &devices[0], &dataset, file).unwrap();
        let historical = native_plain_leaf_pointers(&devices[0], &node);
        assert_ne!(historical, [] as [ffs_ondisk::zfs::BlockPointer; 0]);
        engine
            .create_snapshot(&cx, &dataset, b"retained", timestamp)
            .into_result()
            .unwrap();
        let after = vec![0xB7; before.len()];
        engine
            .write_file_data(
                &cx,
                &dataset,
                file,
                0,
                &after,
                timestamp,
                ZfsDataChecksum::Fletcher4,
            )
            .into_result()
            .unwrap();
        let current = native_zpl_file_slot(&cx, &engine, &devices[0], &dataset, file).unwrap();
        let current = native_plain_leaf_pointers(&devices[0], &current);
        for bp in &historical {
            assert!(
                !current.contains(bp),
                "damaged blocks must belong only to the snapshot"
            );
            let at = usize::try_from(DATA_OFFSET + bp.regular_dvas().unwrap()[0].offset).unwrap();
            devices[1].state.lock().unwrap().durable[at + 17] ^= 0xA5;
        }
        let outcome = if resilver {
            engine.resilver_start(&cx, 0, ZfsScanLimits::default())
        } else {
            engine.scrub_start(&cx, ZfsScanLimits::default())
        };
        let (report, token) = outcome.into_result().unwrap();
        assert!(report.completed);
        assert_eq!(report.unrecoverable_errors, 0);
        assert!(!report.checkpoint_only_blocks_excluded);
        assert!(report.repaired_blocks >= historical.len() as u64);
        let good = devices[0].durable_snapshot();
        let healed = devices[1].durable_snapshot();
        for bp in &historical {
            let at = usize::try_from(DATA_OFFSET + bp.regular_dvas().unwrap()[0].offset).unwrap();
            assert_eq!(
                &healed[at..at + bp.physical_bytes()],
                &good[at..at + bp.physical_bytes()]
            );
        }
        let fresh: Vec<_> = devices
            .iter()
            .map(FaultableMemberDevice::fresh_from_durable)
            .collect();
        let reopened = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(built.pool_guid, token.published_slot()),
        )
        .unwrap();
        let mut mos = reopened.open_read_objects(&cx).unwrap();
        assert_eq!(
            read_zpl_bytes(&cx, &mut mos, &dataset, b"/retained.bin", after.len()).unwrap(),
            after
        );
        let mut snapshot = mos.zpl_snapshot(&cx, &dataset, b"retained").unwrap();
        let file = snapshot.resolve(&cx, b"/retained.bin").unwrap();
        assert_eq!(snapshot.read(&cx, file, 0, before.len()).unwrap(), before);
    }
}

#[test]
fn scan_inventory_single_block_resume_heals_roots_tables_and_embedded_accounting() {
    let cx = Cx::for_testing();
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        mirror_width: 2,
        ashift: 12,
        user_accounting: true,
        project_accounting: true,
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
    let dataset = vec![b"data".to_vec()];
    let (head, root, os) = scan_inventory_dataset_root(&cx, &engine, &devices[0], &dataset, None);
    assert_eq!(os.meta.levels(), 1);
    let mut expected = vec![
        ((head, 0, -1, 0), root.clone()),
        ((head, 0, 0, 0), os.meta.pointers()[0].clone()),
    ];
    for (offset, object) in [
        (ffs_ondisk::zfs_dmu::OBJSET_USERUSED_OFFSET, u64::MAX),
        (ffs_ondisk::zfs_dmu::OBJSET_GROUPUSED_OFFSET, u64::MAX - 1),
        (ffs_ondisk::zfs_dmu::OBJSET_PROJECTUSED_OFFSET, u64::MAX - 2),
    ] {
        let node = os
            .embedded_dnode(offset, root.payload_order())
            .unwrap()
            .unwrap();
        assert_eq!(node.levels(), 1);
        assert!(!node.pointers()[0].hole());
        expected.push(((head, object, 0, 0), node.pointers()[0].clone()));
    }
    let mut leaves = Vec::new();
    for device in &devices {
        leaves
            .push(Leaf::from_device(&cx, Box::new(device.clone()), 0, device.len_bytes()).unwrap());
    }
    let pool = Pool::from_wide_leaves(leaves).unwrap();
    let mos_root = pool
        .root(&cx, 0, built.initial_slot, built.pool_guid)
        .unwrap()
        .uberblock
        .root;
    expected.push(((0, 0, -1, 0), mos_root));
    for (_, bp) in &expected {
        let at = usize::try_from(DATA_OFFSET + bp.regular_dvas().unwrap()[0].offset).unwrap();
        devices[1].state.lock().unwrap().durable[at + 9] ^= 0x6D;
    }
    let initial_good = devices[0].durable_snapshot();
    let trace_start = engine.persistence_events().len();
    let mut seen = BTreeSet::new();
    let mut first = true;
    for chunk in 0..256 {
        let outcome = if first {
            first = false;
            engine.scrub_start(
                &cx,
                ZfsScanLimits {
                    max_blocks_per_txg: 1,
                },
            )
        } else {
            engine.scrub_resume(
                &cx,
                ZfsScanLimits {
                    max_blocks_per_txg: 1,
                },
            )
        };
        let (report, _) = outcome.into_result().unwrap();
        let bookmark = (
            report.bookmark_objset,
            report.bookmark_object,
            report.bookmark_level,
            report.bookmark_blkid,
        );
        if chunk == 0 {
            assert_eq!(
                bookmark,
                (0, 0, -1, 0),
                "the MOS ObjectSet root is independently scanned"
            );
            assert_eq!(report.repaired_blocks, 1);
            let bp = &expected.last().unwrap().1;
            let at = usize::try_from(DATA_OFFSET + bp.regular_dvas().unwrap()[0].offset).unwrap();
            assert_eq!(
                &devices[1].durable_snapshot()[at..at + bp.physical_bytes()],
                &initial_good[at..at + bp.physical_bytes()],
                "repair must reach durable media before the scan COW retires this root",
            );
        }
        seen.insert(bookmark);
        assert_eq!(report.unrecoverable_errors, 0);
        if report.completed {
            break;
        }
        assert!(chunk < 255, "one-block inventory resume must make progress");
    }
    let healed = devices[1].durable_snapshot();
    for (bookmark, bp) in &expected {
        assert!(
            seen.contains(bookmark),
            "missing native resume bookmark {bookmark:?}"
        );
        let at = usize::try_from(DATA_OFFSET + bp.regular_dvas().unwrap()[0].offset).unwrap();
        if bookmark.0 != 0 {
            assert_eq!(
                &healed[at..at + bp.physical_bytes()],
                &initial_good[at..at + bp.physical_bytes()]
            );
        }
        assert_eq!(
            engine.persistence_events()[trace_start..]
                .iter()
                .filter(|event| {
                    matches!(
                        event.stage,
                        ZfsPersistenceStage::ScanHealWrite { member_index: 1 }
                    ) && event.offset == at as u64
                })
                .count(),
            1,
            "each damaged physical block must be repaired exactly once"
        );
    }
    let fresh: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::fresh_from_durable)
        .collect();
    let reopened = open_engine_on_devices(
        &cx,
        &fresh,
        default_write_opts(built.pool_guid, engine.committed_slot()),
    )
    .unwrap();
    let mut mos = reopened.open_read_objects(&cx).unwrap();
    assert!(
        mos.scrub_dataset(&cx, &dataset, None, ScrubLimits::default())
            .unwrap()
            .is_clean()
    );
    mos.allocation(&cx, AllocationLimits::default()).unwrap();
}

#[derive(Clone)]
struct ScanInventoryReadFaultDevice {
    inner: FaultableMemberDevice,
    fault: Arc<Mutex<Option<(u64, usize, bool)>>>,
    hits: Arc<Mutex<usize>>,
}

impl ByteDevice for ScanInventoryReadFaultDevice {
    fn len_bytes(&self) -> u64 {
        self.inner.len_bytes()
    }

    fn read_exact_at(&self, cx: &Cx, offset: ByteOffset, out: &mut [u8]) -> Result<()> {
        if let Some((start, bytes, cancel)) = *self.fault.lock().unwrap()
            && offset.0 < start + bytes as u64
            && offset.0 + out.len() as u64 > start
        {
            *self.hits.lock().unwrap() += 1;
            return Err(if cancel {
                FfsError::Cancelled
            } else {
                FfsError::Io(std::io::Error::other("scan inventory metadata read failed"))
            });
        }
        self.inner.read_exact_at(cx, offset, out)
    }

    fn write_all_at(&self, cx: &Cx, offset: ByteOffset, bytes: &[u8]) -> Result<()> {
        self.inner.write_all_at(cx, offset, bytes)
    }

    fn sync(&self, cx: &Cx) -> Result<()> {
        self.inner.sync(cx)
    }

    fn begin_durability_commit(&self, cx: &Cx) -> Result<()> {
        self.inner.begin_durability_commit(cx)
    }

    fn complete_durability_commit(&self) {
        self.inner.complete_durability_commit();
    }

    fn abort_durability_commit(&self) {
        self.inner.abort_durability_commit();
    }
}

#[test]
fn scan_inventory_metadata_io_cancel_and_corruption_never_publish_partial_completion() {
    let cx = Cx::for_testing();
    let built = build_clean_zfs_pool(&PoolFixtureSpec {
        mirror_width: 2,
        ashift: 12,
        ..PoolFixtureSpec::default()
    });
    let devices: Vec<_> = built
        .members
        .into_iter()
        .map(FaultableMemberDevice::new)
        .collect();
    let mut seed = open_engine_on_devices(
        &cx,
        &devices,
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    let dataset = vec![b"data".to_vec()];
    let timestamp = Timestamp {
        seconds: 1_735_060_100,
        nanos: 0,
    };
    let (file, _) = seed
        .create_file(
            &cx,
            &dataset,
            2,
            b"indirect.bin",
            0o644,
            0,
            0,
            timestamp,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let data = vec![0xC7; 512 * 1024];
    seed.write_file_data(
        &cx,
        &dataset,
        file,
        0,
        &data,
        timestamp,
        ZfsDataChecksum::Fletcher4,
    )
    .into_result()
    .unwrap();
    let node = native_zpl_file_slot(&cx, &seed, &devices[0], &dataset, file).unwrap();
    assert!(
        node.levels() > 1,
        "fixture must force a real payload indirect tree"
    );
    let indirect = node.pointers().iter().find(|bp| !bp.hole()).unwrap();
    assert!(indirect.level() > 0);
    let offset = DATA_OFFSET + indirect.regular_dvas().unwrap()[0].offset;
    let size = indirect.physical_bytes();
    for failure in 0..3 {
        for resume in [false, true] {
            let fresh: Vec<_> = devices
                .iter()
                .map(FaultableMemberDevice::fresh_from_durable)
                .collect();
            let fault = Arc::new(Mutex::new(None));
            let hits = Arc::new(Mutex::new(0));
            let boxed: Vec<Box<dyn ByteDevice>> = fresh
                .iter()
                .cloned()
                .map(|inner| {
                    Box::new(ScanInventoryReadFaultDevice {
                        inner,
                        fault: fault.clone(),
                        hits: hits.clone(),
                    }) as Box<dyn ByteDevice>
                })
                .collect();
            let mut engine = ZfsTransactionEngine::from_devices(
                &cx,
                boxed,
                default_write_opts(built.pool_guid, seed.committed_slot()),
            )
            .unwrap();
            if resume {
                let (report, _) = engine
                    .scrub_start(
                        &cx,
                        ZfsScanLimits {
                            max_blocks_per_txg: 1,
                        },
                    )
                    .into_result()
                    .unwrap();
                assert!(!report.completed);
            }
            if failure == 2 {
                for device in &fresh {
                    device.state.lock().unwrap().durable[offset as usize + 13] ^= 0x93;
                }
            } else {
                *fault.lock().unwrap() = Some((offset, size, failure == 1));
            }
            let media: Vec<_> = fresh
                .iter()
                .map(FaultableMemberDevice::durable_snapshot)
                .collect();
            let writes: Vec<_> = fresh
                .iter()
                .map(FaultableMemberDevice::write_calls)
                .collect();
            let events = engine.persistence_events().len();
            let outcome = if resume {
                engine.scrub_resume(&cx, ZfsScanLimits::default())
            } else {
                engine.scrub_start(&cx, ZfsScanLimits::default())
            };
            match (failure, outcome) {
                (1, ZfsTxOutcome::NotCommitted(FfsError::Cancelled))
                | (0 | 2, ZfsTxOutcome::NotCommitted(_)) => {}
                (_, outcome) => panic!(
                    "incomplete metadata inventory must fail before scan publication: {outcome:?}"
                ),
            }
            assert!(!engine.requires_recovery(), "no repair was attempted");
            if failure < 2 {
                assert!(
                    *hits.lock().unwrap() > 0,
                    "the real metadata read must hit the injected failure"
                );
            }
            assert_eq!(engine.persistence_events().len(), events);
            for ((device, expected), writes) in fresh.iter().zip(media).zip(writes) {
                assert_eq!(device.durable_snapshot(), expected);
                assert_eq!(device.write_calls(), writes);
            }
            *fault.lock().unwrap() = None;
            let status = engine.scan_status(&cx).unwrap();
            if resume {
                assert_eq!(status.unwrap().state, DslScanState::Scanning);
            } else {
                assert!(status.is_none());
            }
        }
    }
}
