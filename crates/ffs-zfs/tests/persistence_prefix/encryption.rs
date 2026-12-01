//! Authenticated native ZFS encryption (`com.datto:encryption`), key/transform lifecycle,
//! inheritance, keyless scrubbing/destroy, immediate key revocation, tamper detection,
//! nonce uniqueness, and persistence-prefix fault-cut rollback integration tests.

use super::*;
use ffs_core::{FsOps, RequestScope, SetAttrRequest};
use ffs_ondisk::zfs::crypto::{
    DSL_CRYPTO_MAC, DSL_DATASET_IVSET_GUID, DSL_DIR_CRYPTO_KEY_OBJ, ZfsKeyFormat, ZioEncrypt,
    bp_crypt_iv, bp_crypt_salt, decrypt_dnode_block, decrypt_regular_block, encode_crypt_mac_words,
    encrypt_regular_block, verify_objset_macs,
};
use ffs_zfs::reader::dmu::properties::PropertyValue;
use ffs_zfs::{
    ZfsEncryptionCreateOptions, ZfsFs, ZfsKeyMaterial, ZfsKeyStatus, ZfsMountWriteOptions,
    ZfsPropertySetValue, ZfsRecvRequest, ZfsSendFrom, ZfsSendRequest, ZfsVolumeManager,
    ZfsXattrSetMode, ZfsZvolCreateOptions, ZvolAckKind, ZvolSyncPolicy, send_stream,
};
use std::collections::BTreeSet;
use std::io::Cursor;

const OBJSET_PORTABLE_MAC_OFFSET: usize = 720;
const OBJSET_LOCAL_MAC_OFFSET: usize = 752;
const NEW_ZPL_ROOT_OBJ: u64 = 3;

fn encryption_pool_spec(mirror_width: usize) -> PoolFixtureSpec {
    PoolFixtureSpec {
        mirror_width,
        ashift: 12,
        image_bytes: 32 * 1024 * 1024,
        deadlist_mode: DeadlistMode::NativeDeadlist,
        additional_read_features: vec![
            (b"com.datto:encryption", 0),
            (b"com.datto:bookmark_v2", 0),
            (b"org.freebsd:zstd_compress", 0),
        ],
        additional_write_features: vec![(b"com.delphix:bookmarks", 0)],
        ..PoolFixtureSpec::default()
    }
}

fn open_pool_objects(
    cx: &Cx,
    devs: &[FaultableMemberDevice],
    pool_guid: u64,
    slot: usize,
) -> ffs_zfs::Objects {
    let leaves: Vec<Leaf> = devs
        .iter()
        .cloned()
        .map(|d| {
            let len = d.len_bytes();
            Leaf::from_device(cx, Box::new(d), 0, len).unwrap()
        })
        .collect();
    let pool = Pool::from_leaves(leaves).unwrap();
    pool.objects(cx, 0, slot, pool_guid).unwrap()
}

fn hex_key_from_byte(seed: u8) -> String {
    let mut out = String::with_capacity(64);
    for i in 0..32_u8 {
        use std::fmt::Write as _;
        let _ = write!(out, "{:02x}", seed.wrapping_add(i.wrapping_mul(7)));
    }
    out
}

fn find_dva_physical_offset(dva: Dva) -> usize {
    usize::try_from(DATA_OFFSET + dva.offset).unwrap()
}

fn snapshot_ivset_guid(
    cx: &Cx,
    mos: &mut ffs_zfs::Objects,
    dataset: &[Vec<u8>],
    name: &[u8],
) -> u64 {
    let snapshot = mos
        .snapshots(cx, dataset)
        .unwrap()
        .into_iter()
        .find(|snapshot| snapshot.name == name)
        .unwrap();
    let guid = mos
        .zap(cx, snapshot.object)
        .unwrap()
        .into_iter()
        .find(|entry| entry.name == DSL_DATASET_IVSET_GUID)
        .unwrap()
        .value;
    assert_ne!(guid, 0);
    guid
}

#[test]
#[allow(clippy::too_many_lines)]
fn encrypted_zvol_key_unload_revokes_writeback_and_reload_requires_fresh_sessions() {
    let cx = Cx::for_testing();
    let timestamp = Timestamp {
        seconds: 1_736_500_001,
        nanos: 0,
    };
    let built = build_clean_zfs_pool(&encryption_pool_spec(1));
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
    let parent = vec![b"data".to_vec()];
    let root = vec![b"data".to_vec(), b"vault".to_vec()];
    let volume = vec![b"data".to_vec(), b"vault".to_vec(), b"disk0".to_vec()];
    let material = ZfsKeyMaterial::Raw([0xC7; 32]);
    engine
        .create_encrypted_dataset(
            &cx,
            &parent,
            b"vault",
            &[],
            &ZfsEncryptionCreateOptions {
                suite: ZioEncrypt::Aes256Gcm,
                key_material: Some(material.clone()),
                keylocation: Some(b"prompt".to_vec()),
                pbkdf2_iters: None,
                extra_entropy: b"zvol-session-revocation".to_vec(),
            },
            timestamp,
        )
        .into_result()
        .unwrap();
    engine
        .zvol_create(
            &cx,
            &root,
            b"disk0",
            &ZfsZvolCreateOptions {
                volsize: 64 * 1024,
                volblocksize: 4096,
                sparse: true,
                initial_props: Vec::new(),
                timestamp,
            },
        )
        .into_result()
        .unwrap();
    let committed = vec![0x31; 3 * 4096];
    engine
        .zvol_write_at(&cx, &volume, 0, &committed, ZfsDataChecksum::Sha256)
        .into_result()
        .unwrap();
    let (_, snapshot_token) = engine
        .zvol_snapshot(&cx, &volume, b"before", timestamp)
        .into_result()
        .unwrap();
    let crypto = engine.dataset_crypto_info(&cx, &volume).unwrap().unwrap();
    let keyring = engine.keyring().clone();
    let mut reader_mos = open_pool_objects(
        &cx,
        &devices,
        built.pool_guid,
        snapshot_token.published_slot(),
    )
    .with_keyring(keyring.clone());
    let mut volume_reader = reader_mos.zvol(&cx, &volume, None).unwrap();
    let mut snapshot_reader = reader_mos.zvol(&cx, &volume, Some(b"before")).unwrap();
    for reader in [&mut volume_reader, &mut snapshot_reader] {
        assert_eq!(reader.read(&cx, 0, 4096).unwrap(), committed[..4096]);
        assert_eq!(reader.read(&cx, 32 * 1024, 4096).unwrap(), vec![0; 4096]);
        assert_eq!(
            reader.seek_data_hole(&cx, 32 * 1024, false).unwrap(),
            32 * 1024
        );
    }
    // Keep an external reference alive: revocation must check current keyring
    // membership and identity, not merely whether the old allocation still exists.
    let original_key = keyring.get(crypto.encryption_root_ddobj).unwrap();
    let key_references = Arc::strong_count(&original_key);
    let manager = ZfsVolumeManager::new(engine);
    let mut session = manager
        .open_writable_session(
            &cx,
            &volume,
            ZvolSyncPolicy::FlushBarrier,
            true,
            ZfsDataChecksum::Sha256,
        )
        .unwrap();
    let snapshot = manager
        .open_readonly_session(&cx, &volume, Some(b"before"))
        .unwrap();
    assert_eq!(Arc::strong_count(&original_key), key_references);
    let before_txg = manager.committed_txg().unwrap();
    let before_writes: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::write_calls)
        .collect();
    let staged = vec![0xA7; 4096];
    assert_eq!(
        session.write_at(&cx, 0, &staged, false).unwrap().0,
        ZvolAckKind::StagedVolatile
    );
    session.discard(&cx, 4096, 4096).unwrap();
    let mut visible = vec![0; 8192];
    session.read_at(&cx, 0, &mut visible).unwrap();
    assert_eq!(&visible[..4096], staged);
    assert!(visible[4096..].iter().all(|byte| *byte == 0));

    assert!(keyring.unload_key(crypto.encryption_root_ddobj).unwrap());
    // Direct immutable ZVOL views cache their data dnode. Their sparse tail
    // lies beyond dn_maxblkid, so neither reads nor allocation seeks need a
    // physical/cache lookup there. Those shortcuts must still revoke access.
    for reader in [&mut volume_reader, &mut snapshot_reader] {
        for offset in [0, 32 * 1024] {
            assert!(matches!(
                reader.read(&cx, offset, 4096),
                Err(FfsError::PermissionDenied)
            ));
            for want_data in [false, true] {
                assert!(matches!(
                    reader.seek_data_hole(&cx, offset, want_data),
                    Err(FfsError::PermissionDenied)
                ));
            }
        }
        assert!(matches!(
            reader.read(&cx, 64 * 1024, 0),
            Err(FfsError::PermissionDenied)
        ));
        let mut scalar = [0xD9; 512];
        assert!(matches!(
            reader.read_exact_at(&cx, ByteOffset(32 * 1024), &mut scalar),
            Err(FfsError::PermissionDenied)
        ));
        assert_eq!(scalar, [0xD9; 512]);
        let mut first = [0xA5; 256];
        let mut second = [0x5A; 256];
        assert!(matches!(
            reader.read_vectored_exact_at(
                &cx,
                ByteOffset(32 * 1024),
                &mut [
                    std::io::IoSliceMut::new(&mut first),
                    std::io::IoSliceMut::new(&mut second),
                ],
            ),
            Err(FfsError::PermissionDenied)
        ));
        assert_eq!(first, [0xA5; 256]);
        assert_eq!(second, [0x5A; 256]);
    }
    // Both cached plaintext and staged holes previously bypassed native reads.
    for offset in [0, 4096, 8192] {
        let mut out = vec![0xD9; 4096];
        assert!(matches!(
            session.read_at(&cx, offset, &mut out),
            Err(FfsError::PermissionDenied)
        ));
        assert_eq!(out, vec![0xD9; 4096]);
    }
    for fua in [false, true] {
        assert!(matches!(
            session.write_at(&cx, 0, &staged, fua),
            Err(FfsError::PermissionDenied)
        ));
        assert!(matches!(
            session.discard_with_fua(&cx, 0, 4096, fua),
            Err(FfsError::PermissionDenied)
        ));
    }
    assert!(matches!(
        session.flush(&cx),
        Err(FfsError::PermissionDenied)
    ));
    let mut snapshot_bytes = vec![0xD9; 4096];
    assert!(matches!(
        snapshot.read_at(&cx, 0, &mut snapshot_bytes),
        Err(FfsError::PermissionDenied)
    ));
    assert_eq!(snapshot_bytes, vec![0xD9; 4096]);

    // Reloading identical key material does not resurrect revoked handles or
    // permit their pre-unload writeback data to reach stable storage.
    keyring.load_key(&crypto, &material).unwrap();
    // Immutable pinned views may read again once their key is available. They
    // never contain the writeback session's discarded, uncommitted buffers.
    for reader in [&mut volume_reader, &mut snapshot_reader] {
        assert_eq!(reader.read(&cx, 0, 4096).unwrap(), committed[..4096]);
        assert_eq!(reader.read(&cx, 32 * 1024, 4096).unwrap(), vec![0; 4096]);
        assert_eq!(
            reader.seek_data_hole(&cx, 32 * 1024, false).unwrap(),
            32 * 1024
        );
    }
    assert!(matches!(
        session.flush(&cx),
        Err(FfsError::PermissionDenied)
    ));
    assert!(matches!(
        session.read_at(&cx, 0, &mut snapshot_bytes),
        Err(FfsError::PermissionDenied)
    ));
    assert!(matches!(
        snapshot.read_at(&cx, 0, &mut snapshot_bytes),
        Err(FfsError::PermissionDenied)
    ));
    assert_eq!(snapshot_bytes, vec![0xD9; 4096]);
    assert_eq!(manager.committed_txg().unwrap(), before_txg);
    assert_eq!(
        devices
            .iter()
            .map(FaultableMemberDevice::write_calls)
            .collect::<Vec<_>>(),
        before_writes
    );
    drop(session);
    drop(snapshot);
    drop(original_key);

    let mut fresh = manager
        .open_writable_session(
            &cx,
            &volume,
            ZvolSyncPolicy::FlushBarrier,
            true,
            ZfsDataChecksum::Sha256,
        )
        .unwrap();
    let mut visible = vec![0; committed.len()];
    fresh.read_at(&cx, 0, &mut visible).unwrap();
    assert_eq!(visible, committed);
    let replacement = vec![0x53; 4096];
    assert_eq!(
        fresh.write_at(&cx, 0, &replacement, true).unwrap().0,
        ZvolAckKind::DurableTxg
    );
    drop(fresh);
    let slot = manager.committed_slot().unwrap();
    drop(manager.into_engine().unwrap());
    let recovered_devices: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::fresh_from_durable)
        .collect();
    let recovered = open_engine_on_devices(
        &cx,
        &recovered_devices,
        default_write_opts(built.pool_guid, slot),
    )
    .unwrap();
    recovered.load_key(&cx, &root, &material).unwrap();
    recovered
        .zvol_read_at(&cx, &volume, None, 0, &mut visible)
        .unwrap();
    assert_eq!(&visible[..4096], replacement);
    assert_eq!(&visible[4096..], &committed[4096..]);
    recovered
        .zvol_read_at(&cx, &volume, Some(b"before"), 0, &mut visible)
        .unwrap();
    assert_eq!(visible, committed);
}

#[test]
#[allow(clippy::too_many_lines)]
fn encrypted_snapshots_after_raw_receive_get_fresh_ivsets_and_replicate() {
    let cx = Cx::for_testing();
    let timestamp = Timestamp {
        seconds: 1_736_400_001,
        nanos: 0,
    };
    let material = ZfsKeyMaterial::Raw([0xC2; 32]);
    let source = vec![b"data".to_vec(), b"origin".to_vec()];
    let replica = vec![b"data".to_vec(), b"replica".to_vec()];
    let source_pool = build_clean_zfs_pool(&encryption_pool_spec(1));
    let source_devices: Vec<_> = source_pool
        .members
        .into_iter()
        .map(FaultableMemberDevice::new)
        .collect();
    let mut source_engine = open_engine_on_devices(
        &cx,
        &source_devices,
        default_write_opts(source_pool.pool_guid, source_pool.initial_slot),
    )
    .unwrap();
    source_engine
        .create_encrypted_dataset(
            &cx,
            &[b"data".to_vec()],
            b"origin",
            &[],
            &ZfsEncryptionCreateOptions {
                suite: ZioEncrypt::Aes256Gcm,
                key_material: Some(material.clone()),
                keylocation: Some(b"prompt".to_vec()),
                pbkdf2_iters: None,
                extra_entropy: b"snapshot-ivset-regression".to_vec(),
            },
            timestamp,
        )
        .into_result()
        .unwrap();
    source_engine.load_key(&cx, &source, &material).unwrap();
    let (object, _) = source_engine
        .create_file(
            &cx,
            &source,
            NEW_ZPL_ROOT_OBJ,
            b"replicated.bin",
            0o600,
            0,
            0,
            timestamp,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let original = vec![0x64; 8192];
    source_engine
        .write_file_data(
            &cx,
            &source,
            object,
            0,
            &original,
            timestamp,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    source_engine
        .create_snapshot(&cx, &source, b"first", timestamp)
        .into_result()
        .unwrap();
    let source_patch = b"source incremental change";
    let mut second = original.clone();
    second[17..17 + source_patch.len()].copy_from_slice(source_patch);
    source_engine
        .write_file_data(
            &cx,
            &source,
            object,
            17,
            source_patch,
            timestamp,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    source_engine
        .create_snapshot(&cx, &source, b"second", timestamp)
        .into_result()
        .unwrap();
    let mut source_view = open_pool_objects(
        &cx,
        &source_devices,
        source_pool.pool_guid,
        source_engine.committed_slot(),
    );
    let first_ivset = snapshot_ivset_guid(&cx, &mut source_view, &source, b"first");
    let second_ivset = snapshot_ivset_guid(&cx, &mut source_view, &source, b"second");
    assert_ne!(first_ivset, second_ivset);
    let mut full = Vec::new();
    let mut send = ZfsSendRequest::full(source.clone(), b"first".to_vec());
    send.raw = true;
    send_stream(&cx, &mut source_view, &send, &mut full).unwrap();
    let mut incremental = Vec::new();
    send.to_snapshot = b"second".to_vec();
    send.from = Some(ZfsSendFrom::Snapshot(b"first".to_vec()));
    send_stream(&cx, &mut source_view, &send, &mut incremental).unwrap();

    let replica_pool = build_clean_zfs_pool(&encryption_pool_spec(1));
    let replica_devices: Vec<_> = replica_pool
        .members
        .into_iter()
        .map(FaultableMemberDevice::new)
        .collect();
    let mut replica_engine = open_engine_on_devices(
        &cx,
        &replica_devices,
        default_write_opts(replica_pool.pool_guid, replica_pool.initial_slot),
    )
    .unwrap();
    let receive = ZfsRecvRequest::new(replica.clone());
    for stream in [&full, &incremental] {
        replica_engine
            .receive_stream(&cx, &receive, &mut Cursor::new(stream))
            .into_result()
            .unwrap();
    }
    // Snapshotting a locked replica must assign a fresh identity, even though
    // its received head still carries the first stream's older nonce domain.
    replica_engine
        .create_snapshot(&cx, &replica, b"locked-copy", timestamp)
        .into_result()
        .unwrap();
    let mut replica_view = replica_engine.open_read_objects(&cx).unwrap();
    assert_eq!(
        replica_view.key_status(&cx, &replica).unwrap(),
        ZfsKeyStatus::Unavailable
    );
    assert_eq!(
        snapshot_ivset_guid(&cx, &mut replica_view, &replica, b"first"),
        first_ivset
    );
    assert_eq!(
        snapshot_ivset_guid(&cx, &mut replica_view, &replica, b"second"),
        second_ivset
    );
    let locked_ivset = snapshot_ivset_guid(&cx, &mut replica_view, &replica, b"locked-copy");
    assert_ne!(locked_ivset, first_ivset);
    assert_ne!(locked_ivset, second_ivset);

    replica_engine.load_key(&cx, &replica, &material).unwrap();
    let local_patch = b"replica becomes the replication source";
    let mut expected = second.clone();
    expected[29..29 + local_patch.len()].copy_from_slice(local_patch);
    replica_engine
        .write_file_data(
            &cx,
            &replica,
            object,
            29,
            local_patch,
            timestamp,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    replica_engine
        .create_snapshot(&cx, &replica, b"local", timestamp)
        .into_result()
        .unwrap();
    let replica_slot = replica_engine.committed_slot();
    drop(replica_engine);
    let durable_replica: Vec<_> = replica_devices
        .iter()
        .map(FaultableMemberDevice::fresh_from_durable)
        .collect();
    let mut replica_view =
        open_pool_objects(&cx, &durable_replica, replica_pool.pool_guid, replica_slot);
    let local_ivset = snapshot_ivset_guid(&cx, &mut replica_view, &replica, b"local");
    for previous in [first_ivset, second_ivset, locked_ivset] {
        assert_ne!(local_ivset, previous);
    }
    let mut return_stream = Vec::new();
    let mut send_back = ZfsSendRequest::full(replica.clone(), b"local".to_vec());
    send_back.raw = true;
    send_back.from = Some(ZfsSendFrom::Snapshot(b"second".to_vec()));
    send_stream(&cx, &mut replica_view, &send_back, &mut return_stream).unwrap();
    source_engine
        .receive_stream(
            &cx,
            &ZfsRecvRequest::new(source.clone()),
            &mut Cursor::new(&return_stream),
        )
        .into_result()
        .unwrap();
    let mut source_view = source_engine.open_read_objects(&cx).unwrap();
    assert_eq!(
        snapshot_ivset_guid(&cx, &mut source_view, &source, b"local"),
        local_ivset
    );
    replica_view.load_key(&cx, &replica, &material).unwrap();
    for (view, dataset) in [(&mut source_view, &source), (&mut replica_view, &replica)] {
        assert_eq!(
            view.zpl_snapshot(&cx, dataset, b"local")
                .unwrap()
                .read(&cx, object, 0, expected.len() + 1)
                .unwrap(),
            expected
        );
        assert_eq!(
            view.zpl_snapshot(&cx, dataset, b"second")
                .unwrap()
                .read(&cx, object, 0, second.len() + 1)
                .unwrap(),
            second
        );
        assert!(
            view.scrub_dataset(&cx, dataset, None, ScrubLimits::default())
                .unwrap()
                .is_clean()
        );
    }
    assert_pool_scrub_and_allocation_clean(
        &cx,
        &source_devices,
        source_pool.pool_guid,
        Some(source_engine.committed_slot()),
    );
    assert_pool_scrub_and_allocation_clean(
        &cx,
        &durable_replica,
        replica_pool.pool_guid,
        Some(replica_slot),
    );
}

/// Read an encrypted file's `(os_bp, l1_bp, l0_bps)` directly from raw disk media bytes using
/// public `ffs_ondisk::zfs::crypto` primitives, verifying on-disk wire layout end-to-end.
fn inspect_raw_encrypted_file_bps(
    cx: &Cx,
    mos: &mut ffs_zfs::Objects,
    media: &[u8],
    ds: &[Vec<u8>],
    file_obj: u64,
) -> (BlockPointer, BlockPointer, Vec<BlockPointer>) {
    let ds_row = mos
        .datasets(cx)
        .unwrap()
        .into_iter()
        .find(|d| d.components == ds)
        .unwrap();
    let head_dn = mos.object(cx, ds_row.head_object).unwrap();
    let os_bp = BlockPointer::parse(&head_dn.bonus()[128..256], head_dn.order()).unwrap();
    assert!(os_bp.protected());
    let crypto = mos.dataset_crypto_info(cx, ds).unwrap().unwrap();
    let key = mos.keyring().get(crypto.encryption_root_ddobj).unwrap();

    let os_dva = os_bp.data_dvas().unwrap()[0];
    let os_off = find_dva_physical_offset(os_dva);
    let os_phys = &media[os_off..os_off + os_bp.physical_bytes()];
    let os_raw =
        ffs_ondisk::zfs::decompress(os_phys, os_bp.compression(), os_bp.logical_bytes()).unwrap();
    verify_objset_macs(&os_raw, os_bp.payload_order(), &key.hmac_key, key.version).unwrap();
    let os = ObjectSet::parse(&os_raw, os_bp.payload_order()).unwrap();

    let dnode_blk_bp = &os.meta.pointers()[0];
    assert!(dnode_blk_bp.is_encrypted());
    let dn_dva = dnode_blk_bp.data_dvas().unwrap()[0];
    let dn_off = find_dva_physical_offset(dn_dva);
    let dn_phys = &media[dn_off..dn_off + dnode_blk_bp.physical_bytes()];
    let dn_plain = decrypt_dnode_block(&key, dnode_blk_bp, dn_phys).unwrap();
    let file_slot = usize::try_from(file_obj).unwrap();
    let file_dn = ffs_ondisk::zfs_dmu::dnode_at(&dn_plain, file_slot, dnode_blk_bp.payload_order())
        .unwrap()
        .unwrap();
    assert!(file_dn.levels() >= 2, "expected L1 indirect block");

    let l1_bp = file_dn.pointers()[0].clone();
    assert!(l1_bp.protected() && !l1_bp.is_encrypted());
    let l1_dva = l1_bp.data_dvas().unwrap()[0];
    let l1_off = find_dva_physical_offset(l1_dva);
    let l1_phys = &media[l1_off..l1_off + l1_bp.physical_bytes()];
    let l1_raw =
        ffs_ondisk::zfs::decompress(l1_phys, l1_bp.compression(), l1_bp.logical_bytes()).unwrap();
    let mut l0_bps = Vec::new();
    for blk_idx in 0..5 {
        let bp = BlockPointer::parse(
            &l1_raw[blk_idx * 128..(blk_idx + 1) * 128],
            l1_bp.payload_order(),
        )
        .unwrap();
        l0_bps.push(bp);
    }
    (os_bp, l1_bp, l0_bps)
}

#[test]
fn encrypted_fsops_mutations_preserve_inherited_checksum_policy() {
    assert_encrypted_fsops_inherited_checksum_policy(16_384, 8);
}

#[test]
fn encrypted_large_records_activate_native_sha512_and_large_block_ownership() {
    assert_encrypted_fsops_inherited_checksum_policy(262_144, 11);
}

#[allow(clippy::too_many_lines)]
fn assert_encrypted_fsops_inherited_checksum_policy(recordsize: usize, checksum: u8) {
    let cx = Cx::for_testing();
    let parent_ds = vec![b"data".to_vec()];
    let dataset = vec![b"data".to_vec(), b"checksummed".to_vec()];
    let material = ZfsKeyMaterial::Raw([0x5C; 32]);
    let mut spec = PoolFixtureSpec {
        data_properties: vec![
            (b"checksum", u64::from(checksum)),
            (b"recordsize", recordsize as u64),
            (b"compression", 15),
        ],
        ..encryption_pool_spec(1)
    };
    spec.additional_read_features.extend([
        (b"org.open-zfs:large_blocks".as_slice(), 0),
        (b"org.illumos:sha512".as_slice(), 0),
    ]);
    let built = build_clean_zfs_pool(&spec);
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
        .create_encrypted_dataset(
            &cx,
            &parent_ds,
            b"checksummed",
            &[],
            &ZfsEncryptionCreateOptions {
                suite: ZioEncrypt::Aes256Gcm,
                key_material: Some(material.clone()),
                keylocation: Some(b"prompt".to_vec()),
                pbkdf2_iters: None,
                extra_entropy: b"inherited-checksum-policy".to_vec(),
            },
            Timestamp {
                seconds: 1_730_000_000,
                nanos: 0,
            },
        )
        .into_result()
        .unwrap();
    let fs = ZfsFs::with_writer(&cx, engine, dataset.clone()).unwrap();
    let mut scope = RequestScope::empty();
    let file = fs
        .create(
            &cx,
            &mut scope,
            ffs_types::InodeNumber(1),
            std::ffi::OsStr::new("payload"),
            0o640,
            1000,
            1000,
        )
        .unwrap();
    let payload: Vec<u8> = (0..5_u8)
        .flat_map(|block| std::iter::repeat_n(0x41 + block, recordsize))
        .collect();
    assert_eq!(
        fs.write(&cx, &mut scope, file.ino, 0, &payload).unwrap(),
        payload.len() as u32
    );
    let retained_len = 4 * recordsize + 1111;
    fs.setattr(
        &cx,
        &mut scope,
        file.ino,
        &SetAttrRequest {
            size: Some(retained_len as u64),
            ..SetAttrRequest::default()
        },
    )
    .unwrap();
    fs.fallocate(
        &cx,
        &mut scope,
        file.ino,
        17,
        61,
        libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
    )
    .unwrap();
    let token = fs.last_durable_token().unwrap().unwrap();
    drop(fs);

    let durable: Vec<_> = devices
        .iter()
        .map(FaultableMemberDevice::fresh_from_durable)
        .collect();
    let mut mos = open_pool_objects(&cx, &durable, built.pool_guid, token.published_slot());
    assert!(matches!(
        mos.zpl(&cx, &dataset),
        Err(FfsError::PermissionDenied)
    ));
    mos.load_key(&cx, &dataset, &material).unwrap();
    let mut view = mos.zpl(&cx, &dataset).unwrap();
    let object = view.resolve(&cx, b"/payload").unwrap();
    let mut expected = payload[..retained_len].to_vec();
    expected[17..78].fill(0);
    assert_eq!(view.read(&cx, object, 0, payload.len()).unwrap(), expected);

    let media = durable[0].durable_snapshot();
    let (_, indirect, leaves) =
        inspect_raw_encrypted_file_bps(&cx, &mut mos, &media, &dataset, object);
    assert_eq!(indirect.checksum_type(), checksum);
    for pointer in leaves {
        assert!(!pointer.hole());
        assert!(pointer.is_encrypted());
        assert_eq!(pointer.checksum_type(), checksum);
        assert_eq!(pointer.logical_bytes(), recordsize);
        assert_eq!(pointer.compression(), 15);
    }
    let scrub = mos
        .scrub_dataset(&cx, &dataset, None, ScrubLimits::default())
        .unwrap();
    assert!(scrub.is_clean(), "keyed scrub failed: {scrub:?}");
    let ownership = open_engine_on_devices(
        &cx,
        &durable,
        default_write_opts(built.pool_guid, token.published_slot()),
    )
    .unwrap();
    for (feature, active) in [
        (
            b"org.open-zfs:large_blocks".as_slice(),
            recordsize > 131_072,
        ),
        (b"org.illumos:sha512".as_slice(), checksum == 11),
    ] {
        assert_native_dataset_feature(
            &cx,
            &ownership,
            &dataset,
            feature,
            active,
            u64::from(active),
        );
    }
    assert_pool_scrub_and_allocation_clean(
        &cx,
        &durable,
        built.pool_guid,
        Some(token.published_slot()),
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn encrypted_root_all_six_suites_keyformats_compression_and_inheritance() {
    let cx = Cx::for_testing();
    let ts = Timestamp {
        seconds: 1_730_000_000,
        nanos: 0,
    };

    let matrix: [(ZioEncrypt, ZfsKeyMaterial, &str, u64); 6] = [
        (
            ZioEncrypt::Aes128Ccm,
            ZfsKeyMaterial::Raw([0x11; 32]),
            "off",
            2,
        ),
        (
            ZioEncrypt::Aes192Ccm,
            ZfsKeyMaterial::Hex(hex_key_from_byte(0x22)),
            "zle",
            14,
        ),
        (
            ZioEncrypt::Aes256Ccm,
            ZfsKeyMaterial::Passphrase(b"correct-horse-ccm-256".to_vec()),
            "lz4",
            15,
        ),
        (
            ZioEncrypt::Aes128Gcm,
            ZfsKeyMaterial::Raw([0x44; 32]),
            "gzip",
            10,
        ),
        (
            ZioEncrypt::Aes192Gcm,
            ZfsKeyMaterial::Hex(hex_key_from_byte(0x55)),
            "zstd-3",
            (3 << 7) | 16,
        ),
        (
            ZioEncrypt::Aes256Gcm,
            ZfsKeyMaterial::Passphrase(b"strong-passphrase-gcm-256".to_vec()),
            "lz4",
            15,
        ),
    ];

    let built = build_clean_zfs_pool(&encryption_pool_spec(1));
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

    for (idx, (suite, material, comp_label, comp_val)) in matrix.into_iter().enumerate() {
        let name = format!("enc_{idx}");
        let ds_path = vec![b"data".to_vec(), name.as_bytes().to_vec()];
        let enc_opts = ZfsEncryptionCreateOptions {
            suite,
            key_material: Some(material.clone()),
            keylocation: Some(format!("file:///keys/{name}.key").into_bytes()),
            pbkdf2_iters: (material.format() == ZfsKeyFormat::Passphrase).then_some(100_000),
            extra_entropy: format!("suite-matrix-{idx}").into_bytes(),
        };
        let (_, tok) = engine
            .create_encrypted_dataset(
                &cx,
                &parent_ds,
                name.as_bytes(),
                &[
                    (
                        "compression".to_owned(),
                        ZfsPropertySetValue::Number(comp_val),
                    ),
                    ("recordsize".to_owned(), ZfsPropertySetValue::Number(16_384)),
                ],
                &enc_opts,
                ts,
            )
            .into_result()
            .unwrap_or_else(|err| panic!("create_encrypted_dataset {name} ({comp_label}): {err}"));

        // Verify keyless metadata properties + locked status on a fresh MOS reader.
        let mut fresh_mos = open_pool_objects(&cx, &devices, built.pool_guid, tok.published_slot());
        assert_eq!(
            fresh_mos.key_status(&cx, &ds_path).unwrap(),
            ZfsKeyStatus::Unavailable
        );
        let locked_props = fresh_mos
            .properties(
                &cx,
                &ds_path,
                None,
                &[
                    "encryption".to_owned(),
                    "keyformat".to_owned(),
                    "keylocation".to_owned(),
                    "pbkdf2iters".to_owned(),
                    "encryptionroot".to_owned(),
                    "keystatus".to_owned(),
                ],
            )
            .unwrap();
        let prop_map: BTreeMap<&str, Option<&PropertyValue>> = locked_props
            .values
            .iter()
            .map(|p| (p.name.as_str(), p.value.as_ref()))
            .collect();
        assert_eq!(
            prop_map["encryption"],
            Some(&PropertyValue::Number(suite.raw()))
        );
        assert_eq!(
            prop_map["keyformat"],
            Some(&PropertyValue::Number(material.format().raw()))
        );
        assert_eq!(
            prop_map["keylocation"],
            Some(&PropertyValue::Text(
                format!("file:///keys/{name}.key").into_bytes()
            ))
        );
        assert_eq!(
            prop_map["keystatus"],
            Some(&PropertyValue::Text(b"unavailable".to_vec()))
        );
        assert_eq!(
            prop_map["encryptionroot"],
            Some(&PropertyValue::Text(
                format!("ffstestpool/data/{name}").into_bytes()
            ))
        );
        if material.format() == ZfsKeyFormat::Passphrase {
            assert_eq!(
                prop_map["pbkdf2iters"],
                Some(&PropertyValue::Number(100_000))
            );
        }
        // Locked dataset refuses ZPL read with PermissionDenied.
        assert!(matches!(
            fresh_mos.zpl(&cx, &ds_path),
            Err(FfsError::PermissionDenied)
        ));

        // Write multi-block compressible file (forcing indirect blocks + compression) + inline & spilled SA xattrs.
        let (file_obj, _) = engine
            .create_file(
                &cx,
                &ds_path,
                NEW_ZPL_ROOT_OBJ,
                b"secret.bin",
                0o640,
                1000,
                1000,
                ts,
                ZfsDataChecksum::Sha256,
            )
            .into_result()
            .unwrap();
        let mut payload = Vec::with_capacity(64 * 1024 + 37);
        for blk in 0..4_u8 {
            payload.extend(std::iter::repeat_n(0_u8, 8192));
            payload.extend(std::iter::repeat_n(blk.wrapping_add(0x41), 8192));
        }
        payload.extend_from_slice(b"TAIL-AUTHENTICATED-PAYLOAD-0123456789");
        let (_, _) = engine
            .write_file_data(
                &cx,
                &ds_path,
                file_obj,
                0,
                &payload,
                ts,
                ZfsDataChecksum::Sha256,
            )
            .into_result()
            .unwrap();
        let (_, _) = engine
            .set_xattr(
                &cx,
                &ds_path,
                file_obj,
                "user.inline",
                b"ok-inline",
                ZfsXattrSetMode::Create,
                ts,
            )
            .into_result()
            .unwrap();
        let large_xattr: Vec<u8> = (0..3000_usize).map(|i| (i % 251) as u8).collect();
        let (_, _) = engine
            .set_xattr(
                &cx,
                &ds_path,
                file_obj,
                "user.spilled",
                &large_xattr,
                ZfsXattrSetMode::Create,
                ts,
            )
            .into_result()
            .unwrap();

        // Snapshot + inherited child dataset on first & last suites (covering both CCM & GCM).
        let mut child_ds = None;
        let final_slot = if idx == 0 || idx == 5 {
            let (_, _) = engine
                .create_snapshot(&cx, &ds_path, b"s1", ts)
                .into_result()
                .unwrap();
            let (_, _) = engine
                .write_file_data(
                    &cx,
                    &ds_path,
                    file_obj,
                    0,
                    b"OVERWRITTEN-HEAD-PREFIX",
                    ts,
                    ZfsDataChecksum::Fletcher4,
                )
                .into_result()
                .unwrap();
            let cpath = vec![
                b"data".to_vec(),
                name.as_bytes().to_vec(),
                b"child".to_vec(),
            ];
            let (_, _) = engine
                .create_dataset(&cx, &ds_path, b"child", &[], ts)
                .into_result()
                .unwrap();
            let (cfile, _) = engine
                .create_file(
                    &cx,
                    &cpath,
                    NEW_ZPL_ROOT_OBJ,
                    b"inherited.txt",
                    0o644,
                    0,
                    0,
                    ts,
                    ZfsDataChecksum::Fletcher4,
                )
                .into_result()
                .unwrap();
            let (_, ctok) = engine
                .write_file_data(
                    &cx,
                    &cpath,
                    cfile,
                    0,
                    b"inherited-encryption-root-works",
                    ts,
                    ZfsDataChecksum::Fletcher4,
                )
                .into_result()
                .unwrap();
            child_ds = Some(cpath);
            ctok.published_slot()
        } else {
            engine.committed_slot()
        };

        // Re-open fresh MOS: keyless scrub succeeds, keyed scrub + readback + xattrs match byte-for-byte!
        let mut verify_mos = open_pool_objects(&cx, &devices, built.pool_guid, final_slot);
        let keyless_scrub = verify_mos
            .scrub_dataset(&cx, &ds_path, None, ScrubLimits::default())
            .unwrap();
        assert!(
            keyless_scrub.is_clean(),
            "keyless scrub failed on {name}: {keyless_scrub:?}"
        );
        verify_mos.load_key(&cx, &ds_path, &material).unwrap();
        assert_eq!(
            verify_mos.key_status(&cx, &ds_path).unwrap(),
            ZfsKeyStatus::Available
        );
        let keyed_scrub = verify_mos
            .scrub_dataset(&cx, &ds_path, None, ScrubLimits::default())
            .unwrap();
        assert!(
            keyed_scrub.is_clean(),
            "keyed scrub failed on {name}: {keyed_scrub:?}"
        );

        let mut zpl = verify_mos.zpl(&cx, &ds_path).unwrap();
        let obj = zpl.resolve(&cx, b"/secret.bin").unwrap();
        let mut expected_head = payload.clone();
        if child_ds.is_some() {
            expected_head[..23].copy_from_slice(b"OVERWRITTEN-HEAD-PREFIX");
        }
        assert_eq!(
            zpl.read(&cx, obj, 0, expected_head.len()).unwrap(),
            expected_head
        );
        assert_eq!(
            zpl.getxattr(&cx, obj, "user.inline").unwrap().as_deref(),
            Some(b"ok-inline".as_slice())
        );
        assert_eq!(
            zpl.getxattr(&cx, obj, "user.spilled").unwrap().as_deref(),
            Some(large_xattr.as_slice())
        );

        if let Some(cpath) = child_ds {
            let mut snap_zpl = verify_mos.zpl_snapshot(&cx, &ds_path, b"s1").unwrap();
            let sobj = snap_zpl.resolve(&cx, b"/secret.bin").unwrap();
            assert_eq!(snap_zpl.read(&cx, sobj, 0, payload.len()).unwrap(), payload);

            // Inherited child unlocked automatically by loading root key!
            let cinfo = verify_mos
                .dataset_crypto_info(&cx, &cpath)
                .unwrap()
                .unwrap();
            assert_eq!(cinfo.encryption_root_components, ds_path);
            let mut czpl = verify_mos.zpl(&cx, &cpath).unwrap();
            let cobj = czpl.resolve(&cx, b"/inherited.txt").unwrap();
            assert_eq!(
                czpl.read(&cx, cobj, 0, 31).unwrap(),
                b"inherited-encryption-root-works"
            );
        }
    }

    let _ = assert_pool_scrub_and_allocation_clean(
        &cx,
        &devices,
        built.pool_guid,
        Some(engine.committed_slot()),
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn encrypted_key_lifecycle_change_key_unload_revocation_zvol_and_locked_destroy() {
    let cx = Cx::for_testing();
    let ts = Timestamp {
        seconds: 1_731_000_000,
        nanos: 0,
    };

    let built = build_clean_zfs_pool(&encryption_pool_spec(2));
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
    let root_ds = vec![b"data".to_vec(), b"vault".to_vec()];
    let child_ds = vec![b"data".to_vec(), b"vault".to_vec(), b"child".to_vec()];
    let zvol_ds = vec![b"data".to_vec(), b"vault".to_vec(), b"disk0".to_vec()];

    let key_a = ZfsKeyMaterial::Raw([0xA5; 32]);
    let key_b = ZfsKeyMaterial::Hex(hex_key_from_byte(0xB6));
    let key_c = ZfsKeyMaterial::Passphrase(b"rotated-passphrase-2026".to_vec());

    let (_, _) = engine
        .create_encrypted_dataset(
            &cx,
            &parent_ds,
            b"vault",
            &[("compression".to_owned(), ZfsPropertySetValue::Number(15))],
            &ZfsEncryptionCreateOptions {
                suite: ZioEncrypt::Aes256Gcm,
                key_material: Some(key_a.clone()),
                keylocation: Some(b"prompt".to_vec()),
                pbkdf2_iters: None,
                extra_entropy: b"vault-init".to_vec(),
            },
            ts,
        )
        .into_result()
        .unwrap();

    let (file_obj, _) = engine
        .create_file(
            &cx,
            &root_ds,
            NEW_ZPL_ROOT_OBJ,
            b"alpha.txt",
            0o644,
            0,
            0,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let original_bytes = b"pre-rotation-confidential-data".repeat(256);
    let (_, _) = engine
        .write_file_data(
            &cx,
            &root_ds,
            file_obj,
            0,
            &original_bytes,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let (_, _) = engine
        .create_snapshot(&cx, &root_ds, b"s1", ts)
        .into_result()
        .unwrap();
    let (_, _) = engine
        .create_dataset(&cx, &root_ds, b"child", &[], ts)
        .into_result()
        .unwrap();
    let (c_file, _) = engine
        .create_file(
            &cx,
            &child_ds,
            NEW_ZPL_ROOT_OBJ,
            b"c.txt",
            0o644,
            0,
            0,
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();
    let (_, _) = engine
        .write_file_data(
            &cx,
            &child_ds,
            c_file,
            0,
            b"child-payload",
            ts,
            ZfsDataChecksum::Fletcher4,
        )
        .into_result()
        .unwrap();

    // Create encrypted ZVOL inheriting from `data/vault`, write unaligned 512B + multi-block + discard + snapshot + shrink!
    let (_, _) = engine
        .zvol_create(
            &cx,
            &root_ds,
            b"disk0",
            &ZfsZvolCreateOptions {
                volsize: 256 * 1024,
                volblocksize: 16 * 1024,
                sparse: true,
                initial_props: Vec::new(),
                timestamp: ts,
            },
        )
        .into_result()
        .unwrap();
    let zvol_sector = vec![0xCD_u8; 512];
    let (_, _) = engine
        .zvol_write_at(&cx, &zvol_ds, 512, &zvol_sector, ZfsDataChecksum::Sha256)
        .into_result()
        .unwrap();
    let zvol_blk = vec![0xEF_u8; 32 * 1024];
    let (_, _) = engine
        .zvol_write_at(&cx, &zvol_ds, 16 * 1024, &zvol_blk, ZfsDataChecksum::Sha256)
        .into_result()
        .unwrap();
    let (_, _) = engine
        .create_snapshot(&cx, &zvol_ds, b"vs1", ts)
        .into_result()
        .unwrap();
    let (_, _) = engine
        .zvol_discard(&cx, &zvol_ds, 16 * 1024, 16 * 1024, ZfsDataChecksum::Sha256)
        .into_result()
        .unwrap();
    let (_, tok_pre_rot) = engine
        .zvol_resize(&cx, &zvol_ds, 128 * 1024)
        .into_result()
        .unwrap();

    // Verify immediate `unload_key` revocation on live `Zpl` reader!
    {
        let mut mos =
            open_pool_objects(&cx, &devices, built.pool_guid, tok_pre_rot.published_slot());
        mos.load_key(&cx, &root_ds, &key_a).unwrap();
        let mut zpl = mos.zpl(&cx, &root_ds).unwrap();
        let obj = zpl.resolve(&cx, b"/alpha.txt").unwrap();
        assert_eq!(zpl.read(&cx, obj, 0, 30).unwrap(), &original_bytes[..30]);
        assert!(zpl.unload_key(&cx).unwrap());
        assert!(matches!(
            zpl.read(&cx, obj, 0, 30),
            Err(FfsError::PermissionDenied)
        ));
    }

    // Verify `rename_dataset` refuses moving non-root encrypted child outside its encryption root!
    let bad_rename =
        engine.rename_dataset(&cx, &child_ds, &[b"data".to_vec(), b"escaped".to_vec()]);
    assert!(matches!(bad_rename, ZfsTxOutcome::NotCommitted(_)));

    // Verify `destroy_dataset` refuses destroying encryption root while dependents exist.
    let bad_root_destroy = engine.destroy_dataset(&cx, &root_ds);
    assert!(matches!(bad_root_destroy, ZfsTxOutcome::NotCommitted(_)));

    // Rotate wrapping key A -> B (hex) -> C (passphrase + new keylocation) without rewriting data!
    let (_, _) = engine
        .change_key(
            &cx,
            &root_ds,
            &key_b,
            Some(b"file:///keys/b.hex"),
            None,
            b"rot-1",
        )
        .into_result()
        .unwrap();
    let (_, tok_rot) = engine
        .change_key(
            &cx,
            &root_ds,
            &key_c,
            Some(b"file:///keys/c.pass"),
            Some(100_000),
            b"rot-2",
        )
        .into_result()
        .unwrap();

    // Re-open fresh MOS: old keys A & B MUST fail closed; wrong passphrase fails closed; key C unlocks ALL!
    let mut post_mos = open_pool_objects(&cx, &devices, built.pool_guid, tok_rot.published_slot());
    assert!(matches!(
        post_mos.load_key(&cx, &root_ds, &key_a),
        Err(FfsError::PermissionDenied)
    ));
    assert!(matches!(
        post_mos.load_key(&cx, &root_ds, &key_b),
        Err(FfsError::PermissionDenied)
    ));
    assert!(matches!(
        post_mos.load_key(
            &cx,
            &root_ds,
            &ZfsKeyMaterial::Passphrase(b"wrong-passphrase".to_vec())
        ),
        Err(FfsError::PermissionDenied)
    ));
    post_mos.load_key(&cx, &root_ds, &key_c).unwrap();
    let mut zpl = post_mos.zpl(&cx, &root_ds).unwrap();
    let obj = zpl.resolve(&cx, b"/alpha.txt").unwrap();
    assert_eq!(
        zpl.read(&cx, obj, 0, original_bytes.len()).unwrap(),
        original_bytes
    );
    let mut snap = post_mos.zpl_snapshot(&cx, &root_ds, b"s1").unwrap();
    let snap_obj = snap.resolve(&cx, b"/alpha.txt").unwrap();
    assert_eq!(
        snap.read(&cx, snap_obj, 0, original_bytes.len()).unwrap(),
        original_bytes
    );
    let mut zvol = post_mos.zvol(&cx, &zvol_ds, None).unwrap();
    assert_eq!(zvol.read(&cx, 512, 512).unwrap(), zvol_sector);
    assert_eq!(
        zvol.read(&cx, 16 * 1024, 16 * 1024).unwrap(),
        vec![0_u8; 16 * 1024]
    );
    assert_eq!(
        zvol.read(&cx, 32 * 1024, 16 * 1024).unwrap(),
        vec![0xEF_u8; 16 * 1024]
    );
    let mut vsnap = post_mos.zvol(&cx, &zvol_ds, Some(b"vs1")).unwrap();
    assert_eq!(vsnap.read(&cx, 16 * 1024, 32 * 1024).unwrap(), zvol_blk);
    assert!(
        post_mos
            .scrub_dataset(&cx, &zvol_ds, None, ScrubLimits::default())
            .unwrap()
            .is_clean()
    );

    // Verify immediate key revocation on mounted writable `ZfsFs` (`FsOps`)!
    let fs_engine = open_engine_on_devices(
        &cx,
        &devices,
        default_write_opts(built.pool_guid, tok_rot.published_slot()),
    )
    .unwrap();
    fs_engine.load_key(&cx, &root_ds, &key_c).unwrap();
    let fs = ZfsFs::with_writer_options(
        &cx,
        fs_engine,
        root_ds.clone(),
        ZfsMountWriteOptions::default(),
    )
    .unwrap();
    let root_ino = ffs_types::InodeNumber(1);
    let attr = fs
        .lookup(
            &cx,
            &mut RequestScope::empty(),
            root_ino,
            std::ffi::OsStr::new("alpha.txt"),
        )
        .unwrap();
    assert_eq!(
        fs.read(&cx, &mut RequestScope::empty(), attr.ino, 0, 30)
            .unwrap(),
        &original_bytes[..30]
    );
    let root_ddobj = post_mos
        .dataset_crypto_info(&cx, &root_ds)
        .unwrap()
        .unwrap()
        .encryption_root_ddobj;
    assert!(
        fs.keyring()
            .unwrap()
            .unwrap()
            .unload_key(root_ddobj)
            .unwrap()
    );
    assert!(matches!(
        fs.read(&cx, &mut RequestScope::empty(), attr.ino, 0, 30),
        Err(FfsError::PermissionDenied)
    ));
    drop(fs);

    // Now test LOCKED destroy (zero keys loaded in fresh engine!): destroys ZVOL, child, snapshots, and root!
    let mut locked_engine = open_engine_on_devices(
        &cx,
        &devices,
        default_write_opts(built.pool_guid, tok_rot.published_slot()),
    )
    .unwrap();
    assert_eq!(
        locked_engine.key_status(&cx, &root_ds).unwrap(),
        ZfsKeyStatus::Unavailable
    );
    let (_, _) = locked_engine
        .destroy_snapshot(&cx, &zvol_ds, b"vs1", false)
        .into_result()
        .unwrap();
    let (_, _) = locked_engine
        .zvol_destroy(&cx, &zvol_ds)
        .into_result()
        .unwrap();
    let (_, _) = locked_engine
        .destroy_dataset(&cx, &child_ds)
        .into_result()
        .unwrap();
    let (_, _) = locked_engine
        .destroy_snapshot(&cx, &root_ds, b"s1", false)
        .into_result()
        .unwrap();
    let (_, final_tok) = locked_engine
        .destroy_dataset(&cx, &root_ds)
        .into_result()
        .unwrap();

    // Verify zero leaks, clean space maps, and `com.datto:encryption` feature refcount returned to 0!
    let _ = assert_pool_scrub_and_allocation_clean(
        &cx,
        &devices,
        built.pool_guid,
        Some(final_tok.published_slot()),
    );
    let mut clean_mos =
        open_pool_objects(&cx, &devices, built.pool_guid, final_tok.published_slot());
    let root_dir_entries = clean_mos.zap_values(&cx, 1).unwrap();
    let feat_read_obj = root_dir_entries
        .iter()
        .find(|e| e.name == b"features_for_read")
        .unwrap()
        .scalar()
        .unwrap();
    let read_feats = clean_mos.zap_values(&cx, feat_read_obj).unwrap();
    let enc_count = read_feats
        .iter()
        .find(|e| e.name == b"com.datto:encryption")
        .unwrap()
        .scalar()
        .unwrap();
    assert_eq!(
        enc_count, 0,
        "com.datto:encryption refcount leaked after destroy"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn encrypted_tamper_rejection_nonce_uniqueness_and_fault_cut_rollback() {
    let cx = Cx::for_testing();
    let ts = Timestamp {
        seconds: 1_732_000_000,
        nanos: 0,
    };

    let built = build_clean_zfs_pool(&encryption_pool_spec(1));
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
    let enc_ds = vec![b"data".to_vec(), b"sec".to_vec()];
    let key1 = ZfsKeyMaterial::Raw([0x33; 32]);
    let key2 = ZfsKeyMaterial::Raw([0x77; 32]);

    // 1. Fault-cut BEFORE Uberblock during `create_encrypted_dataset`: must return NotCommitted
    //    AND insert ZERO ghost keys into `engine.keyring()`!
    let next_call = devices[0].write_calls();
    devices[0].set_fault(DeviceFault::FailWriteOnCall {
        call_index: next_call,
    });
    let failed_create = engine.create_encrypted_dataset(
        &cx,
        &parent_ds,
        b"ghost",
        &[],
        &ZfsEncryptionCreateOptions {
            suite: ZioEncrypt::Aes256Gcm,
            key_material: Some(key1.clone()),
            keylocation: Some(b"prompt".to_vec()),
            pbkdf2_iters: None,
            extra_entropy: b"fault-cut-create".to_vec(),
        },
        ts,
    );
    assert!(matches!(failed_create, ZfsTxOutcome::NotCommitted(_)));
    devices[0].set_fault(DeviceFault::None);
    devices[0].state.lock().unwrap().crash_drop_unsynced();
    let pre_mos = open_pool_objects(&cx, &devices, built.pool_guid, engine.committed_slot());
    assert_eq!(pre_mos.keyring().loaded_roots(), [] as [u64; 0]);
    assert_eq!(engine.keyring().loaded_roots(), [] as [u64; 0]);

    // 2. Commit encrypted dataset cleanly and verify multi-TXG nonce uniqueness!
    let (_, _) = engine
        .create_encrypted_dataset(
            &cx,
            &parent_ds,
            b"sec",
            &[("recordsize".to_owned(), ZfsPropertySetValue::Number(4096))],
            &ZfsEncryptionCreateOptions {
                suite: ZioEncrypt::Aes256Gcm,
                key_material: Some(key1.clone()),
                keylocation: Some(b"prompt".to_vec()),
                pbkdf2_iters: None,
                extra_entropy: b"sec-root".to_vec(),
            },
            ts,
        )
        .into_result()
        .unwrap();

    let (file_obj, _) = engine
        .create_file(
            &cx,
            &enc_ds,
            NEW_ZPL_ROOT_OBJ,
            b"nonce.bin",
            0o644,
            0,
            0,
            ts,
            ZfsDataChecksum::Sha256,
        )
        .into_result()
        .unwrap();
    let mut seen_nonces: BTreeSet<([u8; 8], [u8; 12])> = BTreeSet::new();
    let mut last_slot = engine.committed_slot();
    for round in 0..4_u8 {
        let data = vec![round.wrapping_add(1); 20 * 1024]; // 5 x 4 KiB blocks -> L1 indirect block
        let (_, tok) = engine
            .write_file_data(
                &cx,
                &enc_ds,
                file_obj,
                0,
                &data,
                ts,
                ZfsDataChecksum::Sha256,
            )
            .into_result()
            .unwrap();
        last_slot = tok.published_slot();

        let media = devices[0].durable_snapshot();
        let mut mos = open_pool_objects(&cx, &devices, built.pool_guid, last_slot);
        mos.load_key(&cx, &enc_ds, &key1).unwrap();
        let (_, _, l0_bps) =
            inspect_raw_encrypted_file_bps(&cx, &mut mos, &media, &enc_ds, file_obj);
        for (blk_idx, l0_bp) in l0_bps.iter().enumerate() {
            assert!(l0_bp.is_encrypted());
            let pair = (bp_crypt_salt(l0_bp), bp_crypt_iv(l0_bp));
            assert!(
                seen_nonces.insert(pair),
                "duplicate (salt, iv) nonce detected at round {round} block {blk_idx}!"
            );
        }
    }
    assert_eq!(seen_nonces.len(), 20);

    // 3. Fault-cut BEFORE Uberblock during `change_key`: prior key MUST stay valid, new key MUST be rejected!
    let next_call = devices[0].write_calls();
    devices[0].set_fault(DeviceFault::FailWriteOnCall {
        call_index: next_call,
    });
    let failed_rot = engine.change_key(&cx, &enc_ds, &key2, None, None, b"fault-cut-rot");
    assert!(matches!(failed_rot, ZfsTxOutcome::NotCommitted(_)));
    devices[0].set_fault(DeviceFault::None);
    devices[0].state.lock().unwrap().crash_drop_unsynced();
    let mut after_fail_mos = open_pool_objects(&cx, &devices, built.pool_guid, last_slot);
    assert!(matches!(
        after_fail_mos.load_key(&cx, &enc_ds, &key2),
        Err(FfsError::PermissionDenied)
    ));
    after_fail_mos.load_key(&cx, &enc_ds, &key1).unwrap();

    // 4. Planted 1-bit tamper tests on cloned images:
    let clean_img = devices[0].durable_snapshot();
    let mut inspect_mos = open_pool_objects(&cx, &devices, built.pool_guid, last_slot);
    inspect_mos.load_key(&cx, &enc_ds, &key1).unwrap();
    let crypto = inspect_mos
        .dataset_crypto_info(&cx, &enc_ds)
        .unwrap()
        .unwrap();
    let (os_bp, l1_bp, l0_bps) =
        inspect_raw_encrypted_file_bps(&cx, &mut inspect_mos, &clean_img, &enc_ds, file_obj);
    let l0_bp = &l0_bps[0];

    // 4a. Flip 1 bit in encrypted L0 ciphertext payload -> keyed read fails AND scrub detects!
    {
        let mut tampered = clean_img.clone();
        let off = find_dva_physical_offset(l0_bp.data_dvas().unwrap()[0]);
        tampered[off + 17] ^= 0x01;
        let tdev = vec![FaultableMemberDevice::new(tampered)];
        let mut tmos = open_pool_objects(&cx, &tdev, built.pool_guid, last_slot);
        tmos.load_key(&cx, &enc_ds, &key1).unwrap();
        let mut tzpl = tmos.zpl(&cx, &enc_ds).unwrap();
        assert!(tzpl.read(&cx, file_obj, 0, 4096).is_err());
        let scrub = tmos
            .scrub_dataset(&cx, &enc_ds, None, ScrubLimits::default())
            .unwrap();
        assert!(
            !scrub.is_clean(),
            "scrub failed to detect L0 ciphertext bitflip"
        );
    }

    // 4b. Flip 1 bit in indirect block (L1) -> BOTH keyless scrub AND keyed read fail closed!
    {
        let mut tampered = clean_img.clone();
        let off = find_dva_physical_offset(l1_bp.data_dvas().unwrap()[0]);
        tampered[off + 120] ^= 0x80;
        let tdev = vec![FaultableMemberDevice::new(tampered)];
        let mut tmos = open_pool_objects(&cx, &tdev, built.pool_guid, last_slot);
        let keyless_scrub = tmos
            .scrub_dataset(&cx, &enc_ds, None, ScrubLimits::default())
            .unwrap();
        assert!(
            !keyless_scrub.is_clean(),
            "keyless scrub failed to detect L1 indirect tamper"
        );
        tmos.load_key(&cx, &enc_ds, &key1).unwrap();
        let mut tzpl = tmos.zpl(&cx, &enc_ds).unwrap();
        assert!(tzpl.read(&cx, file_obj, 0, 4096).is_err());
    }

    // 4c. Flip 1 bit in `objset_phys_t` `os_portable_mac` / `os_local_mac`:
    //     both raw physical checksum verification (on keyless scrub & load_key) AND
    //     direct HMAC-SHA256 verification (even if unkeyed BP checksum were forged) MUST reject!
    {
        let mut tampered = clean_img.clone();
        let os_dva = os_bp.data_dvas().unwrap()[0];
        let os_off = find_dva_physical_offset(os_dva);
        tampered[os_off + OBJSET_PORTABLE_MAC_OFFSET] ^= 0x04;
        tampered[os_off + OBJSET_LOCAL_MAC_OFFSET] ^= 0x08;
        let tdev = vec![FaultableMemberDevice::new(tampered)];
        let mut tmos = open_pool_objects(&cx, &tdev, built.pool_guid, last_slot);
        assert!(
            tmos.load_key(&cx, &enc_ds, &key1).is_err(),
            "tampered objset_phys_t must fail closed before dataset open"
        );
        // Also verify keyed HMAC layer directly (portable & local MACs independently)
        // simulating an attacker who forges the unkeyed BP physical checksum.
        let key = inspect_mos
            .keyring()
            .get(crypto.encryption_root_ddobj)
            .unwrap();
        let os_phys = &clean_img[os_off..os_off + os_bp.physical_bytes()];
        let os_raw =
            ffs_ondisk::zfs::decompress(os_phys, os_bp.compression(), os_bp.logical_bytes())
                .unwrap();
        verify_objset_macs(&os_raw, os_bp.payload_order(), &key.hmac_key, key.version).unwrap();
        let mut bad_portable = os_raw.clone();
        bad_portable[OBJSET_PORTABLE_MAC_OFFSET] ^= 0x04;
        assert!(
            verify_objset_macs(
                &bad_portable,
                os_bp.payload_order(),
                &key.hmac_key,
                key.version,
            )
            .is_err(),
            "tampered os_portable_mac must fail HMAC authentication"
        );
        let mut bad_local = os_raw;
        bad_local[OBJSET_LOCAL_MAC_OFFSET] ^= 0x08;
        assert!(
            verify_objset_macs(
                &bad_local,
                os_bp.payload_order(),
                &key.hmac_key,
                key.version,
            )
            .is_err(),
            "tampered os_local_mac must fail HMAC authentication"
        );
    }

    // 4d. Flip 1 bit in `dsl_crypto_key` ZAP physical block -> `load_key` MUST fail closed!
    {
        let mut tampered = clean_img.clone();
        let ck_dn = inspect_mos.object(&cx, crypto.crypto_key_obj).unwrap();
        let ck_dva = ck_dn.pointers()[0].data_dvas().unwrap()[0];
        let ck_off = find_dva_physical_offset(ck_dva);
        tampered[ck_off + 64] ^= 0x20;
        let tdev = vec![FaultableMemberDevice::new(tampered)];
        let mut tmos = open_pool_objects(&cx, &tdev, built.pool_guid, last_slot);
        assert!(
            tmos.load_key(&cx, &enc_ds, &key1).is_err(),
            "tampered dsl_crypto_key ({:?}/{:?}) must fail closed",
            std::str::from_utf8(DSL_DIR_CRYPTO_KEY_OBJ),
            std::str::from_utf8(DSL_CRYPTO_MAC),
        );
    }

    // 4e. Replayed block / swapped `(salt, iv)` / birth-TXG replay MUST fail closed without plaintext fabrication!
    {
        let key = inspect_mos
            .keyring()
            .get(crypto.encryption_root_ddobj)
            .unwrap();
        let l0_0_off = find_dva_physical_offset(l0_bps[0].data_dvas().unwrap()[0]);
        let l0_0_phys = &clean_img[l0_0_off..l0_0_off + l0_bps[0].physical_bytes()];
        // Replaying valid block 1's `(salt, iv, mac)` metadata against block 0's ciphertext fails AEAD MAC.
        assert!(
            decrypt_regular_block(&key, &l0_bps[1], l0_0_phys).is_err(),
            "replayed BlockPointer from sibling block must fail AEAD authentication"
        );
        // Mutating salt/IV inside an otherwise valid BlockPointer fails AEAD authentication.
        let order = l0_bps[0].payload_order();
        let mut mutated_raw = [0_u8; 128];
        for word_idx in 0..16 {
            mutated_raw[word_idx * 8..(word_idx + 1) * 8]
                .copy_from_slice(&order.encode(l0_bps[0].raw_word(word_idx)));
        }
        mutated_raw[4 * 8] ^= 0x01; // flip 1 bit in salt
        let mutated_salt_bp = BlockPointer::parse(&mutated_raw, order).unwrap();
        assert!(
            decrypt_regular_block(&key, &mutated_salt_bp, l0_0_phys).is_err(),
            "mutated salt in BlockPointer must fail AEAD authentication"
        );
        // Swapping valid L0 block 1's BP into L0 block 0's slot on disk inside L1 indirect block
        // fails closed on BOTH keyless scrub AND keyed read!
        let mut replayed_img = clean_img.clone();
        let l1_off = find_dva_physical_offset(l1_bp.data_dvas().unwrap()[0]);
        let bp1_bytes = replayed_img[l1_off + 128..l1_off + 256].to_vec();
        replayed_img[l1_off..l1_off + 128].copy_from_slice(&bp1_bytes);
        let tdev = vec![FaultableMemberDevice::new(replayed_img)];
        let mut tmos = open_pool_objects(&cx, &tdev, built.pool_guid, last_slot);
        let keyless_scrub = tmos
            .scrub_dataset(&cx, &enc_ds, None, ScrubLimits::default())
            .unwrap();
        assert!(
            !keyless_scrub.is_clean(),
            "keyless scrub must reject replayed/swapped L0 slot inside L1 indirect block"
        );
        tmos.load_key(&cx, &enc_ds, &key1).unwrap();
        let mut tzpl = tmos.zpl(&cx, &enc_ds).unwrap();
        assert!(tzpl.read(&cx, file_obj, 0, 4096).is_err());
    }

    // 4f. Truncated ciphertext & forged compressed LZ4 decompression-bomb payload fail closed cleanly!
    {
        let key = inspect_mos
            .keyring()
            .get(crypto.encryption_root_ddobj)
            .unwrap();
        let l0_0_off = find_dva_physical_offset(l0_bps[0].data_dvas().unwrap()[0]);
        let l0_0_phys = &clean_img[l0_0_off..l0_0_off + l0_bps[0].physical_bytes()];
        // Truncated ciphertext slice fails AEAD verification before any decode.
        assert!(
            decrypt_regular_block(&key, &l0_bps[0], &l0_0_phys[..l0_0_phys.len() - 7]).is_err(),
            "truncated encrypted block must fail closed"
        );
        // Even with an authentic AEAD MAC, a malformed/truncated LZ4 decompression payload
        // declaring an invalid compressed length or bomb-like expansion must fail closed without OOM/fabrication.
        let order = l0_bps[0].payload_order();
        let salt = bp_crypt_salt(&l0_bps[0]);
        let iv = bp_crypt_iv(&l0_bps[0]);
        let mut bomb_plain = vec![0_u8; 4096];
        // ZFS LZ4 header = big-endian compressed payload length; 0xFFFF_FFFF exceeds physical buffer (truncated/bomb).
        bomb_plain[0..4].copy_from_slice(&0xFFFF_FFFF_u32.to_be_bytes());
        let (bomb_ct, bomb_mac) = encrypt_regular_block(&key, &salt, &iv, &bomb_plain).unwrap();
        let mut bomb_bp_raw = [0_u8; 128];
        for word_idx in 0..16 {
            bomb_bp_raw[word_idx * 8..(word_idx + 1) * 8]
                .copy_from_slice(&order.encode(l0_bps[0].raw_word(word_idx)));
        }
        // Set compression field (word 6, bits 32..39) to LZ4 (15) and update MAC words[14..16].
        let w6_lz4 = (l0_bps[0].raw_word(6) & !(0x7F_u64 << 32)) | (15_u64 << 32);
        bomb_bp_raw[6 * 8..7 * 8].copy_from_slice(&order.encode(w6_lz4));
        let mac_words = encode_crypt_mac_words(&bomb_mac, order);
        bomb_bp_raw[14 * 8..15 * 8].copy_from_slice(&order.encode(mac_words[0]));
        bomb_bp_raw[15 * 8..16 * 8].copy_from_slice(&order.encode(mac_words[1]));
        let bomb_bp = BlockPointer::parse(&bomb_bp_raw, order).unwrap();
        assert!(
            decrypt_regular_block(&key, &bomb_bp, &bomb_ct).is_err(),
            "malformed/bomb LZ4 payload inside encrypted block must fail closed"
        );
    }

    // 4g. Pre-cancelled `Cx` on create_encrypted_dataset, change_key, and encrypted write MUST
    //     fail closed with `NotCommitted(Cancelled)` and mutate neither disk nor `engine.keyring()`!
    {
        let cancelled = Cx::for_testing();
        cancelled.cancel_with(asupersync::types::CancelKind::User, Some("test cancel"));
        let before_txg = engine.committed_txg();
        let before_slot = engine.committed_slot();
        let before_media = devices[0].durable_snapshot();
        let before_roots = engine.keyring().loaded_roots();

        assert!(matches!(
            engine.create_encrypted_dataset(
                &cancelled,
                &parent_ds,
                b"cancelled_ds",
                &[],
                &ZfsEncryptionCreateOptions {
                    suite: ZioEncrypt::Aes256Gcm,
                    key_material: Some(key2.clone()),
                    keylocation: Some(b"prompt".to_vec()),
                    pbkdf2_iters: None,
                    extra_entropy: b"cancel-create".to_vec(),
                },
                ts,
            ),
            ZfsTxOutcome::NotCommitted(FfsError::Cancelled)
        ));
        assert!(matches!(
            engine.change_key(&cancelled, &enc_ds, &key2, None, None, b"cancel-rot"),
            ZfsTxOutcome::NotCommitted(FfsError::Cancelled)
        ));
        assert!(matches!(
            engine.write_file_data(
                &cancelled,
                &enc_ds,
                file_obj,
                0,
                b"should-not-write",
                ts,
                ZfsDataChecksum::Sha256,
            ),
            ZfsTxOutcome::NotCommitted(FfsError::Cancelled)
        ));

        assert_eq!(engine.committed_txg(), before_txg);
        assert_eq!(engine.committed_slot(), before_slot);
        assert_eq!(devices[0].durable_snapshot(), before_media);
        assert_eq!(engine.keyring().loaded_roots(), before_roots);
    }

    // 4h. `ENOSPC` / `refquota` exhaustion on encrypted dataset MUST fail closed without
    //     corrupting existing ciphertext or evicting valid loaded keys!
    {
        let tight_ds = vec![b"data".to_vec(), b"sec".to_vec(), b"tight".to_vec()];
        let (_, _) = engine
            .create_dataset(
                &cx,
                &enc_ds,
                b"tight",
                &[
                    ("recordsize".to_owned(), ZfsPropertySetValue::Number(4096)),
                    (
                        "refquota".to_owned(),
                        ZfsPropertySetValue::Number(128 * 1024),
                    ),
                ],
                ts,
            )
            .into_result()
            .unwrap();
        let (tight_file, _) = engine
            .create_file(
                &cx,
                &tight_ds,
                NEW_ZPL_ROOT_OBJ,
                b"keep.bin",
                0o644,
                0,
                0,
                ts,
                ZfsDataChecksum::Sha256,
            )
            .into_result()
            .unwrap();
        let seed_payload = vec![0x5A_u8; 4096];
        let (_, good_tok) = engine
            .write_file_data(
                &cx,
                &tight_ds,
                tight_file,
                0,
                &seed_payload,
                ts,
                ZfsDataChecksum::Sha256,
            )
            .into_result()
            .unwrap();
        let too_big = vec![0xA5_u8; 256 * 1024];
        let oos = engine.write_file_data(
            &cx,
            &tight_ds,
            tight_file,
            0,
            &too_big,
            ts,
            ZfsDataChecksum::Sha256,
        );
        assert!(
            matches!(oos, ZfsTxOutcome::NotCommitted(ref err) if err.to_errno() == libc::EDQUOT),
            "expected NotCommitted(EDQUOT) on encrypted refquota exhaustion, got {oos:?}"
        );
        // Existing encrypted payload and key remain 100% intact after refusal!
        let mut post_mos =
            open_pool_objects(&cx, &devices, built.pool_guid, good_tok.published_slot());
        post_mos.load_key(&cx, &enc_ds, &key1).unwrap();
        let mut post_zpl = post_mos.zpl(&cx, &tight_ds).unwrap();
        assert_eq!(
            post_zpl.read(&cx, tight_file, 0, 4096).unwrap(),
            seed_payload
        );
    }
}

fn entropy_regression_options(
    suite: ZioEncrypt,
    material: &ZfsKeyMaterial,
) -> ZfsEncryptionCreateOptions {
    ZfsEncryptionCreateOptions {
        suite,
        key_material: Some(material.clone()),
        keylocation: Some(b"prompt".to_vec()),
        pbkdf2_iters: None,
        extra_entropy: Vec::new(),
    }
}

#[allow(clippy::needless_pass_by_value)]
fn assert_missing_entropy_authority<T>(outcome: ZfsTxOutcome<T>) {
    assert!(matches!(
        outcome,
        ZfsTxOutcome::NotCommitted(FfsError::PermissionDenied)
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn encrypted_roots_and_rewraps_do_not_repeat_from_identical_public_inputs() {
    let cx = Cx::for_testing();
    let timestamp = Timestamp {
        seconds: 1_736_500_001,
        nanos: 0,
    };
    let material = ZfsKeyMaterial::Raw([0x5D; 32]);
    let replacement = ZfsKeyMaterial::Raw([0xB3; 32]);
    let parent = vec![b"data".to_vec()];
    let dataset = vec![b"data".to_vec(), b"random-root".to_vec()];
    let built = build_clean_zfs_pool(&encryption_pool_spec(1));
    let mut records = Vec::new();
    let mut public_domains = Vec::new();
    let mut encrypted_seed = None;

    // Reproduce the CLI's empty extra_entropy on identical pool images. Public
    // pool/dataset GUIDs and the target TXG must not determine either secret key.
    for attempt in 0..2 {
        let devices = [FaultableMemberDevice::new(built.members[0].clone())];
        let mut engine = open_engine_on_devices(
            &cx,
            &devices,
            default_write_opts(built.pool_guid, built.initial_slot),
        )
        .unwrap();
        engine
            .create_encrypted_dataset(
                &cx,
                &parent,
                b"random-root",
                &[],
                &entropy_regression_options(ZioEncrypt::Aes256Gcm, &material),
                timestamp,
            )
            .into_result()
            .unwrap();
        let mut mos = open_pool_objects(&cx, &devices, built.pool_guid, engine.committed_slot());
        assert_eq!(
            mos.key_status(&cx, &dataset).unwrap(),
            ZfsKeyStatus::Unavailable
        );
        mos.load_key(&cx, &dataset, &material).unwrap();
        let row = mos
            .datasets(&cx)
            .unwrap()
            .into_iter()
            .find(|row| row.components == dataset)
            .unwrap();
        public_domains.push((built.pool_guid, row.guid, engine.committed_txg()));
        records.push(
            mos.dataset_crypto_info(&cx, &dataset)
                .unwrap()
                .unwrap()
                .record,
        );
        if attempt == 0 {
            encrypted_seed = Some((devices[0].durable_snapshot(), engine.committed_slot()));
        }
    }
    assert_eq!(public_domains[0], public_domains[1]);
    let first_key = records[0].unwrap(&[0x5D; 32]).unwrap();
    let second_key = records[1].unwrap(&[0x5D; 32]).unwrap();
    assert!(
        first_key.active_master_key() != second_key.active_master_key(),
        "identical public creation inputs repeated a native master key"
    );
    assert!(
        first_key.hmac_key != second_key.hmac_key,
        "identical public creation inputs repeated a native HMAC key"
    );
    assert_ne!(records[0].iv, records[1].iv);

    // Rewrapping preserves both data keys, but retrying the same public key/TXG
    // domain must still obtain a fresh AEAD wrapping IV.
    let (seed_image, seed_slot) = encrypted_seed.unwrap();
    let mut wrapping_ivs = Vec::new();
    for _ in 0..2 {
        let devices = [FaultableMemberDevice::new(seed_image.clone())];
        let mut engine = open_engine_on_devices(
            &cx,
            &devices,
            default_write_opts(built.pool_guid, seed_slot),
        )
        .unwrap();
        engine.load_key(&cx, &dataset, &material).unwrap();
        engine
            .change_key(&cx, &dataset, &replacement, None, None, &[])
            .into_result()
            .unwrap();
        let mut mos = open_pool_objects(&cx, &devices, built.pool_guid, engine.committed_slot());
        assert!(matches!(
            mos.load_key(&cx, &dataset, &material),
            Err(FfsError::PermissionDenied)
        ));
        mos.load_key(&cx, &dataset, &replacement).unwrap();
        let record = mos
            .dataset_crypto_info(&cx, &dataset)
            .unwrap()
            .unwrap()
            .record;
        assert_eq!(record.guid, records[0].guid);
        let rewrapped = record.unwrap(&[0xB3; 32]).unwrap();
        assert_eq!(rewrapped.active_master_key(), first_key.active_master_key());
        assert_eq!(rewrapped.hmac_key, first_key.hmac_key);
        assert_ne!(record.iv, records[0].iv);
        wrapping_ivs.push(record.iv);
    }
    assert_ne!(wrapping_ivs[0], wrapping_ivs[1]);
}

#[test]
#[allow(clippy::too_many_lines)]
fn encrypted_failed_publication_reopen_retry_never_reuses_data_nonces() {
    let cx = Cx::for_testing();
    let timestamp = Timestamp {
        seconds: 1_736_500_002,
        nanos: 0,
    };
    let material = ZfsKeyMaterial::Raw([0x7A; 32]);
    let root = vec![b"data".to_vec(), b"nonce-root".to_vec()];
    let child = vec![b"data".to_vec(), b"nonce-root".to_vec(), b"child".to_vec()];
    let attempted_plaintext = vec![0xA5; 20 * 1024];
    let retried_plaintext = vec![0x5A; 20 * 1024];

    for suite in [ZioEncrypt::Aes256Gcm, ZioEncrypt::Aes256Ccm] {
        let built = build_clean_zfs_pool(&encryption_pool_spec(1));
        let devices = [FaultableMemberDevice::new(built.members[0].clone())];
        let mut engine = open_engine_on_devices(
            &cx,
            &devices,
            default_write_opts(built.pool_guid, built.initial_slot),
        )
        .unwrap();
        engine
            .create_encrypted_dataset(
                &cx,
                &[b"data".to_vec()],
                b"nonce-root",
                &[
                    ("compression".to_owned(), ZfsPropertySetValue::Number(2)),
                    ("recordsize".to_owned(), ZfsPropertySetValue::Number(4096)),
                ],
                &entropy_regression_options(suite, &material),
                timestamp,
            )
            .into_result()
            .unwrap();
        engine
            .create_dataset(&cx, &root, b"child", &[], timestamp)
            .into_result()
            .unwrap();
        let (file, _) = engine
            .create_file(
                &cx,
                &child,
                NEW_ZPL_ROOT_OBJ,
                b"retry.bin",
                0o600,
                0,
                0,
                timestamp,
                ZfsDataChecksum::Sha256,
            )
            .into_result()
            .unwrap();
        let before_txg = engine.committed_txg();
        let before_slot = engine.committed_slot();
        let mut before_mos = engine.open_read_objects(&cx).unwrap();
        let row = before_mos
            .datasets(&cx)
            .unwrap()
            .into_iter()
            .find(|row| row.components == child)
            .unwrap();
        let order = before_mos.object(&cx, row.head_object).unwrap().order();
        let ivset_before = before_mos
            .zap(&cx, row.head_object)
            .unwrap()
            .into_iter()
            .find(|entry| entry.name == DSL_DATASET_IVSET_GUID)
            .unwrap()
            .value;
        let crypto_before = before_mos
            .dataset_crypto_info(&cx, &child)
            .unwrap()
            .unwrap();
        let key = before_mos
            .keyring()
            .get(crypto_before.encryption_root_ddobj)
            .unwrap();
        let event_start = engine.persistence_events().len();
        engine.with_fault_hook(|event| {
            if matches!(event.stage, ZfsPersistenceStage::UberblockWrite { .. }) {
                Err(FfsError::Io(std::io::Error::other(
                    "fail after encrypted children are durable, before root publication",
                )))
            } else {
                Ok(())
            }
        });
        assert!(matches!(
            engine.write_file_data(
                &cx,
                &child,
                file,
                0,
                &attempted_plaintext,
                timestamp,
                ZfsDataChecksum::Sha256,
            ),
            ZfsTxOutcome::NotCommitted(FfsError::Io(_))
        ));
        assert_eq!(engine.committed_txg(), before_txg);
        assert_eq!(engine.committed_slot(), before_slot);

        // Inspect the actual durable, unpublished indirect block. Its five
        // encrypted leaves prove the failed attempt already exposed ciphertext;
        // an in-memory RNG comparison would miss this storage-level failure.
        let events = &engine.persistence_events()[event_start..];
        let child_writes: Vec<_> = events
            .iter()
            .filter(|event| matches!(event.stage, ZfsPersistenceStage::ChildBlocksWrite { .. }))
            .collect();
        assert_eq!(child_writes.len(), 6);
        assert!(child_writes[..5].iter().all(|event| event.bytes == 4096));
        let indirect = child_writes[5];
        // Native metadata compression is ON even when file compression is OFF.
        // This pool has active LZ4; inspect the actual compressed unpublished L1
        // rather than assuming its physical size equals the logical 128 KiB.
        assert!(indirect.bytes < 128 * 1024);
        let failed_media = devices[0].durable_snapshot();
        let indirect_offset = usize::try_from(indirect.offset).unwrap();
        let indirect_bytes = ffs_ondisk::zfs::decompress(
            &failed_media[indirect_offset..indirect_offset + indirect.bytes],
            15,
            128 * 1024,
        )
        .unwrap();
        let mut failed_pairs = BTreeSet::new();
        for (index, pointer_bytes) in indirect_bytes
            .as_chunks::<128>()
            .0
            .iter()
            .take(5)
            .enumerate()
        {
            let pointer = BlockPointer::parse(pointer_bytes, order).unwrap();
            assert!(pointer.is_encrypted());
            assert_eq!(pointer.birth(), before_txg + 1);
            assert_eq!(pointer.logical_bytes(), 4096);
            assert_eq!(pointer.compression(), 2);
            let physical_offset = find_dva_physical_offset(pointer.data_dvas().unwrap()[0]);
            assert!(events.iter().any(|event| {
                matches!(event.stage, ZfsPersistenceStage::ChildBlocksWrite { .. })
                    && event.offset == physical_offset as u64
                    && event.bytes == pointer.physical_bytes()
            }));
            let ciphertext =
                &failed_media[physical_offset..physical_offset + pointer.physical_bytes()];
            assert_eq!(
                decrypt_regular_block(&key, &pointer, ciphertext).unwrap(),
                attempted_plaintext[index * 4096..(index + 1) * 4096]
            );
            assert!(failed_pairs.insert((bp_crypt_salt(&pointer), bp_crypt_iv(&pointer))));
        }
        assert_eq!(failed_pairs.len(), 5);
        drop(engine);
        devices[0].state.lock().unwrap().crash_drop_unsynced();

        let fresh = [devices[0].fresh_from_durable()];
        let mut retry = open_engine_on_devices(
            &cx,
            &fresh,
            default_write_opts(built.pool_guid, before_slot),
        )
        .unwrap();
        retry.load_key(&cx, &root, &material).unwrap();
        assert_eq!(retry.committed_txg(), before_txg);
        let mut recovered = retry.open_read_objects(&cx).unwrap();
        assert_eq!(
            recovered
                .zpl(&cx, &child)
                .unwrap()
                .read(&cx, file, 0, attempted_plaintext.len())
                .unwrap(),
            b""
        );
        let crypto_recovered = recovered.dataset_crypto_info(&cx, &child).unwrap().unwrap();
        assert_eq!(crypto_recovered.record, crypto_before.record);
        assert_eq!(
            recovered
                .zap(&cx, row.head_object)
                .unwrap()
                .into_iter()
                .find(|entry| entry.name == DSL_DATASET_IVSET_GUID)
                .unwrap()
                .value,
            ivset_before
        );
        retry
            .write_file_data(
                &cx,
                &child,
                file,
                0,
                &retried_plaintext,
                timestamp,
                ZfsDataChecksum::Sha256,
            )
            .into_result()
            .unwrap();
        assert_eq!(retry.committed_txg(), before_txg + 1);
        let mut after = open_pool_objects(&cx, &fresh, built.pool_guid, retry.committed_slot());
        after.load_key(&cx, &root, &material).unwrap();
        let (_, _, retried_pointers) = inspect_raw_encrypted_file_bps(
            &cx,
            &mut after,
            &fresh[0].durable_snapshot(),
            &child,
            file,
        );
        assert_eq!(retried_pointers.len(), failed_pairs.len());
        for pointer in retried_pointers {
            assert!(
                !failed_pairs.contains(&(bp_crypt_salt(&pointer), bp_crypt_iv(&pointer))),
                "a reopened retry reused a nonce for different plaintext at the same TXG"
            );
        }
        assert_eq!(
            after
                .zpl(&cx, &child)
                .unwrap()
                .read(&cx, file, 0, retried_plaintext.len())
                .unwrap(),
            retried_plaintext
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn encrypted_mutations_require_entropy_authority_before_backing_writes() {
    let cx = Cx::for_testing();
    let timestamp = Timestamp {
        seconds: 1_736_500_003,
        nanos: 0,
    };
    let material = ZfsKeyMaterial::Raw([0x2C; 32]);
    let parent = vec![b"data".to_vec()];
    let root = vec![b"data".to_vec(), b"authority-root".to_vec()];
    let volume = vec![
        b"data".to_vec(),
        b"authority-root".to_vec(),
        b"disk".to_vec(),
    ];
    let built = build_clean_zfs_pool(&encryption_pool_spec(1));
    let devices = [FaultableMemberDevice::new(built.members[0].clone())];
    let mut engine = open_engine_on_devices(
        &cx,
        &devices,
        default_write_opts(built.pool_guid, built.initial_slot),
    )
    .unwrap();
    engine
        .create_encrypted_dataset(
            &cx,
            &parent,
            b"authority-root",
            &[],
            &entropy_regression_options(ZioEncrypt::Aes256Gcm, &material),
            timestamp,
        )
        .into_result()
        .unwrap();
    let (file, _) = engine
        .create_file(
            &cx,
            &root,
            NEW_ZPL_ROOT_OBJ,
            b"untouched.bin",
            0o600,
            0,
            0,
            timestamp,
            ZfsDataChecksum::Sha256,
        )
        .into_result()
        .unwrap();
    let volume_options = ZfsZvolCreateOptions {
        volsize: 64 * 1024,
        volblocksize: 4096,
        sparse: true,
        initial_props: Vec::new(),
        timestamp,
    };
    engine
        .zvol_create(&cx, &root, b"disk", &volume_options)
        .into_result()
        .unwrap();
    let restricted = {
        let narrowed = cx.restrict::<asupersync::cx::cap::CapSet<true, true, false, true, true>>();
        let _guard = narrowed.set_current_restricted();
        Cx::current().unwrap()
    };
    assert!(restricted.capabilities().io);
    assert!(!restricted.capabilities().entropy);
    let before_media = devices[0].durable_snapshot();
    let before_counts = {
        let state = devices[0].state.lock().unwrap();
        (state.write_calls, state.sync_calls)
    };
    let before_state = (engine.committed_txg(), engine.committed_slot());
    let before_roots = engine.keyring().loaded_roots();
    let before_events = engine.persistence_events().len();
    assert_missing_entropy_authority(engine.create_encrypted_dataset(
        &restricted,
        &parent,
        b"denied-root",
        &[],
        &entropy_regression_options(ZioEncrypt::Aes256Gcm, &material),
        timestamp,
    ));
    assert_missing_entropy_authority(engine.create_dataset(
        &restricted,
        &root,
        b"denied-child",
        &[],
        timestamp,
    ));
    assert_missing_entropy_authority(engine.zvol_create(
        &restricted,
        &root,
        b"denied-volume",
        &volume_options,
    ));
    assert_missing_entropy_authority(engine.write_file_data(
        &restricted,
        &root,
        file,
        0,
        b"must not be encrypted without authority",
        timestamp,
        ZfsDataChecksum::Sha256,
    ));
    assert_missing_entropy_authority(engine.zvol_write_at(
        &restricted,
        &volume,
        0,
        &[0x9A; 4096],
        ZfsDataChecksum::Sha256,
    ));
    assert_missing_entropy_authority(engine.change_key(
        &restricted,
        &root,
        &ZfsKeyMaterial::Raw([0x94; 32]),
        None,
        None,
        &[],
    ));
    assert_eq!(
        (engine.committed_txg(), engine.committed_slot()),
        before_state
    );
    assert_eq!(engine.keyring().loaded_roots(), before_roots);
    assert_eq!(engine.persistence_events().len(), before_events);
    assert_eq!(devices[0].durable_snapshot(), before_media);
    let state = devices[0].state.lock().unwrap();
    assert_eq!((state.write_calls, state.sync_calls), before_counts);
    assert!(state.volatile.is_empty());
}
