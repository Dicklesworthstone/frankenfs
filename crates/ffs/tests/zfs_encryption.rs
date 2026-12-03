//! Native formatter -> encrypted dataset -> unified facade round trips.
//! These exercise real on-disk crypto metadata and blocks, not a mock keyring.

use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use asupersync::Cx;
use ffs::{
    FsOps, InodeNumber, ReadOnlyBackend, ReadOnlyOpenOptions, ReadWriteBackend,
    ReadWriteOpenOptions, RequestScope, ZfsReadOptions, ZfsRootSelection, ZfsWriteSelection,
    open_read_only, open_read_write,
};
use ffs_error::FfsError;
use ffs_ondisk::zfs::crypto::ZioEncrypt;
use ffs_ondisk::zfs_zpl::Timestamp;
use ffs_zfs::{
    ZfsDataChecksum, ZfsDatasetCryptoInfo, ZfsEncryptionCreateOptions, ZfsKeyMaterial, ZfsKeyRing,
    ZfsPoolCreateSpec, ZfsTransactionEngine, ZfsWriteOptions, create_pool_files,
};

const POOL_GUID: u64 = 0xFAC0_CAFE_1212_1212;
const ROOT_OBJECT: u64 = 3;
const TIME: Timestamp = Timestamp {
    seconds: 1_736_500_001,
    nanos: 0,
};

struct EncryptedPool {
    _directory: tempfile::TempDir,
    image: PathBuf,
    slot: usize,
    material: ZfsKeyMaterial,
    crypto: ZfsDatasetCryptoInfo,
}

fn vault() -> Vec<Vec<u8>> {
    vec![b"vault".to_vec()]
}

fn child() -> Vec<Vec<u8>> {
    vec![b"vault".to_vec(), b"child".to_vec()]
}

fn native_file(
    cx: &Cx,
    engine: &mut ZfsTransactionEngine,
    dataset: &[Vec<u8>],
    payload: &[u8],
) -> u64 {
    let (object, _) = engine
        .create_file(
            cx,
            dataset,
            ROOT_OBJECT,
            b"payload",
            0o600,
            123,
            456,
            TIME,
            ZfsDataChecksum::Sha256,
        )
        .into_result()
        .unwrap();
    engine
        .write_file_data(
            cx,
            dataset,
            object,
            0,
            payload,
            TIME,
            ZfsDataChecksum::Sha256,
        )
        .into_result()
        .unwrap();
    object
}

fn encrypted_pool(cx: &Cx, material: ZfsKeyMaterial, suite: ZioEncrypt) -> EncryptedPool {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("encrypted.zfs");
    File::create(&image)
        .unwrap()
        .set_len(64 * 1024 * 1024)
        .unwrap();
    let created = create_pool_files(
        cx,
        &[&image],
        &ZfsPoolCreateSpec::single_leaf("facade-crypto", POOL_GUID),
    )
    .unwrap();
    let mut engine = ZfsTransactionEngine::open_files(
        cx,
        &[&image],
        ZfsWriteOptions {
            offline_image: true,
            allow_write: true,
            pool_guid: POOL_GUID,
            label: 0,
            slot: created.initial_slot,
            reconcile_torn_uberblocks: false,
        },
    )
    .unwrap();
    engine
        .create_encrypted_dataset(
            cx,
            &[],
            b"vault",
            &[],
            &ZfsEncryptionCreateOptions {
                suite,
                key_material: Some(material.clone()),
                // The facade must never try to read an on-disk key location.
                keylocation: Some(b"file:///no-authority/to/read-this-key".to_vec()),
                pbkdf2_iters: Some(100_000),
                extra_entropy: b"facade-native-encryption-regression".to_vec(),
            },
            TIME,
        )
        .into_result()
        .unwrap();
    engine
        .create_dataset(cx, &vault(), b"child", &[], TIME)
        .into_result()
        .unwrap();
    let object = native_file(cx, &mut engine, &vault(), &[0x21; 8192]);
    native_file(cx, &mut engine, &child(), b"inherited key bytes");
    engine
        .create_snapshot(cx, &vault(), b"before", TIME)
        .into_result()
        .unwrap();
    engine
        .write_file_data(
            cx,
            &vault(),
            object,
            0,
            &[0xA4; 8192],
            TIME,
            ZfsDataChecksum::Sha256,
        )
        .into_result()
        .unwrap();
    let crypto = engine.dataset_crypto_info(cx, &vault()).unwrap().unwrap();
    assert_eq!(
        engine
            .dataset_crypto_info(cx, &child())
            .unwrap()
            .unwrap()
            .encryption_root_ddobj,
        crypto.encryption_root_ddobj
    );
    EncryptedPool {
        _directory: directory,
        image,
        slot: engine.committed_slot(),
        material,
        crypto,
    }
}

fn read_options(pool: &EncryptedPool, dataset: Vec<Vec<u8>>) -> ReadOnlyOpenOptions {
    ReadOnlyOpenOptions {
        backend: ReadOnlyBackend::Zfs(ZfsReadOptions {
            root: ZfsRootSelection::Pool(POOL_GUID),
            dataset,
            key_material: Some(pool.material.clone()),
            ..ZfsReadOptions::default()
        }),
        ..ReadOnlyOpenOptions::default()
    }
}

fn write_options(pool: &EncryptedPool, material: Option<ZfsKeyMaterial>) -> ReadWriteOpenOptions {
    ReadWriteOpenOptions {
        offline_image: true,
        allow_write: true,
        backend: ReadWriteBackend::Zfs(ZfsWriteSelection {
            pool_guid: POOL_GUID,
            label: 0,
            slot: pool.slot,
            dataset: vault(),
            key_material: material,
            ..ZfsWriteSelection::default()
        }),
        ..ReadWriteOpenOptions::default()
    }
}

fn payload(cx: &Cx, filesystem: &dyn FsOps, name: &str) -> Vec<u8> {
    let mut scope = RequestScope::empty();
    let attr = filesystem
        .lookup(cx, &mut scope, InodeNumber(1), OsStr::new(name))
        .unwrap();
    filesystem
        .read(cx, &mut scope, attr.ino, 0, 16_384)
        .unwrap()
}

fn image_hash(path: &Path) -> blake3::Hash {
    let mut file = File::open(path).unwrap();
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0_u8; 65_536];
    loop {
        let count = file.read(&mut buffer).unwrap();
        if count == 0 {
            return hasher.finalize();
        }
        hasher.update(&buffer[..count]);
    }
}

#[test]
fn encrypted_heads_snapshots_replay_and_inherited_roots_open_through_facade() {
    let cx = Cx::for_testing();
    for (material, suite) in [
        (ZfsKeyMaterial::Raw([0xA3; 32]), ZioEncrypt::Aes256Gcm),
        (ZfsKeyMaterial::Hex("42".repeat(32)), ZioEncrypt::Aes256Ccm),
        (
            ZfsKeyMaterial::Passphrase(b"explicit facade passphrase".to_vec()),
            ZioEncrypt::Aes256Gcm,
        ),
    ] {
        let pool = encrypted_pool(&cx, material, suite);
        let before = image_hash(&pool.image);
        for replay_zil in [false, true] {
            let mut options = read_options(&pool, vault());
            let ReadOnlyBackend::Zfs(selection) = &mut options.backend else {
                unreachable!()
            };
            selection.replay_zil = replay_zil;
            let reader = open_read_only(&cx, &pool.image, &options).unwrap();
            assert_eq!(
                payload(&cx, reader.filesystem.as_ref(), "payload"),
                vec![0xA4; 8192]
            );
        }
        let mut options = read_options(&pool, vault());
        let ReadOnlyBackend::Zfs(selection) = &mut options.backend else {
            unreachable!()
        };
        selection.snapshot = Some(b"before".to_vec());
        let snapshot = open_read_only(&cx, &pool.image, &options).unwrap();
        assert_eq!(
            payload(&cx, snapshot.filesystem.as_ref(), "payload"),
            vec![0x21; 8192]
        );
        let inherited = open_read_only(&cx, &pool.image, &read_options(&pool, child())).unwrap();
        assert_eq!(
            payload(&cx, inherited.filesystem.as_ref(), "payload"),
            b"inherited key bytes"
        );
        assert_eq!(
            image_hash(&pool.image),
            before,
            "read-only opens must preserve all image bytes"
        );
    }
}

#[test]
fn encrypted_facade_keys_are_required_revocable_and_reloadable_without_plaintext_cache_bypass() {
    let cx = Cx::for_testing();
    let pool = encrypted_pool(&cx, ZfsKeyMaterial::Raw([0xA3; 32]), ZioEncrypt::Aes256Gcm);
    let before = image_hash(&pool.image);
    for material in [None, Some(ZfsKeyMaterial::Raw([0xA2; 32]))] {
        let mut options = read_options(&pool, vault());
        let ReadOnlyBackend::Zfs(selection) = &mut options.backend else {
            unreachable!()
        };
        selection.key_material = material.clone();
        assert!(open_read_only(&cx, &pool.image, &options).is_err());
        assert!(open_read_write(&cx, &pool.image, &write_options(&pool, material)).is_err());
        assert_eq!(
            image_hash(&pool.image),
            before,
            "failed key admission must not write"
        );
    }

    let ring = ZfsKeyRing::default();
    ring.load_key(&pool.crypto, &pool.material).unwrap();
    let options = ReadOnlyOpenOptions {
        backend: ReadOnlyBackend::Zfs(ZfsReadOptions {
            dataset: child(),
            keyring: ring.clone(),
            ..ZfsReadOptions::default()
        }),
        ..ReadOnlyOpenOptions::default()
    };
    let reader = open_read_only(&cx, &pool.image, &options).unwrap();
    let mut scope = RequestScope::empty();
    let attr = reader
        .filesystem
        .lookup(&cx, &mut scope, InodeNumber(1), OsStr::new("payload"))
        .unwrap();
    assert_eq!(
        payload(&cx, reader.filesystem.as_ref(), "payload"),
        b"inherited key bytes"
    );
    assert!(ring.unload_key(pool.crypto.encryption_root_ddobj).unwrap());
    assert!(matches!(
        reader.filesystem.read(&cx, &mut scope, attr.ino, 0, 32),
        Err(FfsError::PermissionDenied)
    ));
    ring.load_key(&pool.crypto, &pool.material).unwrap();
    assert_eq!(
        payload(&cx, reader.filesystem.as_ref(), "payload"),
        b"inherited key bytes"
    );
    assert_eq!(image_hash(&pool.image), before);
}

#[test]
fn encrypted_facade_writer_publishes_native_data_and_preserves_snapshot() {
    let cx = Cx::for_testing();
    for preloaded in [false, true] {
        let pool = encrypted_pool(&cx, ZfsKeyMaterial::Raw([0xA3; 32]), ZioEncrypt::Aes256Gcm);
        let options = write_options(&pool, (!preloaded).then(|| pool.material.clone()));
        if preloaded {
            let ReadWriteBackend::Zfs(selection) = &options.backend else {
                unreachable!()
            };
            selection
                .keyring
                .load_key(&pool.crypto, &pool.material)
                .unwrap();
        }
        let writer = open_read_write(&cx, &pool.image, &options).unwrap();
        let mut scope = RequestScope::empty();
        let file = writer
            .filesystem
            .create(
                &cx,
                &mut scope,
                InodeNumber(1),
                OsStr::new("facade-write"),
                0o600,
                123,
                456,
            )
            .unwrap();
        assert_eq!(
            writer
                .filesystem
                .write(
                    &cx,
                    &mut scope,
                    file.ino,
                    0,
                    b"durable encrypted facade bytes"
                )
                .unwrap(),
            30
        );
        writer.sync(&cx).unwrap();
        drop(writer);

        let reader = open_read_only(&cx, &pool.image, &read_options(&pool, vault())).unwrap();
        assert_eq!(
            payload(&cx, reader.filesystem.as_ref(), "facade-write"),
            b"durable encrypted facade bytes"
        );
        let mut options = read_options(&pool, vault());
        let ReadOnlyBackend::Zfs(selection) = &mut options.backend else {
            unreachable!()
        };
        selection.snapshot = Some(b"before".to_vec());
        let snapshot = open_read_only(&cx, &pool.image, &options).unwrap();
        assert_eq!(
            payload(&cx, snapshot.filesystem.as_ref(), "payload"),
            vec![0x21; 8192]
        );
        assert!(
            snapshot
                .filesystem
                .lookup(&cx, &mut scope, InodeNumber(1), OsStr::new("facade-write"))
                .is_err()
        );
    }
}

#[test]
fn explicit_key_is_not_silently_ignored_for_unencrypted_dataset() {
    let cx = Cx::for_testing();
    let pool = encrypted_pool(&cx, ZfsKeyMaterial::Raw([0xA3; 32]), ZioEncrypt::Aes256Gcm);
    let before = image_hash(&pool.image);
    let options = read_options(&pool, Vec::new());
    assert!(matches!(
        open_read_only(&cx, &pool.image, &options),
        Err(FfsError::Format(_))
    ));
    let mut options = write_options(&pool, Some(pool.material.clone()));
    let ReadWriteBackend::Zfs(selection) = &mut options.backend else {
        unreachable!()
    };
    selection.dataset.clear();
    assert!(matches!(
        open_read_write(&cx, &pool.image, &options),
        Err(FfsError::Format(_))
    ));
    assert_eq!(image_hash(&pool.image), before);
}
