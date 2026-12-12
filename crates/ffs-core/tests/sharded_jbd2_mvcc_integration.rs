#![forbid(unsafe_code)]

//! Sharded MVCC + JBD2 integration verification (`bd-rc-2026-12-10-bridge-w3vk5.4`):
//! - Source-wiring guard ensuring zero single-lock downgrade remains in `ffs-core`.
//! - `INV-MVCC-4`: `mvcc_is_sharded() == true`, `mvcc_shard_count() >= 16`, and
//!   `mvcc_snapshot_shard_count() == 32` across `attach_ext4_internal_jbd2_writer`,
//!   `commit_transaction_journaled`, and non-empty MVCC WAL reopen.
//! - Real 8-thread concurrent ext4 RW stress with JBD2 attached, clean `e2fsck -fn`
//!   oracle verification, and structured JSONL telemetry emission.

use asupersync::Cx;
use ffs_core::{Ext4JournalReplayMode, OpenFs, OpenOptions};
use ffs_mvcc::wal::{self, WalCommit, WalHeader, WalWrite};
use ffs_types::{BlockNumber, CommitSeq, InodeNumber, TxnId};
use std::ffi::OsStr;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

fn has_e2fsprogs() -> bool {
    Command::new("mke2fs").arg("-V").output().is_ok()
        && Command::new("e2fsck").arg("-V").output().is_ok()
}

fn create_journaled_ext4_image(path: &Path, size_mib: u64) {
    File::create(path)
        .expect("create ext4 image")
        .set_len(size_mib * 1024 * 1024)
        .expect("size ext4 image");
    let status = Command::new("mke2fs")
        .args(["-q", "-t", "ext4", "-b", "4096", "-F"])
        .arg(path)
        .status()
        .expect("run mke2fs");
    assert!(status.success(), "mke2fs failed: {status}");
}

fn run_e2fsck(path: &Path) -> i32 {
    let output = Command::new("e2fsck")
        .args(["-fn"])
        .arg(path)
        .output()
        .expect("run e2fsck");
    output.status.code().unwrap_or(1)
}

/// Wiring guard: verify `ffs-core/src/lib.rs` wires direct sharded WAL replay
/// (`apply_wal_commit_sharded`, `FsMvccStore::from_sharded`) and has eliminated
/// the single-lock JBD2 requirement/downgrade.
#[test]
fn source_wiring_guard_zero_single_lock_downgrade() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let src = std::fs::read_to_string(repo_root.join("crates/ffs-core/src/lib.rs"))
        .expect("read crates/ffs-core/src/lib.rs");
    assert!(
        !src.contains("JBD2 journaled commit requires the single-lock MVCC store"),
        "single-lock JBD2 requirement must be removed"
    );
    assert!(
        src.contains("apply_wal_commit_sharded"),
        "WAL replay must populate ShardedMvccStore directly"
    );
    assert!(
        src.contains("FsMvccStore::from_sharded"),
        "WAL replay must construct FsMvccStore::from_sharded"
    );
    assert!(
        src.contains("pin_current_snapshot"),
        "JBD2/checkpoint boundaries must hold INV-MVCC-5 snapshot pin"
    );
}

/// `INV-MVCC-4`: `mvcc_is_sharded()` MUST stay `true` after attaching JBD2
/// writer, executing `commit_transaction_journaled`, and reopening a non-empty
/// MVCC WAL (preserving bit-identical replayed versions across shards).
#[test]
fn inv_mvcc_4_zero_silent_downgrade_on_jbd2_attach_and_wal_reopen() {
    if !has_e2fsprogs() {
        eprintln!("skipping e2fsprogs-dependent test: mke2fs/e2fsck unavailable");
        return;
    }
    let cx = Cx::for_testing();
    let dir = tempfile::tempdir().expect("tempdir");
    let img = dir.path().join("inv_mvcc_4.ext4");
    create_journaled_ext4_image(&img, 16);

    // 1. Open ext4 RW + attach internal JBD2 writer -> MUST stay Sharded!
    let open_opts = OpenOptions {
        ext4_journal_replay_mode: Ext4JournalReplayMode::Apply,
        ..OpenOptions::default()
    };
    let mut fs = OpenFs::open_read_write(&cx, &img, &open_opts).expect("open ext4 rw");
    assert!(fs.mvcc_is_sharded());
    assert!(fs.mvcc_shard_count() >= 16);
    assert_eq!(fs.mvcc_snapshot_shard_count(), 32);

    fs.enable_writes(&cx).expect("enable writes");
    assert!(
        fs.attach_ext4_internal_jbd2_writer(&cx)
            .expect("attach jbd2"),
        "journaled ext4 image must attach JBD2 writer"
    );
    assert!(fs.has_jbd2_writer());
    assert!(
        fs.mvcc_is_sharded(),
        "INV-MVCC-4 violated: attach_ext4_internal_jbd2_writer downgraded MVCC store to Single!"
    );
    assert!(fs.mvcc_shard_count() >= 16);
    assert_eq!(fs.mvcc_snapshot_shard_count(), 32);

    // Execute a real journaled transaction + clean flush -> still Sharded!
    let created = fs
        .create(&cx, InodeNumber(2), OsStr::new("sharded.txt"), 0o644, 0, 0)
        .expect("create file");
    fs.write(&cx, created.ino, 0, b"hello-sharded-jbd2")
        .expect("write file");
    fs.flush_mvcc_to_device(&cx).expect("flush via jbd2");
    assert!(fs.mvcc_is_sharded());
    drop(fs);
    assert_eq!(run_e2fsck(&img), 0, "e2fsck -fn must pass after JBD2 flush");

    // 2. Write a non-empty MVCC WAL with commits touching multiple shards, reopen
    //    `OpenFs` with `mvcc_wal_path`, and verify `mvcc_is_sharded() == true` +
    //    bit-identical replayed block contents!
    let wal_path = dir.path().join("reopen.wal");
    {
        let mut wf = File::create(&wal_path).expect("create wal");
        wf.write_all(&wal::encode_header(&WalHeader::default()))
            .expect("write wal header");
        for seq in 1_u64..=5 {
            let commit = WalCommit {
                commit_seq: CommitSeq(seq),
                txn_id: TxnId(seq),
                writes: vec![WalWrite {
                    block: BlockNumber(100 + seq * 7),
                    data: vec![u8::try_from(seq * 17).unwrap(); 4096],
                }],
            };
            wf.write_all(&wal::encode_commit(&commit).expect("encode wal commit"))
                .expect("write wal commit");
        }
        wf.sync_all().expect("sync wal");
    }
    let wal_opts = OpenOptions {
        mvcc_wal_path: Some(wal_path),
        ..OpenOptions::default()
    };
    let reopened = OpenFs::open_read_write(&cx, &img, &wal_opts).expect("reopen with WAL");
    assert!(
        reopened.mvcc_is_sharded(),
        "INV-MVCC-4 violated: non-empty WAL reopen downgraded MVCC store to Single!"
    );
    assert!(reopened.mvcc_shard_count() >= 16);
    assert_eq!(reopened.mvcc_snapshot_shard_count(), 32);
    assert_eq!(reopened.current_snapshot().high, CommitSeq(5));
    for seq in 1_u64..=5 {
        let got = reopened
            .mvcc_read_visible(BlockNumber(100 + seq * 7), reopened.current_snapshot())
            .expect("replayed block visible");
        assert_eq!(got, vec![u8::try_from(seq * 17).unwrap(); 4096]);
    }
    drop(reopened);

    // 3. Also verify active metadata-log WAL reopen (`metadata_log_enabled = true`)
    //    preserves ShardedMvccStore!
    let meta_wal = dir.path().join("meta.wal");
    {
        let mut wf = File::create(&meta_wal).expect("create meta wal");
        wf.write_all(&wal::encode_header(&WalHeader::default()))
            .expect("write header");
        let commit = WalCommit {
            commit_seq: CommitSeq(1),
            txn_id: TxnId(1),
            writes: vec![WalWrite {
                block: BlockNumber(200),
                data: vec![0x5A; 4096],
            }],
        };
        wf.write_all(&wal::encode_commit(&commit).expect("encode commit"))
            .expect("write commit");
        wf.sync_all().expect("sync meta wal");
    }
    let meta_opts = OpenOptions {
        mvcc_wal_path: Some(meta_wal),
        metadata_log_enabled: true,
        ..OpenOptions::default()
    };
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("build test asupersync runtime");
    let runtime_cx = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    let reopened_meta = OpenFs::open_read_write(&runtime_cx, &img, &meta_opts)
        .expect("reopen with metadata log WAL");
    assert!(
        reopened_meta.mvcc_is_sharded(),
        "INV-MVCC-4 violated: metadata-log WAL reopen downgraded MVCC store to Single!"
    );
    assert_eq!(reopened_meta.current_snapshot().high, CommitSeq(1));
    assert_eq!(
        reopened_meta.mvcc_read_visible(BlockNumber(200), reopened_meta.current_snapshot()),
        Some(vec![0x5A; 4096])
    );
}

/// Real 8-thread concurrent ext4 JBD2 RW stress (`create` / `write` / `read` /
/// `fsync` / `unlink` across 8 subdirectories simultaneously) on `ShardedMvccStore`,
/// followed by `e2fsck -fn` oracle verification and structured JSONL telemetry.
#[test]
fn eight_thread_concurrent_ext4_jbd2_rw_stress_and_e2fsck_oracle() {
    if !has_e2fsprogs() {
        eprintln!("skipping e2fsprogs-dependent test: mke2fs/e2fsck unavailable");
        return;
    }

    const THREADS: usize = 8;
    const FILES_PER_THREAD: usize = 12;

    let cx = Cx::for_testing();
    let dir = tempfile::tempdir().expect("tempdir");
    let img = dir.path().join("stress_8t_jbd2.ext4");
    create_journaled_ext4_image(&img, 64);

    let open_opts = OpenOptions {
        ext4_journal_replay_mode: Ext4JournalReplayMode::Apply,
        ..OpenOptions::default()
    };
    let mut open_fs = OpenFs::open_read_write(&cx, &img, &open_opts).expect("open ext4 rw");
    open_fs.enable_writes(&cx).expect("enable writes");
    assert!(
        open_fs
            .attach_ext4_internal_jbd2_writer(&cx)
            .expect("attach jbd2"),
        "64 MiB ext4 image must attach JBD2"
    );
    assert!(open_fs.mvcc_is_sharded(), "INV-MVCC-4: must remain sharded");
    let shard_count = open_fs.mvcc_shard_count();
    let snapshot_shards = open_fs.mvcc_snapshot_shard_count();
    assert!(shard_count >= 16);
    assert_eq!(snapshot_shards, 32);

    // Pre-create 8 worker subdirectories cleanly before parallel fan-out.
    let mut subdirs = Vec::with_capacity(THREADS);
    for w in 0..THREADS {
        let name = format!("worker_{w}");
        let attr = open_fs
            .mkdir(&cx, InodeNumber(2), OsStr::new(&name), 0o755, 0, 0)
            .expect("mkdir worker dir");
        subdirs.push(attr.ino);
    }

    let fs = Arc::new(open_fs);
    let total_ops = Arc::new(AtomicU64::new(0));
    let jbd2_batches = Arc::new(AtomicU64::new(0));
    let started = Instant::now();

    std::thread::scope(|scope| {
        for (worker_id, &dir_ino) in subdirs.iter().enumerate() {
            let fs_ref = Arc::clone(&fs);
            let ops_ref = Arc::clone(&total_ops);
            let batches_ref = Arc::clone(&jbd2_batches);
            scope.spawn(move || {
                let worker_cx = Cx::for_testing();
                let payload = vec![u8::try_from(0x30 + worker_id).unwrap(); 4096];
                for i in 0..FILES_PER_THREAD {
                    let fname = format!("f_{worker_id}_{i}.dat");
                    let attr = fs_ref
                        .create(&worker_cx, dir_ino, OsStr::new(&fname), 0o644, 0, 0)
                        .expect("concurrent create");
                    let written = fs_ref
                        .write(&worker_cx, attr.ino, 0, &payload)
                        .expect("concurrent write");
                    assert_eq!(written, 4096);
                    let readback = fs_ref
                        .read(&worker_cx, attr.ino, 0, 4096)
                        .expect("concurrent readback");
                    assert_eq!(readback, payload);
                    ops_ref.fetch_add(3, Ordering::Relaxed);

                    if i % 4 == 3 {
                        fs_ref
                            .fsync(&worker_cx, attr.ino, 0, false)
                            .expect("concurrent fsync via JBD2");
                        batches_ref.fetch_add(1, Ordering::Relaxed);
                        ops_ref.fetch_add(1, Ordering::Relaxed);
                    }
                    // Unlink every other file to exercise inode/block alloc + free + JBD2.
                    if i % 2 == 1 {
                        fs_ref
                            .unlink(&worker_cx, dir_ino, OsStr::new(&fname))
                            .expect("concurrent unlink");
                        ops_ref.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
    });

    let _flushed = fs.flush_mvcc_to_device(&cx).expect("final JBD2 flush");
    jbd2_batches.fetch_add(1, Ordering::Relaxed);
    let elapsed_secs = started.elapsed().as_secs_f64().max(1e-6);

    assert!(fs.mvcc_is_sharded(), "must stay sharded after 8T JBD2 load");
    let watermark = fs.current_snapshot().high.0;
    let outcome_stats = fs.mvcc_transaction_outcome_stats();
    let ops = total_ops.load(Ordering::Acquire);
    let ops_per_sec = ops as f64 / elapsed_secs;
    let batches = jbd2_batches.load(Ordering::Acquire);
    drop(fs);

    let e2fsck_exit = run_e2fsck(&img);
    assert_eq!(
        e2fsck_exit, 0,
        "e2fsck -fn must exit 0 after 8-thread sharded JBD2 stress"
    );

    let jsonl = format!(
        "{{\"store_mode\":\"sharded\",\"shard_count\":{shard_count},\"snapshot_shards\":{snapshot_shards},\"threads\":{THREADS},\"commits_total\":{watermark},\"ssi_aborts\":{},\"fcw_conflicts\":{},\"published_watermark\":{watermark},\"jbd2_batches\":{batches},\"ops_per_sec\":{ops_per_sec:.2},\"e2fsck_exit\":{e2fsck_exit}}}",
        outcome_stats.ssi_conflicts, outcome_stats.aborted_transactions,
    );
    eprintln!("{jsonl}");
}
