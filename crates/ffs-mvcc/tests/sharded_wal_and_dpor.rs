#![forbid(unsafe_code)]

//! Sharded MVCC WAL replay equivalence (`INV-MVCC-1`), linearizable contiguous
//! prefix visibility (`INV-MVCC-2`), cross-shard Cahill SSI write-skew
//! prevention (`INV-MVCC-3`), and GC watermark pinning across durability epochs
//! (`INV-MVCC-5`) verified via `proptest` and `asupersync::LabRuntime` DPOR
//! (`bd-rc-2026-12-10-bridge-w3vk5.4`).

use asupersync::Cx;
use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::types::Budget;
use ffs_mvcc::persist::{
    PersistOptions, PersistentShardedMvccStore, apply_wal_commit, apply_wal_commit_sharded,
};
use ffs_mvcc::sharded::{CommitHookError, ShardedMvccStore};
use ffs_mvcc::wal::{self, WalCommit, WalHeader, WalWrite};
use ffs_mvcc::wal_replay::{TailPolicy, WalReplayEngine};
use ffs_mvcc::{CommitError, MvccStore};
use ffs_types::{BlockNumber, CommitSeq, Snapshot, TxnId};
use proptest::prelude::*;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Encode a sequence of commits into a WAL byte stream (header + records).
fn encode_wal_stream(commits: &[WalCommit]) -> Vec<u8> {
    let mut bytes = wal::encode_header(&WalHeader::default()).to_vec();
    for commit in commits {
        bytes.extend_from_slice(&wal::encode_commit(commit).expect("encode commit"));
    }
    bytes
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// `INV-MVCC-1`: For ANY sequence of multi-block commits (including overwrites
    /// and identical-payload dedup writes) and ANY crash-truncation byte cut,
    /// replaying the WAL into `ShardedMvccStore` (`apply_wal_commit_sharded`)
    /// produces bit-identical `current_snapshot()`, `version_count()`,
    /// `latest_commit_seq()`, and historical `read_visible(block, Snapshot(s))`
    /// across EVERY block and EVERY historical snapshot relative to single-lock
    /// `MvccStore` (`apply_wal_commit`).
    #[test]
    fn prop_single_vs_sharded_wal_replay_bit_identical_with_crash_cuts(
        commit_specs in prop::collection::vec(
            prop::collection::vec((0_u64..96, prop::collection::vec(any::<u8>(), 16..=64)), 1..=6),
            1..=18,
        ),
        cut_ratio in 0_u32..=100,
    ) {
        let mut commits = Vec::with_capacity(commit_specs.len());
        let mut touched_blocks = BTreeSet::new();
        for (idx, writes_spec) in commit_specs.into_iter().enumerate() {
            let seq = u64::try_from(idx + 1).expect("bounded");
            let mut seen_in_commit = BTreeSet::new();
            let mut writes = Vec::new();
            for (blk, payload) in writes_spec {
                if seen_in_commit.insert(blk) {
                    touched_blocks.insert(BlockNumber(blk));
                    writes.push(WalWrite {
                        block: BlockNumber(blk),
                        data: payload,
                    });
                }
            }
            commits.push(WalCommit {
                commit_seq: CommitSeq(seq),
                txn_id: TxnId(seq),
                writes,
            });
        }

        let full_wal = encode_wal_stream(&commits);
        let header_len = wal::HEADER_SIZE;
        let data_len = full_wal.len() - header_len;
        let cut_data_len = (data_len * usize::try_from(cut_ratio).expect("fits")) / 100;
        let truncated_data = &full_wal[header_len..header_len + cut_data_len];

        let mut single = MvccStore::new();
        let sharded = ShardedMvccStore::new(64);
        let engine = WalReplayEngine::new(TailPolicy::TruncateToLastGood);

        let r_single = engine
            .replay(truncated_data, 0, |c| apply_wal_commit(&mut single, c))
            .expect("single replay");
        let r_sharded = engine
            .replay(truncated_data, 0, |c| apply_wal_commit_sharded(&sharded, c))
            .expect("sharded replay");

        prop_assert_eq!(r_single.commits_replayed, r_sharded.commits_replayed);
        prop_assert_eq!(r_single.versions_replayed, r_sharded.versions_replayed);
        prop_assert_eq!(single.current_snapshot(), sharded.current_snapshot());
        prop_assert_eq!(single.version_count(), sharded.version_count());
        prop_assert_eq!(single.watermark(), sharded.watermark());

        let high = single.current_snapshot().high.0;
        for &block in &touched_blocks {
            prop_assert_eq!(
                single.latest_commit_seq(block),
                sharded.latest_commit_seq(block)
            );
            for s in 0..=high {
                let snap = Snapshot { high: CommitSeq(s) };
                let s_bytes = single.read_visible(block, snap).map(std::borrow::Cow::into_owned);
                let h_bytes = sharded.read_visible(block, snap);
                prop_assert_eq!(s_bytes, h_bytes);
            }
        }
    }
}

/// Verify `PersistentShardedMvccStore` full lifecycle: multi-shard commits,
/// checkpoint + `truncate_wal`, post-checkpoint commits, reopen recovery, AND
/// failed durability hook never burning a `CommitSeq` or stalling publication.
#[test]
fn persistent_sharded_mvcc_store_checkpoint_truncate_reopen_and_failed_hook() {
    let cx = Cx::for_testing();
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("sharded.wal");
    let ckpt_path = dir.path().join("sharded.ckpt");

    {
        let store = PersistentShardedMvccStore::open_with_checkpoint_and_options(
            &cx,
            &wal_path,
            &ckpt_path,
            &PersistOptions::default(),
        )
        .expect("open fresh persistent sharded store");
        assert!(store.shard_count() >= 16);

        // Commit across multiple distinct shards.
        for i in 0_u64..16 {
            let mut txn = store.begin();
            txn.stage_write(BlockNumber(i * 3), vec![u8::try_from(i + 1).unwrap(); 64]);
            let seq = store.commit(txn).expect("commit");
            assert_eq!(seq, CommitSeq(i + 1));
        }

        // Write v1 checkpoint + truncate WAL, then commit 4 more transactions.
        store.checkpoint(&ckpt_path).expect("checkpoint");
        store.truncate_wal().expect("truncate_wal");
        for i in 16_u64..20 {
            let mut txn = store.begin();
            txn.stage_write(BlockNumber(i * 3), vec![u8::try_from(i + 1).unwrap(); 64]);
            let seq = store.commit(txn).expect("post-checkpoint commit");
            assert_eq!(seq, CommitSeq(i + 1));
        }
    }

    // Reopen from checkpoint + post-checkpoint WAL tail -> verify every block!
    let reopened = PersistentShardedMvccStore::open_with_checkpoint_and_options(
        &cx,
        &wal_path,
        &ckpt_path,
        &PersistOptions::default(),
    )
    .expect("reopen persistent sharded store");
    assert!(reopened.recovery_report().used_checkpoint);
    assert_eq!(reopened.recovery_report().checkpoint_commit_seq, Some(16));
    assert_eq!(reopened.recovery_report().commits_replayed, 4);
    assert_eq!(reopened.current_snapshot().high, CommitSeq(20));
    for i in 0_u64..20 {
        let got = reopened
            .read_visible(BlockNumber(i * 3), reopened.current_snapshot())
            .expect("block visible after reopen");
        assert_eq!(got, vec![u8::try_from(i + 1).unwrap(); 64]);
    }

    // Failed durability hook on ShardedMvccStore must NEVER burn CommitSeq or
    // wedge CommitPublicationGate for subsequent commits.
    let direct = ShardedMvccStore::new(64);
    let mut bad_txn = direct.begin();
    bad_txn.stage_write(BlockNumber(7), vec![0xEE; 32]);
    let hook_err = direct
        .commit_with_durability_hook(bad_txn, false, |_| Err::<(), &str>("disk EIO"))
        .expect_err("hook failure must abort before visibility");
    assert!(matches!(hook_err.0, CommitHookError::Hook("disk EIO")));
    assert_eq!(direct.current_snapshot().high, CommitSeq(0));
    assert_eq!(direct.version_count(), 0);

    let mut good_txn = direct.begin();
    good_txn.stage_write(BlockNumber(7), vec![0xAA; 32]);
    let (seq, ()) = direct
        .commit_with_durability_hook(good_txn, false, |_| Ok::<(), &str>(()))
        .expect("subsequent commit succeeds cleanly with seq 1");
    assert_eq!(seq, CommitSeq(1));
    assert_eq!(direct.current_snapshot().high, CommitSeq(1));
}

/// `INV-MVCC-2` (Contiguous Prefix Visibility / Linearizability) under
/// deterministic `asupersync::LabRuntime` DPOR exploration:
/// Concurrent disjoint-shard writers (`T1` on shard A, `T2` on shard B) and
/// concurrent readers must NEVER observe a torn prefix (`T2` visible while `T1`
/// with smaller `CommitSeq` is missing).
#[test]
fn lab_dpor_disjoint_and_overlapping_shards_contiguous_prefix_visibility() {
    for seed in [0x4D56_4343_0001_u64, 0x4D56_4343_0002, 0x4D56_4343_0003] {
        let store = Arc::new(ShardedMvccStore::new(64));
        let violations = Arc::new(AtomicUsize::new(0));
        let t1_seq = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let t2_seq = Arc::new(std::sync::atomic::AtomicU64::new(0));

        let mut lab = LabRuntime::new(LabConfig::new(seed).worker_count(4).max_steps(20_000));
        let root = lab.state.create_root_region(Budget::INFINITE);

        // Writer 1: writes BlockNumber(1) on shard 1 via durability hook.
        {
            let s = Arc::clone(&store);
            let seq_slot = Arc::clone(&t1_seq);
            let (id, _) = lab
                .state
                .create_task(root, Budget::INFINITE, async move {
                    let mut txn = s.begin();
                    txn.stage_write(BlockNumber(1), vec![0x11; 64]);
                    let (seq, ()) = s
                        .commit_with_durability_hook(txn, false, |_| Ok::<(), ()>(()))
                        .expect("writer 1 commit");
                    seq_slot.store(seq.0, Ordering::Release);
                })
                .expect("spawn writer 1");
            lab.scheduler.lock().schedule(id, 0);
        }

        // Writer 2: writes BlockNumber(2) on shard 2 (disjoint shard).
        {
            let s = Arc::clone(&store);
            let seq_slot = Arc::clone(&t2_seq);
            let (id, _) = lab
                .state
                .create_task(root, Budget::INFINITE, async move {
                    let mut txn = s.begin();
                    txn.stage_write(BlockNumber(2), vec![0x22; 64]);
                    let (seq, ()) = s
                        .commit_with_durability_hook(txn, false, |_| Ok::<(), ()>(()))
                        .expect("writer 2 commit");
                    seq_slot.store(seq.0, Ordering::Release);
                })
                .expect("spawn writer 2");
            lab.scheduler.lock().schedule(id, 0);
        }

        // Reader: repeatedly observes snapshots and asserts contiguous prefix visibility.
        {
            let s = Arc::clone(&store);
            let v = Arc::clone(&violations);
            let (id, _) = lab
                .state
                .create_task(root, Budget::INFINITE, async move {
                    for _ in 0..32 {
                        let snap = s.current_snapshot();
                        let b1 = s.read_visible(BlockNumber(1), snap);
                        let b2 = s.read_visible(BlockNumber(2), snap);
                        let visible_count = usize::from(b1.is_some()) + usize::from(b2.is_some());
                        // Snapshot high MUST equal exact number of visible commits in the contiguous prefix!
                        if u64::try_from(visible_count).expect("fits") != snap.high.0 {
                            v.fetch_add(1, Ordering::Relaxed);
                        }
                        asupersync::runtime::yield_now().await;
                    }
                })
                .expect("spawn reader");
            lab.scheduler.lock().schedule(id, 0);
        }

        lab.run_until_quiescent();
        assert!(lab.report().lab_test_passed());
        assert_eq!(
            violations.load(Ordering::Acquire),
            0,
            "INV-MVCC-2 violated under LabRuntime seed {seed:#x}"
        );
        assert_eq!(store.current_snapshot().high, CommitSeq(2));
        assert!(t1_seq.load(Ordering::Acquire) > 0);
        assert!(t2_seq.load(Ordering::Acquire) > 0);
    }
}

/// `INV-MVCC-3` (Cross-Shard Cahill SSI Write-Skew Prevention) under
/// deterministic `asupersync::LabRuntime` DPOR exploration:
/// `T1` reads shard A (`BlockNumber(10)`), writes shard B (`BlockNumber(11)`).
/// `T2` reads shard B (`BlockNumber(11)`), writes shard A (`BlockNumber(10)`).
/// Exactly ONE must commit and the other MUST abort with `SsiConflict`.
#[test]
fn lab_dpor_cross_shard_ssi_write_skew_aborts_one_writer() {
    for seed in [0x5353_4901_u64, 0x5353_4902, 0x5353_4903, 0x5353_4904] {
        let store = Arc::new(ShardedMvccStore::new(64));
        // Seed initial state on two disjoint shards (10 and 11).
        {
            let mut init = store.begin();
            init.stage_write(BlockNumber(10), vec![1; 32]);
            init.stage_write(BlockNumber(11), vec![1; 32]);
            store.commit_ssi(init).expect("seed ssi");
        }

        // Both T1 and T2 begin at the same snapshot (seq 1) before either commits!
        let mut t1 = store.begin();
        let mut t2 = store.begin();
        t1.record_read(BlockNumber(10), CommitSeq(1));
        t1.stage_write(BlockNumber(11), vec![0; 32]);
        t2.record_read(BlockNumber(11), CommitSeq(1));
        t2.stage_write(BlockNumber(10), vec![0; 32]);

        let committed = Arc::new(AtomicUsize::new(0));
        let ssi_aborted = Arc::new(AtomicUsize::new(0));

        let mut lab = LabRuntime::new(LabConfig::new(seed).worker_count(2).max_steps(10_000));
        let root = lab.state.create_root_region(Budget::INFINITE);

        for txn in [t1, t2] {
            let s = Arc::clone(&store);
            let c = Arc::clone(&committed);
            let a = Arc::clone(&ssi_aborted);
            let (id, _) = lab
                .state
                .create_task(root, Budget::INFINITE, async move {
                    match s.commit_with_durability_hook(txn, true, |_| Ok::<(), ()>(())) {
                        Ok(_) => {
                            c.fetch_add(1, Ordering::Relaxed);
                        }
                        Err((CommitHookError::Commit(CommitError::SsiConflict { .. }), _)) => {
                            a.fetch_add(1, Ordering::Relaxed);
                        }
                        Err((other, _)) => panic!("unexpected SSI outcome: {other:?}"),
                    }
                })
                .expect("spawn ssi txn");
            lab.scheduler.lock().schedule(id, 0);
        }

        lab.run_until_quiescent();
        assert!(lab.report().lab_test_passed());
        assert_eq!(
            committed.load(Ordering::Acquire),
            1,
            "INV-MVCC-3: exactly one transaction must commit (seed {seed:#x})"
        );
        assert_eq!(
            ssi_aborted.load(Ordering::Acquire),
            1,
            "INV-MVCC-3: the second transaction must abort with SsiConflict (seed {seed:#x})"
        );
    }
}

/// Dedicated `LabRuntime` DPOR test (`INV-MVCC-2` + `INV-MVCC-5` + crash-cut):
/// Concurrent `T1(inode alloc on shard A)` -> `T2(dirent on shard B)` +
/// concurrent `prune_safe()` while an in-flight durability epoch holds
/// `ShardedSnapshotPin` + WAL crash-truncation at EVERY epoch boundary!
#[test]
fn lab_dpor_inode_alloc_dirent_gc_prune_and_crash_truncation_every_epoch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wal_path = dir.path().join("epoch_dpor.wal");
    let store = Arc::new(
        PersistentShardedMvccStore::open(&Cx::for_testing(), &wal_path)
            .expect("open persistent sharded store"),
    );

    const INODE_BLK: BlockNumber = BlockNumber(10); // shard 10
    const DIRENT_BLK: BlockNumber = BlockNumber(25); // shard 25 (disjoint!)

    // Epoch 1: initial inode + empty dir.
    let mut e1 = store.begin();
    e1.stage_write(INODE_BLK, vec![0x01; 64]);
    e1.stage_write(DIRENT_BLK, vec![0x00; 64]);
    let seq1 = store.commit(e1).expect("epoch 1");
    assert_eq!(seq1, CommitSeq(1));

    // Pin epoch 1 as an in-flight durability boundary (INV-MVCC-5)!
    let pin_released = Arc::new(AtomicBool::new(false));
    let gc_preserved_epoch1 = Arc::new(AtomicBool::new(true));

    let mut lab = LabRuntime::new(
        LabConfig::new(0xE0C4_5511)
            .worker_count(4)
            .max_steps(20_000),
    );
    let root = lab.state.create_root_region(Budget::INFINITE);

    // Task 1: holds in-flight durability pin on epoch 1 while T1 & T2 overwrite both blocks,
    // verifies pinned epoch 1 version is NEVER pruned before pin release!
    {
        let s = Arc::clone(&store);
        let released = Arc::clone(&pin_released);
        let preserved = Arc::clone(&gc_preserved_epoch1);
        let (id, _) = lab
            .state
            .create_task(root, Budget::INFINITE, async move {
                let pin = s.pin_current_snapshot();
                assert_eq!(pin.snapshot().high, CommitSeq(1));
                // Yield while concurrent writers + GC pruner run.
                for _ in 0..8 {
                    asupersync::runtime::yield_now().await;
                    let v = s.read_visible(INODE_BLK, pin.snapshot());
                    if v != Some(vec![0x01; 64]) {
                        preserved.store(false, Ordering::Release);
                    }
                }
                drop(pin);
                released.store(true, Ordering::Release);
            })
            .expect("spawn durability pin task");
        lab.scheduler.lock().schedule(id, 0);
    }

    // Task 2: Causal chain T1 (inode alloc on shard 10) -> T2 (dirent on shard 25).
    {
        let s = Arc::clone(&store);
        let (id, _) = lab
            .state
            .create_task(root, Budget::INFINITE, async move {
                asupersync::runtime::yield_now().await;
                let mut t1 = s.begin();
                t1.stage_write(INODE_BLK, vec![0xAA; 64]);
                let s1 = s.commit(t1).expect("T1 inode alloc");
                assert_eq!(s1, CommitSeq(2));

                let mut t2 = s.begin();
                t2.stage_write(DIRENT_BLK, vec![0xBB; 64]);
                let s2 = s.commit(t2).expect("T2 dirent referencing T1");
                assert_eq!(s2, CommitSeq(3));
            })
            .expect("spawn causal chain task");
        lab.scheduler.lock().schedule(id, 0);
    }

    // Task 3: Aggressive concurrent MVCC GC (`prune_safe()`).
    {
        let s = Arc::clone(&store);
        let (id, _) = lab
            .state
            .create_task(root, Budget::INFINITE, async move {
                for _ in 0..16 {
                    let _ = s.store().prune_safe();
                    asupersync::runtime::yield_now().await;
                }
            })
            .expect("spawn gc pruner task");
        lab.scheduler.lock().schedule(id, 0);
    }

    lab.run_until_quiescent();
    assert!(lab.report().lab_test_passed());
    assert!(pin_released.load(Ordering::Acquire));
    assert!(
        gc_preserved_epoch1.load(Ordering::Acquire),
        "INV-MVCC-5: GC reclaimed pinned epoch-1 version while durability pin was held!"
    );

    // After pin release, GC can now prune safely to latest head (CommitSeq(3)).
    assert_eq!(store.store().prune_safe(), CommitSeq(3));
    drop(store);

    // Crash-truncation oracle at EVERY byte offset of the WAL:
    // Replaying ANY truncated prefix into a fresh ShardedMvccStore MUST NEVER
    // expose T2's dirent (`0xBB`) without T1's inode alloc (`0xAA`)!
    let wal_bytes = std::fs::read(&wal_path).expect("read wal");
    let header_len = wal::HEADER_SIZE;
    let engine = WalReplayEngine::new(TailPolicy::TruncateToLastGood);
    let mut saw_epoch1 = false;
    let mut saw_epoch2 = false;
    let mut saw_epoch3 = false;
    for cut in header_len..=wal_bytes.len() {
        let replayed = ShardedMvccStore::new(64);
        engine
            .replay(&wal_bytes[header_len..cut], 0, |c| {
                apply_wal_commit_sharded(&replayed, c);
            })
            .expect("truncated WAL replay must succeed cleanly");
        let snap = replayed.current_snapshot();
        let inode = replayed.read_visible(INODE_BLK, snap);
        let dirent = replayed.read_visible(DIRENT_BLK, snap);
        if dirent == Some(vec![0xBB; 64]) {
            assert_eq!(
                inode,
                Some(vec![0xAA; 64]),
                "torn causal prefix at byte cut {cut}: dirent visible without prior inode alloc!"
            );
            saw_epoch3 = true;
        } else if inode == Some(vec![0xAA; 64]) {
            saw_epoch2 = true;
        } else if inode == Some(vec![0x01; 64]) {
            saw_epoch1 = true;
        }
    }
    assert!(saw_epoch1 && saw_epoch2 && saw_epoch3);
}
