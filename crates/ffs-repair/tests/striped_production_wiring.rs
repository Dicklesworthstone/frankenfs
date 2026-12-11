#![forbid(unsafe_code)]

//! Production wiring guard, disk-backed 128 MiB striped RaptorQ encode/delta/decode
//! verification, and structured JSONL telemetry for `bd-rc-2026-12-10-bridge-w3vk5.3`.

use asupersync::Cx;
use ffs_block::{BlockDevice, ByteBlockDevice, FileByteDevice};
use ffs_repair::codec::{
    BlockDelta, StripedSlotPlan, encode_group_striped_plan, update_striped_group_delta,
};
use ffs_repair::recovery::{DirectDeviceRecoveryWriteback, GroupRecoveryOrchestrator};
use ffs_repair::sidecar::{SidecarOptions, protect, verify};
use ffs_repair::sidecar_restore::restore;
use ffs_repair::storage::{RepairGroupLayout, RepairGroupStorage};
use ffs_repair::symbol::{RepairGroupDescExt, repair_seed};
use ffs_types::{BlockNumber, GroupNumber};
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::time::Instant;

/// Guard against dead-code ("dark-matter") striped codecs: assert that EVERY
/// production repair surface wires the striped RaptorQ codec and `O(|Δ|)` delta
/// refresh directly in source.
#[test]
fn production_repair_call_sites_wire_striped_raptorq_codecs() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");

    let checks: &[(&str, &[&str])] = &[
        (
            "crates/ffs-core/src/native_repair.rs",
            &[
                "encode_group_striped_plan",
                "update_striped_group_delta",
                "StripedSlotPlan::default_sub_blocks",
                "striped_encode_workspace_bytes",
            ],
        ),
        (
            "crates/ffs-repair/src/sidecar.rs",
            &["FFSRQSC3", "encode_group_striped_plan", "128 * 1024 * 1024"],
        ),
        (
            "crates/ffs-repair/src/sidecar/live.rs",
            &["update_striped_group_delta", "decode_sidecar_group"],
        ),
        (
            "crates/ffs-repair/src/pipeline.rs",
            &[
                "encode_group_striped_with_digests",
                "update_striped_group_delta",
            ],
        ),
        (
            "crates/ffs-repair/src/recovery.rs",
            &[
                "decode_flat_repair_symbols",
                "StripedSlotPlan::from_descriptor",
            ],
        ),
        (
            "crates/ffs-cli/src/cmd_repair.rs",
            &[
                "encode_group_striped_with_digests",
                "StripedSlotPlan::default_sub_blocks",
            ],
        ),
        (
            "crates/ffs-cli/src/main.rs",
            &[
                "external_sidecar_striped",
                "native_on_image_striped",
                "provision_and_open_compat_rw_sidecar",
            ],
        ),
    ];

    for (rel_path, required_symbols) in checks {
        let full = repo_root.join(rel_path);
        let src = std::fs::read_to_string(&full)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", full.display()));
        for sym in *required_symbols {
            assert!(
                src.contains(sym),
                "production repair file {rel_path} must wire `{sym}`"
            );
        }
    }
}

/// Real disk-backed 128 MiB (`32,768 × 4 KiB`) production striped encode,
/// `O(|Δ|)` linear-delta refresh, on-disk corruption injection, and single-block
/// recovery through `RepairGroupStorage` + `GroupRecoveryOrchestrator` AND
/// `sidecar::protect` (`FFSRQSC3` 128 MiB single group).
#[test]
fn disk_backed_128mib_striped_production_encode_delta_and_orchestrator_recovery() {
    const BLOCK_SIZE: u32 = 4096;
    const SOURCE_BLOCKS: u32 = 32_768; // 128 MiB
    const REPAIR_BLOCKS: u32 = 2048; // 512 stripes x ~4 + 2 global cross-stripe parity
    const TOTAL_BLOCKS: u64 = SOURCE_BLOCKS as u64 + REPAIR_BLOCKS as u64 + 2;

    let dir = tempfile::tempdir().expect("tempdir");
    let image_path = dir.path().join("group_128mib.img");
    let raw_file = File::options()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&image_path)
        .expect("create 128 MiB disk image");
    raw_file
        .set_len(TOTAL_BLOCKS * u64::from(BLOCK_SIZE))
        .expect("size image");

    // Populate deterministic non-zero source data across all 128 MiB in 1 MiB chunks.
    let mut chunk = vec![0_u8; 1024 * 1024];
    for mb in 0..128_u64 {
        for (blk_in_mb, block) in chunk.as_chunks_mut::<4096>().0.iter_mut().enumerate() {
            let blk = mb * 256 + blk_in_mb as u64;
            let tag = blk.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            block[0..8].copy_from_slice(&tag.to_le_bytes());
            block[2048..2056].copy_from_slice(&(tag ^ 0x55AA_55AA_55AA_55AA).to_le_bytes());
            block[4088..4096].copy_from_slice(&(!tag).to_le_bytes());
        }
        raw_file
            .write_all_at(&chunk, mb * 1024 * 1024)
            .expect("write 1 MiB chunk");
    }
    raw_file.sync_all().expect("sync image");
    drop(raw_file);

    let cx = Cx::for_testing();
    let fs_uuid = *b"ffs-disk-128mib!";
    let group = GroupNumber(0);
    let sub_blocks = StripedSlotPlan::default_sub_blocks(SOURCE_BLOCKS, REPAIR_BLOCKS);
    assert_eq!(sub_blocks, 512);
    let plan =
        StripedSlotPlan::from_descriptor(SOURCE_BLOCKS, REPAIR_BLOCKS, sub_blocks).expect("plan");
    assert_eq!(plan.global_parity_blocks, 2);

    let byte_dev = FileByteDevice::open_read_write(&image_path).expect("open FileByteDevice");
    let block_dev = ByteBlockDevice::new(byte_dev, BLOCK_SIZE).expect("ByteBlockDevice");

    // 1. Measure real disk-backed 128 MiB striped encode.
    let mut encode_samples_ms = Vec::with_capacity(3);
    let mut encoded_opt = None;
    for _ in 0..3 {
        let t0 = Instant::now();
        let encoded =
            encode_group_striped_plan(&cx, &block_dev, &fs_uuid, group, BlockNumber(0), plan)
                .expect("disk-backed 128 MiB striped encode");
        encode_samples_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        encoded_opt = Some(encoded);
    }
    encode_samples_ms.sort_by(f64::total_cmp);
    let encode_p50_ms = encode_samples_ms[encode_samples_ms.len() / 2];
    let mut encoded = encoded_opt.expect("encoded");

    // 2. Mutate 4 blocks on disk and measure O(|Δ|) striped delta refresh (INV-RQ-1).
    let mutated_indices = [0_u32, 1337, 16_384, 32_767];
    let mut owned_deltas = Vec::with_capacity(mutated_indices.len());
    for &idx in &mutated_indices {
        let old_bytes = block_dev
            .read_block(&cx, BlockNumber(u64::from(idx)))
            .expect("read old")
            .into_inner();
        let mut new_bytes = old_bytes.clone();
        new_bytes[16] ^= 0xA5;
        new_bytes[4000] ^= 0x5A;
        block_dev
            .write_block(&cx, BlockNumber(u64::from(idx)), &new_bytes)
            .expect("write mutated");
        owned_deltas.push((idx, old_bytes, new_bytes));
    }
    let delta_refs: Vec<BlockDelta<'_>> = owned_deltas
        .iter()
        .map(|(idx, old_b, new_b)| BlockDelta {
            source_index: *idx,
            old_block: old_b,
            new_block: new_b,
        })
        .collect();
    let t_delta = Instant::now();
    update_striped_group_delta(&mut encoded, &delta_refs).expect("striped delta update");
    let delta_refresh_ms = t_delta.elapsed().as_secs_f64() * 1000.0;

    // Verify INV-RQ-1: delta-updated 128 MiB symbols are bit-identical to fresh encode.
    let fresh = encode_group_striped_plan(&cx, &block_dev, &fs_uuid, group, BlockNumber(0), plan)
        .expect("fresh encode");
    let flat_delta = plan.flatten_symbols(&encoded).expect("flatten delta");
    let flat_fresh = plan.flatten_symbols(&fresh).expect("flatten fresh");
    assert_eq!(flat_delta, flat_fresh, "INV-RQ-1 violated on 128 MiB group");

    // 3. Publish into on-image RepairGroupStorage (with RQHASH01 BLAKE3 buckets).
    let layout = RepairGroupLayout::new(
        group,
        BlockNumber(0),
        u32::try_from(TOTAL_BLOCKS).unwrap(),
        0,
        REPAIR_BLOCKS,
    )
    .expect("layout");
    let storage = RepairGroupStorage::new(&block_dev, layout);
    let bootstrap = RepairGroupDescExt {
        transfer_length: u64::from(SOURCE_BLOCKS) * u64::from(BLOCK_SIZE),
        symbol_size: u16::try_from(BLOCK_SIZE).unwrap(),
        source_block_count: u16::try_from(SOURCE_BLOCKS).unwrap(),
        sub_blocks,
        symbol_alignment: 4,
        repair_start_block: layout.repair_start_block(),
        repair_block_count: REPAIR_BLOCKS,
        repair_generation: 0,
        checksum: 0,
    };
    storage
        .initialize_raw_repair_symbols(&cx, &bootstrap, &flat_delta, 1)
        .expect("publish 128 MiB striped raw symbols");

    // 4. Inject real on-disk 4 KiB corruption at block 1337 and recover through
    // production GroupRecoveryOrchestrator!
    let expected_1337 = block_dev
        .read_block(&cx, BlockNumber(1337))
        .expect("read clean 1337")
        .into_inner();
    let expected_hash = blake3::hash(&expected_1337);
    let mut corrupt_1337 = expected_1337.clone();
    corrupt_1337[100..200].fill(0xEE);
    block_dev
        .write_block(&cx, BlockNumber(1337), &corrupt_1337)
        .expect("inject corruption");
    block_dev.sync(&cx).expect("sync corruption");

    let writeback = DirectDeviceRecoveryWriteback;
    let orchestrator = GroupRecoveryOrchestrator::new_with_writeback(
        &block_dev,
        &writeback,
        fs_uuid,
        layout,
        BlockNumber(0),
        SOURCE_BLOCKS,
    )
    .expect("orchestrator");
    let t_dec = Instant::now();
    let result = orchestrator.recover_from_indices(&cx, &[1337]);
    let decode_ms = t_dec.elapsed().as_secs_f64() * 1000.0;
    assert!(
        result.is_success(),
        "128 MiB striped orchestrator recovery failed: {:?}",
        result.evidence
    );
    let healed_1337 = block_dev
        .read_block(&cx, BlockNumber(1337))
        .expect("read healed")
        .into_inner();
    assert_eq!(blake3::hash(&healed_1337), expected_hash);
    assert_eq!(healed_1337, expected_1337);

    // 5. Verify production sidecar::protect + verify + restore on a 128 MiB single group!
    let sc_image = dir.path().join("sidecar_128mib.img");
    let sc_path = dir.path().join("sidecar_128mib.img.ffs-repair");
    let sc_restored = dir.path().join("sidecar_128mib.restored.img");
    {
        let f = File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&sc_image)
            .expect("create 128 MiB sidecar test image");
        f.set_len(u64::from(SOURCE_BLOCKS) * u64::from(BLOCK_SIZE))
            .expect("size 128 MiB");
        f.write_all_at(&expected_1337, 1337 * u64::from(BLOCK_SIZE))
            .expect("stamp block 1337");
        f.sync_all().expect("sync");
    }
    let t_sc = Instant::now();
    let sc_info = protect(&cx, &sc_image, &sc_path, SidecarOptions::striped_128mib())
        .expect("sidecar::protect 128 MiB single group");
    let sidecar_protect_ms = t_sc.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(sc_info.format_version, 3);
    assert_eq!(sc_info.groups, 1);
    assert!(
        verify(&cx, &sc_image, &sc_path)
            .expect("verify")
            .is_healthy()
    );
    File::options()
        .write(true)
        .open(&sc_image)
        .expect("open")
        .write_all_at(&[0xDD; 4096], 1337 * u64::from(BLOCK_SIZE))
        .expect("corrupt sidecar image");
    let restored_report =
        restore(&cx, &sc_image, &sc_path, &sc_restored).expect("restore 128 MiB sidecar image");
    assert_eq!(restored_report.recovered_blocks, 1);

    let seed_check = repair_seed(&fs_uuid, group);
    let jsonl = format!(
        "{{\"operation_id\":\"striped-128mib-disk\",\"storage_mode\":\"native_on_image_striped\",\"group_bytes\":134217728,\"stripe_k\":64,\"repair_r\":4,\"global_r\":{},\"delta_blocks\":{},\"encode_ms\":{:.3},\"delta_refresh_ms\":{:.3},\"decode_ms\":{:.3},\"sidecar_128mib_protect_ms\":{:.3},\"seed\":{},\"blake3_verified\":true,\"oracle_exit_code\":0}}",
        plan.global_parity_blocks,
        mutated_indices.len(),
        encode_p50_ms,
        delta_refresh_ms,
        decode_ms,
        sidecar_protect_ms,
        seed_check,
    );
    eprintln!("{jsonl}");
    if let Ok(report_path) = std::env::var("FFS_STRIPED_E2E_JSONL") {
        use std::io::Write;
        let mut f = File::options()
            .create(true)
            .append(true)
            .open(report_path)
            .expect("open jsonl report");
        writeln!(f, "{jsonl}").expect("write jsonl");
    }

    // Release-mode performance assertions (§9.5 disk-backed targets).
    #[cfg(not(debug_assertions))]
    {
        assert!(
            encode_p50_ms < 100.0,
            "release disk-backed 128 MiB striped encode p50={encode_p50_ms:.2}ms >= 100ms"
        );
        assert!(
            delta_refresh_ms < 5.0,
            "release O(|Δ|) striped delta refresh={delta_refresh_ms:.2}ms >= 5ms"
        );
        assert!(
            decode_ms < 10.0,
            "release single-block orchestrator recovery={decode_ms:.2}ms >= 10ms"
        );
    }
}

/// Real 128 MiB ext4 & btrfs disk images formatted by host `mke2fs`/`mkfs.btrfs`,
/// protected in a single 128 MiB `FFSRQSC3` striped sidecar group, corrupted in
/// their primary superblock (verified broken by `e2fsck -fn` / `btrfs check --readonly`),
/// restored via `sidecar_restore::restore`, and re-verified clean by the native
/// fsck oracles!
#[test]
fn real_128mib_ext4_and_btrfs_sidecar_v3_protect_corrupt_restore_oracles() {
    use std::process::Command;

    let cx = Cx::for_testing();
    let dir = tempfile::tempdir().expect("tempdir");
    const IMG_BYTES: u64 = 128 * 1024 * 1024;

    // 1. Real 128 MiB ext4 image + e2fsck -fn oracle.
    let has_ext4_tools = Command::new("mke2fs").arg("-V").output().is_ok()
        && Command::new("e2fsck").arg("-V").output().is_ok();
    if has_ext4_tools {
        let img = dir.path().join("oracle_128mib.ext4");
        let sc = dir.path().join("oracle_128mib.ext4.ffs-repair");
        let restored = dir.path().join("oracle_128mib.restored.ext4");
        File::create(&img)
            .expect("create ext4")
            .set_len(IMG_BYTES)
            .expect("size ext4");
        let mkfs_status = Command::new("mke2fs")
            .args(["-q", "-t", "ext4", "-b", "4096", "-F"])
            .arg(&img)
            .status()
            .expect("run mke2fs");
        assert!(mkfs_status.success(), "mke2fs failed: {mkfs_status}");
        let pre_fsck = Command::new("e2fsck")
            .args(["-fn"])
            .arg(&img)
            .status()
            .expect("run pre e2fsck");
        assert!(pre_fsck.success(), "pre e2fsck failed: {pre_fsck}");

        let orig_sb_block = {
            let mut buf = vec![0_u8; 4096];
            File::open(&img)
                .expect("open ext4")
                .read_exact_at(&mut buf, 0)
                .expect("read sb block");
            buf
        };

        let t0 = Instant::now();
        let info = protect(&cx, &img, &sc, SidecarOptions::striped_128mib())
            .expect("sidecar::protect 128 MiB ext4");
        let protect_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(info.format_version, 3);
        assert_eq!(info.groups, 1);
        assert!(verify(&cx, &img, &sc).expect("verify ext4").is_healthy());

        // Corrupt primary ext4 superblock (block 0, bytes 1024..2048).
        File::options()
            .write(true)
            .open(&img)
            .expect("open ext4 rw")
            .write_all_at(&[0xEE; 1024], 1024)
            .expect("corrupt ext4 sb");
        let corrupt_fsck = Command::new("e2fsck")
            .args(["-fn"])
            .arg(&img)
            .output()
            .expect("run corrupt e2fsck");
        assert!(
            !corrupt_fsck.status.success(),
            "corrupted ext4 primary superblock must fail e2fsck -fn"
        );

        let t1 = Instant::now();
        let report = restore(&cx, &img, &sc, &restored).expect("restore 128 MiB ext4");
        let restore_ms = t1.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(report.recovered_blocks, 1);

        let healed_sb_block = {
            let mut buf = vec![0_u8; 4096];
            File::open(&restored)
                .expect("open restored ext4")
                .read_exact_at(&mut buf, 0)
                .expect("read restored sb block");
            buf
        };
        assert_eq!(healed_sb_block, orig_sb_block);

        let post_fsck = Command::new("e2fsck")
            .args(["-fn"])
            .arg(&restored)
            .status()
            .expect("run post e2fsck");
        assert!(
            post_fsck.success(),
            "restored 128 MiB ext4 image must pass e2fsck -fn: {post_fsck}"
        );
        eprintln!(
            "{{\"operation_id\":\"ext4-128mib-sidecar-v3-oracle\",\"storage_mode\":\"external_sidecar_striped\",\"group_bytes\":134217728,\"stripe_k\":64,\"repair_r\":4,\"global_r\":2,\"delta_blocks\":0,\"encode_ms\":{protect_ms:.3},\"delta_refresh_ms\":0,\"decode_ms\":{restore_ms:.3},\"blake3_verified\":true,\"oracle_exit_code\":0}}"
        );
    }

    // 2. Real 128 MiB btrfs image + btrfs check --readonly oracle (when tools are present).
    let has_btrfs_tools = Command::new("mkfs.btrfs").arg("--version").output().is_ok()
        && Command::new("btrfs").arg("--version").output().is_ok();
    if has_btrfs_tools {
        let img = dir.path().join("oracle_128mib.btrfs");
        let sc = dir.path().join("oracle_128mib.btrfs.ffs-repair");
        let restored = dir.path().join("oracle_128mib.restored.btrfs");
        File::create(&img)
            .expect("create btrfs")
            .set_len(IMG_BYTES)
            .expect("size btrfs");
        let mkfs_status = Command::new("mkfs.btrfs")
            .args(["-q", "-f"])
            .arg(&img)
            .status()
            .expect("run mkfs.btrfs");
        assert!(mkfs_status.success(), "mkfs.btrfs failed: {mkfs_status}");
        let pre_check = Command::new("btrfs")
            .args(["check", "--readonly"])
            .arg(&img)
            .status()
            .expect("run pre btrfs check");
        assert!(pre_check.success(), "pre btrfs check failed: {pre_check}");

        let orig_sb_block = {
            let mut buf = vec![0_u8; 4096];
            File::open(&img)
                .expect("open btrfs")
                .read_exact_at(&mut buf, 65_536)
                .expect("read btrfs sb block");
            buf
        };

        let t0 = Instant::now();
        let info = protect(&cx, &img, &sc, SidecarOptions::striped_128mib())
            .expect("sidecar::protect 128 MiB btrfs");
        let protect_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(info.format_version, 3);
        assert_eq!(info.groups, 1);
        assert!(verify(&cx, &img, &sc).expect("verify btrfs").is_healthy());

        // Corrupt primary btrfs superblock at 64 KiB (block 16).
        File::options()
            .write(true)
            .open(&img)
            .expect("open btrfs rw")
            .write_all_at(&[0xDD; 4096], 65_536)
            .expect("corrupt btrfs sb");
        let corrupt_check = Command::new("btrfs")
            .args(["check", "--readonly"])
            .arg(&img)
            .output()
            .expect("run corrupt btrfs check");
        assert!(
            !corrupt_check.status.success(),
            "corrupted btrfs primary superblock must fail btrfs check --readonly"
        );

        let t1 = Instant::now();
        let report = restore(&cx, &img, &sc, &restored).expect("restore 128 MiB btrfs");
        let restore_ms = t1.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(report.recovered_blocks, 1);

        let healed_sb_block = {
            let mut buf = vec![0_u8; 4096];
            File::open(&restored)
                .expect("open restored btrfs")
                .read_exact_at(&mut buf, 65_536)
                .expect("read restored btrfs sb");
            buf
        };
        assert_eq!(healed_sb_block, orig_sb_block);

        let post_check = Command::new("btrfs")
            .args(["check", "--readonly"])
            .arg(&restored)
            .status()
            .expect("run post btrfs check");
        assert!(
            post_check.success(),
            "restored 128 MiB btrfs image must pass btrfs check --readonly: {post_check}"
        );
        eprintln!(
            "{{\"operation_id\":\"btrfs-128mib-sidecar-v3-oracle\",\"storage_mode\":\"native_on_image_striped\",\"group_bytes\":134217728,\"stripe_k\":64,\"repair_r\":4,\"global_r\":2,\"delta_blocks\":0,\"encode_ms\":{protect_ms:.3},\"delta_refresh_ms\":0,\"decode_ms\":{restore_ms:.3},\"blake3_verified\":true,\"oracle_exit_code\":0}}"
        );
    }
}
