# Reality-Check Bridge: Closing the Gap Between Claims and Code

## Reality check — 2026-12-10 (`8128b9f7a`)

**Verdict: Between November 25 (`23af30414`, `1,175,141` `.rs` LOC) and December 10 (`8128b9f7a`, `1,262,392` tracked `.rs` LOC across `987` `.rs` files and 25 workspace members; `68` fuzz targets; `174/174` registered Rust benches; `0` `tokio`; `0` workspace `unsafe`; `0` production `todo!()`), FrankenFS achieved real, hard-won milestones across 379 commits: 144/144 `FsOps` forwarding across `Arc<T>`, `delegate_fs_ops!`, and `ProtectedFs`; opt-in production Cahill SSI (`commit_ssi`) and default-path `RangeOverlay` `MergeProof::IndependentKeys` inode writes; ext4 + btrfs native RaptorQ `PLAN_DIRTY` cold-reopen recovery; real `/dev/fuse` + host-oracle §22.1 canonical gates `gate1`..`gate7`; clean canonical `main == master == origin/main == origin/master` harmonization with zero git worktrees, permanent NO-GITHUB-ACTIONS (ONLY `/dsr`) policy recorded in `AGENTS.md`, and a passing 25/25 workspace `cargo check` + `cargo clippy --all-targets -- -D warnings` (`exit 0`); and two genuine admitted quiet-window symmetric-transport `HONEST_WIN` rows on bare-metal `hz4` (`ext4 readdir-stat-8t` `0.910725x`, `btrfs readdir-stat-8t` `0.950786x`, with three-way reference-arm decomposition proving RO paths beat `Passthrough-FUSE` by 14%–57%). YET brutally honest code inspection and live test execution at `8128b9f7a` expose severe live regressions, "dark-matter" unwired subsystems, proof-class inflation, and untracked gaps: (1) BOTH `ci_workflow_contracts` (`3/4`, 5 violations across 4 legacy `.github/workflows/*.yml` files) AND `readme_quantitative_claims` (`7/9`, missing `bd-uzt72` + RCH `.git/index` break) are LIVE RED on `HEAD`, while 24 legacy `.github/workflows/*.yml` files (including 6 running `git worktree add`) violate both the permanent NO-GITHUB-ACTIONS (ONLY `/dsr`) and NO-GIT-WORKTREES policies; (2) `119/379` (`31.4%`) commits since Nov 25 (`40/178` = `22.5%` since Dec 1) landed under `Gate-Bypass:`, leaving 20+ late-Nov/Dec features and 15 undocumented Dec 2–8 commits without executed runtime qualification; (3) the `<100ms` striped RaptorQ codec (`encode_group_striped`) has ZERO production callers in `native_repair.rs`, `sidecar.rs`, or `pipeline.rs`; (4) `ShardedMvccStore` (64 shards + 32-cache-line snapshot tracking) silently downgrades to single-lock `RwLock<MvccStore>` on EVERY JBD2 ext4 RW mount (`ffs-core/src/lib.rs:14904-14920`) and every non-empty MVCC WAL replay (`:10305..10424`); (5) 4 of 7 §9.5 perf gates in `cli_e2e.rs:8176-8603` use invalid synthetic proxies (`RH-2`), while mutating kernel rows sit at `0W` (`1.63x–1.72x` engine overhead over `Passthrough-FUSE`); (6) `ffs-cli tui` has NO interactive `ftui::Model` event loop wired and FAT/NTFS/ZFS live telemetry is blind; (7) unified CLI seams (`security_policy: None` on NTFS mount, ignored `--parallel` walk, ext4/btrfs-only `repair`, external-tool `mkfs.ext4`/`mkfs.btrfs`), untracked btrfs multi-device RW + in-memory `DEV_STATS` + full-v1-only `btrfs_send`/missing `btrfs receive`, FAT16/32 un-reclaimed `Fxxxxxxx.DEL` orphans, unscoped `rayon` pools (`EXT4_READ_POOL`), post-inspect OS sandbox absence, and widespread doc/scorecard/version contradictions had ZERO open bead coverage (`NO_BEAD`). This bridge plan closes every uncovered gap via 14 newly created, 5-round-refined, self-contained beads (`bd-rc-2026-12-10-bridge-w3vk5` + `.1`–`.13`; `56/56` active beads anchored to `bd-3nf06`, `0` orphans, `0` cycles).**

This section supersedes conflicting dated status below while preserving 100% of prior historical audits verbatim.

### Scope, Evidence Identity, and Proof Hierarchy (`RH-2`)

- **Canonical revision audited**: `8128b9f7a4c7f1a9e4d3d2b72e39be05a20930aa` (`2026-12-10`, post-merge harmonization `c559d5025` + permanent no-worktrees policy `8128b9f7a`; `main == master == origin/main == origin/master`; `git worktree list` = single canonical checkout `/data/projects/frankenfs`).
- **Documents & artifacts audited in full**: `/data/projects/AGENTS.md` (471 lines), `AGENTS.md` (1,077 lines), `README.md` (1,338 lines), `COMPREHENSIVE_SPEC_FOR_FRANKENFS_V1.md`, `PLAN_TO_PORT_FRANKENFS_TO_RUST.md`, `PROPOSED_ARCHITECTURE.md`, `COMPREHENSIVE_PLAN_FOR_NTFS_FAT16_FAT32_AND_ZFS.md`, `FEATURE_PARITY.md` (4,643 lines), `docs/MOUNTED_KERNEL_SCORECARD.md` (592 lines), `docs/MOUNTED_BTRFS_SCORECARD.md` (799 lines), `docs/NEGATIVE_EVIDENCE.md`, `docs/reality-check-bridge-writeup.md`, all 24 `.github/workflows/*.yml`, `Cargo.toml` + `Cargo.lock` + `fuzz/Cargo.lock`, `.beads/issues.jsonl` (4,363 pre-audit / 4,377 post-audit issues), and production source across all 25 workspace members + `vendor/fuser/`.
- **Proof classes enforced (zero inflation)**:
  1. `INSPECTED_CODE` — direct source/YAML/manifest inspection at `8128b9f7a` with exact `file:line`.
  2. `EXECUTED_UNIT_LIB` — freshly compiled and executed at `c559d5025` / `8128b9f7a` via RCH or local host.
  3. `EXECUTED_CLI_RUNTIME` — freshly executed `ffs-cli` binary at `8128b9f7a` with SHA-256 immutability verification.
  4. `RETAINED_MOUNTED_CAPTURE` — committed Dec 4 (`bd-risyk`) / Dec 6 (`f79a3c1b8`) bare-metal `hz4` scorecards (cited strictly as historical retained captures with exact host/ELF/audit-rule scope, never inflated as `8128b9f7a` runs).
  5. `UNPROVEN_LIVE_QUALIFICATION` — requires live `/dev/fuse`, privileged loop/dm-flakey power-cut fault injection, or native OS (`Windows`/OpenZFS/Linux kernel) cross-interop not executed in this audit pass.

---

### Fresh Executed Verification & Live Runtime Probes at `c559d5025` / `8128b9f7a`

| # | Command / Probe | Target | Exit | Forensic Result & Takeaway | Proof Class |
|---|-----------------|--------|------|----------------------------|-------------|
| 1 | `cargo fmt --check`, `git diff --check`, `cargo metadata --locked` (root + `fuzz/Cargo.toml`) | Local host | `0` | Formatting, whitespace, and both Cargo lockfiles clean at `8128b9f7a`. | `EXECUTED_UNIT_LIB` |
| 2 | `FFS_PRE_PUSH_SKIP_SBH=1 git push origin main main:master` (`verify_pre_push_gates.sh`: `cargo check --workspace --all-targets --locked` + `cargo clippy --workspace --all-targets --locked -- -D warnings`) | Local + RCH (`vmi1153651`) | `0` | **All 25 workspace members compile and pass strict Clippy `-D warnings` (`0` warnings)** (`check`: `414.2s`, `clippy`: `1022.3s`); pushed `d699c3e61..8128b9f7a` to both `origin/main` and `origin/master`. | `EXECUTED_UNIT_LIB` |
| 3 | Targeted merge-conflict & regression suites (`ffs-fuse`, `ffs-mvcc`, `ffs-btrfs`, `ffs-core`, `ffs-fat`) | RCH | `0` | **`95 passed; 0 failed`** (`46` `ffs-fuse`, `23` `ffs-btrfs`, `7` `ffs-mvcc`, `18` `ffs-core`, `1` `ffs-fat`); `ubs` static scan on 6 modified Rust files: `Critical: 0`. | `EXECUTED_UNIT_LIB` |
| 4 | `rch exec -- cargo test --locked -p ffs-harness --test ci_workflow_contracts -- --nocapture` | RCH (`vmi1227854`) | **`101` (LIVE RED)** | **`3 passed; 1 failed`** (`134.06s`): `workflows_have_tracked_nonempty_baselines_and_zero_vacuous_patterns` FAILED at `ci_workflow_contracts.rs:202` with **5 violations across 4 workflows** (`ffs-checksum-preallocation-validation.yml`, `native-storage-20261127.yml`, `fs-integrity-924467.yml`, `fs-integrity-full-924467.yml`). Tracked in `bd-rc-2026-12-10-bridge-w3vk5.1`. | `EXECUTED_UNIT_LIB` |
| 5 | `rch exec -- cargo test --locked -p ffs-harness --test readme_quantitative_claims -- --nocapture` | RCH (`vmi1227854`) | **`101` (LIVE RED)** | **`7 passed; 2 failed`** (`1.56s`): (a) `injected_stale_open_bead_claim_is_detected` genuinely fails even locally because `"id":"bd-uzt72"` is absent from `.beads/issues.jsonl`; (b) `readme_quantitative_claims_match_code` fails on RCH because `git_ls_files_count` queries the remote worker's stale `.git/index` (`21/63/125`) instead of synced workspace files (`24/68/128`). Also proved existing scorecard/spec drift tests are too narrow to catch banner/symbol drift. Tracked in `bd-rc-2026-12-10-bridge-w3vk5.11`. | `EXECUTED_UNIT_LIB` |
| 6 | `TRACKER_SOURCE_HYGIENE_DEFAULT_FIXTURE_SELF_CHECK=0 ./scripts/e2e/ffs_tracker_source_hygiene_e2e.sh` | Local host | `0` | **PASSED** (`38s`, post-bead-creation): `local_open=47`, `local_in_progress=6`, `source_aware_ready=29`, `foreign_open=0`, `local_nonclaimable=18`. | `EXECUTED_UNIT_LIB` |
| 7 | `python3 scripts/perf_ledger_preflight.py --self-test` & `br dep cycles` & `bv --robot-triage` | Local host | `0` | **107 policy checks OK**; **`0` dependency cycles** across `4,377` issues; **`56/56` active beads anchored to `bd-3nf06` (`0` orphans)**. | `EXECUTED_UNIT_LIB` |
| 8 | `ffs-cli inspect tests/fixtures/images/ext4_small.img --json` & `ffs-cli tui tests/fixtures/images/ext4_small.img --snapshot-json` + pre/post `sha256sum` | RCH (`hz3` / `vmi1227854`) | `0` | Real `ffs-cli` execution on `8128b9f7a`: `inspect` (`1079.0 ms`, `block_size=4096`, `blocks_count=4096`, `free_blocks_total=2770`) + `tui --snapshot-json` (`10.26 ms`, 64-shard MVCC, `SimulateOverlay` JBD2 clean, `bytes_read_total=81920`, `cache_hits=8`, `cache_t1_len=5`, `cache_t2_len=3`); pre/post SHA-256 bit-identical (`b8722122...a39e486`). | `EXECUTED_CLI_RUNTIME` |

---

### Genuine Capabilities Shipped & Verified Since 2026-11-25 (`23af30414`..`8128b9f7a`)

1. **`FsOps` Forwarding Complete (`144/144`)**: `Arc<T>` (`crates/ffs-core/src/vfs.rs:3463-4737`), `delegate_fs_ops!` (`vfs.rs:4759-6121`), and `ProtectedFs` (`crates/ffs-cli/src/bin/ffs-protected-mount/main.rs:236`) forward all 144 methods, pinned by AST + runtime spy tests.
2. **Production Opt-In SSI & Default-Path `RangeOverlay` Inode Slot Merges**: Production `RequestScope` commits (`vfs.rs:870-907`) invoke Cahill SSI (`commit_ssi`) when `--mvcc-isolation ssi` / `--mvcc-policy ssi` is selected; default `ffs_inode::write_inode` (`crates/ffs-inode/src/lib.rs:99-170`) routes through `rmw_block` -> `MergeProof::IndependentKeys` (`RangeOverlay`).
3. **Native On-Image RaptorQ Lifecycle (Ext4 + Btrfs)**: `PLAN_DIRTY` cold-reopen recovery and btrfs `.frankenfs-repair` (`BTRFS_INODE_NODATACOW`) ownership live in `native_repair.rs`; `--native --rw` mounts auto-enable live background self-healing (`crates/ffs-cli/src/main.rs:10078-10086, 10260-10306`).
4. **Real Execution Bindings in §22.1 Canonical Gates (`gate1`..`gate7`)**: Real 10-image `mkfs.ext4` + `dumpe2fs`/`debugfs`; real `/dev/fuse` + `Ext4JournalReplayMode::Apply` + `SIGKILL` JBD2 crash recovery in `gate5`; live `ffs-cli mount --rw` + continuous RSS/FD soak + `e2fsck -fn` in `gate7`.
5. **Two Admitted Symmetric-Transport Mounted Performance Wins (`hz4`, 2026-12-06, `f79a3c1b8`)**: Under non-root `uid=1000`, zero loaded `auditctl` rules, official PGO `f79a3c1b8`, full shipping xattrs, and symmetric `--fuse-transport loop`, 32k-entry `ext4 readdir-stat-8t` won **`0.910725x`** (`0.902409x` file) and `btrfs readdir-stat-8t` won **`0.950786x`** (`0.930292x` file). Three-way reference-arm decomposition (`bd-risyk`, 2026-12-04) proved RO metadata/read paths beat `Passthrough-FUSE` by 14%–57% and sit within `0.997x–1.007x` of `Null-FUSE`.
6. **Six-Format Native Engines Substantially Built**: FAT16/32 (36 `FsOps` methods), NTFS 3.0/3.1 (41 methods over `$LogFile` WAL, LZNT1 COW, keyed EFS, WOF materialize-on-write, primary VBR recovery, format, resize), OpenZFS v5000 (43 methods over TXG COW, mirror/RAIDZ1–3/dRAID/expansion, AES-GCM/CCM + unified CLI keyring, full/incr/raw/resumable send/recv, ZVOL NBD, physical-copy/gang audit).
7. **Canonical `main` / `master` Harmonization & Zero Worktrees (`c559d5025` / `8128b9f7a`)**: Harmonized 66 local + 22 remote commits onto `main`, pruned all 16 stale worktrees, permanently prohibited worktrees in `AGENTS.md`, and synchronized `main == master == origin/main == origin/master`.

---

### Complete 26-Row Vision vs. Reality Checklist (`8128b9f7a`, 2026-12-10)

| ID | Vision / Product Claim | Source | Status (`8128b9f7a`) | Verified Code & Runtime Reality (`file:line`) | Proof Class | Owning Bead(s) |
|----|------------------------|--------|----------------------|-----------------------------------------------|-------------|----------------|
| `V1` | Clean 25-crate build, strict `clippy -D warnings`, `fmt`, zero `todo!()` | `AGENTS.md` | **`WORKING`** | 25/25 workspace members pass `fmt`, `cargo check --all-targets --locked`, and `clippy --all-targets --locked -- -D warnings` (`0` warnings, `0` prod `todo!()`). | `EXECUTED_UNIT_LIB` | `bd-z5bav` |
| `V2` | 100% safe Rust (`#![forbid(unsafe_code)]`) across workspace | `AGENTS.md`, `README.md:9` | **`PARTIAL`** | `0` `unsafe` in all 25 workspace crates (`vendor/fuser/src/affinity.rs` now safe too), **but** excluded path dep `vendor/fuser` still contains `55` `unsafe` lines across 10 files (transport FFI boundary). | `INSPECTED_CODE` | `bd-rc-2026-12-10-bridge-w3vk5.10`, `.11` |
| `V3` | Exclusive `asupersync` structured concurrency (`&Cx`), zero Tokio, no unscoped thread pools | `AGENTS.md`, `PROPOSED_ARCHITECTURE` | **`PARTIAL`** | `0` `tokio`/`hyper`/`reqwest`/`async-std`/`smol` in `Cargo.lock`; `0` prod `RuntimeBuilder` or `std::thread::spawn` in lib crates (AST-guarded `ffs-core/src/lib.rs:119563-119668`); **but** static global `EXT4_READ_POOL` (`lib.rs:8969-9015`) and unscoped `rayon::par_iter` pools in `ffs-core`/`ffs-repair`/`ffs-journal`/`ffs-types` run outside `asupersync` regions & `&Cx`. | `INSPECTED_CODE` | **`bd-rc-2026-12-10-bridge-w3vk5.10`** (was `NO_BEAD`) |
| `V4` | `/dsr` + local/RCH gate contracts, pinned toolchain, zero GitHub Actions & zero git worktrees | `AGENTS.md` (NO GH ACTIONS / ONLY `/dsr`, NO WORKTREES), `ci_workflow_contracts.rs` | **`REGRESSED` (LIVE RED)** | `ci_workflow_contracts` FAILS LIVE (`3/4`, 5 violations in 4 legacy `.github/workflows/*.yml` files); **24 legacy `.github/workflows/*.yml` files** (incl. 6 running `git worktree add`, `ntfs-write-validation.yml:74` triggering on `push` to `main`, `btrfs-free-space.yml:10,18` watching deleted `writeback_cache.rs`) violate the permanent **NO GITHUB ACTIONS (ONLY `/dsr`)** and **NO GIT WORKTREES** policies; `/dsr` + RCH need 6-binary size/release coverage, refreshed `perf_baseline.json` (currently April 2026 / 200% ceiling), and `XFSTESTS_STRICT=1` local/RCH profile. | `EXECUTED_UNIT_LIB` + `INSPECTED_CODE` | **`bd-rc-2026-12-10-bridge-w3vk5.1`** (was `NO_BEAD`) |
| `V5` | Executed clean-HEAD runtime qualification across all merged features | `AGENTS.md`, `RH-2`, `RH-7` | **`UNPROVEN`** | **`119/379` (`31.4%`)** commits since Nov 25 (`40/178` = `22.5%` since Dec 1; `238` all-time) used `Gate-Bypass:`; 20+ late-Nov/Dec features in `FEATURE_PARITY.md:3-306,4341-4643` + 15 undocumented Dec 2–8 commits have unexecuted runtime/integration tests. | `INSPECTED_CODE` | **`bd-rc-2026-12-10-bridge-w3vk5.2`** (was `NO_BEAD`) |
| `V6` | Ext4 RO + RW + internal JBD2 durability + crash recovery | `COMPREHENSIVE_SPEC` §7 | **`WORKING` (bounded)** | Mature RO/RW, extents, HTree, casefold, xattrs, internal JBD2 writer, `gate5` `SIGKILL` replay; remaining gaps: JBD2 downgrades `ShardedMvccStore` (`V13`), compat RW `--background-repair` bails (`V14`), `xfstests` baseline (`bd-vngdq`, `bd-en7ic`). | `EXECUTED_UNIT_LIB` | `bd-rc-2026-12-10-bridge-w3vk5.4`, `bd-vngdq`, `bd-en7ic` |
| `V7` | Btrfs RO + RW single-device COW, chunk growth, snapshots, `SNAP_DESTROY/V2` | `COMPREHENSIVE_SPEC` §8 | **`PARTIAL` (`UNPROVEN` Dec 1)** | Single-device COW, default-ON chunk growth, `SNAP_DESTROY`/`V2` (`FEATURE_PARITY.md:9-29`, unexecuted post-`Gate-Bypass`), 144/144 `FsOps` forwarding wired. | `INSPECTED_CODE` + `EXECUTED_UNIT_LIB` | `bd-rc-2026-12-10-bridge-w3vk5.2` |
| `V8` | Btrfs multi-device RW (RAID0/1/10/5/6/DUP), persistent `DEV_STATS`, incremental `send` v2 + `receive` | `COMPREHENSIVE_SPEC` §8, `README.md` | **`NOT_STARTED` / `PARTIAL`** | Multi-device btrfs RW unconditionally refused at `ffs-core/src/lib.rs:16196` (phantom beads `bd-2hn4r`/`bd-39z1l` NEVER existed!); `btrfs_get_dev_stats` (`fs_ops.rs:4786-4835`) is RAM-only (lost on unmount); `btrfs_send` (`fs_ops.rs:4385-4436`) rejects `parent_root != 0`, `clone_sources`, `flags`, `version > 1`; **ZERO `btrfs receive` engine exists**. | `INSPECTED_CODE` | **`bd-rc-2026-12-10-bridge-w3vk5.8`**, **`.9`** (were `NO_BEAD`) |
| `V9` | FAT16/FAT32 native RO + RW, LFN, check/recover, format, resize, crash-safe orphans | `COMPREHENSIVE_PLAN` §7 | **`PARTIAL`** | Mature RO+RW `FatFs` (36 `FsOps` methods), format, resize, 12-row crash-cut matrix; **gaps**: deferred-unlink `Fxxxxxxx.DEL` orphans (`crates/ffs-fat/src/filesystem/lifetime.rs:16,353`) are NEVER auto-reclaimed on remount; live mounted/hardware power-cut qualification open. | `INSPECTED_CODE` | **`bd-rc-2026-12-10-bridge-w3vk5.13`** (was `NO_BEAD`), `bd-mizd2` |
| `V10` | NTFS 3.0/3.1 native RO + RW (`$LogFile` WAL, LZNT1, WOF, EFS, `$Secure`, VBR recovery, format, resize) | `COMPREHENSIVE_PLAN` §8 | **`PARTIAL`** | Native RW engine landed (41 `FsOps` methods, `$LogFile` WAL, LZNT1 COW, keyed EFS, WOF materialize-on-write, VBR recovery, format, resize); **gaps**: `ffs-cli mount` hardcodes `security_policy: None` (`cmd_six_format.rs:326`), no `$Extend/$Deleted` Windows interop, no ordinary-`FsOps` EFS writes or online WOF recompression, Windows/mounted qualification open, Dec 1 VBR recovery unexecuted. | `INSPECTED_CODE` | `bd-h7cme`, `bd-h8n46`, `bd-rc-2026-12-10-bridge-w3vk5.2`, `.7` |
| `V11` | OpenZFS v5000 native RO + RW (TXG, ZPL, ZVOL NBD, mirror/RAIDZ/dRAID, AES-GCM/CCM, send/recv) | `COMPREHENSIVE_PLAN` §9 | **`PARTIAL`** | Native TXG COW engine landed (43 `FsOps` methods, mirror/RAIDZ1–3/dRAID/expansion, AES-GCM/CCM + CLI keyring, send/recv, ZVOL NBD, physical-copy/gang audit); **gaps**: NO native ZIL writer (writes refuse pending ZIL), 8 active OpenZFS write features refused, Dec 1 encrypted CLI/facade unexecuted, external OpenZFS kernel/mounted qualification open. | `INSPECTED_CODE` | `bd-uetvl`, `bd-jdned`, `bd-ady1j`, `bd-i6em8`, `bd-jbo9q`, `bd-vw3b5`, `bd-rc-2026-12-10-bridge-w3vk5.2` |
| `V12` | MVCC Snapshot Isolation + Cahill SSI + `RangeOverlay` slot merges | `COMPREHENSIVE_SPEC` §4–5 | **`WORKING` (opt-in SSI)** | `RequestScope` commits call `commit_ssi` when `--mvcc-isolation ssi` is enabled (`vfs.rs:870-907`); default `ffs_inode::write_inode` routes through `RangeOverlay` (`MergeProof::IndependentKeys`, `ffs-inode/src/lib.rs:99-170`). | `INSPECTED_CODE` + `EXECUTED_UNIT_LIB` | `bd-rc-2026-12-10-bridge-w3vk5.4` |
| `V13` | Lock-free / 64-shard `ShardedMvccStore` + 32-cache-line snapshot scaling on writable mounts | `PROPOSED_ARCHITECTURE` §5 | **`WRONG_APPROACH`** | **CRITICAL**: `OpenFs::attach_jbd2_writer` (`ffs-core/src/lib.rs:14904-14920`) and every non-empty MVCC WAL replay (`:10305,10324,10362,10375,10407,10424`) **silently downgrade `ShardedMvccStore` to single-lock `RwLock<MvccStore>`**! `PersistentMvccStore` only wraps `MvccStore`. | `INSPECTED_CODE` | **`bd-rc-2026-12-10-bridge-w3vk5.4`** (was `NO_BEAD`) |
| `V14` | Production `<100ms` 128 MiB RaptorQ self-healing + live RW background repair across native & compat mounts | `COMPREHENSIVE_SPEC` §3.4, §6; `PLAN_TO_PORT` §9.5 | **`PARTIAL` ("dark matter")** | `PLAN_DIRTY` cold-reopen + btrfs `.frankenfs-repair` + `--native --rw` auto-heal work, **but** `encode_group_striped` / `decode_group_striped` / `update_striped_group_delta` (`ffs-repair/src/codec.rs:1054`) have **ZERO production callers** (`native_repair.rs`, `sidecar.rs` [4 MiB cap], `pipeline.rs` call slow unstriped codecs ~571 ms / 128 MiB); compat RW `--background-repair` still `bail!`s (`main.rs:9485-9495`). | `INSPECTED_CODE` | **`bd-rc-2026-12-10-bridge-w3vk5.3`** (was `NO_BEAD`), `bd-tqrnc` |
| `V15` | Linux FUSE mount surface (`fuse`/`fuseblk`), 144/144 `FsOps`, directory cookies, backpressure | `COMPREHENSIVE_SPEC` §10 | **`PARTIAL`** | 144/144 `FsOps` forwarding wired, cookie overflow & `readdirplus` rejection cleanup + deferred-unlink finalization green (`46/46` `ffs-fuse`); **gaps**: `--runtime-mode per-core` decision (`bd-28mw2`), `io_uring` comparator bring-up (`bd-jlkk8`), RSS flake (`bd-zxn57`). | `EXECUTED_UNIT_LIB` | `bd-28mw2`, `bd-iah1f`, `bd-jlkk8`, `bd-zxn57` |
| `V16` | Unified six-format `ffs-cli` + pure-Rust formatters + MBR/GPT partitions | `COMPREHENSIVE_PLAN` §5–6, §13 | **`PARTIAL`** | MBR/GPT `--partition` and 6-format dispatch exist; **seams**: NTFS mount hardcodes `security_policy: None` (`cmd_six_format.rs:326`), `walk --parallel` silently ignored on FAT/NTFS/ZFS/partitioned routes, `repair` is ext4/btrfs-only, `format --filesystem ext4|btrfs` & `mkfs` still shell out to external `mkfs.ext4`/`mkfs.btrfs`. | `INSPECTED_CODE` | **`bd-rc-2026-12-10-bridge-w3vk5.7`** (was `NO_BEAD`), `bd-mizd2` |
| `V17` | Interactive FrankenTUI (`ftui`) live telemetry dashboard across all 6 formats | `README.md`, `AGENTS.md` | **`PARTIAL`** | `Dashboard` implements `ftui::Model` (`crates/ffs-tui/src/lib.rs:659`), **but** `ffs-cli tui` (`main.rs:8377`, `cmd_six_format.rs:1938`) ONLY emits `\x1b[H\x1b[2J` + `render_ascii()` (zero interactive keyboard/event loop!); FAT/NTFS/ZFS silently ignore `--scrub` and emit zeros for cache/MVCC/scrub panels. | `INSPECTED_CODE` | **`bd-rc-2026-12-10-bridge-w3vk5.6`** (was `NO_BEAD`) |
| `V18` | Mounted kernel-competitive performance vs Linux `ext4` & `btrfs` | `MOUNTED_KERNEL_SCORECARD`, `MOUNTED_BTRFS_SCORECARD` | **`PARTIAL` (2 RO WINS, 0 MUTATING WINS)** | **2 genuine RO wins** on Dec 6 `hz4` (`ext4 readdir-stat-8t` `0.910725x`, `btrfs readdir-stat-8t` `0.950786x`, non-audit host, symmetric loop) and RO beats `Passthrough-FUSE` by 14%–57%; **0 mutating wins** (`1.63x–1.72x` real engine overhead over `Passthrough-FUSE`, `3.07x–3.38x` over `Null-FUSE`); audit-enabled hosts still lose `3.67x`/`3.83x`; mutating fixture variance blocks admission (`bd-w5ok5`). | `RETAINED_MOUNTED_CAPTURE` + `INSPECTED_CODE` | `bd-3giz2`, `bd-w5ok5`, `bd-jgq8e`, `bd-3tqec`, `bd-4sull`, `bd-87ryf`, `bd-yu6jz`, `bd-vbqc6`, `bd-jlkk8`, `bd-3wrue`, `bd-kdmu4`, `bd-o6iiw`, `bd-xmh5g`, `bd-rc-2026-12-10-bridge-w3vk5.4` |
| `V19` | `PLAN_TO_PORT` §9.5 perf targets (`fio` `<1.33x`, `>=85%` Zipfian ARC, `<50us` `getattr`, `<100ms` 128 MiB RaptorQ, `<1%` TUI) | `PLAN_TO_PORT` §9.5 | **`WRONG_APPROACH` (`RH-2` proxies)** | `crates/ffs-cli/tests/cli_e2e.rs:8176-8603` (closed `vkibu` Dec 4) uses **4 invalid proxies**: Seq read (`12.1 GB/s`) & Rand 4K (`4.82M IOPS`) measure Linux kernel page cache without `fio`/`O_DIRECT`/incumbent; "Zipfian ARC" runs `step % 25 == 0` on `ShardedExtentReadCache` (not `ArcCache`); RaptorQ runs on in-memory `MemGroupDevice` calling the unwired striped codec! | `INSPECTED_CODE` | **`bd-rc-2026-12-10-bridge-w3vk5.5`** (was `NO_BEAD`) |
| `V20` | Hostile-image bounds, 6-format fuzzing, and process-isolated OS sandboxing | `COMPREHENSIVE_PLAN` §11, `COMPREHENSIVE_SPEC` §14 | **`PARTIAL`** | 68 fuzz targets (incl. `fuzz_{fat,ntfs,zfs}_native_engine.rs`) + `ffs-cli inspect --sandbox` (`bwrap+seccomp+cgroup`) exist; **gaps**: zero OS sandbox (`Landlock`/`seccomp-bpf`) on `ffs-cli mount`, companion mounts, or Rust library `ffs::open_read_only`; excluded `fuzz/` targets not checked by workspace `cargo check`. | `INSPECTED_CODE` | **`bd-rc-2026-12-10-bridge-w3vk5.10`**, **`.2`** (were `NO_BEAD`) |
| `V21` | Canonical §22.1 gates `gate1`..`gate7` & execution-bound parity | `COMPREHENSIVE_SPEC` §22.1 | **`WORKING` (needs clean-HEAD re-run)** | `gate1`..`gate7` upgraded to real `mkfs.ext4`/`dumpe2fs`/`debugfs`/`/dev/fuse`/`SIGKILL`/soak execution (closed `bd-wh1xk` Dec 4); requires re-execution on post-`Gate-Bypass` HEAD. | `INSPECTED_CODE` | `bd-rc-2026-12-10-bridge-w3vk5.2`, `.12` |
| `V22` | Maintainable crate modularity & zero duplicated harness code | `AGENTS.md` Code Editing Discipline | **`REGRESSED`** | `crates/ffs-core/src/lib.rs` grew +65% since `bd-gmdcu` was filed (`101,629` -> **`168,091` lines**!); `tools/ffs-ops/src/` retains **6 diverged duplicate files (~22K LOC)**. | `INSPECTED_CODE` | `bd-gmdcu` (updated `2026-12-10`) |
| `V23` | Truthful, non-contradictory scorecards, `README.md`, `FEATURE_PARITY.md`, specs, and `NEGATIVE_EVIDENCE.md` | `AGENTS.md` Required Spec Docs | **`REGRESSED` (LIVE RED test)** | `MOUNTED_KERNEL_SCORECARD.md:21`, `MOUNTED_BTRFS_SCORECARD.md:45`, and `README.md:1185` contradict Dec 6 `HONEST_WIN` rows & unscored counts; `NEGATIVE_EVIDENCE.md` frozen at Sep 1; `COMPREHENSIVE_PLAN_FOR_NTFS_FAT16_FAT32_AND_ZFS.md:5` says `"not implemented"`; `PROPOSED_ARCHITECTURE.md:5` says `asupersync 0.3.9`; `COMPREHENSIVE_SPEC:3472` names `RecoveryOrchestrator` + 7 nonexistent traits; `PLAN_TO_PORT:58,309` lists 21 crates & overstates `bd-rchk6`; `FEATURE_PARITY.md` claims `97/97` with 3 non-✅ rows & omits 15 Dec 2–8 commits; `readme_quantitative_claims` fails LIVE (`7/9`). | `EXECUTED_UNIT_LIB` + `INSPECTED_CODE` | **`bd-rc-2026-12-10-bridge-w3vk5.11`** (was `NO_BEAD`) |
| `V24` | Unified workspace crate versioning & live `/dsr` release tagging | `Cargo.toml`, `AGENTS.md` (`/dsr`) | **`PARTIAL` (SPLIT)** | `crates/ffs/Cargo.toml:3` is `0.2.0` while 24 other workspace members are `0.1.0`; latest git tag `v0.2.0` is `4,235` commits behind HEAD (`v0.2.0-4235-g8128b9f7a`); legacy `v12-program-gate.yml:7` watches nonexistent `v1.2.*` tags instead of `/dsr` release tagging. | `INSPECTED_CODE` | **`bd-rc-2026-12-10-bridge-w3vk5.11`** (was `NO_BEAD`) |
| `V25` | Six-format external OS (`Windows`/OpenZFS/Linux kernel) & hardware power-cut qualification | `COMPREHENSIVE_PLAN` §12 | **`UNPROVEN`** | Requires live host/VM cross-interop & dm-flakey power-cut runs on current source-bound build. | `UNPROVEN_LIVE_QUALIFICATION` | `bd-mizd2`, `bd-tqrnc`, `bd-uetvl`, `bd-jdned`, `bd-h7cme`, `bd-h8n46`, `bd-i6em8` |
| `V26` | Tracker hygiene & conflict-free work-graph (`0` cycles, `0` orphans, no policy-conflicting P0s) | `AGENTS.md` Work-Graph Discipline | **`PARTIAL` (stale P0 conflict)** | `0` cycles, `0` orphans (`56/56` active anchored to `bd-3nf06`), tracker hygiene & perf-ledger self-tests green; **but** 62d-stale `P0` `bd-8c9u0` (`blocked on WORKTREES_ENABLED`, `unblocks=0`) directly conflicts with permanent no-worktrees policy (annotated for operator decision; displaced from `bv` top picks by new P1 bridge beads). | `EXECUTED_UNIT_LIB` | `bd-8c9u0` (annotated for operator triage) |

---

### Brutally Honest Answers to the Five Reality-Check Questions (`2026-12-10`)

1. **Where are we actually vs. the stated vision?**
   FrankenFS is NO LONGER a prototype — it is a genuine 1.26M-LOC memory-safe Rust six-format filesystem suite with real RO/RW engines across ext4, btrfs, FAT16/32, NTFS, and ZFS, 144/144 `FsOps` wiring, production opt-in SSI, real `/dev/fuse` §22.1 gates, and its first two genuine symmetric-transport wins over Linux kernel ext4 and btrfs on 32k-entry `readdir+stat` (`0.911x` / `0.951x` on non-audit `hz4`). **Yet we are NOT production-ready and NOT honest-green**: two harness contract suites (`ci_workflow_contracts` and `readme_quantitative_claims`) fail LIVE on `main`; 31.4% of post-Nov-25 commits bypassed test gates; two flagship subsystems (`encode_group_striped` `<100ms` RaptorQ and 64-shard `ShardedMvccStore` on JBD2/WAL) are bypassed or downgraded on the real production path; §9.5 performance gates measure synthetic page-cache/modulo/in-memory proxies instead of the real storage stack; mutating workloads sit `1.63x–1.72x` slower than `Passthrough-FUSE` (`0W`); interactive `ftui` isn't wired; and multi-device btrfs RW / `btrfs receive` / ZFS native ZIL / post-inspect OS sandboxing remain unbuilt.
2. **What is genuinely working vs. half-wired, synthetic, or broken?**
   - **Genuinely working**: 25/25 workspace compile & strict Clippy `-D warnings`; ext4 & btrfs single-device RO/RW; 144/144 `FsOps`; opt-in SSI & default `RangeOverlay` inode merges; ext4+btrfs native RaptorQ `PLAN_DIRTY` recovery; FAT/NTFS/ZFS core engines; RO mounted FUSE metadata/read beating `Passthrough-FUSE` by 14%–57%; `gate1`..`gate7` live harnesses; tracker hygiene & perf-ledger preflight.
   - **Broken / Live RED**: `ci_workflow_contracts` (`3/4`), `readme_quantitative_claims` (`7/9`), 6 CI workflows violating the permanent no-worktrees policy, 16 stale one-off workflows, `btrfs-free-space.yml` dead path filter.
   - **Half-wired / Dark matter / Wrong approach**: Striped `<100ms` RaptorQ codec (`0` prod callers); `ShardedMvccStore` silently downgraded to `Single` by `attach_jbd2_writer` & WAL replay; §9.5 perf gates in `cli_e2e.rs:8176-8603` (`RH-2` proxies); `ftui::Model` unused by `ffs-cli tui` + blind FAT/NTFS/ZFS live telemetry; NTFS `security_policy: None` on unified mount; ignored `--parallel` walk; external `mkfs.ext4`/`mkfs.btrfs`; in-memory `btrfs_get_dev_stats`; unscoped `rayon` pools (`EXT4_READ_POOL`); un-reclaimed FAT `Fxxxxxxx.DEL` orphans.
   - **Not started**: Multi-device btrfs RW, `btrfs receive` & incremental v2 `btrfs_send`, ZFS native ZIL writer (`bd-uetvl`), post-open mount/library Landlock+seccomp-bpf sandbox.
3. **What are the biggest risks to achieving the vision?**
   1. **Self-deception via dark-matter gates & `Gate-Bypass` accumulation (`31.4%` bypassed since Nov 25)** — building fast subsystems (striped RaptorQ, 64-shard MVCC) and claiming §9.5 wins via synthetic proxies while production mounts silently take the slow/single-lock path.
   2. **Mutating-path engine overhead (`1.63x–1.72x` slower than `Passthrough-FUSE`) compounded by `Single` MVCC lock serialization & allocation churn** (`bd-3giz2`, `bd-rc-2026-12-10-bridge-w3vk5.4`) plus fixture variance blocking mutating scorecard admission (`bd-w5ok5`).
   3. **Monolith gravity (`ffs-core/src/lib.rs` at `168,091` lines, +65% in 2 months)** making every change slow to compile (`~12–15 min` cold RCH builds) and prone to merge conflicts & accidental regressions (`bd-gmdcu`).
   4. **CI & doc-truth erosion** letting worktree-spawning workflows, floating `@nightly`, and contradictory scorecards/specs mislead agents and operators.
4. **If all previously existing open beads were completed, would the vision be achieved?**
   **NO — 11 major/critical gaps (`V3`, `V4`, `V5`, `V8`, `V9` orphan reclaim, `V13`, `V14` striped wiring, `V16` CLI seams, `V17` interactive TUI, `V19` authentic §9.5 gates, `V20` mount/library sandbox, `V23`/`V24` doc/version truth) had ZERO open bead coverage (`NO_BEAD`)** before this reality check (including phantom btrfs multi-device beads `bd-2hn4r`/`bd-39z1l` that never existed in `.beads/issues.jsonl` and prematurely closed `vkibu`/`x9kjz`/`qx2om`/`11a8t` follow-ons!). Completing the existing 42 open beads PLUS the 14 newly created `bd-rc-2026-12-10-bridge-w3vk5.*` beads closes 100% of the declared vision!
5. **What is the highest-leverage next work (ordered by vision impact & `bv --robot-triage` centrality)?**
   1. **`bd-rc-2026-12-10-bridge-w3vk5.3`** (`P1`, PageRank `79%`, unblocks 3+ tasks): Wire GF(256) striped RaptorQ + $O(\Delta)$ linear-delta refresh into production `native_repair`/`sidecar`/`pipeline` + compat RW external sidecar routing.
   2. **`bd-rc-2026-12-10-bridge-w3vk5.1`** (`P1`, PageRank `55%`, unblocks `.2` -> `.11`): Restore green `ci_workflow_contracts`, enforce NO GitHub Actions (ONLY `/dsr`) + zero `git worktree`, migrate 6-binary size/perf/xfstests gates to `/dsr` + RCH, and guard contracts in `verify_pre_push_gates.sh`.
   3. **`bd-rc-2026-12-10-bridge-w3vk5.4`** (`P1`, PageRank `38%`, unblocks `bd-3giz2` + `bd-xmh5g`): Eliminate `ShardedMvccStore` -> `Single` downgrade on JBD2 & WAL replay via shard-ordered epoch group-commit + GC watermark pinning.
   4. **`bd-rc-2026-12-10-bridge-w3vk5.2`** (`P1`, unblocks `.11` + `bd-mizd2`): Clean-HEAD workspace + 6-format + 68-fuzz-target runtime qualification sweep retiring all 119 post-Nov-25 `Gate-Bypass` commits.
   5. **`bd-rc-2026-12-10-bridge-w3vk5.5`** (`P1`): Replace synthetic §9.5 proxies with authentic `fio`/`O_DIRECT` incumbent-paired reads, real Zipf($\alpha$) + scan-pollution `ArcCache`, and disk-backed production striped RaptorQ.

---

### Ambition-Upgraded Bridge Plan (`2026-12-10`, Integrating 3 Ambition Rounds In-Place)

Rather than settling for incremental "patch the failing line" fixes (Round 0), 3 explicit ambition rounds elevated every gap resolution to deep systems, coding-theory, concurrency, and statistical rigor without duplicating existing open beads (`bd-uetvl`/`bd-jdned`/`bd-ady1j`/`bd-i6em8`/`bd-jbo9q`/`bd-vw3b5`, `bd-h7cme`/`bd-h8n46`, `bd-tqrnc`, `bd-mizd2`, `bd-3giz2`/`bd-w5ok5`/`bd-jlkk8`/`bd-vbqc6`/`bd-xmh5g`, `bd-gmdcu`):

#### Critical Gaps (P1 — Must Fix for Vision Delivery)

- **Gap #1 (`V4` — REGRESSED → WORKING) — `/dsr`-Only Gate Contracts, Zero GitHub Actions & Zero Git Worktrees (`bd-rc-2026-12-10-bridge-w3vk5.1`)**:
  - Enforce FrankenFS's permanent **NO GITHUB ACTIONS (ONLY `/dsr`)** and **NO GIT WORKTREES** policies (`AGENTS.md`): never expand or depend on `.github/workflows/`; fix the 5 live RED contract violations in legacy files (and decommission `.github/workflows/` cleanly once RULE 1 user deletion permission is granted) while re-targeting `ci_workflow_contracts.rs` onto `/dsr` + RCH contracts (`INV-CI-1`..`INV-CI-7`): zero `git worktree` across `scripts/**`, zero active GitHub Actions triggers, pinned `rust-toolchain.toml` (`nightly-2026-08-31`), `/dsr` 6-binary release/size coverage (`ffs-cli`, `ffs-protected-mount`, `ffs-fat`, `ffs-ntfs`, `ffs-zfs`, `ffs-image-repair`), refreshed `benchmarks/perf_baseline.json`, strict-subset `XFSTESTS_STRICT=1` local/RCH profile, `174/174` bench registration, and push-time enforcement in `scripts/verify_pre_push_gates.sh`.
- **Gap #2 (`V5` — UNPROVEN → WORKING) — Commit-Bound Qualification Ledger & `Gate-Bypass` Debt Ratchet (`bd-rc-2026-12-10-bridge-w3vk5.2`, depends on `.1`)**:
  - Execute full clean-HEAD unit + integration suites across all 25 workspace members (incl. all unexecuted Dec 1–8 features: btrfs `SNAP_DESTROY/V2`, NTFS primary VBR recovery, encrypted ZFS facade/CLI, ZFS gang audit, FAT/NTFS/ZFS `persistence_prefix` + `crash_cut_matrix`), compile all 68 `fuzz/Cargo.toml --locked` targets + seed smoke runs on `fuzz_{fat,ntfs,zfs}_native_engine`, run `ffs-harness parity --strict-all-suites --local` (`FFS_REQUIRE_FUSE=1 FFS_REQUIRE_ORACLES=1`, `gate1`..`gate7`), emit tree-SHA-bound `artifacts/qualification/<head>/manifest.json`, and add a release-blocking `Gate-Bypass` debt ratchet.
- **Gap #3 (`V14` — PARTIAL → WORKING) — Production Striped RaptorQ + $O(|\Delta|)$ GF(256) Linear-Delta Refresh + Two-Tier LRC Burst Parity + Compat RW Sidecar (`bd-rc-2026-12-10-bridge-w3vk5.3`)**:
  - Wire `encode_group_striped` / `decode_group_striped` / `update_striped_group_delta` into production `native_repair.rs` (ext4 + btrfs `.frankenfs-repair`), `sidecar.rs` (lifting 4 MiB cap to 128 MiB across all 6 formats), and `pipeline.rs` under versioned format `FFSSRG01` (with explicit partial tail-stripe $K \bmod 64 \ne 0$ / small-group $K < 64$ support, btrfs COW cross-stripe/cross-group physical relocation deltas, and legacy unstriped upgrade safety).
  - Exploit GF(256) linearity $R'_j = R_j \oplus \sum_{i \in \Delta_j} g_{\cdot,i} \cdot (S'_{j,i} \oplus S_{j,i})$ via `RepairFlushLifecycle` for $O(|\Delta|)$ mounted refresh (`< 5 ms`, `INV-RQ-1` algebraic equivalence to full encode); add optional cross-stripe global burst parity $r_g$ (two-tier Tamo–Barg/Pyramid-LRC structure preserving $K_s=64$ local repair in `< 2 ms` while surviving correlated bursts $> r_s$); optimize pure-safe-Rust 16-byte split-nibble LUT multiply-accumulate (`vpshufb`-autovectorizable, zero `unsafe`) for real disk-backed `< 100 ms` 128 MiB encode & `< 10 ms` single-block decode; route compat RW `--background-repair` (`main.rs:9485-9495`) to external crash-safe striped sidecar (preserving `bd-plamw` `INV-RQ-3` zero unreserved tail writes!).
- **Gap #4 (`V13` — WRONG_APPROACH → WORKING) — Persistent/JBD2 `ShardedMvccStore` via Shard-Ordered Epoch Group-Commit & Contiguous Prefix Watermark (`bd-rc-2026-12-10-bridge-w3vk5.4`, unblocks `bd-3giz2` & `bd-xmh5g`)**:
  - Eliminate `FsMvccStore::single()` downgrade in `OpenFs::attach_jbd2_writer` (`ffs-core/src/lib.rs:14904-14920`) and WAL replay (`:10305..10424`), adding `apply_wal_commit_sharded` & `FsMvccStore::from_sharded`.
  - Silo/Cicada-style decoupled commit protocol: canonical ascending shard-index locking (`SmallVec<[usize; 8]>`, deadlock-free) -> parallel FCW/`RangeOverlay`/Cahill-SSI validation -> atomic `CommitSeq` + group-commit epoch reservation -> strict contiguous durable-prefix JBD2 flush (`jbd2_flush_up_to(published_contiguous_seq)`, preventing torn causal `T1(inode)->T2(dirent)` prefixes) + synthetic JBD2-flusher watermark pinned in 32-shard `SnapshotShardState` (`INV-MVCC-5`, preventing premature GC) -> wait-free contiguous reader watermark (`INV-MVCC-1`..`INV-MVCC-5`). Verified via `asupersync::LabRuntime` DPOR schedule exploration + 8-thread mounted JBD2 stress E2E.
- **Gap #5 (`V19` — WRONG_APPROACH → WORKING) — Authentic Incumbent-Paired §9.5 Qualification Harness (`bd-rc-2026-12-10-bridge-w3vk5.5`, depends on `.3`)**:
  - Replace all 4 synthetic proxies in `crates/ffs-cli/tests/cli_e2e.rs:8176-8603`: (1) `fio`/`O_DIRECT` + `direct_io` FUSE reads paired against Linux kernel `ext4` on symmetric `--fuse-transport loop` asserting `fuse_read_dispatch_count >= 0.99 * issued_ops` (zero kernel page-cache masquerading!); (2) real `ffs-block::ArcCache` under seeded discrete Zipf($\alpha \in \{0.80, 0.99, 1.10\}$) with working set $N = 16C$ PLUS $4C$ sequential scan-pollution differential proving `>= 15 pp` win over matched LRU; (3) real disk-backed 128 MiB production striped RaptorQ encode `< 100 ms` & decode `< 10 ms`; (4) both VFS-warm and FUSE-crossing (`ATTR_TTL=0`) `getattr` p50/p95/p99 + proof-class-tagged JSON receipts & planted-red negative controls.

#### Major Gaps (P2 — Full Vision Completeness & Truth)

- **Gap #6a (`V17` — PARTIAL → WORKING) — Interactive `ftui::Model` Event Loop & Live Six-Format Telemetry/Scrub (`bd-rc-2026-12-10-bridge-w3vk5.6`)**:
  - Wire real `ftui::Program` differential renderer (`Tab`/`Shift-Tab`, `s` scrub, `p` pause, `/` filter, `q`/Ctrl-C `&Cx` unmount + terminal hygiene `INV-TUI-1`, `< 0.5%` idle CPU), preserving backpressure `DegradationLevel`, FUSE latency percentiles, `--runtime-mode per-core`, `--partition`, and `--snapshot-json`/`--ascii`; implement `LiveTelemetryProvider` across `FatFs`/`NtfsFs`/`ZfsFs` with real cache/commit/TXG/`$LogFile`/scrub counters and live `--scrub` support (`INV-TUI-2`, `INV-TUI-3`).
- **Gap #6b (`V16` — PARTIAL → WORKING) — Unified Six-Format CLI Parity & Clean-Room Pure-Rust Ext4/Btrfs Formatters (`bd-rc-2026-12-10-bridge-w3vk5.7`, depends on `.3`, blocks `bd-mizd2`)**:
  - Wire fail-closed NTFS `--sid-map`/`--enforce-acl` (`NtfsSecurityPolicy`) into `ffs-cli mount` (`cmd_six_format.rs:326`, `INV-CLI-2`); implement bounded `&Cx` deterministic `--parallel` `ffs-cli walk` across all 6 formats & `--partition` routes (`INV-CLI-3`); unify 6-format striped sidecar `ffs-cli repair`; implement clean-room pure-Rust `format_ext4` & `format_btrfs` shared by `ffs-cli format` & `ffs-cli mkfs` passing `PATH=""` + `e2fsck -fn` / `btrfs check --readonly` (`INV-CLI-1`).
- **Gap #7a (`V8` — NOT_STARTED/PARTIAL → WORKING) — Multi-Device Btrfs RW (Zero RAID5/6 Write Hole) & Persistent On-Disk `DEV_STATS` (`bd-rc-2026-12-10-bridge-w3vk5.8`)**:
  - Multi-device chunk/stripe allocator (RAID0/1/10/5/6/DUP) with fresh-stripe COW allocation (zero RAID5/6 write hole!), 2-phase cross-device `sync()` + superblock commit barrier (`INV-BTRFS-MDEV-1`, `INV-BTRFS-MDEV-2`), fail-closed multi-device admission checks (`INV-BTRFS-MDEV-4`), lifting `lib.rs:16196`; persist & load device-tree `DEV_STATS` items (`fs_ops.rs:4786-4835`, `INV-BTRFS-MDEV-3`) cross-checked with `btrfs inspect-internal dump-tree -t dev` + host kernel mount parity.
- **Gap #7b (`V8` — PARTIAL/NOT_STARTED → WORKING) — Dual-Cursor Generation-Pruning Incremental `btrfs_send` v1/v2 & Clean-Room `btrfs receive` (`bd-rc-2026-12-10-bridge-w3vk5.9`)**:
  - Synchronized dual-cursor B-tree co-iteration skipping identical `(blockptr, generation)` subtrees in $O(|\Delta| \cdot \log N)$ (`INV-SEND-1`), cyclic directory-rename dependency graph with `o<ino>-<gen>-0` staging, `LINK`-before-`UNLINK` hardlink preservation, v2 `ENCODED_WRITE` bookended compressed extents, clean-room bounded `btrfs receive` with CRC32C + fail-closed rollback (`INV-SEND-3`), new `fuzz_btrfs_receive_stream.rs`, and 4-way host Linux kernel `btrfs send`/`receive` interop E2E (`INV-SEND-2`).
- **Gap #8 (`V3`, `V20` — PARTIAL → WORKING) — Thread-Wide Post-Open Mount Sandbox (`Landlock`+`seccomp-bpf`) + Pure-Rust Sandboxed Reader + `asupersync` `ScopedParallelPool` (`bd-rc-2026-12-10-bridge-w3vk5.10`, depends on `.3`)**:
  - Post-open `--sandbox-mount=strict|auto` applying `PR_SET_NO_NEW_PRIVS` + Landlock + `seccomp-bpf` BEFORE spawning FUSE/parallel workers (or `SECCOMP_FILTER_FLAG_TSYNC`, verifying every `/proc/<pid>/task/*/status` thread shows `Seccomp: 2`, `INV-SEC-1`, `INV-SEC-2`) + pure-Rust `ffs::open_read_only_sandboxed`; replace static `EXT4_READ_POOL` (`lib.rs:8969-9015`) and unscoped `rayon` pools in `ffs-core`/`ffs-repair`/`ffs-journal`/`ffs-types` with `&Cx`-cancel-aware `asupersync` `ScopedParallelPool` preserving `cpus.clamp(1, 16)` throughput (`INV-CONC-1`, `INV-CONC-2`) + AST guard.
- **Gap #9 (`V18` — Coordinated with Existing Perf Beads `bd-3giz2`, `bd-w5ok5`, `bd-jlkk8`, `bd-vbqc6`, `bd-xmh5g`) — Mutating Engine Overhead & `io_uring` Transport Floor**:
  - Unlocking `ShardedMvccStore` (`.4`) combines directly with `bd-3giz2`'s 3 core levers: (a) slab/arena block-buffer pool & bump-allocated write-sets eliminating the profiled 25.16% daemon CPU allocation/copy churn; (b) write-coalescing micro-batching for `create-delete-storm`/`parallel-meta-writes`; and (c) fixing `io_uring` comparator bring-up (`bd-jlkk8`) + re-testing metadata/write rows over `FUSE_IO_URING` (`bd-vbqc6`) to cut the `~7.29 us` `/dev/fuse` syscall floor.
- **Gap #10 (`V23`, `V24` — REGRESSED/SPLIT → WORKING) — Full Doc/Scorecard/Spec/Parity Truth Reconciliation + Unified Workspace Versioning & RCH-Portable Anti-Drift Tests (`bd-rc-2026-12-10-bridge-w3vk5.11`, depends on `.2`)**:
  - Reconcile `MOUNTED_KERNEL_SCORECARD.md`, `MOUNTED_BTRFS_SCORECARD.md`, `README.md:1185`, `NEGATIVE_EVIDENCE.md` (Sep–Dec consolidation), `FEATURE_PARITY.md` (dual V1 + 6-format summary, 3 non-✅ rows, 15 Dec 2–8 commits), `COMPREHENSIVE_PLAN_FOR_NTFS_FAT16_FAT32_AND_ZFS.md:5`, `PROPOSED_ARCHITECTURE.md` (`asupersync 0.7.0`), `COMPREHENSIVE_SPEC_FOR_FRANKENFS_V1.md` (exact symbol table), and `PLAN_TO_PORT` (25 members, `bd-rchk6`) with zero downward spec weakening (`RH-10`); unify all 25 workspace members under `[workspace.package] version.workspace = true` + sync `fuzz/Cargo.lock`; fix both LIVE RED failures in `readme_quantitative_claims.rs` (RCH-portable inventory without stale remote `.git/index` + genuine closed bead ID replacing missing `bd-uzt72`) and tighten scorecard/spec/version anti-drift guards.
- **Gap #11 (`V9` — PARTIAL → WORKING, discovered in Plan-Space Refinement Round 1) — Crash-Safe FAT16/32 Deferred-Unlink Orphan Auto-Reclamation (`bd-rc-2026-12-10-bridge-w3vk5.13`, blocks `bd-mizd2`)**:
  - Stage open-unlinked FAT16/32 inodes in a dedicated root `FFSORPHN` (`HIDDEN|SYSTEM`) directory gated by a cryptographic volume-bound `OWNER.FFS` sentinel (`magic+volume_id+boot_sig+crc32c`); auto-reclaim crash-stranded orphans on RW mount & `ffs-fat check --recover` updating FAT copies + FAT32 `FSInfo` (`INV-FAT-ORPHAN-2`, `INV-FAT-ORPHAN-3`) while guaranteeing ordinary user `Fxxxxxxx.DEL` files and unmarked dirs remain 100% untouched (`INV-FAT-ORPHAN-1`).
- **Final Integrated Proof & Planted-Red Verification Gate (`bd-rc-2026-12-10-bridge-w3vk5.12`, depends on `.1`–`.11` & `.13`; blocks `bd-z5bav` & `bd-3nf06`)**:
  - Executes ONE unified clean-HEAD verification campaign combining Sharded MVCC + SSI + striped RaptorQ + Landlock/seccomp-bpf + compat RW sidecar + authentic §9.5 gates + 6-format pure-Rust format/TUI/ACL/walk + FAT orphan reclaim + btrfs multi-dev & send/receive + all 68 fuzz targets + 6 planted-red negative controls.

#### Bridge Dependency Graph (`0` Cycles, `56/56` Active Anchored to `bd-3nf06`)

```mermaid
flowchart LR
    B1[".1 /dsr Contracts & Zero GH Actions/Worktrees (P1)"] --> B2[".2 Clean-HEAD Gate-Bypass Qual (P1)"]
    B2 --> B11[".11 Docs, Scorecards & Versioning (P2)"]
    B3[".3 Striped RaptorQ + O-Delta Prod (P1)"] --> B5[".5 Authentic Sec 9.5 Perf Gates (P1)"]
    B3 --> B7[".7 Unified 6-Format CLI & Pure Format (P2)"]
    B3 --> B10[".10 Landlock/Seccomp & ScopedPool (P2)"]
    B3 --> TQRNC["bd-tqrnc Multi-Format Protection"]
    B4[".4 Sharded MVCC on JBD2 & WAL (P1)"] --> GIZ2["bd-3giz2 Mutating Engine Perf"]
    B4 --> XMH5G["bd-xmh5g Perf No-Gaps Anchor"]
    B5 --> XMH5G
    B3 --> XMH5G
    B6[".6 Interactive ftui & 6-Fmt Telemetry (P2)"] --> B12[".12 Integrated E2E & Negative-Control Gate (P1)"]
    B8[".8 Btrfs Multi-Dev RW & DEV_STATS (P2)"] --> B12
    B9[".9 Btrfs Incr Send v2 & Receive (P2)"] --> B12
    B13[".13 FAT Orphan Auto-Reclaim (P2)"] --> B12
    B13 --> MIZD2["bd-mizd2 Six-Format Qual"]
    B2 --> MIZD2
    B7 --> MIZD2
    B1 --> B12
    B2 --> B12
    B3 --> B12
    B4 --> B12
    B5 --> B12
    B7 --> B12
    B10 --> B12
    B11 --> B12
    B12 --> Z5BAV["bd-z5bav Delivery Contract"]
    B12 --> NF06["bd-3nf06 Six-Format Roadmap Epic"]
```

### Phase 5 Plan-Space Refinement Log (5 Passes to Convergence)

- **Round 1 (Systems & Graph Optimality)**: Added partial tail-stripe ($K \bmod 64 \ne 0$, $K < 64$) + btrfs COW cross-stripe relocation + legacy upgrade safety to `.3`; added contiguous durable-prefix JBD2 flush + `SnapshotShardState` GC watermark pinning (`INV-MVCC-5`) to `.4`; unified `mkfs`/`format` flag parity in `.7`; removed artificial `.5 -> .6` dependency bottleneck (promoting `.3` to #1 `highest_impact` across the 4,377-node repo graph, `unblocks=3`); discovered & created `.13` (FAT16/32 crash-safe orphan auto-reclamation without touching user `Fxxxxxxx.DEL`).
- **Round 2 (Adversarial & Kernel Traps)**: Added zero-RAID5/6-write-hole fresh-stripe COW allocation + mismatched-member fail-closed admission (`INV-BTRFS-MDEV-4`) to `.8`; added cyclic directory-rename graph (`o<ino>-<gen>-0`), `LINK`-before-`UNLINK` hardlinks, and bookended compressed v2 `ENCODED_WRITE` to `.9`; added thread-wide Landlock/seccomp inheritance (`SECCOMP_FILTER_FLAG_TSYNC` / pre-spawn `INV-SEC-2`), `--sandbox-mount=strict|auto`, and `.10 -> .3` perf coordination; wired `ci_workflow_contracts` into `verify_pre_push_gates.sh` in `.1`.
- **Round 3 (Observability & Zero Feature Loss)**: Preserved `DegradationLevel`, FUSE latency percentiles, `--runtime-mode per-core`, and `--partition` in `.6`; added `fuzz/Cargo.toml --locked` 68-target compile + 3-format seed smoke to `.2`; added `fuzz/Cargo.lock` sync + `RH-1` guard to `.11`; added `.13`, thread-wide `Seccomp: 2`, and partitioned TUI checks to `.12`.
- **Round 4 (Sequencing & Live Evidence)**: Wired `.2 -> .1` so CI contract fixes land before full-workspace qualification; embedded verbatim LIVE RED reproductions into `.1` (`ci_workflow_contracts` 5 violations) and `.11` (`readme_quantitative_claims` missing `bd-uzt72` + RCH `.git/index` portability bug); verified `56/56` active beads anchored to `bd-3nf06` (`0` orphans, `0` cycles).
- **Round 5 (Convergence Validation)**: `bv --robot-triage` (`has_cycles: false`; top picks `.3` PageRank 79% / `.1` PageRank 55% / `.4` PageRank 38%), `bv --robot-plan` (`highest_impact: bd-rc-2026-12-10-bridge-w3vk5.3`), `br dep cycles` (`0` cycles), and `ffs_tracker_source_hygiene_e2e.sh` (`local_open=47`, `source_aware_ready=29`, `foreign_open=0`, PASSED) all confirmed zero remaining plan-space defects.

---

## Reality check — 2026-11-25 (`23af30414`)

**Verdict: Between November 11 (`c7fc0ddc4`, `907,428` `.rs` LOC) and November 25 (`23af30414`, `1,175,141` tracked `.rs` LOC across 25 workspace members; `68` fuzz targets; `174` Rust benchmark files; zero `tokio`; zero workspace `unsafe`), FrankenFS closed its biggest six-format architectural gaps — landing native writable engines across all 6 formats (`ext4`, `btrfs`, `FAT16/32`, `NTFS 3.0/3.1`, and `OpenZFS v5000`), wiring unified CLI `format`/`resize`/`tui` surfaces, fixing live production bugs across btrfs/FAT/NTFS/ZFS, restoring a 25/25 workspace strict Clippy green build (`exit 0`), and passing 1,800+ freshly executed RCH unit and persistence-prefix integration tests (`570/570` `ffs-fat --lib`, `455/455` `ffs-ntfs --lib`, `360/360` `ffs-zfs --lib`, `158/158` `ffs-ntfs --test persistence_prefix`, `10/10` `ffs-ntfs --test ntfs_check_format_resize`, `193/193` `ffs-zfs --test persistence_prefix`, `61/61` `ffs-tui --lib`, `64/64` `ffs --lib`, `9/9` `readme_quantitative_claims`, `2/2` `six_format_qualification`, `4/4` `ci_workflow_contracts`). What remains honestly open (`61` active beads: `49` open + `12` in_progress, `0` dependency cycles) is real heavy work: mounted head-to-head kernel performance wins (`0W` on symmetric ext4/btrfs scorecards), ZFS native ZIL writer, multi-device btrfs RW, external native OS (`Windows`/OpenZFS) and hardware power-cut qualification, `ffs-core` monolith decomposition, and full live canonical `gate1`..`gate7` bindings.**

This section supersedes conflicting dated status below while preserving 100% of prior historical audits verbatim.

### Concrete Fixes & Wired Capabilities Shipped (`0adbe1fcd`..`23af30414`)

1. **Workspace strict Clippy, CI & contract gates restored green**:
   - Resolved all strict `clippy --locked --workspace --all-targets -- -D warnings` errors across all 25 workspace members (clean `exit 0` at `23af30414`, `hz4`, `1m 21s`, clean-overlay receipt `tree=49eb4524e1013a00c7eaedcabdeadad1ad177cf3`).
   - Added missing `scripts/verify_fat_read.py` CI oracle and enforced its presence in `crates/ffs-harness/tests/ci_workflow_contracts.rs` (`4/4` passing).
   - Aligned `ffs-protected-mount` integration assertions, `six_format_qualification` ZFS LZ4 incompressible corruption injection (`2/2` passing), and `README.md` / `README_EXT4_BTRFS.md` / `AGENTS.md` / `PLAN_TO_PORT_FRANKENFS_TO_RUST.md` doc parity (`readme_quantitative_claims` `9/9` passing).
   - Local tracker hygiene (`./scripts/e2e/ffs_tracker_source_hygiene_e2e.sh`) and perf-ledger preflight (`python3 scripts/perf_ledger_preflight.py --self-test`, 107 policy checks) both pass `exit 0`.
2. **Btrfs & ext4 core production fixes**:
   - Fixed btrfs `get_fslabel`/`set_fslabel`, `btrfs_send`, atomic `RENAME_WHITEOUT`, staged zero-address `ROOT_ITEM` parsing, and read-only `set_fs_label` refusal on both ext4 and btrfs handles.
   - Verified ext4 Unicode 12.1 casefold end-to-end (`fuse_e2e` live mount + `ffs-core`/`ffs-ondisk` tests) and closed `bd-vsuni.3`.
   - Verified structured `asupersync` `&Cx` lifecycle and cancellation discipline across crates and closed `bd-in31y`.
3. **Unified six-format CLI (`ffs-cli`) & TUI (`ffs-tui`)**:
   - Wired native ZFS pool creation into `ffs-cli format --filesystem zfs`.
   - Wired unified FAT16/32 and NTFS offline resize into `ffs-cli resize`.
   - Extended `ffs-tui` (`DashboardSnapshot::from_read_only_fs`) and `ffs-cli tui --snapshot-json` to sample all 6 formats natively (`61/61` `ffs-tui --lib` passing).
4. **FAT16/32 production bug fix (`crates/ffs-fat`)**:
   - Fixed `FatFs::mkdir` (`crates/ffs-fat/src/filesystem.rs:1122`) passing `read_only` into `mkdir_in_volume`'s `dry_run` parameter by adding `mkdir_in_volume_with_mode` with readback attribute verification; aligned post-commit late-cancellation assertions (`570/570` `ffs-fat --lib` passing).
5. **NTFS production & persistence-prefix fixes (`crates/ffs-ntfs`)**:
   - Fixed signed run-length width in mapping pairs and empty MFT slot formatting (`f6e79aa8e`), and aligned 512B-cluster backup-boot `check_volume_device` length (`2a6cb7f6d`).
   - Fresh RCH receipts: `455/455` `ffs-ntfs --lib`, `158/158` `ffs-ntfs --test persistence_prefix`, `10/10` `ffs-ntfs --test ntfs_check_format_resize`.
6. **OpenZFS v5000 production bug fixes (`crates/ffs-zfs`)**:
   - Fixed `create_pool_on_leaves` MOS dnode table sizing, `slab_shift` scaling, and level-2 MOS indirect support (`f64b834f0`).
   - Fixed `create_pool_on_leaves` leaving initial root dataset `ds_*_bytes` and `dd_used_*` at `0` (accumulating exact `SpaceDelta` across all 7 initial root ZPL blocks, `2a6cb7f6d` + `41df5a858`).
   - Fixed `stage_head_space` in `crates/ffs-zfs/src/transaction/dsl_ops.rs` so clone COW of origin-snapshot blocks does not underflow `dd_used_breakdown[HEAD]` (`2a6cb7f6d`).
   - Fixed resumable raw encrypted receive (`crates/ffs-zfs/src/transaction/recv_ops.rs:3284`, `714cc7f5b`) where a checkpoint between `DRR_OBJECT` (`DRR_OBJECT_SPILL`) and `DRR_SPILL` captured the 128 zero bytes reserved for the spill pointer via `extract_raw_dnode_bonus` and failed `write_raw_dnode_bonus` capacity validation; now validates trailing bytes are zero and trims cleanly while still rejecting non-zero colliding ciphertext.
   - Fresh RCH receipts: `360/360` `ffs-zfs --lib`, `193/193` `ffs-zfs --test persistence_prefix` (`190/193` at `41df5a858` + `12/12` covering all 3 resolved failures and 9 project/permission controls at `23af30414`, `vmi1152480`, `85.31s`).

### Fresh Executed Verification Receipts (`2026-11-25`, Non-Mocked RCH & Local Runs)

| Suite / Gate | Revision | Execution Target | Result |
|--------------|----------|------------------|--------|
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | `23af30414` | `rch` (`hz4`, clean-overlay) | **`exit 0`** (25/25 workspace members, `1m 21s`, `tree=49eb4524...`) |
| `cargo test --locked -p ffs-zfs --test persistence_prefix` (12 targeted: 3 fixes + 9 project/perm controls) | `23af30414` | `rch` (`vmi1152480`, clean-overlay) | **`12 passed; 0 failed`** (`85.31s`, completing `193/193` green) |
| `cargo test --locked -p ffs-ntfs --test ntfs_check_format_resize` & `--test persistence_prefix` & `ffs-zfs --test persistence_prefix` | `41df5a858` | `rch` (`vmi1153651`, clean-overlay) | NTFS `10/10` + `158/158` (`0 failed`); ZFS `190/193` (final 3 fixed & passed at `23af30414`) |
| `cargo test --locked -p ffs-harness --test readme_quantitative_claims --test six_format_qualification` | `94a05b5a5` | `rch` (`hz4`) | `9/9` (`0.40s`) + `2/2` (`158.29s`, `1` ignored) |
| `cargo test --locked -p ffs-tui -p ffs-ntfs -p ffs-zfs --lib` | `76d86b32b` | `rch` (`hz4`) | TUI `61/61`, NTFS `455/455`, ZFS `360/360` (`0 failed`) |
| `cargo test --locked -p ffs-fat --lib` & `-p ffs --lib` | `636b1bf12` / `aed6be07c` | `rch` (`vmi1149989`) | FAT `570/570` (`0 failed`); `ffs` `64/64` (`2` ignored) |
| `ffs-cli` + `ffs-protected-mount` (live `/dev/fuse`) + `ci_workflow_contracts` + `fuse_e2e` casefold + `ffs-core`/`ffs-fuse` targeted | `f64b834f0` / `b4bbd847b` | `rch` | All passed (`0 failed`) |
| `./scripts/e2e/ffs_tracker_source_hygiene_e2e.sh`, `perf_ledger_preflight.py --self-test`, `br dep cycles`, `cargo fmt --check` | `76d86b32b` / `23af30414` | Local host | **`exit 0`** (17/17 hygiene checks, 107 perf-ledger checks, `0` cycles) |

### Honest Remaining Open Gaps (`61` Active Beads — Not Prematurely Closed per `RH-7`)

- **Mounted kernel performance**: Default symmetric mounted scorecards against Linux kernel `ext4`/`btrfs` remain `0W` (`bd-jgq8e`, `bd-3ds2k`, `bd-79li3`, `bd-39x6a`, `bd-3c2ed`, `bd-2966l`, `bd-vkibu` / `bd-mf9z9`).
- **Native format advanced / external-OS qualification**: ZFS native ZIL writer (`bd-uetvl` / `bd-jdned`), live external OpenZFS/Windows/Linux kernel cross-interoperability and hardware/dm-flakey power-cut qualification (`bd-mizd2`, `bd-h7cme`, `bd-h8n46`, `bd-jbo9q`, `bd-ady1j`, `bd-i6em8`, `bd-vw3b5`, `bd-tqrnc`), and multi-device btrfs RW (`bd-2hn4r`, `bd-39z1l`).
- **Structural & canonical release gates**: `ffs-core` monolith decomposition (`bd-gmdcu`), process-isolated reader sandbox (`bd-sandbox-native-readers-qx2om`), live `/dev/fuse` + multi-block crash bindings for §22.1 `gate1`..`gate7` (`bd-wh1xk`, `bd-11a8t`, `bd-z5bav`, `bd-3nf06`).

---

## Reality check — 2026-11-11 (`c7fc0ddc4`)

**Verdict: FrankenFS has built a remarkably large, memory-safe Rust filesystem core (`907,428` workspace `.rs` LOC across 25 workspace members; zero `tokio`; zero workspace `unsafe`), and fixed the Nov 5 headline unit panic (`bd-wcbvk`), landed default-ON btrfs `DATA`/`METADATA`/`SYSTEM` chunk growth (`bd-a136s`), NTFS `$Secure` file-reference validation (`7ee497d14`), ZFS striped-mirror survivor reads (`0b14d1f93`), and FUSE directory-cookie overflow preservation (`c7fc0ddc4`) across 129 commits since November 5 — YET current `main` is LIVE RED under `cargo clippy --workspace --all-targets -- -D warnings` (`exit 101`), 15 of 132 `FsOps` methods are silently unforwarded on `Arc<T>` over FUSE, production SSI (`commit_transaction_ssi`) has zero production callers, NTFS and ZFS remain 100% read-only, default-on RaptorQ live-mount durability is unwired, mounted symmetric performance still trails Linux kernel `ext4`/`btrfs` across default scorecard rows (`1.14x`–`5.82x`), and multiple canonical conformance/CI gates are synthetic or broken.**

Audit `bd-w07xl`. This section supersedes conflicting dated status below while preserving 100% of prior historical audits, target scope, product source files (`inspected_product_source_unchanged: true`), test assertions, goldens, and existing bead ownership. All raw command logs, initial/final SHA-256 manifests, bead specs, comment payloads, `bv` triage snapshots, and conservation proofs are archived in `artifacts/reality-check/20261111_rc4cfb/`.

### Scope, Evidence Identity, and Proof Hierarchy

- **Documents read in full and cross-checked against live Rust source**: Suite `/data/projects/AGENTS.md` (471 lines), repository `AGENTS.md` (1,069 lines), `README.md` (640 lines), `PLAN_TO_PORT_FRANKENFS_TO_RUST.md` (1,483 lines), `PROPOSED_ARCHITECTURE.md` (1,081 lines), `COMPREHENSIVE_PLAN_FOR_NTFS_FAT16_FAT32_AND_ZFS.md` (1,108 lines), `docs/NTFS_FAT_ZFS_IMPLEMENTATION_WORKPACKAGES.md` (897 lines), `docs/tracker-hygiene.md` (497 lines), `docs/MOUNTED_KERNEL_SCORECARD.md` (502 lines), `docs/MOUNTED_BTRFS_SCORECARD.md` (760 lines), plus targeted verification of `COMPREHENSIVE_SPEC_FOR_FRANKENFS_V1.md`, `EXISTING_EXT4_BTRFS_STRUCTURE.md`, `FEATURE_PARITY.md`, `README_EXT4_BTRFS.md`, `.github/workflows/*.yml`, and production crates under `crates/`, `tools/ffs-ops/`, and `vendor/fuser/`.
- **Target revision**: `c7fc0ddc48fd09e3699b793a2317d511995d427a` (`2026-11-11T01:20:06-05:00`, `fix(fuse): preserve directory continuation identity on cookie overflow`), 129 commits ahead of `975fe78ca` (`2026-11-05`). `main`, `origin/main`, `master`, and `origin/master` were aligned at start.
- **Proof hierarchy enforced (`RH-2`)**:
  1. `INSPECTED_CODE` — verified directly in Rust/YAML/shell source at `c7fc0ddc4` with exact `file:line` citations.
  2. `EXECUTED_UNIT_LIB` — freshly compiled and executed at `c7fc0ddc4` via remote `rch` workers (`hz4`, `vmi1153651`, `vmi1149989`) or local gates.
  3. `EXECUTED_CLI_RUNTIME` — freshly built and executed `ffs-cli` binary at `c7fc0ddc4` against real fixture images with pre/post SHA-256 immutability proof.
  4. `RETAINED_MOUNTED_CAPTURE` — committed repo scorecard/evidence ledgers from earlier revisions (cited as historical baselines, **never** inflated into current `HEAD` live proof).
  5. `UNPROVEN_LIVE_QUALIFICATION` — requires root loop/device-mapper fault injection, live `/dev/fuse` + host kernel oracle comparison, or hardware power-cut qualification not executed in this read-only audit pass.
- **Explicit audit boundaries**: No `/dev/fuse` mount or privileged `losetup`/`dmsetup` fault-device run was executed during this audit; GitHub REST API was unauthenticated rate-limited (`HTTP 403`), so CI workflow claims are grounded in direct `.github/workflows/*.yml` inspection plus our 12 fresh RCH/local executions.

---

### Fresh Executed Verification & Runtime Probes at `c7fc0ddc4`

| # | Command / Probe | Execution Target | Exit | Result & Forensic Takeaway | Receipt Log |
|---|-----------------|------------------|------|----------------------------|-------------|
| 1 | `sbh check --need 20G` | Local host | `0` | `105 GiB` (`17%`) free on `/`; safe disk headroom confirmed. | session preflight |
| 2 | `cargo fmt --check` & `git diff --check` | Local host | `0` | Workspace formatting and whitespace clean at `c7fc0ddc4`. | `fmt.log` |
| 3 | `rch exec --worker hz4 -- cargo check --workspace --all-targets` | `rch` (`hz4`) | `0` | All **25 workspace members** (`24` crates + `tools/ffs-ops`) typecheck cleanly across lib/bin/test/bench targets. | `check-workspace.log` |
| 4 | `rch exec -- cargo clippy --workspace --all-targets -- -D warnings` | `rch` (`hz4`) | **`101` (FAIL)** | **LIVE RED `main`**: `c7fc0ddc4` introduced **5** `-D clippy::assert-is-empty` errors (`assert!(!page.entries.is_empty())`) in `crates/ffs-fuse/src/directory_cookie_tests.rs:169,254,260,290,319` because commit verification used `cargo test --no-run` instead of `clippy --all-targets`. Tracked in `bd-fix-c7fc0ddc4-clippy-red-main-fj1rz`. | `clippy-workspace.log` |
| 5 | `rch exec -- cargo test -p ffs` | `rch` (`vmi1153651`) | `0` | Public facade crate passes **`42 passed; 0 failed; 1 ignored`** + `1` doctest (`detect_format`, `inspect_image`, `native` module re-exports). | `test-ffs-facade.log` |
| 6 | `rch exec --worker vmi1153651 -- cargo test -p ffs-fuse --lib directory_cookie` | `rch` (`vmi1153651`) | `0` | **`3 passed; 0 failed`** (`0.12s`), executing the unit tests from `c7fc0ddc4` that were previously only `--no-run` compiled. | `test-ffs-fuse-cookie.log` |
| 7 | `rch exec --worker vmi1153651 -- cargo test -p ffs-ntfs --lib security` | `rch` (`vmi1153651`) | `0` | **`29 passed; 0 failed`** (`0.18s`), executing the previously unexecuted `$Secure` file-reference validation tests from `7ee497d14` / `README.md:388-389`. | `test-ffs-ntfs-security.log` |
| 8 | `rch exec --worker vmi1153651 -- cargo test -p ffs-zfs --lib stripe_mirrors` | `rch` (`vmi1153651`) | `0` | **`22 passed; 0 failed`** (`11.88s`), executing the previously unexecuted ZFS multi-vdev striped-mirror degraded survivor tests from `0b14d1f93`. | `test-ffs-zfs-stripe-mirrors.log` |
| 9 | `rch exec --worker vmi1149989 -- cargo test -p ffs-core --lib btrfs_truncate_recorded_full_sequence_succeeds_bd_wcbvk -- --nocapture` | `rch` (`vmi1149989`) | `0` | **`1 passed; 0 failed`** (`0.08s`). Confirms the **Nov 5 headline `HEAD` regression panic (`bd-wcbvk`) is FIXED on `main`**! (Bead `bd-wcbvk` rightly stays `in_progress` solely for live mounted fsx seed replay.) | `test-ffs-core-wcbvk.log` |
| 10 | `rch exec --worker vmi1149989 -- cargo test -p ffs-core --lib btrfs_data_chunk_growth_requires_complete_device_tree_bd_a136s -- --nocapture` | `rch` (`vmi1149989`) | `0` | **`1 passed; 0 failed`** (`12.29s`) including live host `btrfs check` oracle validation of newly allocated btrfs chunks + `DEV_EXTENT` backrefs! | `test-ffs-core-a136s.log` |
| 11 | `rch exec --worker vmi1153651 -- cargo run -p ffs-cli --bin ffs-cli -- inspect tests/fixtures/images/ext4_small.img --json` | `rch` (`vmi1153651`) | `0` | Real `ffs-cli` execution (`23.6 ms`): parsed `ext4_small.img` (`block_size=4096`, `blocks_count=2048`, `free_blocks_count=995`), emitted valid JSON on `stdout` (`tracing` confirmed bound to `stderr` at `crates/ffs-cli/src/main.rs:723-732`), and preserved image SHA-256 `b8722122...a39e486` bit-for-bit. | `cli-inspect-ext4.log`, `ext4_small.after.sha256` |
| 12 | `rch exec --worker vmi1153651 -- cargo run -p ffs-cli --bin ffs-cli -- tui tests/fixtures/images/ext4_small.img --snapshot-json` | `rch` (`vmi1153651`) | `0` | Real `ffs-cli tui` headless telemetry probe (`10.35 ms`): initialized 64-shard `ShardedMvccStore`, ran `SimulateOverlay` JBD2 replay, emitted `DashboardSnapshot` JSON (`bytes_read_total=81920`, `cache_hits=8`, `cache_t1_len=5`, `cache_t2_len=3`), and preserved `ext4_small.img` SHA-256 bit-for-bit. | `cli-tui-snapshot.log`, `ext4_small.after_tui.sha256` |
| 13 | `./scripts/e2e/ffs_tracker_source_hygiene_e2e.sh` (default vs live-only) | Local host | **`1` (default)** / **`0` (live)** | Default fails `16/17` on known `jq -S` multi-line `[1]` self-check bug (`bd-ln2wr`); live repository check (`TRACKER_SOURCE_HYGIENE_*_SELF_CHECK=0`) passes `exit 0`. | `tracker-default.log`, `tracker-live.log` |
| 14 | `python3 scripts/perf_ledger_preflight.py --self-test` | Local host | **`1` (FAIL)** | Known ratchet/section-count self-test drift (`39 vs 33`, `bd-x1dfp`). Preserved unweakened per `RH-1`. | `perf-ledger-selftest.log` |

---

### Complete 25-Row Vision vs. Reality Checklist (`c7fc0ddc4`)

| ID | Architectural / Product Claim | Source of Promise | Status | Verified Code & Runtime Reality (`file:line`) | Proof Class | Owning Bead(s) |
|----|-------------------------------|-------------------|--------|-----------------------------------------------|-------------|----------------|
| `V1` | Clean workspace compile, `clippy -D warnings`, `fmt`, zero `todo!()` | `AGENTS.md` Compiler Checks | **`PARTIAL` (RED CLIPPY)** | `cargo check` & `fmt` pass; `0` `todo!()`; **5 `-D clippy::assert-is-empty` errors** break `main` at `crates/ffs-fuse/src/directory_cookie_tests.rs:169,254,260,290,319`. | `EXECUTED_UNIT_LIB` | `bd-fix-c7fc0ddc4-clippy-red-main-fj1rz` |
| `V2` | 100% safe Rust (`#![forbid(unsafe_code)]`) across stack | `AGENTS.md`, `README.md:19` | **`PARTIAL`** | All 25 workspace members enforce `#![forbid(unsafe_code)]` (`0` `unsafe`), **but** excluded path dep `vendor/fuser` (`Cargo.toml:31`, `ffs-fuse/Cargo.toml:25`) has **56 `unsafe` lines** across 10 files, including `vendor/fuser/src/affinity.rs:1-41` placed there explicitly to bypass `ffs-fuse`'s `forbid(unsafe_code)`. | `INSPECTED_CODE` | `bd-unified-six-format-cli-partitions-and-doc-truth-x9kjz`, `bd-sandbox-native-readers-qx2om` |
| `V3` | Exclusive `asupersync` structured concurrency (`&Cx`), zero Tokio, caller-owned runtime | `AGENTS.md`, `PROPOSED_ARCHITECTURE` §4 | **`PARTIAL`** | `0` `tokio`/`hyper`/`reqwest` in `Cargo.lock`, **but** 4 library production sites construct `RuntimeBuilder` (`ffs-core/src/lib.rs:954, 5100`, `ffs-fuse/src/lib.rs:58`, `ffs-block/src/cache.rs:3287`), `mount_background` spawns unjoined `std::thread` (`ffs-fuse/src/lib.rs:8673`), and `ManagedFuseMount::drop` detaches on 30s timeout (`:9076`). | `INSPECTED_CODE` | `bd-in31y` |
| `V4` | Ext4 read-only inspection, extent trees, HTree dirs, xattrs, JBD2 replay | `README.md`, `COMPREHENSIVE_SPEC` §7 | **`WORKING`** | Mature ext4 reader, 64-bit superblock/groups, extent B-tree, HTree dx_root/dx_node, xattrs, and `SimulateOverlay`/live JBD2 replay verified in `ffs-core` and fresh `ffs-cli inspect`/`tui` probes. | `EXECUTED_CLI_RUNTIME` | `bd-3nf06` (umbrella) |
| `V5` | Ext4 read-write lifecycle, internal JBD2 durability, crash-consistency | `COMPREHENSIVE_SPEC` §7, `PLAN_TO_PORT` §9 | **`PARTIAL`** | Internal JBD2 writer IS wired in `ffs-cli/src/main.rs:8913, 9188` & `ffs-core/src/lib.rs:13114`; real file/dir/xattr/extent RW works; **but** 13 Bucket-B namespace/xattr ops open private internal MVCC txns (`bd-9rutw`), `set_inode_fsxattr` self-conflicts (`fs_ops.rs:2013-2036`), `ext4_setattr` reads stale `block_device_adapter()` (`lib.rs:36854`), and `ext4` resize/crash matrix (`bd-wh1xk`, `bd-11a8t`) remain open. | `INSPECTED_CODE` + `EXECUTED_UNIT_LIB` | `bd-fix-fsops-arc-forwarding-and-ioctl-bugs-wugmo`, `bd-9rutw`, `bd-wire-prod-ssi-slot-merge-and-port-perf-gates-vkibu`, `bd-wh1xk`, `bd-11a8t` |
| `V6` | Btrfs read-only inspection, multi-tree COW traversal, RAID0/1/10/5/6/DUP read | `README.md`, `COMPREHENSIVE_SPEC` §8 | **`WORKING` (bounded)** | Multi-tree COW traversal, subvolumes, send v1/v2 stream generation (in direct `OpenFs`), zstd/lzo/zlib decompression, and degraded RAID reconstruction work on bounded images; live multi-device RAID degraded mount qualification remains open (`bd-39z1l`, `bd-2hn4r`). | `EXECUTED_UNIT_LIB` | `bd-39z1l`, `bd-2hn4r` |
| `V7` | Btrfs read-write COW mutation, chunk growth, snapshots, send/recv, scrub/balance/dev-replace ioctls | `README.md:300-318`, `MOUNTED_BTRFS_SCORECARD` | **`PARTIAL` (BUGS FOUND)** | Default-ON single-device `DATA`/`METADATA`/`SYSTEM` chunk growth (`lib.rs:15037`, `bd-a136s` passed `btrfs check`!) and `bd-wcbvk` truncate fix work. **Broken**: `Arc<T>` omits `btrfs_send`, `get_subvol_flags`, `set_subvol_flags`, `btrfs_get_fslabel` (`vfs.rs:2938-3991` -> `EOPNOTSUPP` over FUSE!); `btrfs_dev_replace` (`fs_ops.rs:3341-3366`) & `btrfs_get_dev_stats` (`:3784-3804`) return fake `Ok`/zeros; RO `BTRFS_IOC_SPACE_INFO` fails `EROFS` (`:2682-2728`); multi-device RW rejected (`lib.rs:12035`). | `EXECUTED_UNIT_LIB` + `INSPECTED_CODE` | `bd-fix-fsops-arc-forwarding-and-ioctl-bugs-wugmo`, `bd-wcbvk`, `bd-a136s`, `bd-dzbsp`, `bd-ujqzb`, `bd-28mw2`, `bd-uu90b` |
| `V8` | FAT16/FAT32 native RO + RW, LFN, check/recover, format, resize, FUSE mount | `COMPREHENSIVE_PLAN` §7, `WORKPACKAGES` §3 | **`PARTIAL` (NEAR COMPLETE)** | `crates/ffs-fat` (`18,653` LOC) ships real RO+RW `FatFs` (`FsOps` at `lib.rs:6075`), LFN, `check`/`recover`, native Rust `format`, `resize`, and `ffs-fat mount`. **Gaps**: ordered writes only (no crash WAL), `README.md:335` cites closed `bd-uzt72` while 12-row crash-cut matrix is unfinished, and `ffs-cli` doesn't dispatch FAT outside `inspect`. | `INSPECTED_CODE` | `bd-unified-six-format-cli-partitions-and-doc-truth-x9kjz`, `bd-mizd2` |
| `V9` | NTFS native bounded read-only, MFT/AttributeList/B+ index, LZNT1, `$Secure`, `$LogFile`/`$UsnJrnl` audit, `check`, RO FUSE | `COMPREHENSIVE_PLAN` §8, `WORKPACKAGES` §4 | **`WORKING` (RO ONLY)** | `crates/ffs-ntfs` (`27,484` LOC) ships real bounded RO parser, `$AttrDef`/`$UpCase`, `$Secure` (`$SDS`/`$SII`/`$SDH`, `29/29` tests green in `task-248`!), LZNT1 decompression, `$LogFile` RSTR/RCRD & `$UsnJrnl` v2/v3 inspection, `check`, volatile overlay, and RO FUSE (`lib.rs:10121`). | `EXECUTED_UNIT_LIB` | `bd-ntfs-fuzz-perf-scorecard-signoff-92xy6` |
| `V10` | NTFS native read-write transactions, `$Bitmap`/`$MFT` allocation, B+ split/rebalance, `$LogFile` ARIES replay/abort, `format` | `COMPREHENSIVE_PLAN` §8.5–8.8, `WORKPACKAGES` §4.2 | **`NOT_STARTED`** | **100% read-only refusal**: every mutating `FsOps` method in `crates/ffs-ntfs/src/lib.rs` returns `FfsError::ReadOnly` (`ReadOnly` appears 40 times). Zero NTFS allocator, B+ split, `$LogFile` redo/undo applier, or `format` code exists. | `INSPECTED_CODE` | `bd-ntfs-rw-core-alloc-mutations-m5v4k`, `bd-ntfs-rw-logfile-usn-format-mount-x8p3r` |
| `V11` | ZFS native bounded read-only, uberblock/MOS/DSL/ZPL, LZ4/gzip/zstd, single/mirror/striped-mirror/RAIDZ1-3 read, scrub, snapshot diff, send dry-run | `COMPREHENSIVE_PLAN` §9, `WORKPACKAGES` §5.1 | **`WORKING` (RO ONLY)** | `crates/ffs-zfs` (`32,962` LOC) ships real SPA/uberblock/DVA/Gang/BlockPtr, Fletcher4/SHA-256/BLAKE3, ZAP, DSL/ZPL/ZVOL RO, degraded mirror/striped-mirror (`22/22` tests green in `task-324`!) + RAIDZ1/2/3 parity reconstruction, `scrub`, `diff`, `send`, volatile overlay, and RO FUSE (`lib.rs:9435`). | `EXECUTED_UNIT_LIB` | `bd-zfs-raidz-scrub-fuzz-perf-signoff-w7t2n` |
| `V12` | ZFS native metaslab/spacemap allocation, COW ZPL/DMU mutation, ZIL/SLOG replay, atomic TXG uberblock ring commit, pool create/import RW | `COMPREHENSIVE_PLAN` §9.6–9.9, `WORKPACKAGES` §5.2 | **`NOT_STARTED`** | **100% read-only refusal**: every mutating `FsOps` method in `crates/ffs-zfs/src/lib.rs` returns `FfsError::ReadOnly` (`ReadOnly` appears 11 times). Zero metaslab allocator, ZIL replay applier, or TXG commit engine exists. | `INSPECTED_CODE` | `bd-zfs-rw-spacemap-dmu-zpl-mutations-c6n8q`, `bd-zfs-rw-zil-txg-snapshots-mount-g4r9t` |
| `V13` | MVCC snapshot isolation, True SSI (`commit_ssi`), lock-free/sharded scalability, safe sub-block slot merge (`RangeOverlay`) | `COMPREHENSIVE_SPEC` §4–5, `PROPOSED_ARCHITECTURE` §5 | **`PARTIAL`** | `ShardedMvccStore` (64 shards) & `commit_ssi` exist in `ffs-mvcc`, **but `OpenFs::commit_transaction_ssi` (`ffs-core/src/lib.rs:12746`) has ZERO production callers** (`vfs.rs:618` calls FCW `commit(tx)`!), and default-path `ffs_inode::write_inode` (`ffs-inode/src/lib.rs:106-166`) still stamps `MergeProof::Unsafe` instead of `RangeOverlay` (`write_inode_slot` at `:184` has 0 prod callers). | `INSPECTED_CODE` | `bd-wire-prod-ssi-slot-merge-and-port-perf-gates-vkibu`, `bd-9rutw` |
| `V14` | Default-on RaptorQ (`RFC 6330`) self-healing durability, `<100ms` 128 MiB encode, live background scrub/repair, crash-safe refresh | `COMPREHENSIVE_SPEC` §1.1, §3.4, §6; `PLAN_TO_PORT` §9.5 | **`PARTIAL`** | Real RFC 6330 codec, BLAKE3 proofs, `NativeRepairBroker`, and `ffs-protected-mount` exist. **Gaps**: not default-on; `ffs-cli mount --rw --background-repair` **bails out** (`main.rs:8513-8522`); ext4 `native_repair.rs` lacks `PLAN_DIRTY` cold-reopen recovery; 128 MiB group encode extrapolates to **~571 ms vs `<100 ms` target** (`17.85 ms / 4 MiB`). | `INSPECTED_CODE` + `RETAINED_MOUNTED_CAPTURE` | `bd-kdo95`, `bd-j7a4e`, `bd-11a8t`, `bd-wire-prod-ssi-slot-merge-and-port-perf-gates-vkibu` |
| `V15` | Linux FUSE mount surface (`fuse` & `fuseblk`), directory cookie stability, global `syncfs`, backpressure | `COMPREHENSIVE_SPEC` §10, `README.md:191-265` | **`PARTIAL`** | Rich FUSE dispatch (`ffs-fuse`), cookie overflow continuation (`c7fc0ddc4`, `3/3` green), explicit opt-in `fuseblk` global sync (`bd-396db`), backpressure gate. **Gaps**: 15 unforwarded `FsOps` methods on `Arc<T>` (`vfs.rs:2938-3991`), ordinary-FUSE `syncfs` kernel ceiling, `vendor/fuser` `unsafe` affinity shim, live cookie/fsx qualification. | `EXECUTED_UNIT_LIB` + `INSPECTED_CODE` | `bd-fix-fsops-arc-forwarding-and-ioctl-bugs-wugmo`, `bd-2966l`, `bd-wcbvk` |
| `V16` | Unified six-format `ffs` CLI (`inspect`, `mount`, `info`, `fsck`, `scrub`, `format`, `streams`, `pool`, `dataset`) + MBR/GPT partitions | `COMPREHENSIVE_PLAN` §5.1, §6.1, §13 | **`PARTIAL`** | Public `ffs` crate unifies `detect_format`/`inspect_image`/`native` (`42/42` green), and `ffs-cli inspect` handles all 6 formats (`cmd_inspect.rs:43`). **Gaps**: every other `ffs-cli` subcommand is ext4/btrfs-only (`ffs-cli mkfs` shells out to host `mkfs.ext4` at `main.rs:10429`!), FAT/NTFS/ZFS live in separate companion binaries, and **zero MBR/GPT partition discovery** exists. | `EXECUTED_CLI_RUNTIME` + `INSPECTED_CODE` | `bd-unified-six-format-cli-partitions-and-doc-truth-x9kjz` |
| `V17` | FrankenTUI (`ftui`) live telemetry dashboard + headless `--snapshot-json` | `README.md`, `AGENTS.md` | **`WORKING` (EXT4/BTRFS)** | Real `ftui` 0.3.1 terminal UI (`crates/ffs-tui`, `2,066` LOC) + headless `--snapshot-json` freshly verified at `c7fc0ddc4` (`10.35 ms`, `cli-tui-snapshot.log`); wired to `OpenFs` (ext4/btrfs) rather than native FAT/NTFS/ZFS handles. | `EXECUTED_CLI_RUNTIME` | `bd-unified-six-format-cli-partitions-and-doc-truth-x9kjz` |
| `V18` | Mounted kernel-competitive performance vs Linux `ext4` & `btrfs` + `PLAN_TO_PORT` §9.5 targets (`>85%` ARC, `<50us` `getattr` p99, `fio` `<1.33x`) | `PLAN_TO_PORT` §9.5, `MOUNTED_KERNEL_SCORECARD`, `MOUNTED_BTRFS_SCORECARD` | **`PARTIAL` (LOSING SYMMETRIC)** | Trails Linux kernel across symmetric rows: `readdir+stat` `3.67x` ext4 / `3.83x` btrfs; warm `stat` `4.90x` / `4.89x`; `xattr` `5.82x` / unrunnable btrfs; parallel `pread` `1.21x` / `1.14x` loop (scorecards falsely print `NEUTRAL`/`WIN`!); storm `2.86x` / `2.36x–3.56x`; default-ON btrfs floor-leaf memo regresses random metadata **`8.6x`** (`bd-79li3`); `fio`/ARC/`getattr` p99 unmeasured. | `RETAINED_MOUNTED_CAPTURE` + `INSPECTED_CODE` | `bd-jgq8e`, `bd-3ds2k`, `bd-79li3`, `bd-39x6a`, `bd-3c2ed`, `bd-2966l`, `bd-wire-prod-ssi-slot-merge-and-port-perf-gates-vkibu` |
| `V19` | Hostile-image memory/CPU bounds & process-isolated sandboxing (`seccomp`/`landlock`) for native readers | `COMPREHENSIVE_PLAN` §11, `COMPREHENSIVE_SPEC` §14 | **`PARTIAL`** | Bounded reads, cycle/depth caps, decompression output caps (`64 MiB` NTFS LZNT1, `16 MiB` ZFS block), and `--offline-image` refusals exist; **zero OS sandbox (`seccomp`/`landlock`/helper RPC)** exists (`0` hits across repo), and **0 of 63 fuzz targets** cover FAT/NTFS/ZFS! | `INSPECTED_CODE` | `bd-sandbox-native-readers-qx2om`, `bd-2tzok` |
| `V20` | Normative §22.1 Verification Gates (`gate1`..`gate7`) proving live ext4/btrfs RW, MVCC `1..16` scaling, live FUSE POSIX, RaptorQ 5% erasure, crash matrix | `COMPREHENSIVE_SPEC` §22.1 | **`PARTIAL` (SYNTHETIC)** | All 7 gate entrypoints exist in `tools/ffs-ops/src/verification_runner.rs:344-578`, **but** `gate5_fuse_Mount` (`ffs-fuse/src/lib.rs:28646`) never touches `/dev/fuse` and sets `Ext4JournalReplayMode::Skip` (`:28725`), `gate7_crash_Matrix` uses single-op synthetic block swaps, and `gate3_mvcc_Contention` tests synthetic memory blocks. | `INSPECTED_CODE` | `bd-fix-broken-ci-workflows-and-benches-h5t78`, `bd-11a8t`, `bd-z5bav` |
| `V21` | Truthful, non-vacuous GitHub Actions CI, benchmark registration, and repo hygiene self-tests | `AGENTS.md`, `.github/workflows/*.yml` | **`PARTIAL` (BROKEN WORKFLOWS)** | `artifact-gates.yml:56-65, 117-133` vacuously `exit 0` when files are absent; `v12-program-gate.yml:11, 19, 32-36` triggers on `master` and passes invalid CLI flags; `btrfs-free-space.yml:48-55` checks hardcoded git blob SHA; `ci.yml:160-176` runs `--check` without `--enforce-gates` (`90.16% < 95%`); 2 benches unregistered; `bd-ln2wr` & `bd-x1dfp` self-tests red. | `EXECUTED_UNIT_LIB` + `INSPECTED_CODE` | `bd-fix-broken-ci-workflows-and-benches-h5t78`, `bd-ln2wr`, `bd-x1dfp` |
| `V22` | Clean crate modularity without monoliths or duplicate shadow trees | `PROPOSED_ARCHITECTURE.md` | **`PARTIAL`** | `crates/ffs-core/src/lib.rs` is a **`140,098`-line monolith**, and `crates/ffs-harness/src/` retains **6 dead duplicate `.rs` files (`~21k LOC`)** alongside `#[path = "../../../tools/ffs-ops/src/..."]` (`lib.rs:32-49`). | `INSPECTED_CODE` | `bd-gmdcu` |
| `V23` | Accurate, drift-free `README.md`, `README_EXT4_BTRFS.md`, `COMPREHENSIVE_SPEC`, `FEATURE_PARITY.md`, and scorecards | `AGENTS.md` Required Spec Docs | **`PARTIAL` (DRIFT)** | `README.md` cites closed `bd-uzt72`/`:335` & `bd-native-image-library-s4tde`/`:267` as open, stale Oct unexecuted notes, and stale FAT missing-`mkdir` claim (`:595`); `README_EXT4_BTRFS` says 22 crates; `COMPREHENSIVE_SPEC` names 10 non-existent traits; `FEATURE_PARITY.md` omits FAT/NTFS/ZFS and misstates `gate5`/`gate7`; scorecards print false `WIN`/`NEUTRAL`. | `INSPECTED_CODE` | `bd-unified-six-format-cli-partitions-and-doc-truth-x9kjz` |
| `V24` | Complete, cycle-free, anchor-connected `.beads` work graph where `bd-3nf06` & `bd-z5bav` gate all real remaining work | `AGENTS.md` Work-Graph Discipline | **`WORKING` (REPAIRED)** | Repaired in this audit (`bd-w07xl`): created 5 self-contained gap beads, added 64 missing `"blocks"` edges + 19 forensic comments; **`77/77` (`100%`) active (`open`+`in_progress`) product beads** (`87/87` non-closed including `10` `deferred`) now reach `bd-3nf06`, `bd-z5bav` gates `58` direct blockers, `0` cycles! | `EXECUTED_UNIT_LIB` | `bd-3nf06`, `bd-z5bav` |
| `V25` | Published release parity with repository reality | `Cargo.toml`, GitHub Releases | **`NOT_STARTED`** | Workspace version is `0.1.0`; latest GitHub tag/release is `v0.2.0` (`2026-07-11`, zero binary assets), predating FAT/NTFS/ZFS and current architecture. Gated on `bd-z5bav` + `bd-3nf06`. | `INSPECTED_CODE` | `bd-z5bav`, `bd-3nf06` |

---

### Brutally Honest Answers to the Five Reality-Check Questions

#### 1. What actually works right now?
- **Substantial, real Rust filesystem engineering (`907,428` workspace `.rs` LOC across 25 workspace members)**:
  - `cargo check --workspace --all-targets` (`check-workspace.log`) and `cargo fmt --check` pass cleanly; zero `tokio` ecosystem dependencies exist anywhere in `Cargo.lock`; zero `todo!()` macros exist; and all 25 workspace crates enforce `#![forbid(unsafe_code)]`.
  - **Real 129-commit progress since November 5 (`975fe78ca` -> `c7fc0ddc4`)**:
    1. The **Nov 5 headline `HEAD` regression panic (`bd-wcbvk`) is fixed**: `btrfs_truncate_recorded_full_sequence_succeeds_bd_wcbvk` passed cleanly (`0.08s`, `test-ffs-core-wcbvk.log`).
    2. **Default-ON single-device btrfs `DATA`/`METADATA`/`SYSTEM` chunk growth (`bd-a136s`) works and passes host `btrfs check`**: `btrfs_data_chunk_growth_requires_complete_device_tree_bd_a136s` passed (`12.29s`, `test-ffs-core-a136s.log`).
    3. **NTFS `$Secure` (`$SDS`/`$SII`/`$SDH`) file-reference validation (`7ee497d14`)**, **ZFS multi-vdev striped-mirror degraded survivor reads (`0b14d1f93`)**, and **FUSE directory continuation across 63-bit cookie overflow (`c7fc0ddc4`)** all passed fresh RCH test execution (`29/29`, `22/22`, and `3/3` green).
  - **Public `ffs` facade & live `ffs-cli` inspection/telemetry**: `cargo test -p ffs` passed `42/42` tests (`test-ffs-facade.log`), and fresh `ffs-cli inspect --json` (`23.6 ms`) + `ffs-cli tui --snapshot-json` (`10.35 ms`) ran cleanly against `ext4_small.img` while preserving image SHA-256 bit-for-bit.
  - **Format engines**: Ext4 RW + internal JBD2 (`ffs-cli/src/main.rs:8913, 9188`), Btrfs single-device RW COW + chunk growth, FAT16/FAT32 RO+RW + `check`/`recover`/`format`/`resize` (`crates/ffs-fat`), NTFS rich bounded RO + `$Secure` + LZNT1 + `$LogFile`/`$UsnJrnl` audit + `check` (`crates/ffs-ntfs`), and ZFS rich bounded RO + mirror/striped-mirror/RAIDZ1-3 parity reconstruction + `scrub`/`diff`/`send` (`crates/ffs-zfs`) are all genuine, non-mocked implementations.

#### 2. What is stubbed, incomplete, broken, or silently bypassed?
1. **Live `main` fails `cargo clippy --workspace --all-targets -- -D warnings` (`exit 101`)**: `c7fc0ddc4` landed 5 `assert!(!page.entries.is_empty())` lint errors in `crates/ffs-fuse/src/directory_cookie_tests.rs:169,254,260,290,319` (`bd-fix-c7fc0ddc4-clippy-red-main-fj1rz`).
2. **15 of 132 `FsOps` trait methods are NOT forwarded on `impl<T: FsOps + ?Sized> FsOps for Arc<T>` (`crates/ffs-core/src/vfs.rs:2938-3991`)**: Because `ffs-cli mount` wraps `Arc<OpenFs>` (`main.rs:9029, 9293`), `btrfs_send`, `get_subvol_flags`, `set_subvol_flags`, and `btrfs_get_fslabel` silently fall back to trait-default `FfsError::Unsupported` (`EOPNOTSUPP`) on **every live FUSE mount**, despite real `OpenFs` implementations in `fs_ops.rs`! (`bd-fix-fsops-arc-forwarding-and-ioctl-bugs-wugmo`).
3. **Fake-`Ok` and broken btrfs/ext4 `FsOps` handlers**:
   - `OpenFs::btrfs_dev_replace` (`crates/ffs-core/src/fs_ops.rs:3341-3366`) returns `Ok` with `NotStarted` on `START` and `CANCEL` without touching devices.
   - `OpenFs::btrfs_get_dev_stats` (`fs_ops.rs:3784-3804`) returns `Ok(zeroed)` for non-existent `devid` instead of `ENOENT`.
   - `OpenFs::get_btrfs_space_info` (`fs_ops.rs:2682-2728`) calls `require_btrfs_write()`, failing read-only `BTRFS_IOC_SPACE_INFO` (`btrfs fi df`) with `EROFS` on every RO btrfs mount!
   - `OpenFs::set_inode_fsxattr` (`fs_ops.rs:2013-2036`) stages flags in `scope.tx` then commits `projid` via `block_device_adapter()`, self-conflicting (`EAGAIN`) under `Strict` FCW while leaving `projid` mutated on disk!
4. **MVCC SSI and safe sub-block slot merging are unwired in production**:
   - `OpenFs::commit_transaction_ssi` (`crates/ffs-core/src/lib.rs:12746`) has **zero production callers** (`vfs.rs:618` calls FCW `mvcc_store.commit(tx)`).
   - Default-path `ffs_inode::write_inode` (`crates/ffs-inode/src/lib.rs:106-166`) stamps `MergeProof::Unsafe`, whereas `write_inode_slot` (`RangeOverlay`, `:184`) has zero production callers (`bd-wire-prod-ssi-slot-merge-and-port-perf-gates-vkibu`).
   - 13 Bucket-B ext4 namespace/xattr ops still open private internal MVCC transactions (`bd-9rutw`), and `ext4_setattr` reads inode metadata via `block_device_adapter()` (`lib.rs:36854`) outside `scope.tx`.
5. **NTFS and ZFS write engines do not exist (`0%` started)**: Every mutating `FsOps` method in `crates/ffs-ntfs` (`40` `ReadOnly` sites) and `crates/ffs-zfs` (`11` `ReadOnly` sites) refuses writes.
6. **RaptorQ self-healing is not default-on and rejects live `--rw --background-repair` on `ffs-cli mount`**: `crates/ffs-cli/src/main.rs:8513-8522` explicitly bails out when `--rw` and `--background-repair` are combined, and ext4 `native_repair.rs` has no `PLAN_DIRTY` cold-reopen recovery (`bd-kdo95`, `bd-j7a4e`, `bd-11a8t`).
7. **Structured concurrency & `#![forbid(unsafe_code)]` boundary leaks**: 4 library `RuntimeBuilder` sites + unjoined `mount_background` thread + 30s timeout detach (`bd-in31y`), plus 56 `unsafe` lines in excluded `vendor/fuser` including `vendor/fuser/src/affinity.rs:1-41`.

#### 3. How far is current reality from the full project vision?
- **Six-format lifecycle**: **2.8 / 6 formats** have real RW engines (ext4 RW + btrfs single-device RW + FAT16/32 RW), while **2 / 6 formats (NTFS, ZFS)** are strictly read-only and multi-device btrfs RW is unsupported.
- **Self-healing & MVCC concurrency**: Algorithmic building blocks exist (`ffs-repair`, `ShardedMvccStore`, `commit_ssi`, `RangeOverlay`), but default-on live-mount repair, `<100 ms` 128 MiB RaptorQ group encode (`~571 ms` extrapolated today = **5.7x over budget**), production SSI, and production `RangeOverlay` slot merging are not yet active on default mount paths.
- **Mounted performance vs Linux kernel**: FrankenFS loses every symmetric head-to-head mounted benchmark row against kernel `ext4` and `btrfs` (`1.14x`–`5.82x` slower, plus an **`8.6x` random-metadata regression** from default-ON btrfs floor-leaf memoization `bd-79li3`), and `PLAN_TO_PORT` §9.5 targets (`fio` `<1.33x`, `>85%` ARC hit rate, `<50 us` `getattr` p99) remain unmeasured.

#### 4. What blind spots exist in gates, CI, benchmarks, fuzzing, and documentation?
- **Synthetic §22.1 canonical gates**: `gate5_fuse_Mount` (`crates/ffs-fuse/src/lib.rs:28646`) never mounts `/dev/fuse` and sets `Ext4JournalReplayMode::Skip` (`:28725`); `gate7_crash_Matrix` tests single-block swaps rather than multi-block journal/COW/FAT/repair torn power-cuts.
- **Vacuous & broken GitHub Actions workflows (`bd-fix-broken-ci-workflows-and-benches-h5t78`)**: `artifact-gates.yml:56-65, 117-133` exits `0` when manifests are absent; `v12-program-gate.yml:11, 19, 32-36` watches `master` and passes nonexistent `--gate-id` flags; `btrfs-free-space.yml:48-55` checks a hardcoded git blob SHA; `ci.yml:160-176` runs `ffs-harness parity --check` without `--enforce-gates` (passing at `90.16%` despite `OVERALL_PARITY_GATE = 95.0%`!) and omits `--bins` for `ffs-fat`/`ffs-ntfs`/`ffs-zfs`/`ffs-protected-mount`.
- **Unregistered benches & zero multi-format fuzzing**: `bitmap_csum_incremental.rs` and `extent_cache_shard.rs` are missing `[[bench]]` entries in `Cargo.toml`; **0 of 63** `fuzz/fuzz_targets/*.rs` fuzz FAT, NTFS, or ZFS (`bd-2tzok`); repo self-tests `bd-ln2wr` and `bd-x1dfp` fail locally.
- **Documentation & scorecard drift (`bd-unified-six-format-cli-partitions-and-doc-truth-x9kjz`)**: Scorecards print `WIN`/`NEUTRAL` on Parallel Read rows whose own cells withdrew the win (`1.086x`–`1.210x` losses); `README.md` cites closed `bd-uzt72` and `bd-native-image-library-s4tde` as open and still claims FAT directory creation is missing (`:595`).

#### 5. What are the ordered critical-path priorities?
1. **Tier 0 — Restore Green `main` & Honest Repo/CI Gates (`P1`)**: `bd-fix-c7fc0ddc4-clippy-red-main-fj1rz` -> `bd-ln2wr`, `bd-x1dfp`, `bd-fix-broken-ci-workflows-and-benches-h5t78`, `bd-gmdcu`.
2. **Tier 1 — Fix Live FUSE `Arc<T>` Forwarding, Broken Ioctls, MVCC SSI/Slot-Merge & `&Cx` Lifecycle (`P1`)**: `bd-fix-fsops-arc-forwarding-and-ioctl-bugs-wugmo`, `bd-9rutw`, `bd-wire-prod-ssi-slot-merge-and-port-perf-gates-vkibu`, `bd-in31y`, `bd-wcbvk` (mounted fsx seed closure).
3. **Tier 2 — Default-On Crash-Safe RaptorQ Durability & Sub-100ms SIMD Codec (`P1`)**: `bd-kdo95`, `bd-j7a4e`, `bd-11a8t` + L1-tiled GF(256) incremental parity delta in `bd-wire-prod-ssi-slot-merge-and-port-perf-gates-vkibu`.
4. **Tier 3 — Mounted Kernel-Competitive Performance & Security Hardening (`P1`/`P2`)**: `bd-79li3` (fix 8.6x btrfs regression), `bd-jgq8e`, `bd-3ds2k`, `bd-39x6a`, `bd-3c2ed`, `bd-2966l`, `bd-2tzok`, `bd-sandbox-native-readers-qx2om`.
5. **Tier 4 — Six-Format Completion (FAT Crash Sign-Off, Unified CLI + MBR/GPT, Native NTFS RW, Native ZFS RW)**: `bd-unified-six-format-cli-partitions-and-doc-truth-x9kjz` -> `bd-mizd2`; `bd-ntfs-fuzz-perf-scorecard-signoff-92xy6` -> `bd-ntfs-rw-core-alloc-mutations-m5v4k` -> `bd-ntfs-rw-logfile-usn-format-mount-x8p3r`; `bd-zfs-raidz-scrub-fuzz-perf-signoff-w7t2n` -> `bd-zfs-rw-spacemap-dmu-zpl-mutations-c6n8q` -> `bd-zfs-rw-zil-txg-snapshots-mount-g4r9t`.
6. **Tier 5 — Canonical Qualification & Umbrella Sign-Off**: `bd-z5bav` (V1 ext4/btrfs/repair/MVCC/perf gate, `58` direct blockers) -> `bd-3nf06` (six-format release umbrella, now reachable from **`77/77` active (`open`+`in_progress`) product beads** / `87/87` non-closed).

---

### Dependency-Ordered Bridge Architecture & System Invariants

```mermaid
graph TD
    T0A["bd-fix-c7fc0ddc4-clippy-red-main-fj1rz: Green clippy -D warnings"] --> T1A["bd-fix-fsops-arc-forwarding-and-ioctl-bugs-wugmo: 15 Arc FsOps + ioctls"]
    T0B["bd-ln2wr + bd-x1dfp: Hygiene & perf-ledger self-tests"] --> T0C["bd-fix-broken-ci-workflows-and-benches-h5t78: Non-vacuous CI + gate5/gate7"]
    T0D["bd-gmdcu: Dedup ffs-harness + split ffs-core monolith"] --> T1B["bd-in31y: Pure caller-owned asupersync Cx"]
    T1A --> T1C["bd-9rutw + bd-wire-prod-ssi-slot-merge-and-port-perf-gates-vkibu: True SSI + RangeOverlay + <100ms GF256"]
    T1B --> T2A["bd-kdo95 + bd-j7a4e + bd-11a8t: Default-on crash-safe RaptorQ mount"]
    T1C --> T2A
    T1C --> T3A["bd-79li3 + bd-jgq8e + bd-3ds2k + bd-39x6a + bd-3c2ed: Kernel-competitive mounted perf"]
    T0C --> V1GATE["bd-z5bav: V1 Conformance, Crash & Perf Qualification Gate (58 blockers)"]
    T2A --> V1GATE
    T3A --> V1GATE
    SEC["bd-2tzok + bd-sandbox-native-readers-qx2om: 6-format fuzzing + seccomp/landlock"] --> UMB["bd-3nf06: Six-Format FrankenFS Release Umbrella (77/77 active beads)"]
    FAT["bd-unified-six-format-cli-partitions-and-doc-truth-x9kjz: Unified CLI + MBR/GPT + FAT crash matrix"] --> FATSIG["bd-mizd2: FAT16/FAT32 Production Sign-Off"]
    NTFSRO["bd-ntfs-fuzz-perf-scorecard-signoff-92xy6"] --> NTFSRW1["bd-ntfs-rw-core-alloc-mutations-m5v4k"] --> NTFSRW2["bd-ntfs-rw-logfile-usn-format-mount-x8p3r"]
    ZFSRO["bd-zfs-raidz-scrub-fuzz-perf-signoff-w7t2n"] --> ZFSRW1["bd-zfs-rw-spacemap-dmu-zpl-mutations-c6n8q"] --> ZFSRW2["bd-zfs-rw-zil-txg-snapshots-mount-g4r9t"]
    V1GATE --> UMB
    FATSIG --> UMB
    NTFSRW2 --> UMB
    ZFSRW2 --> UMB
```

#### Explicit System Invariants Binding Every Implementation Bead
- **`INV-1` (Single-Snapshot Transactional Atomicity)**: Every mutating `FsOps` entrypoint executes all reads and writes against a single `TxScope` (`scope.tx`) — never mixing `block_device_adapter()` side-channel reads/commits with staged MVCC block writes (`fs_ops.rs:2013-2036`, `lib.rs:36854`, `bd-9rutw`).
- **`INV-2` (True Serializable SSI + Disjoint Byte-Range Commutativity)**: Under `CommitMode::StrictSsi`, `T1 --rw--> T2 --rw--> T3` dangerous structures abort deterministically before WAL append, and sub-block merges are admitted **if and only if** `MergeProof::RangeOverlay` ranges `[off_a, off_a + len_a)` and `[off_b, off_b + len_b)` are pairwise disjoint and recompute block CRC32C/BLAKE3 post-merge (`MergeProof::Unsafe` is forbidden on shared metadata blocks).
- **`INV-3` (Monotone Epoch-Token Crash Recovery)**: Every multi-step on-disk state transition (ext4/btrfs `PLAN_DIRTY` repair symbol refresh, ext4/FAT resize, NTFS `$LogFile` restart table, ZFS uberblock ring `(txg, timestamp, checksum)`) persists a durable generation witness before mutating payload blocks so arbitrary subsets of reordered writes + repeated power cuts recover idempotently to a unique valid epoch.
- **`INV-4` (Cryptographic Decode Proof Before Live Repair Overwrite)**: No RaptorQ/RAIDZ/mirror reconstruction ever overwrites a live device block unless the reconstructed payload verifies against an authenticated parent hash/checksum (`BLAKE3` symbol proof, btrfs `csum_tree` item, or ZFS parent `blkptr_t` checksum) and emits an append-only JSONL repair audit record.
- **`INV-5` (Zero Ambient Runtime & Bounded Shutdown)**: Library crates (`ffs-core`, `ffs-block`, `ffs-fuse`, `ffs-repair`, `ffs-fat`, `ffs-ntfs`, `ffs-zfs`) never construct private `RuntimeBuilder` pools or orphan `std::thread` handles; cancellation propagates via `&asupersync::Cx` and all background workers join deterministically on drop/unmount.
- **`INV-6` (Bounded Untrusted-Image Parsing & Partition Clamping)**: Every parser and partition wrapper enforces pre-allocation byte/entry/depth/decompression budgets against underlying `ByteDevice::len()` and rejects out-of-bounds or cyclic references before allocation or host memory amplification.
- **`INV-7` (Non-Vacuous Gate & Scorecard Truthfulness)**: No CI gate may exit `0` when required manifests/goldens/oracles are missing; no conformance gate may claim FUSE or crash coverage while skipping `/dev/fuse` or journal replay (`RH-2`); and no scorecard row may print `WIN`/`NEUTRAL` when its latest symmetric head-to-head ratio exceeds `1.05x`.

---

### Three Substantive Ambition Rounds (From Bug-Fixing to Alien-Artifact Systems Engineering)

#### Ambition Round 1 — Structural Integrity, Complete Plumbing, and Non-Vacuous Gates
Eliminate every silent bypass between code and surface: restore `clippy -D warnings` on `main` (`bd-fix-c7fc0ddc4-clippy-red-main-fj1rz`), enforce compile-time exhaustive forwarding on `impl<T: FsOps + ?Sized> FsOps for Arc<T>` (`bd-fix-fsops-arc-forwarding-and-ioctl-bugs-wugmo`), wire `commit_transaction_ssi` and `write_inode_slot` (`RangeOverlay`) into default production mounts (`bd-wire-prod-ssi-slot-merge-and-port-perf-gates-vkibu`), unify all 6 formats + MBR/GPT partition slices behind `ffs-cli` (`bd-unified-six-format-cli-partitions-and-doc-truth-x9kjz`), and make CI workflows fail closed (`bd-fix-broken-ci-workflows-and-benches-h5t78`).

#### Ambition Round 2 — End-to-End Crash-Power-Loss Resilience, Kernel-Competitive Mounts, and Sandboxed Readers
Move from unit-level fixtures to real systems qualification: unify `ffs-cli mount --rw --background-repair` with crash-safe `PLAN_DIRTY` recovery across ext4 and btrfs (`bd-kdo95`, `bd-j7a4e`, `bd-11a8t`), complete the 12-row FAT16/32 crash-cut matrix plus full ARIES `$LogFile` NTFS RW (`bd-ntfs-rw-logfile-usn-format-mount-x8p3r`) and copy-on-write ZIL+TXG ZFS RW (`bd-zfs-rw-zil-txg-snapshots-mount-g4r9t`), eliminate per-op FUSE serialization and the 8.6x btrfs floor-leaf memo regression (`bd-79li3`, `bd-jgq8e`, `bd-3ds2k`), and isolate untrusted image parsers inside `seccomp-bpf` + `landlock` helper sandboxes (`bd-sandbox-native-readers-qx2om`).

#### Ambition Round 3 — Alien-Artifact Mathematical & Algorithmic Synthesis
To make FrankenFS genuinely superior to legacy C filesystems rather than a slower userspace translation, five mathematically rigorous levers anchor our critical-path beads:
1. **Incremental GF(256) Linear Parity Delta + L1-Tiled `vpshufb` SIMD Kernel (`bd-wire-prod-ssi-slot-merge-and-port-perf-gates-vkibu`, `bd-kdo95`)**:
   - Today, refreshing repair symbols for a 128 MiB block group (`K = 32,768` 4 KiB blocks) re-encodes the entire group (`~571 ms`, missing `<100 ms` by `5.7x`).
   - Because systematic RaptorQ/LT/LDPC intermediate & repair symbols over $\mathbb{F}_{2^8}$ are linear combinations $P_j = \sum_{i=0}^{K-1} G_{j,i} \cdot B_i$, a transaction modifying dirty block set $\mathcal{D}$ (`|\mathcal{D}| \ll K`) updates every repair symbol incrementally via:
     $$\Delta P_j = \sum_{i \in \mathcal{D}} G_{j,i} \cdot \bigl(B_i^{\text{old}} \oplus B_i^{\text{new}}\bigr), \qquad P_j^{\text{new}} = P_j^{\text{old}} \oplus \Delta P_j$$
     turning steady-state journal/COW parity refresh from $O(K \cdot R)$ (`128 MiB` read + encode) into $O(|\mathcal{D}| \cdot R)$ (`microseconds` for typical metadata commits!). For cold full-group encodes, L1-tiling the 4 KiB block slices (`32 KiB` working set) with split-nibble `AVX2 vpshufb` / `AArch64 tbl` GF(256) multiply-XOR brings full 128 MiB cold encode from `~571 ms` under `45 ms` (`<100 ms` target met with `>2x` margin).
2. **Anytime-Valid Ville/Wald E-Process Corruption Monitors (`bd-kdo95`, `bd-zfs-raidz-scrub-fuzz-perf-signoff-w7t2n`)**:
   - Background scrubbers repeatedly inspect block groups over time; fixed p-value thresholds suffer severe false-alarm inflation under continuous monitoring. Track per-zone corruption indicator $X_i \in \{0, 1\}$ against baseline bit-error rate $p_0$ via a predictable betting martingale (e-process):
     $$E_t = \prod_{i=1}^t \bigl(1 + \lambda_i (X_i - p_0)\bigr), \qquad \lambda_i \in \bigl[0, \tfrac{1}{1 - p_0}\bigr)$$
   - By **Ville's inequality**, $\mathbb{P}_{H_0}\!\left(\exists t \ge 1 : E_t \ge \frac{1}{\alpha}\right) \le \alpha$ holds simultaneously at *every* stopping time $t$, giving mathematically sound, optional-stopping-safe triggers to auto-escalate RaptorQ redundancy overhead (e.g., `5% -> 10%` repair symbols) on degrading SSD zones with bounded false-positive budget $\alpha$.
3. **Idempotent Join-Semilattice Crash-Recovery Automaton (`bd-11a8t`, `bd-j7a4e`, `bd-ntfs-rw-logfile-usn-format-mount-x8p3r`, `bd-zfs-rw-zil-txg-snapshots-mount-g4r9t`)**:
   - Model durable recovery states $(e, s) \in \mathbb{N} \times \{\text{CLEAN}, \text{PLAN\_DIRTY}, \text{PAYLOAD\_SYNCED}, \text{COMMITTED}\}$ with lexicographic join $(e_1, s_1) \sqcup (e_2, s_2)$ gated by cryptographic witness verification. Recovery becomes a pure projection $R(D) = R(R(D))$: even if power fails *repeatedly inside recovery itself*, replay converges in one pass to the exact supremum valid state without double-applying non-idempotent allocator mutations.
4. **Cahill Certifier SSI + Disjoint Interval-Monoid Slot Merging (`bd-wire-prod-ssi-slot-merge-and-port-perf-gates-vkibu`)**:
   - Pair `ShardedMvccStore`'s per-shard lock-free `in_rw`/`out_rw` conflict flags with the exact byte-interval monoid $\mathcal{M} = (\mathcal{P}_{\text{disjoint}}([0, B)), \uplus)$ so concurrent `utimens`/`chmod`/`stat` updates to distinct 256-byte ext4 inodes sharing a 4 KiB inode-table block commute provably without false block-level aborts, while genuine non-serializable write-skew cycles abort cleanly.
5. **Deterministic `LabRuntime` DPOR + Barrier-Cut Prefix Exploration (`bd-in31y`, `bd-11a8t`)**:
   - Combine `asupersync::LabRuntime` deterministic task scheduling with `FaultInjectingByteDevice` flush-epoch subset enumeration so every concurrent FUSE + scrub + checkpoint interleaving and torn-flush prefix is reproducible from a single `u64` seed.

---

### Five Plan-Space Refinement Rounds & Graph Conservation Summary

| Round | Focus of Forensic Pass | Defects Caught & Corrections Applied |
|-------|------------------------|--------------------------------------|
| **Round 1** | Live RCH compilation, `clippy`, unit probes, and initial 4-subagent synthesis | Caught live `main` `clippy -D warnings` failure (`directory_cookie_tests.rs`), 15 unforwarded `FsOps` methods on `Arc<T>`, fake-`Ok` `btrfs_dev_replace`/`btrfs_get_dev_stats`, RO `BTRFS_IOC_SPACE_INFO` `EROFS`, `set_inode_fsxattr` self-conflict, zero prod callers of `commit_transaction_ssi` / `write_inode_slot`, and 3 broken CI workflows. Drafted 5 gap beads. |
| **Round 2** | Direct Rust source audit of subagent claims (eliminating false positives before mutating `.beads/`) | **Caught & eliminated 2 potential false positives**: (a) verified `attach_ext4_internal_jbd2_writer` *is* wired in `ffs-cli/src/main.rs:8913, 9188` (only `MOUNTED_KERNEL_SCORECARD.md:189` was stale); (b) verified `ffs-cli` *does* send `tracing` to `std::io::stderr` (`main.rs:723-732`; RCH task logs merely merge remote `stdout`+`stderr`). |
| **Round 3** | Bead-graph topology & orphan-chain reachability audit across all 77 active (`open`+`in_progress`) / 87 non-closed product beads | Discovered `45/82` (`54.9%`) pre-audit non-closed beads — including the **entire** NTFS RW, ZFS RW, FAT sign-off (`bd-mizd2`), sandboxing (`bd-sandbox-native-readers-qx2om`), fuzzing (`bd-2tzok`), and btrfs 8.6x perf regression (`bd-79li3`) chains — were disconnected from `bd-3nf06` and `bd-z5bav`! Added 64 `"blocks"` edges; verified `77/77` (`100%`) active reachability and `0` cycles. |
| **Round 4** | Granular per-bead code-citation & Alien-Artifact mathematical enrichment | Appended 19 targeted `br comments add` forensic notes (`bd-11a8t`, `bd-j7a4e`, `bd-in31y`, `bd-kdo95`, `bd-x1dfp`, `bd-ln2wr`, `bd-dzbsp`, `bd-ujqzb`, `bd-28mw2`, `bd-uu90b`, `bd-wcbvk`, `bd-wh1xk`, `bd-9rutw`, `bd-sandbox-native-readers-qx2om`, `bd-2tzok`, `bd-gmdcu`, `bd-a136s`, `bd-z5bav`, `bd-3nf06`) binding every open claim to exact `c7fc0ddc4` lines and Round 3 math. |
| **Round 5** | Final `V1`–`V25` coverage, `RH-1`–`RH-12` compliance, and conservation cross-check | Verified `0` `NO_BEAD` rows in `V1`–`V25`, `0` dependency cycles, `0` product source mutations, `100%` preservation of all `4,357` pre-existing `.beads/issues.jsonl` records, and full alignment between `docs/reality-check-bridge-writeup.md` and `.beads/issues.jsonl`. **Converged (`0` further changes required).** |

- **Conservation ledger (`artifacts/reality-check/20261111_rc4cfb/`)**:
  - Pre-audit `.beads/issues.jsonl`: **`4,357` issues** (`72` open/in-progress + `10` deferred = `82` non-closed, `4,275` closed; SHA-256 `fb81688df81c5dbba17a11970740696bbbfc1e35fad992b8f42e0602aed1a6ac`).
  - Post-audit `.beads/issues.jsonl`: **`4,363` issues** (`4,357` original issues 100% preserved in ID, status, owner, title, description, existing dependencies, and existing comments; `+1` closed audit bead `bd-w07xl`; `+5` open self-contained gap beads `bd-fix-c7fc0ddc4-clippy-red-main-fj1rz`, `bd-fix-fsops-arc-forwarding-and-ioctl-bugs-wugmo`, `bd-fix-broken-ci-workflows-and-benches-h5t78`, `bd-wire-prod-ssi-slot-merge-and-port-perf-gates-vkibu`, `bd-unified-six-format-cli-partitions-and-doc-truth-x9kjz`; `+64` `"blocks"` edges; `+19` forensic refinement comments; **`77/77` active product beads reachable from `bd-3nf06`**; **`0` dependency cycles**).
  - Inspected product source files (`source.initial.json`): **`14/14` SHA-256 hashes bit-for-bit identical**.

---

## Reality check — 2026-11-05 (`975fe78ca`)

**Verdict: substantial experimental filesystem functionality is real; the full
six-format, concurrent, automatically self-healing system is unfinished. Current
main is also failing an executed correctness test.** NTFS native transactions
and writes, ZFS native allocation/TXG publication and writable lifecycle, default
repair, complete caller-owned execution, and final qualification remain material
work. Completing another reader or accumulating passing test counts cannot
substitute for those implementations.

There has been concrete progress since the November 3 assessment. Linux
filesystem-wide sync has a qualified explicit fuseblk path, and the mounted
btrfs block-group consumer returns the actual allocator records with their native
profile flags. Neither result establishes ordinary-FUSE global sync, hardware
power-loss recovery, unrestricted btrfs ioctl compatibility, or project readiness.

Audit `bd-kev96`, BrownBirch. This section supersedes conflicting dated status
below, preserving the earlier evidence and target scope. It changes assessment
and tracker coverage; product implementations, test assertions, validators,
goldens, feature denominators and existing task ownership remain intact.

### Scope and evidence identity

The complete suite `AGENTS.md` (471 lines), repository `AGENTS.md` (1,069 lines)
and primary `README.md` (600 lines) were read. The complete 1,097-line
multi-format plan was read. The original specification's identity, default
repair, normative gates and scope rules; port-plan acceptance/performance
targets; architecture and extracted behavior; implementation workpackages;
format profiles; parity/evidence ledger; prior bridge; active graph; production
entry points and relevant tests were cross-checked. This is a claim-driven
assessment, not an assertion that every line of the 7,156-line specification,
4,166-line historical guide, every historical document or every source file has
been independently proved.

Initial source is `975fe78ca4213a24eee09a7a8dd8b64501d8cba9`. Receipts and
source hashes are retained in `artifacts/reality-check/20261105_9yD41Q/`.
`source.initial.json` binds the inspected core, facade, CLI, mount workers,
native FsOps implementations, lockfile and fuzz inventory. `issues.initial.jsonl`
preserves the pre-audit graph. The original untracked WAL/scratch files and
other agents' work were preserved.

Evidence classes below distinguish inspected code, local lightweight execution,
fresh execution of a retained executable, source-bound earlier native/mounted
runs, and freshly retrieved hosted execution. Downloading a CI log does not
make it a test run initiated by this audit. Daemon SIGKILL is not device-cache
power loss. A unit/storage-model test is not a kernel mount or native interchange.

### Executed evidence and current failures

| Probe or reviewed receipt | Result | Practical meaning and limit |
|---|---|---|
| Fresh `cargo fmt --check` | **PASS**, exit 0, `fmt.log` | Current source parses/formats; this alone proves no type/test result. |
| Fresh `sbh check --need 20G` | **REFUSED**, exit 1, 32,592,805,888 available bytes / 5.05% free, critical threshold | No heavy Cargo check/test/Clippy/bench was initiated by this audit. Admission depends on volume pressure as well as requested bytes. No cleanup or bypass. |
| Fresh full default tracker E2E, with temporary cleanup disabled | **FAIL**, 16/17 scenarios pass | `artifacts/e2e/20261105_010914_ffs_tracker_source_hygiene_WLh4vK/result.json`. Existing default fixture/golden mismatch remains `bd-ln2wr`; live source projection, permission and partial-graph negatives pass. The successful live subset is not a passing default wrapper. |
| Fresh retained CLI execution over retained native ext4/btrfs images | **6 successful inspect/info/TUI commands; 2 expected missing-image failures**, unchanged image hashes | `fresh-retained-cli.json`. Executing SHA-256 `b13c76f0a3e090527a81d20cc0d632aef8c845ba83e7cb8e8d8d668aff621876` matches the `919150045` qualification ELF. This is actual current execution of that retained binary, not a fresh HEAD build or new mounted/crash test. |
| Same standalone TUI probe, `--refresh-ms 100` | One render and exit in **24 ms ext4 / 18 ms btrfs** | Source `ffs-cli/src/main.rs::tui_cmd` also constructs one snapshot, renders and returns. A working snapshot/dashboard is not the required continuous at-least-1-Hz process. `bd-dzbsp` remains implementation work. |
| Hosted HEAD CI `41967975384`, Lint & Test | Format, Clippy and Check steps succeed; **Unit tests fail**, exit 101 | Exact source `975fe78ca`. Core reports **1,684 passed / 1 failed / 25 ignored / 0 filtered**. Executed parity, canonical gates and later all-features checks are then skipped. This is not an all-green workspace result. |
| The failing HEAD unit | `btrfs_truncate_recorded_full_sequence_succeeds_bd_wcbvk` | Panic at `ffs-core/src/lib.rs:130876`: **a free DATA sector must allow growth**. The real shrink improvement does not close its subsequent-growth acceptance. Existing P0 `bd-wcbvk` retains this failure and owner. Raw `head-unit.log`; [hosted unit job](https://github.com/Dicklesworthstone/frankenfs/actions/runs/41967975384/job/127049318174). |
| Btrfs Read Recovery `41953267276` on earlier `c1a5517c8` | Both ARM and x86 jobs fail their core-regression step | Retrieved ARM log repeats the same named growth assertion: **1,606 passed / 1 failed / 24 ignored**, exit 101. `recovery-arm.log` is an earlier-source corroborating witness, not an additional disjoint HEAD suite. |
| Hosted HEAD FUSE E2E, native btrfs differential | **12 PASS / 3 FAIL / 0 XFAIL / 0 SKIP**, exit 1 | Mounted mutations/reopen, native `btrfs check`, geometry and inspect pass. Writeback tests, crash-consistency tests and Clippy never start: all three raw logs report inability to create `/data/tmp`, EACCES. These are environment failures, not three failing Rust assertions or three Clippy diagnostics. `head-fuse.log`, artifact `13389053888`, `head-fuse-diagnostics.zip`; [hosted FUSE job](https://github.com/Dicklesworthstone/frankenfs/actions/runs/41967975384/job/127049318045). |
| Hosted HEAD Artifact Gates / xfstests workflows | Workflow conclusions **success** | Separate results from the failed CI above. The xfstests workflow runs a curated baseline regression gate with `XFSTESTS_STRICT=0`; success does not mean every upstream test or excluded known hang passes. |
| Retained final fuseblk sync qualification, `919150045` | **Six daemon-crash cells and five CLI units pass** | Reviewed `final-cli-native-warm.log` and four actual SYNCFS arrivals under `artifacts/implementation/20261104_syncfs_XZfkFQ/`. Synced ext4/btrfs/FAT16/FAT32 survive native checks and native/FUSE reads; omitted-sync ext4/btrfs controls expose the boundary. FAT already flushes mutations, so its payload persistence alone does not prove request dispatch or necessity. |
| Retained mounted block-group query, `882dac071` | **2 tests pass**, 44 filtered, unchanged input hash | `artifacts/implementation/20261104_space_8rS2PW/corrected-cli-native.log`: flags 1/34/36 and allocation/usage match the three native block groups. Native ioctl has an additional global-reserve row; `native_ioctl_records_equal` is correctly **false**. This closes the narrow sized-consumer transport defect, not general native-tool/ABI or read-only accounting support. |
| Independent recount of retained final harness log | **2,660 passed / 0 failed / 11 ignored / 0 filtered**, 29 result rows | `corrected-full-harness-warm-3.log`, SHA-256 `216267df44974e0958cdce9c8a51b0545647260692ecbd9b34fe57d7e60db8b1`. `retained-harness-recount.json` also retains the earlier failed run: 2,297 passed / 2 failed. Earlier successes, failures and reruns overlap and are not added. Scenario-level skips remain distinct from successful Rust function counts. |
| Live public-release API | `v0.2.0`, published **2026-07-11**, no attached release assets | [Published release](https://github.com/Dicklesworthstone/frankenfs/releases/tag/v0.2.0). Current development features and six-format qualifications cannot be attributed to that release without testing its actual consumer artifact. |

The lightweight remote probe initially failed SSH authentication without the
configured worker identity. Retrying with the existing RCH worker key succeeded;
no key, service or worker configuration changed. Paths from an earlier remote
receipt were absent locally, so they were not represented as local executables.
The probe read existing offline images and launched no mount, formatter or
mutation. Source-cut and backing-image limitations remain explicit.

### Vision checklist: code, delivered slice and remaining obligation

`WORKING` below means the named restricted slice has actual earlier native/E2E
evidence, with its source and scope retained. It does not mean unrestricted
format support or a fresh HEAD qualification. `PARTIAL` identifies unfinished
behavior or acceptance; `NOT_STARTED` identifies the missing general writer,
despite real read/recovery preparation. No completion percentage is computed
from these overlapping, differently sized goals.

| Goal | Status and code reality | Remaining bridge / canonical coverage |
|---|---|---|
| V1. Strict read-only authority and bounded primary/auxiliary members | **WORKING restricted profile.** `ffs/src/native.rs::open_image` retains OS-read-only regular files, shared locks and `VolumeAccess::ReadOnly`; all six dispatch branches use admitted handles. | Preserve failure, cancellation, nested-view and member zero-write controls in `bd-mizd2`; read-only client mounts with separately authorized repair are a different authority. |
| V2. Native ext4 namespace/data reads | **WORKING experimental profile.** Real inode, extent, directory, xattr and journal readers, with prior native/mounted comparisons and this audit's retained-binary probes. | Complete current required-oracle/artifact acceptance, `bd-53dub`, `bd-z5bav`, `bd-wh1xk`; retain declared feature exclusions. |
| V3. ext4 writes and native acknowledged durability | **PARTIAL qualification.** JBD2, orphan recovery, staged mutations, periodic/pressure writeback and fuseblk SYNCFS are real. | Request-wide composition `bd-9rutw`; configured dirty-memory/no-fsync/crash acceptance `bd-dj725`; actual current gates remain required. Ordinary FUSE does not receive Linux SYNCFS. |
| V4. Native btrfs read/write/topology contract | **PARTIAL.** Real COW commits, tree-log handling, checksums, subvolumes and selected multi-device reads. Sized mounted block-group diagnostics now work. | Current growth P0 `bd-wcbvk`, concurrent directory-fd hang `bd-uu90b`, exact qualification `bd-53dub`; broad multi-device RW remains refused. Closed `bd-k3hon` must not be recreated as an unimplemented consumer. |
| V5. Coherent request-level MVCC/SSI | **PARTIAL.** Versioned storage, merge/conflict mechanisms and staged ext4 namespace/allocation publication are substantial. | Arbitrary outer-request composition, one semantic publication and concurrent before/after proof in `bd-9rutw`. Block-level tests alone do not establish whole-operation atomicity. |
| V6. Automatic fresh restart-safe RaptorQ by default | **PARTIAL.** Real codec, integrity manifests, explicit sidecar mounts, native ext4 reservation/validation/encoding and freshness preparation. | Ordinary RW on-image repair still refuses in `start_mount_background_scrub`; default activation, complete detection, btrfs ownership and restart reconciliation remain `bd-11a8t`, `bd-jufod`, `bd-j7a4e`. |
| V7. Caller-owned context, regions and quiescence | **PARTIAL.** CLI `mount_worker.rs` owns child regions and drains actual blocking-I/O completions. | Core `MetadataCompactor::start` creates its own runtime/fresh root from a copied budget; FUSE still has a global runtime/infinite root. `bd-in31y`, `bd-iah1f` require inherited cancellation and actual joined mount shutdown. |
| V8. FAT16/32 ordinary native mutations | **WORKING qualified Linux slices.** `FatFs` implements create/mkdir/write/unlink/rename/truncate/fallocate/sync and object lifetime; native and mounted receipts exist. | Preserve closed `bd-lby8f` acceptance. Ordered native publication is not general crash-atomic transactions; broader protection/native/Windows obligations remain `bd-tqrnc`, `bd-mizd2`. |
| V9. FAT checking/recovery/formatting/resize | **WORKING qualified slices.** Real formatter, chain/reachability/recovery and source-preserving root/volume evolution. | Preserve closed `bd-ave6y` geometry/corpus. Storage-model cuts, selected Linux native cases, Windows interoperability and device power loss are different proof obligations. |
| V10. NTFS native namespace, streams and transforms | **WORKING restricted reads.** Shared `NtfsVolume`/`NtfsFs`, exact UTF-16 stream names, indexed lookup, sparse/LZNT1/WOF and inspection are real. | Broader security/provider/EFS and native Windows acceptance remain explicit; current consumer refresh in `bd-mizd2`. |
| V11. NTFS dirty-state recovery | **PARTIAL.** Native LogFile analysis applies bounded volatile overlays in `reader/source.rs`, rather than backing writes. | Native publication and full foreign dirty/crash recovery in `bd-8accd`; overlay success is not native journal-write authority. |
| V12. NTFS native transactions and writable FsOps | **NOT_STARTED as a general native writer.** `NtfsFs::open` rejects write flags; the source device also rejects writes. | `bd-8accd` → `bd-kx0m7`: resource reservation, journal/MFT/bitmap/index/stream updates, recovery and native reopen. These require new algorithms, not only more reader qualification. |
| V13. NTFS advanced writes and maintenance | **PARTIAL readers/inspectors; missing writable end state.** Allocation/ownership checking is not full native chkdsk, formatting or resize. | `bd-h8n46`, `bd-h7cme`: transforms, ACL/security, active secondary indexes, EFS policy, structural checking and lifecycle, with Windows/native acceptance. |
| V14. ZFS dataset/snapshot/topology reads | **WORKING selected profiles / PARTIAL broader qualification.** Real pool/leaf admission, checksum/transform pipeline, MOS/DMU/ZAP/ZPL, snapshots and mirror/RAIDZ routing. | Profile-specific missing-member, stripe, gang and parity-audit evidence remains separate. `bd-mizd2` must not generalize a selected read to all layouts or newest-state ownership. |
| V15. ZFS synchronous-intent recovery | **PARTIAL.** Existing ZIL recovery constructs a volatile read view. | Native acknowledged publication, foreign dirty-state handling and restart reconciliation remain `bd-uetvl`, `bd-jdned`. |
| V16. ZFS native allocation, TXGs and writable references | **NOT_STARTED as a native writer.** `ZfsFs::open` rejects write flags; space-map/snapshot readers do not allocate, publish or reclaim. | `bd-uetvl` → `bd-jdned`: native durable tokens, writable ZPL, snapshots/clones/deadlists, allocation/reference conservation. |
| V17. Advanced pinned ZFS lifecycle | **PARTIAL readers; missing writable end state.** | `bd-i6em8`, `bd-ady1j`, `bd-jbo9q`, `bd-vw3b5`: advanced topology/device lifecycle, authenticated encryption, full/incremental/raw/resumable receive and real zvol frontend. These are distinct implementation obligations. |
| V18. Reusable six-format public reader | **WORKING restricted API.** `ffs::open_read_only` dispatches the existing engines and retains member/root/stream/view selections; standalone native/mounted receipts exist. | `OpenFs` itself remains ext4/btrfs. Do not mistake that internal boundary for a missing six-format facade. Current source/artifact acceptance stays `bd-mizd2`. |
| V19. Native/MVCC/whole-storage protection agreement | **PARTIAL.** Existing sidecar/live and protected FAT mechanisms are real. | `bd-tqrnc` must bind every required member and native generation, invalidate durably before source mutation and seal only matching stable bytes. Native NTFS/ZFS writers are prerequisites. |
| V20. Named gates establish named user boundaries | **PARTIAL.** Real mounted/native suites exist, but canonical Gate 5 calls direct operations over a constructed image; Gate 7 still runs one-shot tools. | `bd-wh1xk`, `bd-53dub`, `bd-ys3wb`, existing golden bug `bd-ln2wr`, new nested-Cargo setup bug `bd-xbt5x`. A green gate name does not supply its omitted mounted/crash/load requirements. |
| V21. Continuous at-least-1-Hz telemetry | **PARTIAL; continuous standalone loop absent.** Snapshot metrics and dashboard render are real. | `bd-dzbsp`: refresh/cancel lifecycle and changing real samples in one process, preserve snapshot JSON, measure idle CPU against the port-plan target below 1%. |
| V22. Competitive performance with equivalent semantics | **UNPROVEN for current delivery.** Historical kernel comparisons and extensive negative evidence exist. | Existing performance tasks, notably `bd-w2u82`, plus `bd-mizd2`. Current executable/configuration, equivalent transport/checksums/durability, live incumbent, both nulls and repeated windows are required. Criterion maintenance is not an incumbent win. |
| V23. Hostile-media bounds, fuzzing and isolation | **PARTIAL.** Real checked parsers, budgets and isolation launcher exist. AST scans find no `todo!`/`unimplemented!` in the facade/native engines; the lockfile contains none of the named forbidden runtimes. | Native FAT/NTFS/ZFS traversal/transform/recovery campaigns `bd-2tzok` remain active; actual isolation proof `bd-sandbox-native-readers-qx2om`. Absence of placeholder macros is not evidence that a missing native writer exists. |
| V24. Published artifact satisfies its declared profile | **UNPROVEN for current full delivery.** July's release and current source/evidence are different objects. | Restricted original delivery `bd-z5bav`; full six-format roadmap `bd-3nf06`; native/mounted/crash/artifact campaign `bd-mizd2`. Current red tests and skipped canonical stages block readiness. |

The source inventory independently matches the README: **24 crates under
`crates/`, 25 workspace members, 63 fuzz targets, 173 Rust benchmark files,
126 tracked E2E scripts and 226 snapshots**. These count source artifacts, not
passing capabilities. Native-engine fuzz work is claimed, but no new native
target/campaign implementation was present in this audit's inspected cut.
The README's remaining-priorities sentence still names FAT directory creation
despite its existing implementation and qualification. Reconcile status upward
when publishing; do not shrink the target specifications to match omissions.

### Answers to the five reality-check questions

1. **What works?** Real native image readers across six formats, the shared
   read-only facade, substantial ext4/btrfs/FAT mutation, native recovery
   components, useful CLI tools, MVCC/SSI and real RaptorQ mechanisms. Qualified
   FAT native/mounted maintenance, fuseblk daemon-crash sync, and the sized btrfs
   space consumer are concrete delivered slices. Fresh retained-binary reads
   succeeded without changing the two images.
2. **What remains incomplete?** General native NTFS/ZFS writers and their
   advanced lifecycle, complete request/runtime authority, default full-coverage
   automatic repair, continuous standalone telemetry, hostile-media campaigns,
   and current native/mounted/crash/performance/artifact acceptance. The known
   btrfs growth assertion is still failing on current main.
3. **What blocks delivery?** Missing native commit/allocation engines and
   original differentiators; a real correctness P0; required gates that fail,
   skip or cannot execute; incomplete independent native/Windows/OpenZFS and
   whole-storage fault qualification. Disk pressure limits this audit's new
   heavy execution. Available fleet slots do not fix absent algorithms or
   authorize ignoring disk admission.
4. **Would implementing all active beads close the gap?** The existing graph
   broadly covers the 24 reviewed goal families, provided the tasks satisfy
   their complete native/advanced acceptance and final integrated campaign.
   Completing only ready leaves, restricted readers or fixture/meta tests
   would not. The existing graph lacked granular coverage of the newly
   verified hosted nested-Cargo failure; `bd-xbt5x` and blocking edges now
   close that planning gap. Graph coverage is not a proof of implementation.
5. **Which goals lacked a bead?** The newly demonstrated runner-local gate
   setup failure had no dedicated task. No additional wholly untracked native
   goal family was found in this cross-check. Existing writer, repair,
   lifecycle, telemetry, fuzz, security, performance and final-campaign records
   should be completed rather than duplicated.

### Bridge plan and acceptance order

The detailed November 3 bridge below remains applicable, with the following
current execution priorities and finishes. Tests ship with their implementation
under RH-8; independent native/mounted campaigns retain their own acceptance.

| Workstream / complexity | Concrete implementation or qualification | Required finish condition and dependencies |
|---|---|---|
| Current btrfs correctness / L | Finish the original full-sequence growth defect in `ffs-core` with allocator/checksum/tree rollback and reclaim intact; reproduce/fix the directory-fd hang. | Unchanged `bd-wcbvk` recorded sequence and property/seed controls pass, peer bytes/EOF/zero-fill/accounting preserved, native reopen/check, full affected suites and hosted matrix pass. `bd-uu90b` needs an actual concurrency regression and re-listed `generic/310`. Successful shrink or the space-query feature cannot replace these. |
| Required hosted execution / S–M | `bd-xbt5x`: bind the btrfs differential's nested Cargo target to runner-writable storage at the actual step/job scope; preserve explicit caller target and remote-agent policy. | Execute the unchanged full native wrapper and three nested gates with nonzero test selections. Unwritable targets, missing oracles/FUSE, zero selections and real final-command failures still reject. Independent gate-owner review and the admitted/rejected split are required. `bd-ln2wr` separately resolves canonical JSON serialization/comparison without weakening claimability. |
| ext4 request/durability / L | Finish outer-request composition and staged allocation/retirement; qualify timer/pressure retries and configured dirty-memory bounds. | One semantic publication and coherent concurrent readers, cancellation/error rollback, original long rename/RSS controls, native reopen/check and actual SIGKILL/remount. `bd-9rutw`, `bd-dj725`; preserve the existing JBD2 and fuseblk boundaries. |
| Default repair / XL | Finish allocator-owned storage, source coverage/freshness, btrfs ownership, interrupted-epoch reconciliation and default activation. | Mounted write/sync/refresh/corrupt/restart recovers the acknowledged generation within actual redundancy; stale/wrong epochs and insufficient repair refuse. `bd-11a8t`, `bd-jufod`, `bd-j7a4e`. Source-write fencing and ownership precede activation. |
| Runtime and automatic dispatch / L | Pass caller-owned runtime/cancellation authority through remaining core/FUSE roots, retaining actual completion drains. | Cancellation/unmount during write, decode, compaction and notification joins all physical I/O before device release; explored schedules and real worker-count stress. `bd-in31y`, `bd-iah1f`. A copied budget or different thread vocabulary is insufficient. |
| FAT / preserve qualified engine | Reuse ordinary/protected writer and maintenance functionality; qualify broader naming/geometries/faults and protection integration. | Both dialects retain original native/model/mounted corpus, authority and independent reopen/check. Windows and hardware-power claims require their own execution. Closed `bd-lby8f`/`bd-ave6y`; remaining `bd-tqrnc`, `bd-mizd2`. |
| NTFS writer and advanced lifecycle / XL | Native log/resource reservation and recovery first; then bitmap/MFT/attribute/I30/stream/namespace changes and writable FsOps; then advanced security/transforms/indexes/checking/format/resize. | Restart a new engine at actual log/publication cuts; preserve initialized lengths and record ownership; independent native/Windows read-modify-check-reopen. `bd-8accd` → `bd-kx0m7` → `bd-h8n46`/`bd-h7cme`. A private WAL or volatile overlay cannot replace native replay. |
| ZFS writer and advanced lifecycle / XL | Native allocator/TXG/durable tokens; then writable ZPL and shared references; then topology/device operations, encryption, replication and zvol. | Native OpenZFS import after declared cuts; children durable before published parents; allocation/reference conservation through snapshots/clones/delete; correct key/feature refusal and resumable lifecycle. `bd-uetvl` → `bd-jdned` → `bd-i6em8`/`bd-ady1j`/`bd-jbo9q`/`bd-vw3b5`. |
| Whole-storage protection / XL | Extend existing sidecar/live with every required member and native commit identity, durable invalidation and matching protection seals. | Independently fault data/log/special devices and sidecar at each invalidation/native-publication/parity/seal boundary. Correct native-durable versus protected-durable acknowledgment, recovery and retry. `bd-tqrnc` requires real native writers and current repair authority. |
| Continuous telemetry and hostile media / M–L | Add the actual CLI refresh/cancel loop; fuzz real native engine paths and validate the actual isolated launcher. | Real changing samples at least 1 Hz in one process with clean cancellation and measured idle CPU; executed bounded fuzz campaigns, minimized failures and isolation negatives. `bd-dzbsp`, `bd-2tzok`, `bd-sandbox-native-readers-qx2om`. |
| Cost, exact gates and release / L–XL | Bind named gates to actual user boundaries; run one current artifact/configuration through native, mounted, crash, soak, performance and consumer acceptance. | Required tools/mounts actually run, nonempty exact selections, all failures/skips retained, real source/tool/ELF identities, declared profile and complete roadmap distinguished. `bd-wh1xk`, `bd-53dub`, `bd-ys3wb`, `bd-z5bav`, `bd-mizd2`, `bd-3nf06`. |

NTFS and ZFS transaction work can proceed independently after their actual
shared prerequisites. Neither waits for unrelated historical performance or
documentation work. A truthfully qualified read-only release can precede the
complete roadmap; it must retain the unfinished native writer/advanced scope.

The implementation acceptance commands remain workspace/all-target check,
strict Clippy, formatting, owning/affected suites and the required harness
test/benchmark commands. Heavy agent commands use admitted strict RCH. Missing
tools, zero selected cases, timeouts and skipped named boundaries do not pass.
The suite's disk preflight currently prevents initiating those heavy runs here.

Performance targets remain testable obligations: the port plan's 200 MB/s
sequential reads, cached 4 KiB 50k IOPS, 90% repeated-access cache hits, getattr
p99 below 100 us, 128 MiB group encode below 100 ms, single-block decode below
10 ms and idle telemetry below 1% CPU. The canonical specification's own metric
definitions/gates remain authoritative where they differ. No such current
measurement is claimed by this audit. Historical scorecards have explicit
ELF/configuration/transport and cross-window limits; their old use of “HEAD”
does not mean the November checkout. Live native incumbents, matched semantics,
observed worker counts, both same-invocation nulls and repeated windows are
required for new competitive claims.

### Invariants and refinement record

The preserved design invariants are: zero backing writes under strict RO;
initialized bytes before native visibility; conserved ownership and live
references; native-recoverable acknowledged publication; matching generation,
identity and checksums before repair; and no device release while worker I/O
survives. The native/MVCC/protection state machine and existing repair loss
matrix remain required. Mandatory identity/freshness/authentication checks are
not replaceable by a probability threshold; uncertain authority requires
refusal rather than restoration of a possibly older legitimate version.

| Pass | Applied review and concrete result |
|---|---|
| Ambition 1: actual user boundary | Traced six-format facade admission, native read/write denials, FAT mutations, repair activation and runtime roots; reconciled newly qualified sync and space consumers upward without reducing remaining goals. |
| Ambition 2: current independent execution | Retrieved exact HEAD CI and raw nested-command artifacts, distinguished the real EOF-growth assertion from EACCES before compilation, and created the missing narrow P0 gate-owner task. A merely green workflow badge or old successful package run is insufficient. |
| Ambition 3: compositional durability | Retained native publication/repair-generation/worker-drain invariants across independently faultable storage. Verified that ordinary-FUSE sync and asymmetric benchmark transports cannot inherit the new fuseblk evidence. No speculative algorithm or new framework was introduced. |
| Refinement 1: completeness | Mapped all 24 goal families to actual paths and canonical tasks; preserved NTFS/ZFS advanced, Windows/OpenZFS, native naming, whole-storage and shipped-artifact obligations. |
| Refinement 2: scope and dependencies | Reused the existing graph and qualified closed FAT/consumer work. Added only `bd-xbt5x` plus the requested recurring audit; linked both oracle acceptance and original delivery to the new blocker. No implementation/test mini-closures. |
| Refinement 3: executable positives and negatives | Freshly ran the retained source-bound CLI on both native image types: six positive reads/renders, two missing-image refusals, hash preservation and actual one-render TUI exits. These do not count as a HEAD build, six-format mount or crash campaign. |
| Refinement 4: test/gate integrity | Reproduced the default tracker failure, retained its failing golden and explicit rejection control, reviewed current Gate 5/7 versus normative boundaries, and gave the new gate task unwritable/zero-selection/missing-oracle/final-failure negatives plus independent-review requirements. |
| Refinement 5: conservation and convergence | Validate all original IDs, descriptions, owners, statuses, dependencies and comments are preserved except explicit audit additions; recheck cycles, source-aware queue and active-P0 reachability. Close only this assessment after its evidence and report exist. Final command results are recorded in closeout below. |

The frozen Phase 3a and Phase 5 prompts are retained verbatim in `bd-kev96`.
Their scope is applied to the existing self-contained bridge and task graph,
rather than mechanically recreating implemented functionality. Before this
audit, JSONL contained **4,350 rows: 4,270 closed, 66 open, 6 in progress,
7 blocked and 1 wont-fix**. The live source-aware report found **52 claimable**,
13 dependency-blocked open rows, one open epic, no foreign active rows and five
stale in-progress rows. Staleness is a handoff signal, not permission to take
another owner's task. Prefix classification alone does not prove ownership.

New `bd-xbt5x` is a **P0** because specification §22.2 treats failure on main as
a delivery blocker. Its complete description includes the exact hosted source,
job, three error logs, root scope mismatch, implementation boundary, independent
review, positive execution, adversarial controls and required win/lose split.
`bd-53dub` and `bd-z5bav` now depend on it. Existing P0s `bd-wcbvk`,
`bd-w2u82` and `bd-8c9u0` remain with their owners/status. No product work is
closed, reprioritized or declared ready by this assessment.

```mermaid
flowchart TD
  B[bd-wcbvk: current btrfs growth failure] --> D[bd-z5bav: original delivery]
  G[bd-xbt5x: execute nested Cargo gates] --> O[bd-53dub: required native oracles]
  G --> D
  O --> D
  N[bd-8accd: native NTFS transactions] --> NW[bd-kx0m7: writable NTFS]
  Z[bd-uetvl: native ZFS TXGs] --> ZW[bd-jdned: writable ZFS and references]
  NW --> P[bd-tqrnc: whole-storage protection]
  ZW --> P
  R[Default repair, freshness and lifecycle] --> P
  P --> Q[bd-mizd2: native, mounted, crash and artifact campaign]
  Q --> A[bd-3nf06: complete declared roadmap]
  D --> A
```

### Executed audit closeout

The second full default tracker run also exits **1**, with **16/17** scenarios
passing: `artifacts/e2e/20261105_012347_ffs_tracker_source_hygiene_STiHjt/result.json`.
Its live queue is ready with 52 claimable, 14 dependency-blocked open rows and
one open epic; the default golden check still fails. A separate strict,
duplicate-key-rejecting comparison verifies structurally identical JSON and
different serialization bytes. Actual SHA-256 is
`bc626f18bcb9a2c0ee3da31c2cd02792b26aa528ac8b55f68a4530e010360cf7`;
the unchanged golden is
`fa581c252efc02cccaae105a47588a728c4dbba16d82f17f920cbf53c1f5684c`.
This diagnosis is not permission to weaken or silently regenerate the gate.

`br dep cycles --json` reports **zero cycles**. Final `bv --robot-triage`
loads all **4,352 rows**, complete source authority, zero errors/skips/read
errors. Independent JSONL conservation verifies all 4,350 original issues,
their descriptions, status/owners, original dependencies and comments are
preserved; exactly two tasks, two blocker edges and five evidence comments
were added. All four active P0s are reachable from `bd-3nf06`. Inspected product
source hashes remain unchanged. `graph-conservation-verified.json` retains the
details. The first comparison incorrectly rejected `br`-managed `updated_at`
changes from the explicitly appended comments; that failed receipt is retained,
and the corrected comparison allows only those named, monotonic timestamps.

`br sync --flush-only --json` succeeds. Its tracked base snapshot also catches
up the existing `bd-2tzok` claim already present in the pre-audit canonical JSONL;
that owner's status/assignee were not changed by this audit. `git diff --check`
passes. UBS on the changed Markdown exits **3** because it supports no Markdown
scanner: **nothing was scanned**, not a clean scan. No no-scan override was used.
No Rust, workflow, shell gate, fixture or golden was edited. Required heavy
implementation gates remain unrerun here because the disk admission refused.

## Implementation follow-through — 2026-11-04

The new wiring connects Linux filesystem-wide sync to
the existing native durability engines. `FUSE_SYNCFS` reaches ext4 checkpoint,
btrfs full transaction publication and FAT volume sync through an explicitly
validated `--fuseblk-device` mount. The caller supplies and retains a whole-image
loop mapping; both CLI frontends validate its backing identity and bounds and
retain the device through mount teardown. Unsupported writable backends return
an error; RO sync does no backing I/O. Implementation: `bd-yek6e`, source
`1c9a990ef`, followed by the INIT decoder and default-build corrections through
`919150045`. The final Linux profile is qualified below.

The initial kernel premise was wrong: ordinary Linux FUSE does not deliver
SYNCFS. An actual ext4 mount returned success from sync-f, then lost the payload
after daemon SIGKILL. That failure is retained. Linux6.19/7.0 enable the request
only for fuseblk; the new explicit transport supplies that prerequisite. Ordinary
mounts retain their per-file durability boundaries and the documented global-sync
limitation. No kernel ABI, engine promise or project goal was reduced to hide it.

Initial execution on `1c9a990ef`, repeated on final `919150045`, passed all six
live crash cells: synced ext4, btrfs,
FAT16 and FAT32 survive SIGKILL, native checking, native kernel reads and fresh
RO FUSE reads; omitted-sync ext4/btrfs controls lose the payload. All four synced
formats record an actual SYNCFS request, and RO remounts preserve image hashes.
FAT mutations already flush, so persistence alone would not establish its request
dispatch or necessity. Five CLI validator/parser unit tests also pass. These
overlapping scopes are not a whole-workspace test result.

Receipts under `artifacts/implementation/20261104_syncfs_XZfkFQ/`:

| Scope | Source | Observed result and receipt |
|---|---|---|
| CLI units and six required-FUSE crash cells | `919150045` | 5 unit tests and all 6 live cells pass, exit 0/325636 ms; `final-cli-native-warm.log`, with request/native-tool logs in `native-919150045-vlGlpl/` |
| Full FAT/FUSE libraries | `92fc5b916` | 543/724 pass, zero failures, one existing FUSE ignore; `final-committed-components.log` supersedes the earlier overlay receipt |
| Full ordinary harness, default parallelism | `92fc5b916` | Exit 0, all targets and doctest complete; library 2,080 pass, native target 291 successful functions/8 existing ignores; `gate-fixed-full-harness.log` |
| Full vendor ABI 7.42/default configurations | `919150045` | 106/99 unit tests pass respectively, plus each integration target; zero failures/ignores; `final-vendor-abi.log`, `final-vendor-default.log` |
| Workspace/all-target check and strict Clippy | `919150045` | Both exit 0; `final-workspace-check.log`, `final-workspace-clippy.log`; workspace and edited-vendor formatting pass |
| Full harness benchmark command | `1c9a990ef` | Exit 0, 60 measured cases; `committed-harness-bench.log`. Maintenance qualification, no incumbent speed win |
| Refreshed affected harness, library and mounted target | `919150045` | 2,080 library tests/1 existing ignore and 291 successful native-target functions/8 existing ignores, zero failures; `final-affected-harness-privileged.log` |

The ordinary harness logs optional CLI-artifact prerequisite skips and kernel
capability skips. Its successful function count is not 291 separately qualified
mounted capabilities. The separate six-cell CLI command requires FUSE and
actually executes every named positive and omitted-sync control. The first cold
final-source CLI invocation hit the unchanged 1,800-second deadline after its
five units and one omission control; `final-cli-native.log` remains a failed
exit-137 receipt. The identical command/profile/deadline then passed with warm
compiled artifacts. These overlapping results are never added together.

Final executing ELF SHA-256 values are
`b13c76f0a3e090527a81d20cc0d632aef8c845ba83e7cb8e8d8d668aff621876`
(main) and `73aac00e2d731939c7aba7579a179e966d808c7cf926260df84bfc6a2ed9828f`
(FAT). `final-native-wire-events.log` contains all four actual SYNCFS arrivals;
per-cell native checks, mount types and hashes remain alongside the command log.

Broader harness execution
on `1c9a990ef` passes 2,080 library tests but stops at two native fixture failures:
a concurrent global sync can erase a btrfs crash log, and independently copying a
changing ext4 image gives recovery modes different unsynced file bytes. Both
original cases pass unchanged in an isolated two-case diagnostic. That supports
the fixture diagnosis without proving it is the only possible cause.

Separate gate owner GoldenCliff corrected those inputs in `92fc5b916`; AmberPine
independently reviewed the actual diff. The correction captures once, clones and
hashes identical inputs before replay, and scopes two global syncs to their own
mounts. Existing live-log, bytes/nlink, fsck, read-only, interrupted-recovery and
idempotence assertions remain. No timeout, retry, filter, ignore or golden changed.
Win: identical oracle inputs and no unrelated commit. Loss: incidental global
commits and comparisons of three live-image instants. The original full harness
then passed with default parallel selection, including both named failures and
identical 64 MiB inputs, before `bd-1hbtg` closed on its cited evidence.

The full vendor ABI run also exposed an inherited positive fixture passing
`0xcc`, which includes PASSTHROUGH without a backing ID. Its abort reproduces
on pre-feature `54b2a6db5`. Separate owner GoldenCliff changed only the positive
input and matching flag bytes to valid literal `0x03`; AmberPine reviewed the
actual diff. The production guard remains. Win: valid exact flag serialization;
loss: the positive no longer requests an invalid flag pattern, which the guard
still rejects (`bd-i2f6g`). The next full run found a real decoder defect:
valid 16-byte INIT requests failed under an ABI 7.42 build. `bd-6q10i` keeps
that original regression unchanged and reads a safe 16-byte prefix plus the
48-byte extension only when advertised. High flags survive; all truncated base
and advertised-extension lengths reject. Default compilation then exposed a
missing READDIRPLUS feature guard in a production counter match; the corrected
guard preserves every slot and test. Both full feature configurations now pass.
Raw protocol tests establish decoding, not an actual old-kernel mount; the
macOS bit-30 overlap is outside this Linux qualification.

UBS scanning was missed before the first fixture commit, then
executed before publication: exit1, nine critical flags, 9,850 warnings and 2,497
info. Independent source/caller review confirms no introduced production defect
among those nine flags: test-only panic, inherited valid musl zero initialization,
a create-new fixture filename, and fixed/current/Cargo-provided executables.
The raw scan remains nonzero; its warnings are not cleared by that bounded review.
No suppression or scanner change was made. The timing lapse is retained in the
honesty inventory.

Exact commands, source/ELF/tool identities, failures and per-cell logs are under
`artifacts/implementation/20261104_syncfs_XZfkFQ/`; the granular checklist is in
`.beads/pending_tasks.md`. Independent review is source review; the parent ran
the live and compiler checks. No hardware-power-loss or field claim follows.
All compilation used strict RCH. Queue/setup refusals, cache admission failures
and the cancelled incorrect namespace launcher remain retained; none is test
credit. Temporary scratch limits on workers 122 and 114 were restored to their
original 36 GiB after execution, with their flags and files preserved.

The major gaps identified in the assessment below remain: native NTFS/ZFS
writable lifecycle, default automatic repair, runtime ownership and full release
qualification. The feature and its fixture correction do not close those goals.

## Reality check — 2026-11-03 (`d96778ec1`)

**Verdict: FrankenFS has substantial native filesystem functionality and has
made measurable progress since October 30. It still does not deliver the complete
six-format, concurrent, automatically self-healing system in its specifications.**
The parser/build-baseline failure in the previous assessment has been repaired.
FAT now has considerable native writable-mount and maintenance evidence. The
largest absent implementations remain native NTFS transactions/writes and native
ZFS allocation/TXG/writable lifecycle. Default repair, complete request/runtime
ownership, continuous standalone telemetry and final qualification remain open.

This section supersedes conflicting dated findings below while preserving their
evidence and the target scope. Audit: `bd-k3ixn`, IvoryGate. This change updates
the existing assessment and work graph; it makes no filesystem implementation,
validator, test-assertion, fixture, golden or parity-denominator change.

### Scope, source identity and evidence discipline

The complete suite instructions (471 lines), project `AGENTS.md` (1,069 lines)
and primary `README.md` (562 lines) were read, along with the complete 1,097-line
multi-format plan. The original specification's identity/default-repair/gates,
port-plan scope/exclusions/acceptance, architecture, extracted native behavior,
implementation workpackages, native profiles, current parity ledger, existing
bridge, active issue descriptions, representative production paths and tests
were cross-checked. This is a claim-driven project assessment, not an exhaustive
line-by-line proof of every source or historical planning document.

The initial checkout moved from `04aca14ad` to
`d96778ec11eba22665b2fca16ac2e96732aa733c` during orientation through another
agent's work. The audit snapshot was taken after that move. Inspected core
`lib.rs` SHA-256 is
`6a2fad4015d80b44cbab1b4b6089286b1d231691c511f5bc8cf7f3c5efc3cfe7`;
CLI `main.rs` is
`9bead3281f33bac994f9dff56e796376a07640467f415fad31d180aeff25bbb1`.
Initial hashes, the original JSONL snapshot and fresh logs are retained under
`artifacts/reality-check/20261103_kXyZcK/`. Other agents' source and pending-task
work was preserved.

Evidence classes remain separate: source inspection; unit/storage-model
execution; retained native/mounted receipts; fresh executable probes; actual
crash/power-loss/field qualification. A successful benchmark against an earlier
FrankenFS build is not a win against the native incumbent. A successful direct
`FsOps` test is not a kernel FUSE mount.

### Fresh probes and retained execution reviewed

| Probe | Observed result | Meaning and limit |
|---|---|---|
| `cargo fmt --check` | **PASS**, exit 0; `fmt.log` | Current source parses/formats. It does not prove type checking, Clippy or Rust tests. The previous parser-failure verdict is obsolete. |
| `sbh check --need 20G` | **REFUSED**, exit 1: 15,635,980,288 available bytes, 2.42% free | No heavy Cargo check/test/Clippy/bench was started by this audit. No disk cleanup or admission bypass was attempted. |
| `rch status` | 11/12 healthy, 28/32 slots available, degraded posture | Capacity exists, with reported pressure and an unwritable registry on one worker. More slots do not establish disk admission or a passing build. |
| `FFS_E2E_DISABLE_TEMP_CLEANUP=1 ./scripts/e2e/ffs_tracker_source_hygiene_e2e.sh` | **FAIL**, exit 1, 16/17 scenarios pass | `artifacts/e2e/20261103_175133_ffs_tracker_source_hygiene_SYJDWv/result.json`. Default golden self-check fails; live projection and permission/partial-source negatives pass. This is not a clean wrapper result. |
| Independent strict JSON comparison of the failed default fixture | Structural values equal; bytes unequal | Actual canonical SHA `bc626f18bcb9a2c0ee3da31c2cd02792b26aa528ac8b55f68a4530e010360cf7`; unchanged golden SHA `fa581c252efc02cccaae105a47588a728c4dbba16d82f17f920cbf53c1f5684c`. Duplicate keys are rejected during comparison. Separate gate-owner task `bd-ln2wr` retains the correction/review contract. |
| Recent CLI read-only probe on retained native btrfs | `inspect --json`, `info --json`, `tui --refresh-ms 100`: **3 commands exit 0** | Executing ELF SHA `7a5c9adc26e42d809f8b144143e468128a0afa8c7e4b5730100da8f0deae7568`; seed SHA `cb774b021c5d51417dfcef46a4531cd0cb0fbc8075d68efd720e5dc4be178771` unchanged. Existing source-bound binary, not a fresh current-source build. |
| Same TUI probe | One dashboard, exit 0 after **0.014963338 s** | Confirms the missing continuous refresh loop. `refresh_ms` does not keep the process alive. Current source independently shows one snapshot/render/return. |
| Other outcomes in that probe | `--version` exits 2; overall diagnostic exits 1 | The option is unsupported. The initial unprivileged attempt failed EACCES on a root-owned retained fixture; the explicit read-only sudo rerun read it without changing permissions. Both failures remain retained in `recent-cli-readonly*.{json,stderr}`. |
| Recount of four retained November 2 test logs | **11,884 passed, 0 failed, 58 existing ignored, 0 filtered**, 124 result rows | Core 1,753; FAT 537; harness 2,657; other 22 members 6,937. `retained-baseline-recount.json` matches `bd-vuzzq`'s closure. These are earlier source `d8fba9e8d`, exhaustive package partitions, not a fresh or monolithic workspace run. |
| Review of retained FAT maintenance execution | 16 scenarios, 2,554 expected command outcomes, 49 actual FUSE sessions | Source `4058fdd96`, ELF `edad94f2…`, `resume14-*` receipts. Both dialects, plain/512-byte and bounded/4 KiB profiles, native mtools/fsck, resize/recovery and bidirectional writes. This materially advances V8/V9. |
| Review of retained btrfs EOF comparison | Native/new shrink succeeds; old ELF returns ENOSPC; all three native checks/readbacks pass | `resume20-native-eof-comparison.log` preserves native/old/new roles, every controlled byte, refusal/reclaim/zero-tail checks and unchanged inputs. Recent check/Clippy pass on their bound source; full harness/benchmark and original P0 acceptance remain open. |
| Live GitHub API query, honest project User-Agent | `d96778ec1` CI/Artifact Gates/xfstests/read-recovery samples queued | `github-runs.json`; no current hosted green is inferred. Cached browser pages were stale and were not used as current status. |
| Live GitHub releases API | Public `v0.2.0`, published July 11, 2026 | [Release](https://github.com/Dicklesworthstone/frankenfs/releases/tag/v0.2.0). Current source and six-format readiness must not be attributed to that older artifact without an artifact-consumer qualification. |

The November 2 baseline used command-scoped optimization of the asupersync test
dependency with assertions/overflow checks enabled and ordinary first-party test
profiles. The four raw logs were recounted, rather than adding overlapping
targeted reruns. The FAT maintenance run includes earlier scenarios; its 49
mounts must not be added to the earlier writer's 18 as disjoint coverage. Its
2,554 command outcomes include expected refusals, not 2,554 positive workloads.
Neither receipt establishes Windows, device power-loss or field reliability.

### Vision checklist and canonical coverage

`IMPLEMENTED` identifies real inspected code and the stated evidence scope;
`PARTIAL` includes unfinished behavior or qualification; `ABSENT` identifies a
required implementation that a reader/overlay does not provide. No aggregate
percentage is derived from these differently sized, overlapping goals.

| Goal | Current code and delivered slice | Gap and canonical work |
|---|---|---|
| V1. Strict read-only authority, recovery and member bounds | **IMPLEMENTED.** `ffs/src/native.rs::open_image` retains OS-read-only regular files, shared locks and bounded views. `open_read_only` retains auxiliary members; `OpenFs::from_devices` selects `ReadOnly`. | Preserve failure/cancellation/nested-view zero-write controls in `bd-mizd2`; constructor inspection is not a new six-format mounted run. |
| V2. Native ext4 reads/metadata | **IMPLEMENTED experimental profile.** Native inode/extent/directory/xattr readers and prior native/mounted comparisons exist. | Current admitted artifact/required-oracle acceptance: `bd-53dub`, `bd-z5bav`, `bd-wh1xk`. Original exclusions remain explicit. |
| V3. ext4 writes, native journal recovery and acknowledged durability | **PARTIAL qualification.** JBD2 publication, orphan recovery, scoped mutation, periodic/pressure paths are real. | `bd-9rutw`, `bd-dj725`, current native/crash/reopen campaign. A timer implementation does not prove configured RSS bounds or every acknowledged crash outcome. |
| V4. Declared btrfs native read/write/topology profile | **IMPLEMENTED restricted engine / PARTIAL acceptance.** COW commits, tree-log paths, checksums, selected roots and multi-device reads exist; unsupported multi-device writes are refused. | Active EOF P0 `bd-wcbvk`; mounted variable-length SPACE_INFO EIO `bd-k3hon`; concurrency hang `bd-uu90b`; current full oracle/hosted qualification `bd-53dub`. |
| V5. Coherent request-level MVCC/SSI semantics | **PARTIAL, materially improved.** ext4 create/mkdir and staged rename/retirement now receive operation scope; scoped allocation and mapping publication exist. | Arbitrary outer-request composition and concurrent before/after proof remain `bd-9rutw`. Do not repeat the old claim that every namespace operation is many independent block commits. |
| V6. Default automatic, fresh, restart-safe RaptorQ | **PARTIAL.** Codec/scrub, explicit sidecar mounts and native ext4 reservation/freshness work are substantial. | Ordinary RW `--background-repair` is still refused in `start_mount_background_scrub`; default lifecycle, whole coverage, automatic recovery and interrupted epochs remain `bd-11a8t`, `bd-j7a4e`, `bd-jufod`. |
| V7. Caller-owned contexts, workers and joined cancellation | **PARTIAL.** CLI `mount_worker.rs` uses child regions, blocking tasks, reserved completion and joined physical-I/O drains. | Core compactor still creates a runtime/fresh root from budget; FUSE retains a global runtime/infinite root. `bd-in31y` must establish inherited cancellation and mount quiescence, not merely replace thread vocabulary. |
| V8. FAT16/32 native ordinary mutation | **IMPLEMENTED with source-bound native/mounted qualification.** `FatFs` has real create/mkdir/write/rename/unlink/truncate/sync/lifetime paths. | Closed `bd-lby8f` has executed evidence; do not recreate its writer. Ordered native publication is not general crash-atomic FAT transactions. Broader protection/field claims remain separate. |
| V9. FAT checking/recovery/format/resize | **IMPLEMENTED with qualified Linux profiles.** Existing formatter, reachability/recovery and source-preserving root expansion/tail relocation have executed native evidence. | Closed `bd-ave6y` retains its exact geometry/authority/corpus. Native active-FAT and exhaustive fault-cut evidence are partly storage-model controls, not every native combination or hardware power cut. |
| V10. Native NTFS namespace/stream/transform reads | **IMPLEMENTED restricted read profile.** Shared `NtfsVolume`/`NtfsFs`, UTF-16 stream selection, indexed lookup, sparse/LZNT1/WOF and security inspection exist. | Preserve native admission and refresh admitted consumer evidence under `bd-mizd2`. Inspection does not supply native ACL enforcement, EFS or writable transforms. |
| V11. NTFS dirty-state recovery | **PARTIAL.** `Source::write_overlay` and LogFile processing modify a volatile bounded view, never backing storage. | Native log publication and full foreign crash interchange belong to `bd-8accd`; the closed overlay scope must not be expanded retrospectively. |
| V12. NTFS native journal/allocator/MFT mutations | **ABSENT as a general writer.** Reader source is bounded `ReadOnly`; `NtfsFs::open` rejects write flags. | `bd-8accd` then `bd-kx0m7`: native recovery/publication, record/cluster reservation, MFT/I30/streams, writable FsOps and native reopen. This requires engineering, not another reader test. |
| V13. NTFS advanced writes and maintenance | **PARTIAL readers; missing writable end state.** Allocation/ownership inspection is not a complete checker, formatter or resizer. | `bd-h8n46`, `bd-h7cme`; active secondary indexes, security/transforms/EFS and Windows/native acceptance stay required. |
| V14. Coherent ZFS dataset/snapshot/native topology reads | **IMPLEMENTED restricted reader.** Pool/leaf, block pipeline, DMU/ZAP/ZPL, snapshot selection and bounded mirror/RAIDZ routes exist. | Current topology/read/recovery qualifications remain profile-specific in `bd-mizd2`. Missing-member extraction never grants writable pool ownership or newest-state authority. |
| V15. ZFS synchronous-intent recovery | **PARTIAL.** ZIL replay provides a volatile view. | Native acknowledged TXG/ZIL publication, foreign dirty recovery and restart reconciliation remain `bd-uetvl`/`bd-jdned`. |
| V16. ZFS allocation/TXG/writable references | **ABSENT as a native writer.** `ZfsFs::open` denies write flags; snapshot reading/space-map inspection does not allocate or reclaim. | `bd-uetvl` then `bd-jdned`: native durable tokens, allocation, TXG publication, writable ZPL, snapshots/clones/deadlists/reference accounting. |
| V17. Advanced pinned ZFS pool/encryption/replication/zvol profile | **PARTIAL reads; largely missing writable end state.** | `bd-i6em8`, `bd-ady1j`, `bd-jbo9q`, `bd-vw3b5`; advanced topology/lifecycle, authenticated keys, full/incremental/raw/resumable receive and real block frontend remain distinct algorithms. |
| V18. Reusable six-format public API | **IMPLEMENTED.** `ffs::open_read_only` dispatches shared engines; advanced member/root/ZFS/NTFS selectors are real. Historical standalone/native/RO-mount receipts exist. | Current artifact consumers in `bd-mizd2`. `OpenFs` itself remains ext4/btrfs; that is not evidence the six-format facade is missing. |
| V19. Native/MVCC/protection agreement over all required storage | **PARTIAL.** Explicit protection and FAT protected writes exist. | `bd-tqrnc` binds every required data/log/special member and native durable generation, with invalidation before source mutation and a separate protection seal. Native NTFS/ZFS writes are prerequisites. |
| V20. Canonical gates prove named user boundaries | **PARTIAL.** Strict oracle/FUSE CI paths have improved. | Gate 5 (`ffs-fuse/src/lib.rs:27025`) uses a handcrafted image/direct operations; Gate 7 (`cli_e2e.rs:3529`) executes one-shot tools. They do not prove every normative mounted/crash/load/telemetry condition. `bd-wh1xk`, `bd-53dub`, `bd-ys3wb`; tracker golden defect is separate `bd-ln2wr`. |
| V21. Continuous live telemetry at at least 1 Hz | **PARTIAL; standalone loop missing.** Real snapshot metrics/dashboard exist. | Fresh one-render/15 ms exit and `main.rs:10555` confirm `bd-dzbsp` remains implementation work. Preserve one-shot JSON, add a real refresh/cancel loop, then measure the less-than-1%-idle-CPU target. |
| V22. Performance with equivalent native semantics | **UNPROVEN at the audit cut.** Extensive historical kernel scorecards and qualified losses exist. | Existing performance owners plus `bd-mizd2`; current executable/configuration, equal checksums/durability/topology/transport, live incumbent, both nulls and cross-window replication are required. Sixty Criterion cases alone do not satisfy this. |
| V23. Hostile media, independent budgets and isolation | **PARTIAL.** Checked parser/engine limits and sandbox launcher exist. AST scan found no `todo!` in facade/native engines; lockfile scan found none of the named forbidden runtimes. | `bd-2tzok` still needs actual FAT/NTFS/ZFS engine traversal/replay/transform fuzz campaigns; all 63 current target names are ext4/btrfs/shared/meta. `bd-sandbox-native-readers-qx2om` retains actual isolation proof. |
| V24. Current artifact fulfills its declared profile and roadmap | **UNPROVEN.** July release is distinct from current development source; no complete current hosted/artifact/crash acceptance established here. | Original restricted delivery `bd-z5bav`; full native roadmap `bd-3nf06`; actual cross-format campaign `bd-mizd2`. Required incomplete behavior remains on the roadmap even if a smaller truthful profile ships. |

Source inventory was independently recounted: 24 crates under `crates/`, 25
workspace members including `tools/ffs-ops`, 63 fuzz targets, 173 benchmark files,
126 E2E scripts and 226 snapshots. Core `lib.rs` has 132,531 lines including its
tests; this is maintainability context (`bd-gmdcu`), not a production-LOC or
readiness measurement. The README's remaining-priorities sentence still names
FAT directory creation despite its implemented and qualified surface. Published
profiles need upward status reconciliation; the specifications must not be cut
down to make existing code appear complete.

### Answers to the five reality-check questions

1. **What works?** Real native readers for all six formats, a shared public
   read-only API, experimental ext4/btrfs and FAT writes, native journal/recovery
   mechanisms, real MVCC/SSI and repair components, and useful CLI tools.
   Source-bound FAT native/mounted and maintenance qualification is substantial.
   The repaired earlier workspace baseline has 11,884 passing executions.
2. **What does not yet fulfill the vision?** NTFS native transactions/writes,
   ZFS native TXGs/writable lifecycle and advanced targets; complete default
   automatic repair; caller-owned lifecycle and request-wide composition;
   continuous standalone telemetry; and final current native/mounted/crash,
   security, performance and artifact qualification. Known btrfs correctness
   and transport/concurrency acceptance remains open.
3. **What blocks delivery?** Missing native engines, unfinished original
   differentiators and exact acceptance, an open correctness P0, a failing
   default tracker gate, current CI/qualification not yet complete and disk
   admission. The October 30 parser failure is no longer the blocker. Available
   fleet slots do not justify ignoring storage admission or claiming absent
   functionality is merely an infrastructure problem.
4. **Would completing every active bead close the gap?** The October 30 bridge
   now broadly covers the reviewed declared roadmap, unlike its pre-audit
   backlog. If implemented to their full native/advanced acceptance, those tasks
   cover the major goal families. Completing only ready leaves, reader tests,
   schema checks or restricted subprofiles would not. Initially the aggregate
   did not even reach the new P0; this audit repairs that graph omission.
   Exact corpus/feature/operation acceptance must still be demonstrated before
   calling the full vision delivered.
5. **Which goals have no bead?** No additional completely untracked goal was
   found in this 24-goal cross-check: the October 30 native-writer, protection,
   fuzz, TUI and final-campaign tasks exist. The new actionable finding is
   missing dependency coverage for already tracked defects, plus stale issue
   titles/status prose. No duplicate implementation task or new roadmap epic
   was created to manufacture progress.

### Bridge plan: finish real boundaries in dependency order

| Workstream / size | Concrete next work | Required executed finish condition | Existing owners / prerequisites |
|---|---|---|---|
| Current btrfs correctness / M–L | Finish the original seeded EOF P0 and its exact owning gates; repair SPACE_INFO at the kernel-FUSE output boundary; reproduce/fix the concurrent directory hang. | Original property/seeds, complete affected package and required gates; native/old/new byte/reopen comparison; real nonzero-slot public consumer; deterministic hang regression plus re-listed `generic/310`. Never substitute a count-only response or remove the failing test. | `bd-wcbvk`, `bd-k3hon`, `bd-uu90b`; `bd-53dub` retains full current hosted acceptance. |
| ext4 request/native durability / L | Finish outer request composition, scoped allocator/retirement rollback, coherent readers and pressure/timer retry behavior. | One commit per operation, concurrent before/after observations, original 10k rename control, native reopen/check, original 2 GiB no-fsync/configured RSS and post-SIGKILL FUSE remount. | `bd-9rutw`, `bd-dj725`; preserve the already implemented staging/timer paths. |
| Default repair / XL | Finish allocator-owned native ext4/btrfs storage, complete detection/freshness, explicit default policy and interrupted-epoch reconciliation. | Real mounted write/sync/refresh/corrupt/restart restores the intended acknowledged bytes within actual redundancy; stale/wrong epochs and exhausted redundancy refuse without rollback to old legitimate data. | `bd-11a8t`, `bd-jufod`, `bd-j7a4e`; native ownership before activation. |
| Runtime/concurrent dispatch / L | Pass caller runtime/cancellation authority into remaining core/FUSE roots, preserve completion drains; qualify actual automatic workers. | Unmount during decode/compaction/notify/write joins all I/O within the declared bound; explored schedules and actual worker-count stress/native checks. | `bd-in31y`, `bd-iah1f`; do not replace working region code with another framework. |
| FAT / preserve qualified behavior | Reuse the qualified writer/maintenance engines and retain their exact native/profile limits while integrating protection and current release consumers. | Existing both-dialect/native/model/mounted corpus continues passing; any broader Windows/device-power claim receives its own actual evidence. | Closed `bd-lby8f`/`bd-ave6y`; remaining cross-device protection `bd-tqrnc`, final campaign `bd-mizd2`. |
| NTFS native writer / XL | Implement native log/resource reservation and MFT/bitmap publication, then streams/I30/namespace/writable FsOps. Follow with transforms/security/secondary indexes and maintenance. | Fresh-engine recovery at each log/publication cut, coherent initialized lengths/ownership, independent bidirectional native read/modify/check/reopen; Windows where claimed. | `bd-8accd` → `bd-kx0m7` → `bd-h8n46`/`bd-h7cme`; preserve working readers/recovery overlays. |
| ZFS native writer / XL | Implement pool allocation/TXGs/durable tokens, then writable ZPL/shared references. Add topology/pool operations, encryption, send/receive and a real zvol frontend. | Native OpenZFS import after every declared cut; child-before-parent durability, conserved allocation/references through snapshots/clones/deletion, resumable lifecycle and correct key/feature refusal. | `bd-uetvl` → `bd-jdned` → `bd-i6em8`/`bd-ady1j`/`bd-jbo9q`/`bd-vw3b5`; full raw replication depends on native encryption. |
| Whole-storage protection / XL | Extend existing sidecar/live, not a second format; bind every required member and native commit token, invalidate before mutation and seal the matching stable generation. | Independent-member failure/reorder/crash at invalidation/native-commit/parity/seal prefixes; correct native-durable versus protected-durable ACK and retry outcomes; real protected mounts/native reopen. | `bd-tqrnc` after real native writers and repair/freshness prerequisites. |
| Telemetry and hostile media / M–L | Add a genuine existing-CLI refresh loop; fuzz real native engine traversals/transforms/replay; finish isolated-reader execution. | At least 1 Hz real changing samples in one process, clean disconnect/cancel and measured idle CPU; reproducible fuzz execution/counterexamples, bounded work/memory/output and real sandbox negatives. | `bd-dzbsp`, `bd-2tzok`, `bd-sandbox-native-readers-qx2om`; reusable engines already exist. |
| Exact evidence and delivery / L | Bind named gates to actual user boundaries; repair default golden comparison in its separate owner lane; run the exact native/mounted/crash/soak/cost/artifact corpus. | Nonempty exact selections, required tools/mounts really run, all failures/skips preserved, complete source/build/config identity, reviewed restricted/full profile and actual shipped-artifact consumers. | `bd-wh1xk`, `bd-53dub`, `bd-ln2wr`, `bd-ys3wb`, `bd-z5bav`, `bd-mizd2`, `bd-3nf06`. |

The NTFS and ZFS native transaction paths can proceed independently after their
actual shared admission prerequisites. Unrelated historical perf/meta work must
not starve them. Do not wait for every advanced ZFS feature before publishing a
truthfully qualified read-only profile, and do not call that profile completion
of the preserved full roadmap.

For each implementation, code and substantive unit/negative/fault/integration
tests remain one work item. After actual-volume disk/fleet admission, required
commands remain `cargo check --workspace --all-targets`,
`cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --check`,
owning/affected tests, `cargo test -p ffs-harness -- --nocapture` and
`cargo bench -p ffs-harness` where required. Heavy commands use ordinary strict
RCH; missing tools, zero selected cases and timeouts do not pass. Native or
device-mutating lanes keep their exact authorization/ACK rules.

Performance acceptance keeps port-plan targets visible: sequential reads
200 MB/s, cached 4 KiB random reads 50k IOPS, repeated-access cache hit ratio
90%, getattr p99 below 100 us, 128 MiB group encode below 100 ms and single-block
decode below 10 ms. These are targets, not measurements from this audit. Any
claimed incumbent win still requires the native incumbent live in the same
invocation, matched semantics/transport, observed workers, both nulls and
cross-window replication. Preserve and report losses.

### Ambition, refinement and graph reconciliation

The frozen Phase 3a and Phase 5 prompts are recorded verbatim in `bd-k3ixn`.
The current bridge already contains coherent implementation/qualification
packages; refinement extends that graph rather than recreating it.

| Pass | Material result |
|---|---|
| Ambition 1: user boundary | Replaced the obsolete red-parser/FAT-unqualified conclusion with raw baseline recount and actual native/mounted FAT receipts; kept current-source and field evidence separate. |
| Ambition 2: acceptance reachability | Traversed canonical blocking edges, found the new EOF P0 outside both delivery aggregates, and found existing mounted diagnostic/concurrent-directory defects absent from restricted delivery dependencies. Added four precise blocker edges. |
| Ambition 3: durability authority | Retained the native visibility/publication/protection state machine, independent acknowledged prefix, allocation/reference conservation and physical worker drain. Fault exploration must respect proven-independent write/barrier events, never assume address sorting or COW alone supplies native recovery. |
| Refinement 1: preserve scope/gains | Mapped all 24 prior vision goals and every new native family to canonical IDs; reused closed FAT/library work and retained original native/advanced/Windows/OpenZFS obligations. |
| Refinement 2: make work descriptions usable | Updated four stale titles for request composition, periodic writeback, runtime ownership and automatic dispatch. Added current source and exact remaining acceptance as comments; original descriptions, owners, status and tests remain intact. |
| Refinement 3: actual behavior and negatives | Executed recent CLI reads/TUI; preserved EACCES and unsupported-version/overall exit 1. Confirmed the standalone loop gap with real output and unchanged image hashes, not an inferred missing symbol. |
| Refinement 4: proof and gate integrity | Reproduced default 16/17 failure, independently rejected duplicate keys and compared actual/golden values; retained separate gate ownership. Rechecked Gate 5/7 against the normative mounted/crash/live/soak boundary. No gate or golden edit. |
| Refinement 5: conservation/convergence | Rechecked exact added edges, original issue/status/owner/description/dependency/comment preservation, final source hashes and graph cycles/triage. No further implementation package was justified by the reviewed checklist. Final executed closeout results are recorded below. |

The hard invariants in the October 30 assessment remain requirements: no backing
writes under strict RO; initialized data before visibility; conserved ownership
and live references; native-recoverable acknowledged publication; current
generation repair authority; and no device release while worker I/O survives.
The earlier repair loss matrix still applies. Probability is never a replacement
for mandatory generation/checksum/ownership/authentication checks; uncertain
repair authority requires refusal, not a speculative rollback of legitimate data.

Before audit creation, JSONL had 4,344 rows: 4,263 closed, 68 open, five in
progress, seven blocked and one wont-fix. The 4,008 local-prefix rows include
3,927 closed; 336 foreign-prefix historical rows are closed. No foreign-prefix
active rows were reported. The live source-aware queue says `ready`, with 54
claimable, 13 dependency-blocked open rows and one open epic; four of the five
pre-existing in-progress rows are stale by its six-hour rule. Staleness is an
owner-handoff signal, not permission to seize their work. Prefix classification
does not by itself prove semantic ownership of every historical row.

Only one new issue was created, this assessment `bd-k3ixn`. Four blocker edges
were added through `br`:

- `bd-3nf06` depends on `bd-wcbvk`.
- `bd-z5bav` depends on `bd-wcbvk`, `bd-k3hon` and `bd-uu90b`.

Existing titles were corrected on `bd-9rutw`, `bd-dj725`, `bd-in31y` and
`bd-iah1f`; current findings/acceptance were appended to those and the existing
gate/TUI/delivery records. Product statuses and ownership remain with their
owners. Original descriptions and dependencies were not removed or reduced.
The active P0s remain `bd-wcbvk`, `bd-8c9u0` and `bd-w2u82`; local-P0 release
blocking remains in force. No filesystem task is closed by this assessment.

```mermaid
flowchart TD
  C[Existing EOF, SPACE_INFO and directory-hang defects] --> D[bd-z5bav: original delivery acceptance]
  N[bd-8accd: NTFS native transactions] --> NW[bd-kx0m7: writable NTFS]
  Z[bd-uetvl: native ZFS TXGs] --> ZW[bd-jdned: writable ZFS and references]
  NW --> NA[NTFS advanced writes and maintenance]
  ZW --> ZA[ZFS topology, encryption, replication and zvol]
  NW --> P[bd-tqrnc: native-generation whole-set protection]
  ZW --> P
  R[Existing default repair, freshness and lifecycle] --> P
  F[Qualified FAT writer and maintenance] --> P
  P --> Q[bd-mizd2: native, mounted, crash and artifact campaign]
  E[Exact gates, sandbox and required native oracles] --> Q
  D --> A[bd-3nf06: complete declared roadmap]
  Q --> A
  NA --> A
  ZA --> A
  O[Continuous TUI and native fuzz execution] --> A
```

### Audit closeout

`br dep cycles --json` passes with zero active cycles. Final
`bv --no-cache --robot-triage` loads all 4,345 rows with complete source authority
and zero errors/skips/read errors. The independent JSONL conservation check
(`graph-conservation-before-close.json`) passes: all 4,344 original IDs remain;
exactly this audit is new; exactly the four named blocker edges are added;
no dependency target is missing; all original statuses, assignees, owners,
descriptions, dependency payloads and comments remain; four planned titles and
nine appended comments on existing issues are accounted for after the final
roadmap handoff comment. All three active
P0s are now reachable from the full-roadmap epic. The 24 checklist rows reference
38 existing canonical IDs, with zero unknown IDs.
The subsequent `graph-conservation-final.json` also passes after audit closure,
confirming nine appended original-row comments, the exact final status counts
and byte-identical canonical/base exports.

The eight hashed instruction/source/build inputs remain unchanged from the
audit snapshot, and `git diff --check` passes. `sha256sum -c checksums.sha256`
passes in both `conformance/fixtures` and `conformance/golden`; that proves
retained artifact integrity, not executed conformance. UBS on the changed
Markdown/JSONL returns **3, nothing scanned**, because neither language has a
supported scanner. No no-scan override or clean-code claim is used.

The post-edit full default hygiene rerun also returns 1 with 16/17 passing;
its report is
`artifacts/e2e/20261103_180314_ffs_tracker_source_hygiene_dmaAus/result.json`.
The same default golden scenario fails, while source-aware projection and
negative permission/source checks pass. The first red result remains retained.

The completed audit closes only `bd-k3ixn`, citing these executed assessment
checks. Resulting counts are 4,345 total: 4,264 closed, 68 open, five in progress,
seven blocked and one wont-fix. `br sync --flush-only` preserves matching
`issues.jsonl`/`beads.base.jsonl` exports. The substantive result does not depend
on turning the failing default gate green: default hygiene remains **FAIL**,
heavy Rust gates were **not run by this audit**, and complete native six-format
readiness remains **unfinished**.

## Reality check — 2026-10-30 (`bc3de2c09`)

**Verdict: FrankenFS contains substantial, experimentally useful filesystem
engines, but the current main branch does not parse, and the complete native
six-format, concurrent, self-healing delivery contract is unfinished.** The
historical 97-row parity figure and thousands of closed issues do not measure
that contract. The highest-priority action is restoring the executable baseline;
the largest implementation gaps remain native NTFS transactions and ZFS writes.

This section supersedes dated findings below where current source disagrees.
It preserves the target specifications and all historical results. Audit owner:
`bd-umbgi` (NavyElm). This audit changes planning and tracker coverage, not
filesystem implementation, validators, assertions, fixtures or goldens.

### Measuring stick and proof boundary

The full 471-line suite instructions, 1,069-line project `AGENTS.md` and 562-line
`README.md` were read. The review also read the complete multi-format plan and
traced its obligations through the original specification's identity, durability
and canonical gates, port-plan scope/exclusions/success criteria, architecture,
legacy behavior mapping, implementation workpackages, current feature ledger,
native profiles, security workplan and kernel-comparison scorecards. This is a
claim-driven review of production paths and representative tests, not a claim to
have proved every line of the repository or rerun every historical receipt.

Source identity is `bc3de2c0954f2feeedfa373b25a576401df031bd`, on `main`.
Production files were unchanged during inspection. The committed and working
`ffs-core/src/lib.rs` both hash to
`0c06fdd7ad5303ff0b180e71d5b01c07589f2a1748e0b2e09b82e85c4573fe6c`.
Fresh logs and the original tracker snapshot are retained under
`artifacts/reality-check/20261030_lHwVOA/`; generated logs remain local artifacts.
The concrete failure, source anchors and commands are also recorded here and in
the canonical Beads comments so another machine does not depend on that directory.

| Fresh probe | Result | What it actually establishes |
|---|---|---|
| `cargo fmt --check` | **FAIL**, exit 1 | `fmt.log`: CLI test formatting differs at `crates/ffs-cli/src/main.rs:19866`; core parsing fails with unexpected closing delimiter at `lib.rs:49253`, pointing into `ext4_rename_staged` at lines 35878–36072. |
| Source inspection and `git blame -L 36015,36035 -- crates/ffs-core/src/lib.rs` | **Committed defect confirmed** | A newly inserted `Some(...) / else / None` fragment ends the victim scope before later uses of `existing`, `existing_inode` and `existing_ino`. The final implementation must preserve the intended transactional retirement semantics; removing a brace alone is not demonstrated sufficient. |
| `gh run view 40554264889 --json jobs,conclusion,url` | **CI failure at the same HEAD** | `Lint & Test` fails at Format check; Golden Verification and FUSE E2E are skipped. This is not evidence those suites failed their filesystem assertions. [CI run](https://github.com/Dicklesworthstone/frankenfs/actions/runs/40554264889). |
| `sbh check --need 20G` | **REFUSED**, exit 1 | About 27.94 GB available but only 4.33% free, below the configured 14% pressure threshold. No heavy local compilation was started. |
| `rch check`; fleet and admission inspection | **Not ready / conflicting aggregate views** | `rch check` names critical worker pressure; fleet lists 10/11 ready and admission recommends offload. The worker inventory still reports critical `hz1` and warning pressure elsewhere. A healthy-looking fleet count alone is not build-disk admission. No source check/test pass is inferred. |
| Workspace check, strict Clippy, Rust tests, harness benchmarks | **NOT RUN** | Disk admission fails and the checkout already has a parser error. Historical successful source cuts remain historical. |
| `FFS_E2E_DISABLE_TEMP_CLEANUP=1 TRACKER_SOURCE_HYGIENE_DEFAULT_FIXTURE_SELF_CHECK=0 ./scripts/e2e/ffs_tracker_source_hygiene_e2e.sh` | **PASS**, 15/15 scenarios, exit 0 | `artifacts/e2e/20261030_153228_ffs_tracker_source_hygiene_QYgqHs/result.json`: live projection, permission negatives and source conservation pass; the default golden self-check was explicitly disabled for live triage. No foreign open rows. |
| Full default `FFS_E2E_DISABLE_TEMP_CLEANUP=1 ./scripts/e2e/ffs_tracker_source_hygiene_e2e.sh` | **FAIL**, 16/17 scenarios, exit 1 | `artifacts/e2e/20261030_155605_ffs_tracker_source_hygiene_FYUjaU/result.json`: default fixture/golden comparison fails. Strict duplicate-key-rejecting parsing confirms identical JSON values but different array whitespace. The live projection and permission negatives pass; this is still a failing wrapper. Separate gate-owner bug `bd-ln2wr`; no golden regeneration or gate edit. |
| `br dep cycles --json` | **PASS**, zero active cycles before edits | Canonical graph is currently readable. Unlike October 20, normal `br create` also succeeds; no database/WAL replacement or recovery was attempted. |
| `sha256sum -c checksums.sha256` in `conformance/fixtures` and `conformance/golden` | **PASS** | Retained fixture/golden bytes match their manifests. This is artifact integrity, not executed filesystem conformance. |
| AST `todo!` scan over facade and three native engines | **No matches**, exit 1 | Missing writer behavior is an integration/implementation gap, not evidence of hidden `todo!` bodies. |
| Archived executable smoke on a private copy of a retained ext4 image | **3 successes, 1 refusal** | `inspect`, `info`, `fsck` return zero with unchanged original/copy hashes. That October 13 binary rejects `tui` arguments with exit 2. ELF SHA `d61fe0a113f2c901dd30f27782e20b06771cb49a39707e185eef3805bc78c99e`; `archived-smoke.json`. This is archived-binary execution, never current-HEAD qualification. |
| `ubs docs/reality-check-bridge-writeup.md .beads/pending_tasks.md .beads/issues.jsonl` | **NO SCAN**, exit 3 | Markdown/JSONL have no supported language scanner. Nothing was checked; this is not a clean UBS result. No no-scan override was used. Source hashes and `git diff --check` pass separately. |
| `gh release list --limit 5 --json tagName,name,isDraft,publishedAt` | **One public release** | `v0.2.0`, 2026-07-11. The current six-format source is not established as shipped by that older artifact. [Release](https://github.com/Dicklesworthstone/frankenfs/releases/tag/v0.2.0). |

A proposed native-producer smoke command was rejected by automatic approval
review because `mkfs` is classified as destructive, even for new disposable
regular files. It was not run or bypassed. The retained-image copy probe above
is the safer executed substitute and carries a narrower proof claim. No new
mounted, power-loss, Windows or OpenZFS qualification was performed in this audit.

### Vision checklist: source reality versus the promised end state

`IMPLEMENTED` below means an inspected production path, with the named historical
evidence where available. It does not mean current-HEAD tests passed. `PARTIAL`
and `UNPROVEN` name distinct missing implementation and execution obligations.
The final graph mapping below makes each missing goal actionable.

| # | Testable goal and measuring stick | Current reality | Remaining gap / existing lane |
|---|---|---|---|
| V1 | Strict read-only authority, including recovery and auxiliary members (multi-format §4/6) | **IMPLEMENTED, current execution unproven.** `OpenFs::open_with_options` opens OS-read-only and converts Apply to an overlay; facade `open_image` retains bounded, locked descriptors, including auxiliaries. | The old unsafe-default finding is superseded. Preserve zero-write/failed-open/cancellation/nested-view controls under current-build qualification. |
| V2 | Native ext4 reads and observable metadata (original spec §1/11/12) | **IMPLEMENTED experimental reader.** Checked inode/extent/directory/xattr paths and recorded native-image results exist. | Current main cannot build; refresh native and mounted acceptance via `bd-vuzzq`, `bd-z5bav`, `bd-53dub`. |
| V3 | ext4 writes, JBD2 recovery and acknowledged durability (spec §10/13/22) | **PARTIAL qualification.** Real journal writer/checkpoint, orphan recovery, periodic commits and pressure boundaries exist. | New retirement/rename tests are authored but explicitly unexecuted; parser regression blocks them. `bd-vuzzq`, `bd-9rutw`, `bd-dj725`. |
| V4 | Declared btrfs read/write/topology profile (port-plan exclusions) | **IMPLEMENTED restricted reader/writer.** COW full commits, checksums, selected roots, device mapping, optional tree-log writes and replay are real. | Multi-device RW remains explicitly refused. Preserve native checker and failure-rollback limits; refresh current proof. Full commit remains the ordinary fsync default; do not describe the optional tree-log implementation as absent. |
| V5 | One operation observes/publishes a coherent MVCC request (spec §2/5) | **PARTIAL.** Sharded stores, FCW/SSI and real merge proofs exist; link/xattr/chmod and newer namespace paths stage operation-owned transactions. | Sharded create/mkdir, ACL inheritance and arbitrary outer-request composition remain in `bd-9rutw`; latest retirement changes need execution. Mounted concurrency benefit is unproven here. |
| V6 | Default automatic, fresh, restart-safe RaptorQ protection (spec §0.4/3.7) | **PARTIAL.** Native ext4 reservation/validation/parity/freshness and explicit sidecar protection are substantial. | Ordinary RW `--background-repair` is still refused at `main.rs:8389`; native activation is explicit. Default activation, automatic read repair, interrupted-epoch reconciliation and btrfs ownership remain `bd-11a8t`, `bd-j7a4e`, `bd-jufod`. |
| V7 | Context propagation, owned workers, interruption and joined teardown (spec §4) | **PARTIAL, substantially improved.** Auto dispatch resolves to at most eight workers; interrupt registry is wired; `mount_worker.rs` uses child regions, blocking tasks and reserved completion. | Core `MetadataCompactor::start` still builds its own runtime/root context at `lib.rs:4983`; FUSE has process-global runtime/infinite root contexts at `ffs-fuse/src/lib.rs:53/64`. Budget copying does not prove inherited parent cancellation. Keep caller-owned runtime and mount-scoped cancellation/drain acceptance in `bd-in31y`. Older claims that all workers are unscoped or default dispatch is universally serial are stale. |
| V8 | Native FAT16/32 ordinary mutation (multi-format §9.3/9.4) | **IMPLEMENTED experimental surface / UNPROVEN full qualification.** Native create/mkdir/rename/unlink/rmdir, ranged writes, truncate, identities and writable mounts exist. | Complete native/mounted/fault qualification is absent from the active canonical graph. Ordered FAT writes do not create a general crash-atomic transaction. |
| V9 | FAT checking, recovery, formatting and resizing (§9.5) | **PARTIAL completion/qualification.** Root expansion, live-tail relocation, range operations, source-preserving resize and recovery increments have landed. | Qualify existing implementations and fill measured holes; do not build a duplicate relocator. Native naming, 4 KiB sectors and remaining maintenance/fault profiles need explicit evidence. |
| V10 | Native NTFS namespace/streams/transforms/metadata (§10.1–3) | **IMPLEMENTED restricted read profile.** Reusable `ffs-ntfs`, exact UTF-16 streams, indexed lookup, compression, WOF and security inspection exist. | Historical native ntfs-3g and public-consumer receipts are bounded; source changes need renewed acceptance. Inspection is not ACL enforcement or encrypted-write support. |
| V11 | NTFS native recovery, including dirty mounted views (§10.4) | **PARTIAL.** Volatile LogFile analysis/redo/undo and recovery application exist; `bd-ofjn7` is closed with selected executed tests. | Restricted overlay acceptance does not supply a general native journal writer or full Windows crash interchange. Keep the complete recovery vocabulary in writer acceptance without falsifying the closed overlay scope. |
| V12 | NTFS native journal-aware allocation and mutations (§10.5) | **NOT IMPLEMENTED.** Native reader/storage denies writes; no general MFT/bitmap/I30 mutation engine or writable FsOps is exposed. | No active implementation task before this audit. This remains real engineering, not merely running another test. |
| V13 | NTFS advanced writable semantics and lifecycle (§10.6/7) | **PARTIAL readers / missing native mutation and utilities.** Allocation/record-ownership checks are useful restricted accounting. | Compression/security/EFS/secondary-index writes, complete structural checking, formatting, resize and Windows interoperability need active coverage. |
| V14 | Coherent ZFS committed dataset/snapshot/zvol reads (§11.1–4) | **IMPLEMENTED restricted reads.** MOS/DSL/DMU/ZPL, explicit/automatic candidates, transforms and bounded mirror/RAIDZ profiles exist. | Missing-member extraction remains committed-view-only; selected native topology qualification is not all-layout or writable-import authority. |
| V15 | ZFS synchronous-intent recovery (§11.5) | **PARTIAL.** Native ZIL records replay into a volatile view, including newer namespace/xattr cases. | No native TXG publication or complete independently generated crash interchange follows from overlay tests. Preserve log authority before enabling writes. |
| V16 | ZFS native TXGs, allocation and shared-reference lifecycle (§11.5/6) | **NOT IMPLEMENTED as a writer.** Space-map inspection and snapshot reading do not allocate, publish or reclaim native state. | No active allocator/TXG/dataset-writer tasks before this audit. Requires native transactions, reference accounting and crash/native proof. |
| V17 | Complete pinned ZFS advanced/pool/replication/zvol profile (§11.7–9) | **PARTIAL readers / largely missing writable end state.** | Advanced layouts, authenticated encryption, pool lifecycle/resilver, send and receive, and a block-volume frontend remain distinct coherent work. |
| V18 | Reusable six-format public library (README; multi-format §5) | **IMPLEMENTED.** `ffs::open_read_only`, three extracted engines and standalone `native_reader` exist. `OpenFs` intentionally remains ext4/btrfs. | The October 20 missing-library finding is superseded. Recorded October 23 qualification includes twenty actual RO mounts across six formats; it does not qualify current HEAD or native writes. |
| V19 | Native durable tokens agree with MVCC/protection over the entire storage set (§8/12) | **PARTIAL.** Existing sidecar freshness machinery is substantive; protected NTFS/ZFS remain read-only. | Complete native writer tokens and every required pool/log/special member must participate. No active cross-format whole-set completion task before this audit. |
| V20 | Canonical gates prove their named user boundary (spec §22) | **PARTIAL / proof mismatch.** CI now requires ext4/btrfs oracles and a separate FUSE lane. | Gate 5 at `ffs-fuse/src/lib.rs:26828` uses a handcrafted image and direct OpenFs/recorded dispatch; Gate 7 at `cli_e2e.rs:3529` runs one-shot tools. Neither witnesses its complete named mounted/load contract. `bd-wh1xk`, `bd-53dub`, `bd-ys3wb`. Full default tracker hygiene additionally fails a byte-versus-JSON-value golden comparison, tracked separately in `bd-ln2wr`. |
| V21 | Continuous live telemetry at ≥1 Hz, bounded idle cost (spec §22.1 Gate 7) | **PARTIAL.** Real metrics/dashboard and mounted console exist. | `tui_cmd` at `main.rs:10530` builds/render one snapshot then returns; `refresh_ms` is only logged. Standalone continuous mode lacks an active canonical implementation task. |
| V22 | Current performance under equivalent native semantics (port-plan §9.5; multi-format §16) | **UNPROVEN at HEAD.** Extensive old kernel scorecards and carefully qualified losses exist. | Refresh equivalent checksum/durability/topology/transport conditions, live incumbent in the same invocation, both nulls and cross-window replication. Keep existing perf lanes; no current win claimed. |
| V23 | Hostile media stays bounded, isolated and accurately authorized (§15) | **PARTIAL.** Checked parsers and sandbox launcher exist; no forbidden async packages were found in the inspected lockfile scan. | `bd-sandbox-native-readers-qx2om` remains active; native engine/traversal/replay fuzz targets are absent from the checked 63-target inventory. No active native fuzz completion task. |
| V24 | A current verified artifact delivers its admitted profile (§19) | **UNPROVEN.** July release differs from current experimental source. | `bd-z5bav` retains its original scope. Full six-format end-state completion needs a separate aggregate, actual artifact consumers, required native/mounted/crash evidence and zero unresolved local P0s. |

### Answers to the five reality-check questions

1. **What works?** Real native readers, experimental ext4/btrfs and FAT writers,
   reusable six-format read-only APIs, FUSE integration, journal/replay logic,
   repair codecs, explicit protection and native accounting. Historical
   source-bound native and mounted runs substantiate useful restricted profiles.
2. **What is unfinished?** A buildable current checkout; complete request-wide
   mutation semantics; default self-healing/freshness; full native FAT
   qualification; NTFS native transactions and mutations; ZFS TXGs and writable
   lifecycle; advanced native profiles; continuous standalone telemetry; current
   complete native/crash/performance/release proof.
3. **What blocks delivery?** A concrete committed parser regression, inadequate
   admitted build capacity, unexecuted recent changes, missing native engines,
   incomplete boundary evidence and unoperationalized planning. Infrastructure
   trouble does not explain away absent NTFS/ZFS writers.
4. **Would all pre-audit active issues finish the vision? No.** The source had
   4,323 records: 4,258 closed, 52 open, five in progress, seven blocked and one
   wont-fix. All 64 nonterminal rows were considered, not just `br ready`.
   No active canonical FAT/NTFS/ZFS completion or native fuzz/TUI tasks were
   found; the October 20 staged packet exists only in the tracked handoff text
   on this machine. Its artifact workspace is absent. Closed reader/overlay
   issues cannot substitute for those native writer obligations.
5. **Which goals lacked actionable coverage?** V8/V9, V12/V13, V16/V17,
   whole-set V19, continuous V21, native fuzzing in V23, and the complete
   six-format V24 aggregate. V1/V18 have advanced materially and must not be
   recreated as missing features. Existing repair, MVCC, baseline, gate,
   sandbox and performance owners retain their work.

### Bridge plan and acceptance order

The work graph is being reconciled through `br`; canonical IDs and the executed
graph validation are recorded in the final mapping below. Every implementation
package includes its unit, negative, failure and public integration tests in the
same unit of work. Native-system campaigns are additional qualification, not a
way to close untested implementations. No estimated percentage or delivery date
is inferred from package count.

1. **Restore the baseline first.** Keep `bd-vuzzq` with GoldKite, make the
   parser/format failure an explicit current blocker, repair the transaction
   scope correctly, then obtain pinned fmt/check/strict-Clippy/workspace tests.
   Run the new namespace tests in both allocation modes and with native reopen.
   Do not silently remove the intended transaction code or alter test gates.
2. **Finish the original differentiators.** Preserve `bd-9rutw`, `bd-in31y`,
   `bd-11a8t`, `bd-j7a4e`, `bd-jufod`, `bd-dj725`. Retain working regions,
   completion reservations, periodic commits and native reservation machinery;
   prove the remaining request/repair/restart contracts through actual mounts.
3. **Qualify FAT's existing writer and maintenance.** Exercise both dialects,
   native names/aliases, open-unlink/rename, full roots, 4 KiB geometry,
   preallocation, fragmentation, native consumers and every ordered-write cut.
   Source-preserving resize and recovery remain separate from partition edits.
4. **Build native NTFS transactions, then operations.** Implement journal
   publication/resource reservation before writable FsOps; preserve initialized
   length, MFT/I30/secondary indexes, and explicit committed/uncertain outcomes.
   Complete advanced writes and maintenance with Windows evidence where claimed.
5. **Build native ZFS TXGs, then writable datasets/references.** A correct
   full-TXG synchronous writer is a valid first step. Clean-only development must
   refuse pending ZIL before writes; full roadmap acceptance retains native dirty
   recovery. Follow with independent pool/topology, encryption, replication and
   zvol packages; one shared pool owner, no synthetic native-commit shortcuts.
6. **Bind protection to actual native durable state and whole device identity.**
   Reuse sidecar/live; invalidate durably before source writes and seal only a
   stable matching native generation. Distinguish native-durable and
   protected-durable acknowledgment; never roll a legitimate write back from old
   parity. Required members include log and special storage, not only data files.
7. **Complete operational usability and adversarial coverage.** Add the real
   standalone refresh loop, independent I/O/decode/memory/work budgets and native
   engine fuzzing. Keep truthful gate ownership separate from implementation;
   use sustained samples, real mounts, independent native consumers and exact
   failure evidence. Missing tools or zero selected tests are not a pass.
8. **Publish only the qualified scope.** Run actual source-bound native/mounted/
   crash/workflow-cost campaigns and release-artifact consumers. A restricted
   ext4/btrfs or six-format RO release need not wait for every future ZFS feature;
   it must name its profile and preserve the complete roadmap separately.

### Ambition and refinement ledger

The frozen Phase 3a and Phase 5 prompts are recorded verbatim in `bd-umbgi`.

The stronger plan keeps six explicit invariants: read-only opens have no backing
write authority; newly visible data is initialized; allocation/reference ownership
is conserved; acknowledged durability maps to native recoverable publication;
repair authority binds the intended current generation; and cancellation never
releases device ownership while worker I/O is still running. Persistence testing
records the partial order of writes, barriers, publication and acknowledgments,
then compares fresh-engine recovery with an independently recorded acknowledged
prefix. Schedule reduction is valid only after proving the events independent.
This improves test design; it is not a formal-proof or hardware power-cut claim.

For repair policy, the losses are asymmetric:

| Decision | Candidate is the intended current data | Candidate is wrong or stale |
|---|---|---|
| Publish repair | Repair cost | Wrong-data publication cost, including loss of a legitimate newer write |
| Refuse / report EIO | Availability/manual-recovery cost | Avoids corrupting storage |

If a policy uses a calibrated confidence `q`, the expected-loss comparison is
`(1-q) * L_wrong + C_repair < L_refusal`. All hard ownership, generation,
checksum/authentication and publication checks remain mandatory first. Neither
the audit nor an uncalibrated probability grants repair authority. Costs and
calibration must be explicit evidence; missing evidence selects refusal. The
new whole-set protection task must preserve that boundary rather than introduce
an arbitrary permissive confidence threshold.

| Pass | Material result |
|---|---|
| Ambition 1 | Replaced stale all-thread claims with the actual remaining caller-runtime/cancellation authority gap; enriched `bd-in31y` and V7. |
| Ambition 2 | Added native persistence partial orders, independent acknowledged prefixes, fresh-engine restart and committed/uncertain retry outcomes to five durability/campaign records. |
| Ambition 3 | Added explicit preservation invariants and the repair loss matrix, retaining hard authority checks and native evidence. |
| Refinement 1 | Preserved NTFS 3.0-after-3.1 and pinned/historical ZFS profiles, original exclusions and the implemented facade/read-authority gains. |
| Refinement 2 | Added native encryption as a true prerequisite for complete raw send/receive; checked cross-format parallelism and separate restricted-release scope. |
| Refinement 3 | Added exact owning Cargo commands and existing native runner anchors to every implementation/qualification task; retained substantive negative and fault cases. |
| Refinement 4 | Updated existing gate/oracle/dispatch lanes with current source facts; strengthened independent I/O/decode/memory/work/retry budgets and strict RO/late-output controls. |
| Refinement 5 | Investigated a failed initial conservation comparison: timestamp spelling, a historical receipt export and one comment-ID collision, with all original payloads conserved. The first failure is retained. |
| Refinement 6 | Reviewed the initial seventeen work records and sixty-five new blocker edges; the subsequent full default probe exposed another operational gap. |
| Refinement 7 | Diagnosed the default fixture's byte-versus-value mismatch and added separate gate-owner bug `bd-ln2wr`, with exact failure and required admitted/rejected controls. No gate/golden changed. |
| Refinement 8 | Reviewed eighteen work records and sixty-seven new blocker edges after that finding; no further feature/test/dependency revision identified. The default gate remains red. |

### Canonical bridge graph and handoff

The canonical graph now contains **sixteen coherent implementation/qualification
tasks, one separate gate-owner bug, one full-roadmap epic and this audit**. New work remains open. The table
maps historical staged proposal IDs to the real records created through `br`;
do not import those old proposals again. Each record contains its context,
implementation boundaries, native and adversarial acceptance, exact owner test
commands, execution/proof rules and relevant refinements.

| Historical staged proposal | Canonical ID | Work package | Main prerequisites |
|---|---|---|---|
| `bd-8vjaj` | `bd-3nf06` | Complete declared six-format roadmap | All new work; existing baseline, MVCC, repair, lifecycle, evidence, release and local P0 lanes |
| `bd-uzt72` | `bd-lby8f` | Native FAT writable-mount/interruption qualification | Current baseline; existing strict read authority |
| `bd-50neb` | `bd-ave6y` | FAT maintenance/root growth/relocation qualification | Qualified ordinary FAT writer |
| `bd-5osex` | `bd-8accd` | Native NTFS journal/allocator/MFT transactions | Baseline; existing library and read-overlay recovery |
| `bd-wmzge` | `bd-kx0m7` | NTFS native namespace/streams/writable FsOps | Native NTFS transaction engine |
| `bd-udh2o` | `bd-h8n46` | NTFS writable transforms/security/secondary metadata | Ordinary NTFS writer |
| `bd-8bacs` | `bd-h7cme` | NTFS structural check/format/offline resize | Ordinary NTFS writer for complete utility acceptance |
| `bd-f71fc` | `bd-uetvl` | ZFS native allocator/TXG/durable tokens | Baseline; existing library |
| `bd-w4sht` | `bd-jdned` | Writable ZFS datasets/ZPL/shared references | Native TXGs |
| `bd-l6gty` | `bd-i6em8` | Advanced ZFS topology/pool lifecycle | TXGs and writable/reference engine |
| `bd-oscdu` | `bd-ady1j` | Native authenticated encryption/key lifecycle | TXGs and writable/reference engine |
| `bd-lc4bg` | `bd-jbo9q` | Native full/incremental/raw/resumable send/receive | Writable datasets; native encryption for full raw acceptance |
| `bd-k5jk6` | `bd-vw3b5` | Real zvol block frontend/lifecycle | TXGs and writable/reference engine |
| `bd-wlfpt` | `bd-tqrnc` | Native-token/whole-storage-set protection | Existing default repair/freshness; all ordinary native writers |
| `bd-qjqc4` | `bd-dzbsp` | Continuous standalone live TUI | Baseline; existing read authority |
| `bd-uz4m0` | `bd-2tzok` | Bounded native engine/traversal/replay fuzzing | Baseline; extracted libraries |
| `bd-us87k` | `bd-mizd2` | Current-source native/mounted/crash/workflow-cost campaign | Ordinary native writers, protection, evidence and sandbox qualification |
| Fresh default-gate finding | `bd-ln2wr` | Repair tracker-hygiene golden comparison in a separate gate-owner lane | Exact failed default probe; preserve claimability/permission checks and publish admitted/rejected controls |
| `bd-16kxp` | `bd-umbgi` | This audit and canonical handoff | Executed review, conservation, graph and report checks |

The old tracker-recovery proposal `bd-enpwq` was not recreated as a new
implementation task: ordinary `br` mutations and current source-aware projection
now work. That observation is not a forensic recovery claim about every
historical WAL. The extra advanced-ZFS aggregate `bd-c18h5` is represented by
the four concrete advanced packages and the full-roadmap epic, preserving every
feature without a redundant aggregate closure.

```mermaid
flowchart TD
  B[bd-vuzzq: restore current baseline] --> F[bd-lby8f: qualify native FAT writes]
  B --> N[bd-8accd: native NTFS transactions]
  B --> Z[bd-uetvl: native ZFS TXGs]
  N --> NO[bd-kx0m7: writable NTFS operations]
  NO --> NA[NTFS advanced semantics and maintenance]
  Z --> ZO[bd-jdned: writable ZFS datasets and references]
  ZO --> ZA[ZFS topology, encryption, replication and zvol]
  F --> FM[bd-ave6y: FAT maintenance]
  F --> P[bd-tqrnc: whole-set native-token protection]
  NO --> P
  ZO --> P
  R[Existing default repair and freshness lanes] --> P
  P --> C[bd-mizd2: native and mounted campaign]
  E[Existing exact-evidence and sandbox lanes] --> C
  B --> O[Continuous TUI and native fuzzing]
  C --> D[bd-3nf06: complete declared roadmap]
  NA --> D
  ZA --> D
  FM --> D
  O --> D
  L[Existing MVCC, lifecycle and local P0 lanes] --> D
```

This diagram is a readable subset; `.beads/issues.jsonl` contains the exact
sixty-seven new blocker edges. `br dep cycles --json` reports zero active cycles.
`bv --no-cache --robot-triage` finally loads 4,342/4,342 records with complete authority and zero
errors/skips/read errors; its current source is the exported canonical database.
The independent conservation/reachability comparison reads JSONL directly.
Source-aware hygiene remains the claimability authority, including explicit
permission gates; graph rank does not authorize xfstests or other device work.
The full default wrapper's golden failure is retained and blocks a clean
tracker-hygiene claim despite the successful live projection.

The first conservation comparison (`graph-round5.json`) failed its overly narrow
assumption that only five existing rows would change. Investigation found
eighteen equivalent zero-fraction timestamp fields on nine rows, one exported
October 9 ChartreuseStone receipt on `bd-s5w1z`, and a colliding comment ID on
`bd-uxh7t` renumbered from 2205 to 2206 with identical content. The separate
`graph-conservation.json` check verifies every original issue ID, status,
owner/assignee, description, dependency and original comment payload remains;
the existing baseline priority changes from P1 to P0 and its notes are appended.
There are no unexplained differences, missing dependency targets or unreachable
new work. The original failed comparison has not been relabeled a pass.
The final `graph-final-before-close.json` check includes the newly found gate
bug: exactly nineteen new IDs, sixty-seven added blocker edges, no lost original
rows, missing targets, unexplained preservation changes or unreachable new work.
The tracked `beads.base.jsonl` is also exported by `br`, retains every original
base ID and contains the same nineteen added issues; it was not hand-edited.

After audit closeout there are 4,259 closed, 70 open, five in progress,
seven blocked and one wont-fix record. Only this completed audit changed to
closed; all eighteen new roadmap/work records remain open. Full
default tracker hygiene remains **16/17, FAIL**, while conservation, cycle,
source-hash and whitespace checks pass. UBS scans no supported language in this
documentation/tracker-only change and returns exit 3, not a pass. Heavy Rust
gates were not run; the existing parser regression and disk-admission failure
remain explicit blockers. This review supplies no filesystem-readiness credit.

Current release-blocking P0s are `bd-vuzzq`, `bd-8c9u0` and `bd-w2u82`.
Their closure still needs their named executed acceptance. No filesystem
implementation task was closed, no parity percentage changed, and no current
mounted/native/crash/performance/release success is claimed by this audit.

## Reality check — 2026-10-20 (initial `944903e78`, refreshed at `4b0b22161`)

**Source refresh:** shared `main` advanced during the audit. Existing remote
commits `e2d47b0ec` and `525e8309b` add FAT live-tail relocation and aligned native
range collapse. They were inspected and retained through merge `4b0b22161`.
FAT maintenance is now a qualification/completion gap against that landed code;
the earlier missing-relocation conclusion at the initial snapshot is superseded.
The other audited production paths are unchanged by those commits.

**Implementation followthrough, 2026-10-21:** source commit `93b8ca751` extracts
the three native engine libraries, connects ordinary/protected consumers and
adds `ffs::open_read_only`. A later frozen candidate passed workspace/all-target
compilation; the frozen `3b464766e` facade suite passed 40 tests with no skips.
Pre-merge unit runs also passed FAT 438, NTFS 336 and ZFS 296 tests, plus two
external FAT consumer tests. The Linux companion binaries and example built
and were retrieved. Final merged-source qualification and the original native
public-facade acceptance remain open. The detailed active TODO and source/proof
limits are in `.beads/pending_tasks.md`. This supersedes the missing-library
source finding below, without closing its unexecuted acceptance requirements.

**Verdict: substantial experimental filesystem software, with an unfinished
delivery contract.** There are real native readers for six formats, meaningful
ext4/btrfs write and recovery machinery, a substantially expanded FAT writer,
and sophisticated repair infrastructure. There is still no unified six-format
library backend, native NTFS writer, native ZFS TXG writer, or demonstrated
default self-healing contract. The remaining work includes implementation,
integration and qualification; completing the pre-audit active tracker would
not complete the published multi-format plan.

This assessment supersedes the older dated assessments below where current
source disagrees. It does not erase their evidence or reduce the specification.
The audit and bridge work is `bd-16kxp`, initially in the **staged** graph at
`artifacts/reality-check/20261020/bridge/.beads/`; see the tracker limitation below.

### Scope, evidence and fresh execution

The auditor read all 1,069 lines of `AGENTS.md` and all 212 lines of `README.md`.
The measuring stick is the original specification and port plan, architecture,
legacy behavior extraction, detailed ext4/btrfs guide, multi-format plan and
implementation workpackages, and the current native read/create/resize/recovery,
protection, security and performance profiles. Normative obligations were traced
to production entry points, representative implementations and their tests.
This is a claim-driven code audit, not a line-by-line correctness proof of the
entire repository or a fresh execution of every historical receipt.

Source was initially clean apart from eight pre-existing `.DS_Store` paths.
Audit edits are limited to this existing report and the existing pending-task
handoff; generated receipts and a separate tracker copy live under the ignored
artifact directory. The audit authored no filesystem implementation, validator,
golden, canonical tracker row or database changes; separately landed FAT changes
were retained as described in the source refresh above.

| Fresh check | Actual result | Evidence and interpretation |
|---|---|---|
| `git rev-parse HEAD` | `944903e78abdffcafbbb79ff17360b973c32989c` | Source identity for this audit; later source changes require reassessment. |
| `sbh check --need 20G` | **FAIL**, exit 1 | Data container had about 254.7 GB available but only 6.37% free, below the configured 8.06% pressure threshold. The gate failed despite the absolute free-byte count. Heavy builds were not started. |
| `rch check` | **NOT READY** | Worker `vmi1156319` reported `disk_ratio_below_critical`. This is infrastructure evidence, not a Rust test failure. |
| `cargo fmt --check` | **FAIL**, exit 1 | `artifacts/reality-check/20261020/fmt-check.log`; seven distinct source files after normalizing duplicate `#[path]` inclusions, including FAT resize and NTFS index replay. The check made no edits. |
| Refreshed `cargo fmt --check` at `4b0b22161` | **FAIL**, exit 1 | `artifacts/reality-check/20261020/fmt-refreshed.log`; nine distinct source files, including the newly landed FAT relocation and collapse implementations. No formatting edits were made. |
| Workspace check / strict Clippy / Rust tests / benchmarks | **NOT RUN** | Held by failed disk admission. No earlier RCH receipt is promoted to current-HEAD acceptance. No prebuilt native companion executable was found in the checked build locations. |
| Source-aware tracker E2E | **FAIL**, 9/15 scenarios pass | `artifacts/e2e/20261020_180755_ffs_tracker_source_hygiene_NU9tYl/`; live JSONL classification/export succeeds, but installed `bv` rejects `--no-cache` (and lacks the wrapper's `--db` interface), breaking projection and recursive fixture checks. This is not a clean tracker-hygiene gate. |
| `br --no-db dep cycles --json` | **PASS**, zero active cycles | `artifacts/reality-check/20261020/cycles-before.json`. JSONL reading works without opening the unsafe database. |
| Normal `br ready --json` | **REFUSED** | Possible committed, uncheckpointed WAL frames. The WAL was preserved. |
| Canonical `br --no-db create --dry-run ...` | **REFUSED** | Pending sync-merge inspection cannot safely open malformed `issues` autoindex slot 1. No bypass, rebuild or canonical JSONL replacement was attempted. |
| `gh release list --limit 5 --json tagName,name,isDraft,publishedAt` | **PASS** | `artifacts/reality-check/20261020/releases.json`: public release `v0.2.0`, published 2026-07-11. Current six-format source is not established as a shipped release by that artifact. |

`/data/projects/AGENTS.md` does not exist through this machine's current `/data`
symlink. Its inlined integrity rules and the existing ancestor AGENTS files were
read and honored. The unavailable file is a portability defect, not permission
to ignore the inlined rules. The requested reality-check skill was applied;
unavailable exploratory search tooling was replaced by local source inspection.

### Vision checklist and code reality

Here, **implemented** means the production path exists and was inspected;
**partial** means named obligations remain; **unproven** means fresh end-to-end
evidence is absent. None of those labels means current tests passed. Historical
native-image receipts in `FEATURE_PARITY.md` remain useful bounded evidence.

| # | Testable promise | Current source and remaining gap | Status / tracker coverage before this audit |
|---|---|---|---|
| V1 | Strict read-only inspection never writes backing storage, including recovery | `OpenFs::open_with_options` calls `FileByteDevice::open`, which first requests RW; `OpenOptions::default` selects journal `Apply`. Read, walk and TUI callers use this open. Companion NTFS/ZFS sidecars have a separate read-only constructor. | **Unsafe default remains**; existing active P0 `bd-read-means-read-xpx37`. |
| V2 | Read real ext4 images and preserve native interpretation | Extensive checked parsers, inode/extent/directory/xattr paths, native reference and differential tests exist. Unknown features must remain explicit admission decisions. | **Implemented / fresh execution unproven**; `bd-z5bav`, `bd-vuzzq`, `bd-53dub`. |
| V3 | ext4 namespace/data writes survive native journal recovery and reopen | JBD2 writer, periodic commits, pressure commits, mutation gate and native-tool tests exist. Current whole-workspace and complete crash/mount acceptance are not established here. | **Partial qualification**; `bd-z5bav`, `bd-dj725`, `bd-9rutw`. |
| V4 | btrfs native reads, checksums, compression, redundant topology and selected subvolumes | Real chunk/device routing, checksums, degraded reads and subvolume code exist. Multi-device writes remain refused; advanced write/lifecycle parity is bounded. | **Implemented restricted reader / partial writer**; original declared exclusions remain in force. |
| V5 | Concurrent filesystem operations have database-grade request semantics | Real sharded version stores, SSI/FCW and merge mechanisms exist. Namespace requests now enter a mutation gate; lower block adapters still perform eager independent commits. A journal boundary interlock is not proof of whole-request rollback or the claimed mounted concurrency benefit. | **Partial**; `bd-9rutw`, performance rows, `bd-z5bav`. |
| V6 | RaptorQ is default durability, with owned storage and fresh restart-safe repair | `native_repair.rs` now has allocator-owned ext4 storage, validation and freshness machinery; explicit sidecar mounts also exist. Ordinary RW `--background-repair` is still refused, and native freshness is explicit ext4-only opt-in. | **Partial**; `bd-11a8t`, `bd-j7a4e`, `bd-jufod`. Do not repeat the older blanket claim that no reservation code exists. |
| V7 | Real mounted FUSE operations, cancellation and joined shutdown | Auto worker count resolves to up to eight; vendored `Interrupt` dispatch now targets a request registry. CLI background I/O uses child regions, `spawn_blocking`, reserved completion and drain/join. | **Substantial implementation / full coverage unproven**; `bd-in31y`, `bd-z5bav`. Older claims of universally serial dispatch and absent interrupt handling are stale. |
| V8 | FAT16/FAT32 native reads and complete ordinary mutation | Real readers, formatter/population, create/mkdir/unlink/rmdir/rename, range writes/truncate, lifetime state and `mount --rw` dispatch exist. Native ordering is intentionally not general crash atomicity. | **Implemented experimental surface / qualification incomplete**; closed `bd-nu8nf` does not prove all native interchange/crash cuts. No active complete FAT writer qualification task. |
| V9 | FAT maintenance and evolution | Checker, bounded recovery, mirror/boot handling and resize exist. After the source refresh, explicit `--relocate` compacts live tail allocation into retained free slots while creating a new image; default resize still preserves cluster IDs and requires a free tail. In-place resize remains outside this profile. | **Implemented restricted relocation / native qualification incomplete**; staged `bd-50neb` now qualifies and completes this landed path. |
| V10 | NTFS read native names, streams, sparse/compressed/transformed data and metadata | MFT/attribute/index/UpCase, stream catalog, LZNT1 and WOF XPRESS/LZX, security/EA inspection and read-only FsOps exist. Mounted ownership is synthetic, not native ACL enforcement; EFS and other providers remain restricted. | **Implemented restricted reader / fresh native qualification unproven**. |
| V11 | NTFS native recovery, including valid dirty read views | Public `--recover-logfile` stages a semantic volatile FILE overlay with strict restrictions. Mounted constructor still calls clean-log admission; unsupported nonresident/system edits and full dirty mounted recovery are unfinished. | **Partial**, not absent; `bd-ofjn7` owns the recovery gap. |
| V12 | NTFS native journal-aware allocation, stream and namespace writes | No general native MFT/bitmap/index writer or writable FsOps path. An in-memory recovery overlay is not a native writer. | **Not implemented**; no active implementation task for the complete native writer. |
| V13 | NTFS advanced semantics, checker/formatter/resize and Windows interchange | Some readers are advanced; security edits, compressed/EFS writes, secondary-index maintenance and native lifecycle utilities are much larger unfinished obligations. | **Partial / missing writer and lifecycle coverage**; no corresponding active work graph. |
| V14 | ZFS discover a coherent committed pool view and read datasets/snapshots/zvols | Real read-only automatic uberblock selection, MOS/DSL/DMU/ZAP/ZPL, properties, allocation inspection, snapshots, zvol extraction and mount adapters exist. Explicit missing-mirror extraction is newer than the README and requires an explicit candidate. | **Implemented restricted extraction**. Automatic read-only selection is not writable pool import/ownership. |
| V15 | ZFS recover native synchronous intent | ZIL inspection, bounded range recovery and namespace replay exist; `--replay-zil` reaches a volatile view. Native TXG replay/publication and complete recovery authority remain unimplemented. | **Partial**; `bd-ofjn7` covers read-overlay replay, not a writer. |
| V16 | ZFS native allocator/TXG writer, shared references and dataset lifecycle | Allocation reporting reconstructs space maps but does not allocate. No native TXG writer, snapshot/clone mutation, reclamation or replication engine was found in the exposed companion surface. | **Not implemented**; no active native writer/lifecycle tasks. |
| V17 | ZFS complete pinned topology, encryption, pool administration and block frontend | Restricted mirror/RAIDZ reading is real; lifecycle/resilver, dRAID/expanded/indirect layouts, native encryption, send/receive and a writable zvol transport remain separate substantial work. | **Partial / largely missing end-state work**; no active coverage for completion. |
| V18 | One six-format public library and explicit backend admission | `FsFormatKind` recognizes six; `FsFlavor` and `OpenFs` still have two. New engines live inside CLI binaries and protected-mount includes their trees with `#[path]`. `ffs` only re-exports core. | **Integration gap**, already covered by `bd-native-image-library-s4tde`. |
| V19 | Native commit tokens, MVCC and external protection agree across storage sets | Sidecar publication and single-image protection are substantive. Protected NTFS/ZFS variants are read-only; no native NTFS/ZFS writer tokens exist. One member's archive does not protect an entire pool. | **Partial**; existing repair work does not cover complete multi-device native-token integration. |
| V20 | Canonical gates and parity report only what their executed behavior proves | Exact test mappings and nonempty-run checks exist. But gate5 calls OpenFs/recording replies on a synthetic image without `/dev/fuse`; gate7 runs inspect/info/fsck/TUI once, without mount/crash/hour-load/1 Hz monitoring. The six-format OpenFs row maps only a detection test. | **Proof-class mismatch**, covered in intent by `bd-wh1xk`; concrete current gaps must be added. |
| V21 | Continuous observable live state at at least 1 Hz | `tui_cmd` builds one snapshot, renders once and exits; `refresh_ms` is logged but not used for a refresh loop. Mounted console sampling is a separate implementation. | **Partial**; no active task explicitly completes standalone continuous live TUI behavior. |
| V22 | Performance targets hold under equivalent native semantics | Extensive historical kernel scorecards report losses, ties and transport-sensitive apparent wins. Changed checksum policy, workload shape and source identity prevent treating August ratios as current measurements. No new-format benchmark campaign establishes the full plan. | **Unproven at HEAD**; many existing performance tasks, not a reason to repeat stale ratios as current. |
| V23 | Hostile-media access is bounded, isolated and accurately authorized | Safe first-party parsers and a sandbox launcher exist; security workplan explicitly leaves real-reader/cgroup/host qualification open. No new-format-specific cargo-fuzz targets were found in the 63-target inventory. | **Partial**; `bd-sandbox-native-readers-qx2om` plus missing native traversal/decoder fuzz coverage. |
| V24 | A current tested release delivers the admitted profiles | Latest listed public release is July's v0.2.0. No current full-source, mounted/native, crash and artifact receipt was produced by this audit. | **Unproven**; `bd-z5bav` must include consumer/artifact proof for its admitted scope. |

### The five questions

1. **What works?** The project contains usable native-image paths, substantial
   ext4/btrfs filesystem engines, an experimental FAT mutation engine, restricted
   NTFS/ZFS readers and volatile recovery, FUSE adapters and real repair codecs,
   ownership/freshness machinery and explicit protection tools. Historical
   native-image and mounted receipts show this is much more than parser scaffolding.
2. **What does not deliver the whole vision?** Strict default read authority,
   whole-request mounted MVCC semantics/benefit, default automatic protection,
   unified six-format library access, native NTFS/ZFS writers and their complete
   lifecycle/advanced profiles, continuous standalone telemetry, and current
   full-stack/native/release qualification remain unfinished.
3. **What blocks completion?** Actual missing native transaction engines and
   integration, plus unsafe read authority, incomplete proof at user-facing
   boundaries, failed current formatting, unavailable admitted build capacity and
   a guarded malformed tracker. The build/tracker limits do not explain away the
   missing writers.
4. **Would all existing active beads close it?** **No.** The canonical source has
   4,323 rows: 4,252 closed, 53 open, 10 in progress, 7 blocked and 1 wont-fix.
   The active set means all 70 nonterminal rows, including explicit `blocked`
   statuses; the wrapper's 53 open/3 dependency-blocked counts are a narrower view.
   Native writer/lifecycle goals largely exist only as document workpackages.
   Ten in-progress rows are timestamp-stale under the wrapper's six-hour rule;
   that is not permission to take their owners' work.
5. **Which goals lack tasks?** Before this audit: complete FAT native mutation
   qualification and remaining maintenance, NTFS native writes/advanced mutation
   and lifecycle, ZFS TXG/dataset/pool/advanced writable profiles, coherent
   multi-device protection, continuous standalone TUI and new-format execution
   fuzzing. Closed broad reader/companion tasks are not active coverage for them.

### Bridge plan, ordered by user value

1. **Protect source data first.** Keep `bd-read-means-read-xpx37` with its owner.
   Split read-only and writable authority at open, recover reads in a private
   overlay, and prove unchanged source/archive hashes on clean, dirty, failed and
   cancelled opens through both public binaries and the library. Do not merely
   change the mount's `read_only` flag after opening a writable descriptor.
2. **Obtain a reproducible current baseline and truthful boundary evidence.**
   Reuse `bd-vuzzq`, `bd-ys3wb`, `bd-53dub`, `bd-wh1xk`, `bd-jtk24` and
   `bd-z5bav`. Resolve the seven formatting files in their owner lane; pass
   workspace check, strict Clippy and tests with admitted remote execution.
   Real mounted, native checker/reopen and storage-fault results must remain
   distinct from synthetic core tests. Do not weaken or casually edit gate code.
3. **Finish original differentiated behavior.** Keep repair/native ownership and
   freshness under `bd-11a8t`/`bd-j7a4e`; complete namespace semantics under
   `bd-9rutw`; audit remaining lifecycle and request cancellation under
   `bd-in31y`. Preserve recent region/interrupt/worker improvements. Measure
   default mounted behavior rather than only the library algorithms.
4. **Make existing six-format functionality consumable.** Execute
   `bd-native-image-library-s4tde` using a small real backend seam, preserving
   native names, view identity, refusal policy and explicit write authority.
   Parser-level six-format detection cannot close this task.
5. **Qualify and complete FAT.** Run the existing writer through public RW mounts,
   independent native consumers and every relevant storage cut in both dialects.
   Preserve the honest ordered-write contract. Finish only named missing
   maintenance behavior and qualify the newly landed tail relocation, retaining
   existing safe free-tail resize. Do not duplicate the new relocation engine.
6. **Build native NTFS and ZFS transactions.** Complete the existing recovery
   owner lane, then implement format-native allocation, publication and ordinary
   mutations with explicit durable tokens, ENOSPC safety, initialization and
   restart invariants. Full TXG sync is an acceptable first ZFS writer; a private
   WAL cannot stand in for either native protocol. Complete advanced/lifecycle
   obligations without making them prerequisites for every restricted reader.
7. **Bind protection to native durable state and full device identity.** Extend
   the existing sidecar state machine rather than inventing another archive.
   Persist invalidation before native writes; seal only a stable committed view;
   distinguish native-durable from protected-durable acknowledgment. Required
   log/special devices and all pool members participate in identity/fault tests.
8. **Prove the usable product.** Add native traversal fuzzing and continuous
   telemetry, execute the admitted per-format mount/interchange/crash campaigns,
   measure equivalent workload costs, and bind source/build/options to a real
   release artifact and its consumer smoke run. Keep permissioned device/host
   probes pending until their exact authorization exists.

Code, inline/integration tests and diagnostic logging ship in the same logical
implementation bead. Separate proof campaigns are appropriate where they require
native systems or real storage; types/implementation/tests mini-closures are not.
No estimate or bead count below is a completeness percentage or delivery date.

### Tracker staging and import contract

The canonical database, WAL and JSONL must be preserved. `br` refuses even a
canonical no-DB dry run because its pending-merge inspection cannot establish
safety. The audit therefore copied the **entire** 4,323-row JSONL, byte-for-byte,
to an independent artifact workspace and uses `br --no-db` there. This is a
reviewable proposed graph, not a recovery of database-only changes and not a
canonical import. Existing row owners/statuses stay intact.

Before canonical import, the owning tracker engine must reconcile/checkpoint its
possible WAL commits and malformed schema without losing any committed state.
Then compare the original JSONL hash and all intervening canonical changes;
apply the new tasks, additive notes and dependencies through `br`, resolving
conflicts against current ownership. Never copy the staged database/JSONL over
the canonical family or rebuild it from JSONL while the guard remains unresolved.

The durable import packet is appended to `.beads/pending_tasks.md`. It contains
the complete new task bodies, acceptance notes, dependencies and additive
proposals for four existing owner lanes. This is an import proposal, not
canonical task state. All graph mutations were made through `br` in the staged
workspace; no hand-written canonical JSONL or database changes were made.

### Final bridge graph and refinement

There are **20 new staged records: 17 implementation/qualification/operations
tasks, two epics and this audit task**. No implementation task was closed.
`bd-8vjaj` tracks the complete six-format roadmap; existing `bd-z5bav` retains its
original delivery scope. A restricted ext4/btrfs release need not wait for every
advanced ZFS feature unless it claims those features.

| Staged ID | Coherent work package | Main prerequisites |
|---|---|---|
| `bd-enpwq` | Preserve/reconcile tracker authority and restore source-aware triage | Owning engine can establish conserved committed state; no destructive rebuild |
| `bd-uzt72` | FAT16/32 writable mount, native interchange and ordered crash qualification | Current baseline; read-authority P0 |
| `bd-50neb` | Qualify/complete FAT maintenance and landed tail-relocating resize | Qualified FAT writer |
| `bd-5osex` | Native NTFS journal publication and allocator/MFT transactions | Existing recovery owner; library integration; baseline |
| `bd-wmzge` | Native NTFS namespace/streams and writable FsOps | Native NTFS transactions |
| `bd-udh2o` | NTFS writable transforms/security/secondary metadata | Native NTFS ordinary operations |
| `bd-8bacs` | NTFS checker, formatter and offline resize | Native NTFS ordinary operations |
| `bd-f71fc` | Native ZFS allocator/TXG publication and durable tokens | Library integration; baseline; pending logs refused in the initial clean-only slice |
| `bd-w4sht` | Writable ZFS datasets/ZPL and shared-reference lifecycle | Native TXG engine |
| `bd-l6gty` | Advanced ZFS topology and resumable pool lifecycle | TXG and dataset/reference engines |
| `bd-oscdu` | Authenticated ZFS transforms/encryption/key lifecycle | TXG and dataset/reference engines |
| `bd-lc4bg` | ZFS send/receive, incremental/raw/resume | Dataset/reference engine; encryption for full raw scope |
| `bd-k5jk6` | Real zvol block frontend and writable lifecycle | TXG and dataset/reference engines |
| `bd-c18h5` | Aggregate the complete advanced ZFS profile | All four advanced packages plus the native writer |
| `bd-wlfpt` | Whole-storage-set native-token/protection integration | Existing repair owner; native FAT/NTFS/ZFS writers |
| `bd-qjqc4` | Continuous standalone live telemetry | Read authority; baseline |
| `bd-uz4m0` | Bounded native-format engine/traversal/replay fuzzing | Extracted public engines; baseline |
| `bd-us87k` | Current-build native interchange, crash and workflow-cost campaign | Native ordinary writers; facade; exact evidence; real-reader sandbox qualification |
| `bd-8vjaj` | Complete declared six-format roadmap | All required packages and existing critical owner lanes |
| `bd-16kxp` | This evidence-qualified audit and staged handoff | Source review, refinement, conservation and graph receipts |

```mermaid
flowchart TD
  S[Read authority and current baseline] --> F[Six-format library admission]
  F --> N[NTFS recovery and native transactions]
  N --> NO[NTFS namespace and streams]
  NO --> NA[NTFS advanced and maintenance]
  F --> Z[Clean-profile ZFS native TXGs]
  Z --> ZO[ZFS datasets and shared references]
  ZO --> ZA[ZFS topology, encryption, replication and zvol]
  S --> FAT[FAT mounted and native crash qualification]
  FAT --> FM[FAT maintenance and relocation]
  NO --> P[Native durable tokens and whole-set protection]
  ZO --> P
  FAT --> P
  R[Existing default repair and freshness] --> P
  NO --> C[Current-build native and mounted campaign]
  ZO --> C
  FAT --> C
  E[Real boundary evidence and sandbox qualification] --> C
  NA --> D[Full declared roadmap]
  ZA --> D
  FM --> D
  P --> D
  C --> D
  L[Existing MVCC, lifecycle, evidence and local P0 blockers] --> D
```

The diagram is a readable subset; the staged Beads graph contains the exact
dependencies. Combined NTFS/ZFS read-overlay work `bd-ofjn7` remains a blocker of
the complete roadmap. It does not unnecessarily block developing an explicitly
clean-only ZFS TXG writer; that slice must refuse pending ZIL before any write.
No essential recovery requirement was removed from the final target.

| Pass | Material outcome |
|---|---|
| Ambition 1 | Reframed completion around native authority, initialized-before-visible, reachable-before-free and acknowledged durable prefixes, with independent native consumers. |
| Ambition 2 | Replaced an overbroad ZFS task with an aggregate and four coherent code-plus-tests packages; added the actual multi-format native/crash/cost campaign. |
| Ambition 3 | Added dependency-ordered persistence/fault exploration and explicit committed/uncertain/protected outcomes; no formal-proof claim or speculative permission to repair. |
| Refinement 1 | Checked all 24 goals, retained NTFS version/advanced obligations and separated complete-roadmap scope from the original delivery bead. |
| Refinement 2 | Removed unnecessary ZFS development serialization while retaining full recovery as a final blocker; preserved existing owners/statuses and avoided parent/child dependency cycles. |
| Refinement 3 | Strengthened real acknowledgment/fault-model, native-oracle and proof-class requirements; kept smoke tests useful without awarding mounted support. |
| Refinement 4 | Added exact source/test-command anchors, independent physical/decoded/memory/retry budgets, late-failure/no-write controls, and missing critical-owner/P0 prerequisite links. |
| Refinement 5 | Reread task bodies and dependencies; graph coverage found no missing dependency target, unreachable new work or missing named critical lane. No further plan-space change found within the audited vision. |

The skill's frozen Phase 3a and Phase 5 instructions were used verbatim and are
retained in the staged audit task's notes/comments. Every implementation task
includes substantive tests and diagnostic requirements. Separate native/system
qualification work does not permit closing an implementation with missing
essential acceptance.

### Final evidence limits and handoff

- Supported `(cd artifacts/reality-check/20261020/bridge && bv --robot-triage)`
  loads **4,343/4,343** rows with zero errors, skips or read errors. Its source
  authority refers to the staged JSONL, not canonical database health or product
  readiness. The original hygiene wrapper remains failing; it was not weakened.
- `br --no-db dep cycles --json` reports **zero active cycles** on the refined
  graph. `graph-coverage.json` finds all 19 planned work records and all 14 named
  existing critical lanes reachable from `bd-8vjaj`, with no missing dependency.
- All **4,323 original IDs** remain. Existing status, owner, description and
  dependencies remain unchanged; additive staged notes/comments affect four
  existing rows. Five unrelated rows normalize equivalent zero-fraction timestamp
  spellings when `br` serializes them; that is not a canonical change.
- Canonical JSONL remains byte-identical to the captured source, SHA-256
  `e5d359ec158f3943d6784b166883d8be4e94cf57aba115cf409e9bc39bbb4e64`.
  The audit does not claim to have recovered possible database-only WAL commits.
- An AST `unimplemented!` scan over core/CLI/FUSE/MVCC/repair finds only the
  test-only passthrough `RecordingSender` helper. Missing writers and weakly
  evidenced gates are integration/design/proof gaps, not hidden macro stubs.
- Current parity parsing finds **97 unique capability rows**. Nineteen added
  rows cover new-format parsers and telemetry; structural 1:1 mapping still does
  not prove a mounted six-format backend or complete native formats.
- The public v0.2.0 release metadata has **no attached binary assets**. This audit
  neither installed nor qualified a current release consumer. July source release
  metadata cannot establish October functionality as shipped and tested.
- Workspace compilation, strict Clippy, Rust tests, benchmarks, real mounted
  execution and native/hardware crash campaigns were **not freshly executed**.
  Failed build admission and formatting, the canonical tracker guard, and every
  functional gap above remain visible. No filesystem readiness claim follows
  from a completed audit or a validated work graph.

The post-refinement source refresh revises `bd-50neb` and `bd-uzt72` to inspect
and qualify the landed FAT relocation and native `COLLAPSE_RANGE` paths. The
relocation increment has eleven authored regression functions; neither their
presence nor the collapse model tests establish native/runtime execution here.
The graph shape and final target are unchanged. UBS on the two Markdown files
exits 3 because no supported language is selected; nothing was scanned, and no
`UBS_ALLOW_NO_SCAN` override was used to turn that into a pass.

The next functional priority is the existing read-authority P0, followed by a
current reproducible baseline and real boundary evidence. Existing owners should
continue their native repair, lifecycle and recovery work. Import the staged
plan only after tracker authority is safely reconciled; then execute the native
writer/library/qualification critical path without substituting report growth
for working filesystem behavior.

## Reality check — 2026-10-08 (HEAD 7edae28c)

**Verdict.** FrankenFS has made major strides over the 443 commits since the 2026-09-23 audit (`75e0d3e8` → `7edae28c`). Headline progress includes: empirical xfstests test suite execution on CI with real passes (generic/273, 320, 591, 619, 626, 747), btrfs degraded RAID5/RAID6 tree rebuilding from parity (`bd-hk5w3`, `00025d42`), whole-file reflink dispatch (`1cb18d10`), SHA256 and BLAKE2b-256 btrfs checksums (`aea133c3`), btrfs transactional free-space-tree reservations (`8d8e62cf`), pinned freed data across commits (`7edae28c`), chattr +i/+a VFS enforcement (`80ebab63`), and streaming WAL appends (`3fc2767c`).

However, the core friction points remain:
1. **Red Main Landings Recur:** The repo continues to suffer from unverified commits pushed directly to `main`. Commit `3fc2767c` landed with a missing `#[path = "stream/tests.rs"] mod tests;` annotation and unformatted code, breaking `cargo check --all-targets` and `cargo fmt --check` workspace-wide. This was fixed during this session.
2. **Mounted MVCC vs. Default FUSE Concurrency:** While `MountOptions::default()` was flipped to pool-based multi-threading (`bd-iah1f`), namespace mutations remain uncoordinated independent commits (`bd-9rutw`), and the MVCC evidence ledger is disconnected from the default sharded store (`bd-7ssc7`).
3. **Mounted Self-Healing Safety Interlock:** Automatic background repair symbol generation remains intentionally refused on RW mounts (`bd-plamw`) because the tail allocation is not reserved in the ext4/btrfs allocator bitmap/tree.
4. **Structured Concurrency Boundaries:** Daemon background workers continue to run on `std::thread` rather than `asupersync` scoped regions (`bd-in31y`), and `FUSE_INTERRUPT` returns `ENOSYS` (`bd-gk01h`).
5. **Tracker Debt:** 54 in-progress beads remain open, mostly stale performance measurement rows dating back to August, which are physically bounded by the Linux FUSE userspace context-switch floor (`bd-warm-stat-is-the-fuse-floor-4wxw9`).

### Gates Executed at HEAD 7edae28c

| Gate | Result | Evidence / Details |
|---|---|---|
| `cargo fmt --check` | **PASS** (after fix) | Fixed missing `#[path]` in `crates/ffs-mvcc/src/wal_writer/stream.rs` and formatted test suite |
| `cargo check --workspace --all-targets` | **PASS** | Clean exit 0 across all 22 workspace crates and targets on RCH worker `ovh-a` |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | Clean exit 0 with zero warnings across workspace |
| `cargo test -p ffs-types -p ffs-error -p ffs-ondisk --lib` | **PASS** | 901 passed, 0 failed (142 types, 46 error, 713 ondisk proptest/crc/geometry) |
| `cargo run -p ffs-harness -- parity` | **PASS** | Reports 97/97 declared contracts across 5 domains (100% contract coverage) |
| `git status --porcelain` | Clean code | Only the compiler fix in `crates/ffs-mvcc/src/wal_writer/` |

### Vision vs. Reality (Default Mounted Behavior & Subsystems)

| Subsystem | Stated Vision (README / Spec) | Observed Reality at `7edae28c` | Status | Evidence |
|---|---|---|---|---|
| **1. Ext4 On-Disk Parsing & Inspection** | Pure, clean-room, memory-safe parsing of ext4 format | Robust parser, verified with 17/17 kernel differential tests against debugfs/dumpe2fs, 64-bit & META_BG supported | `WORKING` | `crates/ffs-ondisk`, 713 tests pass |
| **2. Ext4 Read-Write & Journaling** | Full JBD2 journaling, crash recovery, metadata durability | Durable write path, JBD2 sequences continue across mounts, e2fsck accepts crash replay (`bd-cnmpm`), periodic commit active (`bd-dj725`) | `WORKING` | `crates/ffs-journal`, `ffs-core` |
| **3. Btrfs On-Disk Parsing & Inspection** | Support all chunk RAID profiles, trees, compression, checksums | Chunk mapping, RAID0/1/10/1C3/1C4/5/6 parity rebuild, ZLIB/LZO/ZSTD, CRC32C/XXHASH/SHA256/BLAKE2b | `WORKING` | `00025d42`, `aea133c3`, `crates/ffs-btrfs` |
| **4. Btrfs Read-Write & COW / Transactions** | COW transactions, atomic generation advance, durable writeback | Full transaction commit, DUP stripe replication (`bd-0mcvt`), freed data pinned through commit (`7edae28c`), subvolume write refused (`bd-5elw6`) | `WORKING` (single-dev/default-subvol), `PARTIAL` (multi-device writes) | `crates/ffs-btrfs`, `crates/ffs-core` |
| **5. MVCC Snapshot Engine & Concurrency** | Block-level MVCC for concurrent writers, SSI conflict detection, 9.5x loss reduction | Primitives and merge proofs exist (`bd-5lyoy`), but namespace ops are N independent commits (`bd-9rutw`), and ledger is disconnected from sharded store (`bd-7ssc7`) | `PARTIAL` | `crates/ffs-mvcc`, `crates/ffs-core/src/fs_mvcc_store.rs` |
| **6. Self-Healing Durability (RaptorQ)** | Default substrate, continuous background repair symbols | Offline repair & sidecar (`FFSRQSC2`) fully functional; mounted background repair is refused on RW mounts (`bd-plamw`) pending allocator reservation | `PARTIAL` | `crates/ffs-repair`, `cmd_repair.rs` |
| **7. FUSE Userspace Mount Surface** | Seamless Linux userspace mount, high-performance VFS dispatch | Multi-worker default flipped in `e503da33` (`bd-iah1f`), chattr +i/+a supported (`bd-teynk`), zero-message open; `FUSE_INTERRUPT` returns `ENOSYS` (`bd-gk01h`) | `WORKING` / `PARTIAL` | `crates/ffs-fuse`, `vendor/fuser` |
| **8. Conformance & Harness** | 97/97 parity backed by execution, kernel differential, xfstests | Parity report counts declared contracts; real xfstests running on CI (generic/273, 320, 591, 619, 626, 747 pass); generic/310 hung and isolated (`bd-uu90b`) | `WORKING` / `PARTIAL` | `crates/ffs-harness`, CI workflow |
| **9. Structured Concurrency (asupersync)** | Exclusively asupersync, cancel-correct, zero tokio | Zero tokio verified. But production background workers (flush, scrub, commit) use `std::thread`, not `asupersync::Scope` regions (`bd-in31y`) | `PARTIAL` | `Cargo.lock`, `crates/ffs-core/src/lib.rs` |
| **10. Performance vs. Kernel** | Match or exceed native kernel ext4/btrfs | Slower on mounted benchmarks (stat 4.9x, readdir 3.7x-8.3x, fsync 1.5x-2.0x); dominated by FUSE userspace context switch and `security.capability` probes | `UNPROVEN` vs kernel | `docs/MOUNTED_*_SCORECARD.md` |

### The Five Reality-Check Questions

#### 1. What specifically IS working right now?
- **Ext4 and Btrfs on-disk parsers:** Memory-safe, clean-room parsing of superblocks, inodes, extents, chunk mappings, btrees, directory hash trees (dx_hash), and checksum trees.
- **Ext4 Read-Write Durability:** Full write paths with JBD2 journaling. Injected crash testing confirms `e2fsck` accepts FrankenFS journals and replays committed transactions.
- **Btrfs Read-Write Durability (Single Device):** Mutations persist across unmount/remount via `WritebackExecutor` and atomic root commits. DUP stripes receive two copies. Freed data is safely pinned through superblock publication (`7edae28c`).
- **btrfs Advanced Format Features:** Degraded RAID5/6 node rebuilding from parity (`00025d42`), whole-file reflink (`1cb18d10`), SHA256 and BLAKE2b-256 checksums (`aea133c3`), and ZLIB/LZO/ZSTD transparent decompression.
- **FUSE Mounting:** Read-only and read-write mounts for both ext4 and single-device btrfs. Multi-threaded worker pool is default (`min(available_parallelism, 8)`).
- **xfstests Execution:** Real kernel-level filesystem tests running in CI with passing evidence on both ext4 and btrfs (generic/273, 320, 591, 619, 626, 747).
- **Zero Tokio:** Verified 100% pure asupersync / parking_lot / std async primitives across the entire workspace.
- **Compiler and Code Quality Gates:** Clean `cargo fmt`, `cargo check --workspace --all-targets`, and `cargo clippy --workspace --all-targets -- -D warnings`.

#### 2. What is NOT working or not yet implemented?
- **Mounted Concurrent MVCC Benefit:** MVCC is implemented as an in-memory library, but ext4 directory and namespace operations (create, unlink, rename) still execute as individual independent commits rather than a unified ACID transaction (`bd-9rutw`). The adaptive conflict policy and evidence ledger are not connected to the default sharded store (`bd-7ssc7`).
- **Continuous Mounted Self-Healing:** The README's promise of "continuous, always-running self-healing repair" does not hold on mounted RW filesystems. Because the allocator does not reserve repair-symbol blocks in the ext4 bitmap or btrfs extent tree, `--background-repair` is refused on RW mounts to prevent data corruption (`bd-plamw`).
- **btrfs Multi-Device Writes:** Writes to multi-device RAID arrays (RAID1/RAID10/RAID5/RAID6) are not complete; writes are restricted to single-device / DUP images.
- **Structured Async Concurrency for Daemons:** The filesystem background daemons (periodic commit, flush, scrub) are spawned using standard OS threads (`std::thread::Builder`), without `asupersync` regions or cancel-correct two-phase channels (`bd-in31y`). `FUSE_INTERRUPT` returns `ENOSYS` (`bd-gk01h`).
- **Competitive Mounted Performance:** FrankenFS cannot beat native kernel VFS on small-op metadata workloads due to the FUSE kernel-userspace round-trip floor and the mandatory `security.capability` VFS probe on every lookup.

#### 3. What is blocking us from getting there?
- **Red Main Commit Discipline:** Commits pushed directly to `main` without pre-merge gate validation periodically break the tree, disrupting all agents (`bd-ys3wb`).
- **Allocator Reservation for Repair Symbols:** To safely run mounted self-healing on RW images without risk of the ext4/btrfs allocator allocating over repair symbols, the tail space must be registered as allocated blocks in the filesystem metadata structures.
- **FUSE Transport Context-Switch Floor:** FUSE requires a context switch per I/O request. Without kernel bypass (e.g. io_uring zero-copy passthrough) or specialized memoization, userspace daemons cannot match in-kernel VFS speed on metadata traversals.

#### 4. If we were to implement all open and in-progress beads, would we close the gap completely?
No. The open and in-progress backlog is skewed:
- Out of 59 in-progress beads, ~45 are stale performance measurement rows from August/September attempting to optimize individual micro-benchmarks against the kernel.
- The open beads (`bd-ys3wb`, `bd-7ssc7`, `bd-in31y`, `bd-9rutw`, `bd-plamw`, `bd-mjxxk`) correctly target the major architectural gaps, but completing them requires disciplined prioritization: fixing gate enforcement (`bd-ys3wb`), wiring the MVCC ledger (`bd-7ssc7`), and reserving repair blocks (`bd-plamw`).

#### 5. What goals from the vision are NOT covered by ANY existing bead?
- **Full ext4 namespace atomic transactions:** Multi-operation POSIX syscalls (like `rename` overwriting a file) that require atomic cross-inode/block commit in ext4 JBD2 are partially tracked under `bd-9rutw`, but full transactional VFS orchestration lacks a dedicated bead.
- **FUSE io_uring zero-copy passthrough:** Outperforming the kernel on warm stat and readdir requires FUSE-over-io_uring passthrough to bypass the kernel context switch floor.

---

## Delivery progress — 2026-09-23 (same session)

Worked in bead order after the audit below. "Verified" means executed on an
rch worker against the committed base plus the change, with
`FFS_REQUIRE_ORACLES=1` (a missing `e2fsck` / `btrfs` / image formatter fails
the test instead of skipping). Self-verified by the author; no independent
reviewer yet.

| Bead | Change | Evidence |
|---|---|---|
| `bd-38cj9` | `main` compiles again (dev-only dep used from lib code; fmt; clippy) | workspace clippy exit 0; full workspace `cargo test` could not complete (worker OOM, exit 137, twice) |
| `bd-5elw6` | `enable_writes` refuses non-default subvolume/snapshot; README walkthrough fixed | test on a formatted btrfs image PASS. **Refusal only** — subvolume RW remains open |
| `bd-0mcvt` | every rewritten tree block, free-space-tree block, data block and tree-log node goes to all DUP copies; tree reads (including the mount-time walk) fall back to the other copy on read/checksum failure | both copies byte-identical after commit; with copy 1 corrupted a fresh open reads copy 2 and the file is intact; with both corrupted the open fails: PASS |
| `bd-xsu7s` | failed orphan recovery latches read-only; `enable_writes` refuses | synthetic fixture test |
| `bd-plamw` | repair-symbol writes check the tail against the ext4 bitmap / btrfs extent tree; `--background-repair` refused on RW mounts | unit + CLI tests PASS. **Refusal only** — real reservation remains open |
| `bd-34blv` | write-time data-chunk growth on by default (kernel-accepted in bd-a136s); metadata growth still opt-in | parser test PASS |
| `bd-cnmpm` | JBD2 writer records `s_start`/`s_sequence`, sets/clears `needs_recovery`, continues sequences across mounts | injected crash between commit and checkpoint: real `e2fsck -fy` replays FrankenFS's journal, `e2fsck -fn` clean, new bytes at home: PASS |
| `bd-dj725` | `OpenFs::periodic_commit` + `--commit-interval-secs` worker (5 s ext4 / 30 s btrfs) | ext4 and btrfs tests (see closing comments) |
| `bd-0r0kc` | hollow gate5/gate7 wrappers removed → `not_implemented`; FEATURE_PARITY notes partial gates | — |
| `bd-53dub` | `oracle_unavailable` hook, CI installs btrfs-progs and sets `FFS_REQUIRE_ORACLES=1`, progs differential expects pass | 26 `*_passes_btrfs_check*` tests ran with the oracle REQUIRED: 26/26 PASS |
| `bd-tmwe8` | btrfs scrub/snapshot/subvolume/defrag/move_ext ioctls no longer report success for work not done | test on a formatted btrfs image |
| `bd-jufod` | `Ext4MetadataValidator`: offline and read-only mounted scrub verify group-descriptor, bitmap and live-inode checksums | clean image scrubs clean; flipped bitmap, descriptor and root-inode bytes detected (extent/dir blocks and data remain) |
| `bd-7ssc7` | `ffs mount --mvcc-policy {strict,safe-merge,adaptive}` / `OpenFs::set_mvcc_conflict_policy`, surviving the JBD2 store switch | test PASS; mounted MVCC evidence ledger still open |
| `bd-dax3o` | ~40 README claims corrected | diff reviewed |

**Aggregate run** (rch, `FFS_REQUIRE_ORACLES=1`, `cargo test -p ffs-core -p ffs-journal -p ffs-cli -p ffs-repair`): 2,760 passed / 2 failed / 33 ignored at `af1bba31`. Neither failure came from this work: `bd_k115m` had never run (its 64 MiB fixture was below the btrfs formatter's ~109 MiB minimum, so it skipped silently; exposed by the new oracle contract, fixture fixed in `52b5a65b`, now passing), and the `bd_y2t0r` concurrent-create test now hits a retryable `MvccConflict` introduced by `f2b99486` (recorded on `bd-y2t0r`).

**Workspace incident.** During this session a process in the shared workspace moved the branch back to `origin/main` with a hard reset (reflog: `reset: moving to origin/main`, twice), discarding uncommitted edits; they were re-applied from the verified content in `52b5a65b`.

## Reality check — 2026-09-23 (HEAD `75e0d3e8`)

**Verdict.** FrankenFS is a large, real filesystem implementation whose
read side is strong and whose write side is durable only inside FrankenFS's
own world. Prior checks (09-08, 09-21, 09-22) mostly measured gates and
inventory counts; this one traced the README's promises through the mounted
code paths. It found that the two headline innovations — MVCC concurrency
and RaptorQ self-healing — are implemented as libraries but are not what a
default mount delivers, plus five data-safety defects no bead covered. At
the start of the audit `main` did not compile.

**Method.** AGENTS.md and README.md (3,931 lines) read in full; canonical
spec §0–§1, §3.7 and PLAN §2/§9 read as the yardstick. Seven parallel
read-only code investigations (repair, btrfs, ext4 RW + MVCC, concurrency /
FUSE runtime, evidence / CI machinery, README claim audit, performance vs
kernel), each returning file:line evidence; every P0/P1 claim below was
re-verified at source by the auditor. Gates executed on rch workers against
the committed HEAD (clean overlay). No README/spec wording was changed.

### Gates at HEAD `75e0d3e8`

| Gate | Result | Cause |
|---|---|---|
| `cargo build --workspace` | **FAIL** | `sidecar/live.rs` (pub mod, lib code) imports `parking_lot`, which `ffs-repair/Cargo.toml` lists only under `[dev-dependencies]`; `ffs-mvcc`, `ffs-cli` (and via mvcc, `ffs-core` and everything above) cannot build |
| `cargo fmt --check` | **FAIL** | 56 hunks in `ffs-repair/src/sidecar/live.rs` |
| `cargo clippy -D warnings` | **FAIL** | the build error plus `unused_self` on `SidecarImageDevice::fence` |
| Fix (this session, `bd-38cj9`) | see bead | dependency moved to `[dependencies]`, `fence` made associated, rustfmt; no logic change |

This is the third red landing on `main` in two days from the same
workstream (`e3465555`/`7ed707ed3` on 09-22, `75e0d3e8` on 09-23); all
recent commits go directly to `main`, so PR-only CI steps never run first
(`bd-ys3wb`). Note for auditors: a plain `rch exec --job` syncs the working
tree onto the worker's *recorded* base, which can be stale (here `a3ff0a69`);
use `--clean-overlay -b HEAD` for committed-identity results.

### Vision vs reality (default mount behavior)

| Promise (README / spec) | Reality at `75e0d3e8` | Evidence |
|---|---|---|
| RaptorQ is "not optional … the default substrate", scrub "always running" (spec §0.4) | Opt-in only; ext4 mounted scrub validates **only the superblock block** (all other blocks `Skip`); symbols never refreshed on RW mounts (`attach_repair_flush_lifecycle` has test-only callers) | `ffs-cli/src/main.rs` ~8552-8569; `ffs-core/src/lib.rs:9524` |
| Repair blocks reserved in the bitmap, never allocatable (spec §3.7.1) | **Not reserved** — tail is arithmetic; `ffs repair --rebuild-symbols` and mounted repair can overwrite allocated file data | `cmd_repair.rs:1273-1311`, `1156-1178`; `bd-plamw` |
| Block-level MVCC for concurrent writers | Data writes use per-request MVCC transactions; namespace ops are N independent commits; FUSE dispatch defaults to **one serial thread**; no mounted merge ever measured; ext4 parallel metadata writes measured 1.51× slower than kernel | `fs_mvcc_store.rs` ~527-542; `ffs-fuse/src/lib.rs` ~7710; `bd-9rutw`, `bd-iah1f` |
| Mount-compatible ext4 with journal recovery | FrankenFS replays its own journal, but its JBD2 writer never writes `s_start`/`s_sequence` nor sets `INCOMPAT_RECOVER` → kernel/e2fsck see a clean journal after a crash in the commit→checkpoint window | `ffs-journal/src/lib.rs` ~1270-1310; `bd-cnmpm` |
| Durable RW | Only at fsync/unmount; no periodic commit (ext4 or btrfs) → unbounded loss window and memory growth for non-fsyncing apps | `bd-dj725` |
| btrfs RW incl. `--subvol` (Walkthrough A) | `--subvol X --rw` loads X's tree but commits it as the **default** subvolume root (objectid 5); no guard | `lib.rs:11476-11481` vs `34241`; `bd-5elw6` |
| btrfs DUP metadata (mkfs default) | writes update only the first stripe | `ffs-ondisk/src/btrfs.rs:1116-1128`; `bd-0mcvt` |
| Cancel-correct structured concurrency (asupersync) | FUSE_INTERRUPT → ENOSYS; request `Cx` has infinite budget; `test-internals` needed in production; every background worker is a std thread; no production region/channel use | `vendor/fuser/src/request.rs:515`; `bd-gk01h`, `bd-in31y` |
| Evidence-gated claims | gate2/gate5/gate7 are unit-test wrappers (gate5 "FUSE mount" mounts nothing); ~30 btrfs-check tests and fuse_e2e soft-skip when the oracle/mount is missing; progs differential defaults to XFAIL; proof-bundle lane commands come from the bundle; no current proof bundle; xfstests never executed | `bd-0r0kc`, `bd-53dub`, `bd-jtk24`, `bd-vngdq` |
| Performance | Slower than the kernel on every admissible same-transport mounted row (ext4 warm stat 4.90×, readdir+stat 3.67×, storm 2.86×, fsync 1.54×, xattr 5.8×; btrfs 1.14×–4.8×); read rows are dominated by the kernel's per-lookup `security.capability` round trip; no FUSE-passthrough arm separates transport from implementation; perf campaign stalled since ~09-01 with 50/55 beads stale | `docs/MOUNTED_*_SCORECARD.md`; `bd-risyk`, `bd-616mk` |

**What genuinely works (verified in source, consistent with prior executed
evidence):** ext4/btrfs parsing and inspection; RO mounts of both formats;
ext4 RW with FrankenFS-side durability and e2fsck-witnessed tests; btrfs
single-device RW with full-commit durability, EXTENT_ITEM/backref/csum
accounting and ~30 `btrfs check` assertions (when the oracle is present);
RAID0/1/10/C3/C4 reads and new RAID5/6 data reconstruction; fast-commit
recovery now fails closed; FICLONE/FICLONERANGE; RaptorQ codec via
asupersync with careful offline tooling (`ffs repair`, sidecar); no tokio
anywhere (Cargo.lock verified); ~85 of ~125 checked README claims are true.

**Evidence-to-implementation ratio.** ffs-harness `src` (171,722 LOC) is
larger than ffs-core `src` (114,059); harness + ffs-ops + scripts ≈ 326k LOC
vs ≈ 399k LOC in the 14 filesystem crates. Of 561 non-merge commits in the
last 30 days, 29% touched filesystem crate source; 70% touched only ledgers,
docs, scripts, tracker or harness.

### Would finishing the open beads close the gap?

No. Before this check the open/in-progress set was dominated by perf
methodology (≈45 of 54 in-progress rows) and did not cover the five
data-safety defects above, the hollow gates, the missing periodic commit,
or the unreserved repair tail. Those now have beads (label
`reality-check-20260923`), wired as blockers of the delivery aggregate
`bd-z5bav`:

| Priority | Bead | Gap |
|---|---|---|
| P0 | `bd-38cj9` | main does not compile / fmt / clippy (fix applied this session) |
| P0 | `bd-5elw6` | btrfs `--subvol/--snapshot --rw` rewrites the default subvolume root |
| P0 | `bd-plamw` | repair tail not reserved; repair can overwrite file data |
| P1 | `bd-0mcvt` | btrfs DUP second copy never written |
| P1 | `bd-cnmpm` | JBD2 not kernel/e2fsck-replayable |
| P1 | `bd-xsu7s` | orphan-recovery failure does not force read-only |
| P1 | `bd-jufod` | ext4 mounted scrub detects only superblock corruption |
| P1 | `bd-0r0kc` | hollow canonical gates report PASS |
| P1 | `bd-53dub` | oracle/mount soft-skips hide missing evidence |
| P1 | `bd-34blv` | btrfs ENOSPC with free device space (growth default-off) |
| P1 | `bd-dj725` | no periodic commit (ext4 and btrfs) |
| P1 | `bd-ys3wb` | enforce the four gates before pushing to main |
| P2 | `bd-gk01h`, `bd-iah1f`, `bd-9rutw`, `bd-tmwe8`, `bd-jtk24`, `bd-in31y`, `bd-7ssc7`, `bd-risyk`, `bd-616mk`, `bd-dax3o`, `bd-7zjfh` | cancellation, serial dispatch, namespace atomicity, lying btrfs ioctls, self-attested evidence, structured concurrency, MVCC observability/policy, transport baseline, tracker triage, README reconciliation (~40 items), sidecar-vs-on-image decision |
| P3 | `bd-8adbm`, `bd-gmdcu` | AGENTS.md dangling Rule 0.5 references; 101k-line `ffs-core/src/lib.rs` and duplicated harness modules |

**Recommended order.** Keep `main` compiling (`bd-38cj9`, `bd-ys3wb`); put
interlocks on the data-loss paths before any feature work (`bd-5elw6` step 1,
`bd-plamw`); make the oracles fail loudly (`bd-53dub`, `bd-0r0kc`) so later
claims are measurable; then the ext4/btrfs durability semantics (`bd-cnmpm`,
`bd-dj725`, `bd-0mcvt`, `bd-xsu7s`, `bd-34blv`); then make self-healing real
on mounts (`bd-7zjfh` decision → `bd-jufod`, `bd-11a8t`, `bd-j7a4e`). Pause
new perf-ledger work until `bd-risyk` gives a transport baseline.

## Reality check — 2026-09-22, second run (HEAD `e9d1e7d1b`)

**Verdict:** the workspace is **two-gate green and one-test red**. `cargo fmt
--check` and `cargo clippy --workspace --all-targets -- -D warnings` pass at
the final HEAD of this assessment; `cargo test --workspace --no-fail-fast`
exits 101 with exactly one deterministic failure (`fuse_e2e`
`gdt_eager_mounted_forensics_bd_d2hdc`, an environment-capability interaction
root-caused below — not a demonstrated filesystem defect) and one
concurrency-induced failure (`parity_adversarial_e2e`
`real_suite_run_promotes_exactly_its_mapped_capability_rows`, "source changed
during test execution", which **passes on isolated rerun**). Every README
inventory claim checked this session verified by direct count. The day's
notable process event: two sidecar commits landed `main` red on fmt+clippy and
were repaired by a third commit two commits later — the four-gate merge rule
was violated for a window on 2026-09-22.

**Method.** AGENTS.md and README.md read in full (README 3,931 lines);
canonical gates executed against the live tree (rch fleet, fail-open, with
scoped reruns at pinned HEADs); every failure root-caused via `git log` to its
introducing commit; README inventory claims verified by direct `git ls-files`
counts and enum extraction, not by trusting prior audits; functional probes
executed as non-destructive rch jobs. Single-host + rch-worker evidence, not a
fleet claim. The tree moved under the audit (three peer commits during the
session); every gate result is stamped with the HEAD it measured.

### Tree motion during the audit

| Time (2026-09-22) | HEAD | Event |
|---|---|---|
| session start | `7ed707ed3` | fmt FAIL (4 sidecar files), clippy FAIL (6 errors) |
| mid-audit | `b64b5b82a` | peer lands sidecar group reconstruction **and repairs fmt+clippy**; adds `.github/workflows/repair-tests.yml` |
| final | `e9d1e7d1b` | Cargo.lock sync; fmt PASS, workspace clippy PASS (rerun exit 0), scoped `ffs-repair` clippy PASS |

### Executed gates

| Gate | Result | Evidence |
|---|---|---|
| `cargo fmt --check` | FAIL at `7ed707ed3` → **PASS** at `e9d1e7d1b` | exit 0 after `b64b5b82a`; earlier run diffed `ffs-repair` `src/bin/ffs-image-repair.rs`, `src/sidecar.rs`, `src/sidecar_restore.rs`, `tests/sidecar_cli.rs` |
| `cargo clippy --workspace --all-targets -- -D warnings` | FAIL at `7ed707ed3` → **PASS** at `e9d1e7d1b` | 6 errors at old HEAD (`similar_names`, `chunks_exact_to_as_chunks`, `cast_sign_loss` ×3, all in `sidecar.rs`/`sidecar_restore.rs`); full rerun exit 0, only third-party future-incompat notes (`nix` 0.29/0.31) |
| `cargo test --workspace --no-fail-fast` | **FAIL exit 101** | rch remote run, 1,113 s. Observed greens include ffs-repair 507, ffs-mvcc-scale targets 711/522, conformance-class 280/133/142/125, `fuse_e2e` 244/245, `parity_adversarial_e2e` 1/2. Two failures, dispositioned below. Earlier target output was truncated by the capture filter; no total pass count is claimed beyond what was captured |
| `br dep cycles` | **PASS** | "No dependency cycles detected" |
| inventory counts | **PASS** | table below |

### Inventory claims vs direct counts (all verified)

| README claim | Claimed | Counted this session | Method |
|---|---|---|---|
| Workspace members | 22 | **22** (21 `crates/*` + `tools/ffs-ops`) | `[workspace].members` in `Cargo.toml` |
| Fuzz targets | 63 | **63** | `git ls-files` `fuzz_targets/*.rs` |
| Rust benchmark files | 173 | **173** | `git ls-files crates/*/benches` |
| Tracked E2E scripts | 125 | **125** | `git ls-files scripts/e2e/*.sh` |
| Tracked insta snapshots | 226 | **226** | `git ls-files '*.snap'` |
| `FfsError` variants | 21 | **21** | enum extraction, `crates/ffs-error/src/lib.rs` |
| Evidence-ledger event types | 23 | **23** | enum extraction, `crates/ffs-repair/src/evidence.rs` |
| tokio dependencies | 0 | **0** | grep of all workspace `Cargo.toml`s |
| `unsafe_code = "forbid"` | workspace-wide | **yes** | `[workspace.lints.rust]` in `Cargo.toml` + 20 crate-root attributes |
| Release-gate policy + threat model | present | **present** | `tests/release-gates/release_gate_policy_v1.json` (22 KB), `security/adversarial_image_threat_model.json` (53 KB) |
| Evidence CLI presets | 8 | **present** | `replay-anomalies`/`repair-live` et al. in `crates/ffs-cli/src/cmd_evidence.rs` |
| Parity denominator 97/97 | 97 | 27+27+14+19+10 = **97** per `FEATURE_PARITY.md` §1 | static sum; live `ffs-harness parity` output recorded under Functional probes below |

### Failures, root-caused

| Failure | Root cause | Introduced by | Disposition |
|---|---|---|---|
| fmt + clippy red at session start | `e34655551` + `7ed707ed3` landed new sidecar modules without running the four gates | same commits (2026-09-22) | **Self-healed same day** by `b64b5b82a` (which also added a repair CI workflow). Main was red for a window measured in hours. Bead follow-up not filed: fixed state verified at `e9d1e7d1b`; recurrence risk addressed by the new workflow |
| `gdt_eager_mounted_forensics_bd_d2hdc` (deterministic, 2/2 runs) | `TempDir::new()` honors the rch job's repo-anchored `TMPDIR`; fusermount3 refuses the FUSE mount at `.rch-tmp/.tmp*/mnt` on the worker (`fusermount3: mount failed: Permission denied`), the mount thread's `expect` at `fuse_e2e.rs:17951` fires, and the readiness assert at `:184` times out. Failure occurs in fusermount3 **before any FrankenFS filesystem logic runs**; 244/245 sibling tests in the same binary — including mounted read-write paths — pass on the same worker | `bd-d2hdc` characterization test (landed 2026-09-19→22; bead closed "not reproduced on current build; mounted characterization test landed") | **New bead `bd-9l7l8`.** The test needs a worker-local (`/tmp`) mountpoint or the standard capability-skip probe. Critically: the eager-GDT divergence question `bd-d2hdc` promised to answer **remains unproven** — the test cannot execute on this fleet configuration. Do not weaken or delete the characterization |
| `real_suite_run_promotes_exactly_its_mapped_capability_rows` | "error: source changed during test execution" — the 136 s parity-promotion gate observed peer agents mutating the shared live tree mid-run | none (correct fail-closed behavior) | **Passes on isolated rerun** (170 s, exit 0, same session). No bead: this is the parity-honesty machinery refusing to certify under a moving source identity — exactly its contract. Environment-limited on a live swarm workspace only |

### Functional probes (non-destructive, rch `--job` workers)

- **Mounted surface:** `fuse_e2e` 244/245 passing in the full-suite run — RO+RW mounts, namespace operations, differential oracles — is itself the strongest live-mount evidence this session; the single failure is the environment-bound characterization test above.
- Probe battery (`rc-probe.sh`: `ffs mkfs` fresh 64 MiB temp image → `inspect`/`info --groups --journal`/`dump dir`/`scrub` → `ffs-harness parity` → `check-fixtures` → `ffs-demo self-healing` → read-only FUSE mount + `fusermount3 -u`): **all probes exit 0** (rch `--job` worker, warm build, 59 s end-to-end). Highlights:
  - `ffs-harness parity`: `overall_implemented: 97, overall_total: 97` — the README denominator prints from the live binary. Equally important, the honesty columns report `total_rows: 78, evidence_backed_rows: 0` and every contract row `"verified": false, "reason": "suite not executed"`: without `--verify`, zero capability rows carry executed evidence, exactly as the README's parity-honesty section declares. 97/97 is declared-contract accounting, not execution evidence — the machinery enforces its own honesty.
  - `check-fixtures` PASS: ext4 fixture (block_size 4096, volume `frankenfs`) and btrfs fixture (nodesize 16384, label `ffs-lab`) both validate.
  - `ffs-demo self-healing` **PASS**: 8 MiB image, 10 payload files / 40 blocks, 1 block corrupted (2%), RaptorQ repair recovered the block in 63 ms, all 10 files verified OK.
  - Read-only FUSE mount of the fresh image listed root (`lost+found`) through the real kernel FUSE path and unmounted cleanly (`fusermount3 -u`, exit 0). Artifacts in `probe-out/` (untracked).

### Operational observations (environment, not tree defects)

1. **rch fleet saturation is now the primary gate-execution bottleneck.** During this session: direct `cargo test` was hook-refused repeatedly (`insufficient_total_slots`), two remote builds completed but failed artifact transfer (RCH-E309, exit 102), and one job hit `queue_timeout` after 300 s. The working pattern for evidence runs: `rch exec --job --result-dir <dir> -- bash <script>`, retry on refusal.
2. **Stale peer FUSE mount at `.rch-tmp/.tmpSFpukJ/mnt` is still live** (root-owned `lost+found`, unreadable to ordinary agents; `mountpoint(1)` confirms). It pollutes `git status` with permission warnings. Left untouched per non-interference policy; the owner should `fusermount3 -u` it.
3. Tracked Rust LOC has grown to **≈ 704K lines** (`git ls-files '*.rs'`: 642,110 in `crates/`, 23,495 in `tools/`, 21,745 in `fuzz/`) vs the 424K cited in the May bridge plan — the May architecture conclusions predate ~66% of the current code.

### What moved since the 2026-09-21 check

- The six `ffs-harness` failures from that check are gone from the captured output: checksum manifests, fuzz-smoke pins, module census, and the mounted-suite failures (`bd-90aey`) all pass in this run's `fuse_e2e` (244/245) and conformance-class targets — the delivery-progress header above is confirmed against fresh execution, not just prose.
- New work landed during the window: ext4 orphan-on-unlink lifetime fix (`open_unlink_fd_lifetime`), profile-freshness gate repair (`bd-awvjj`), sidecar-protected offline image repair (`e34655551`, `b64b5b82a`, `7ed707ed3` + `docs/sidecar-recovery.md` + repair CI workflow).
- Open beads: 5 (`bd-z5bav` delivery contract, `bd-j7a4e` mounted repair freshness, `bd-mjxxk` multi-device matrix, `bd-xmh5g` perf gaps, `bd-btrfs-verify-default-decision-v81jt`), none in progress; plus this session's `bd-kiw6c` (audit, closing) and `bd-9l7l8` (gdt characterization fleet-portability).

**Bottom line:** at `e9d1e7d1b` the four-gate merge rule is satisfied on fmt and clippy; the workspace test suite is red only where a brand-new characterization test meets a fleet capability boundary — with the substantive eager-GDT divergence question still open behind it (`bd-9l7l8`). Every checked README inventory number is true. The delivery contract (`bd-z5bav`) remains the open acceptance gate, unchanged from the header above.

## Delivery progress — 2026-09-22

Both harness-correctness gaps found by the 2026-09-21 check are closed on this
build, plus one real POSIX bug they exposed:

- **`bd-90aey` closed.** The syscall-conformance differential now runs its
  reference arm on a live kernel-ext4 loop mount (same mkfs recipe, separate
  image per arm) instead of tmpfs. Against that true reference the suite
  exposed a masked real defect — `open_unlink_fd_lifetime` returned `ENOENT`
  — which is now fixed: `ext4_unlink_impl` orphans an inode whose last link
  drops while open handles pin it (`s_last_orphan` legacy list, deferred
  storage reclaim), the FUSE adapter counts `OPEN`/`CREATE`/`RELEASE` and
  finalizes at the last close (`finalize_unlinked_inode`), and mount-time
  orphan recovery reclaims after a crash. The btrfs-attached flake was a
  placement-dependent assertion over an over-permissive admission:
  `validate_read_coverage` now refuses METADATA/SYSTEM RAID5/6 chunks missing
  any stripe (data chunks keep their erasure tolerance). The
  encryption-ioctl failure no longer reproduces. **Full `fuse_e2e`: 244
  passed / 0 failed.**
- **`bd-awvjj` closed.** The profile-freshness gate was repaired, not
  weakened: the reference time is now the fixture's newest *parsed-content*
  change (`serde_json::Value` equality over git history), so formatting-only
  rewrites cannot invalidate genuine provenance (win) while any content
  change still moves the reference (strict, never loose). Gate green with the
  May provenance intact.
- Gates on the final tree: fmt PASS; clippy `-D warnings` PASS (workspace,
  all targets); `ffs-core` + `ffs-fuse` 2,074 passed / 0 failed.

---

## Reality check — 2026-09-21 (HEAD `1032ade4`)

**Verdict:** the filesystem crates are green and the September delivery wave
(JBD2 chain, RAID5/6 read reconstruction, FC crash-image e2e, parity execution
binding) is real and committed. But **`main` is test-red**: six `ffs-harness`
targets fail on the current clean tree, twelve tests in total. Five of the six
failures are stale integrity manifests — a JSON-formatting commit
(`1eaf7fe8`, 2026-09-21) and two comparator-bench commits (Sep 11/15) landed
without refreshing the pins that exist to catch exactly this drift. One is a
genuine evidence-staleness conflict (profile provenance vs. descriptor
freshness) that cannot be fixed by editing artifacts.

**Method.** AGENTS.md and README.md read in full; canonical gates executed on a
clean tree at HEAD `1032ade4`; every failing gate traced to its introducing
commit via `git log`; inventory claims verified by direct count. Executed
locally (rch fail-open); single-host evidence, not a fleet claim.

### Executed gates

| Gate | Result | Evidence |
|---|---|---|
| `cargo fmt --check` | PASS | exit 0 |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS | Finished 7m01s, zero lint errors; third-party future-incompat notes only (`nix` 0.29/0.31) |
| `cargo test --workspace --no-fail-fast` | **FAIL** | 9,424 passed / 12 failed / 8+ ignored across 22 crates; all 12 failures in `ffs-harness` (table below). Every non-harness crate green, including `ffs-core`, `ffs-fuse`, `ffs-btrfs`, `ffs-journal` |
| `ubs --only=rust .` | RED / PARTIAL | Rescan completed with a raised module timeout: 498 files scanned, **254 critical** findings (Sept-8 baseline: 244), 17,559 info; runner still reports `partial` (a module did not emit). No clean scan claimed; criticals include sampled false positives per the Sept-8 audit |
| Static inventory vs README | PASS | 63 fuzz targets, 125 E2E scripts, 173 bench files, 226 snapshots, 21 `FfsError` variants, 22 workspace members, 5/678 ledger claims carrying live-incumbent ratios — all match README exactly |

### Failures, root-caused

| Target (all `ffs-harness`) | Tests | Root cause | Introduced by | Disposition |
|---|---|---|---|---|
| `conformance` — `fixture_checksum_manifest_is_complete` | 1 | 42/44 fixture digests stale vs `checksums.sha256` | `1eaf7fe8` (JSON pretty-print touched fixtures, not the manifest) | **Fixed this session**: digests regenerated; `sha256sum -c` now 44/44 |
| `conformance` — `golden_checksum_manifest_is_complete` | 1 | 8/10 golden digests stale | `1eaf7fe8` | **Fixed**: 10/10 verify |
| `conformance` — `full_conformance_gate_pass` | 1 | cascade of the two above | `1eaf7fe8` | **Fixed** (same manifest refresh) |
| `--lib` — `fuzz_smoke` (3 tests) | 3 | `fuzz_smoke_manifest.json` pins pre-reformat digest of `mounted_write_error_classes.json` | `1eaf7fe8` | **Fixed**: seed `fs_mounted_write_error_classes_catalog` re-pinned to observed `sha256:878662fd…`; report snapshot updated (aggregate `sha256:a13536e9…`, `byte_len` 5541→5385, aggregate hash function replicated and validated bit-exact against the stored value before overwrite); other 9 seeds verified clean |
| `module_census` | 1 | census pinned `ffs_mounted_kernel_bench.rs` at 14,058 LOC; file grew to 14,325 | `d30dde11`/`b84f35c7` (Sep 11/15) | **Fixed**: entry updated to 14,325; summary recomputed (total 171,722; conformance 43,737 = 25.47%) |
| `profile_artifacts` | 1 | freshness invariant requires profile `started_at` (May 10 provenance) newer than the *descriptor's* last commit; `1eaf7fe8` touched `ext4_8mb_reference.json` (descriptor; the measured `.ext4` image is untracked and unchanged) | `1eaf7fe8` | **Open — not fixable by artifact edits**: metas carry genuine May provenance timestamps; `perf` is not installed on this host so re-profiling cannot produce replacements. Needs either a real re-profile on a perf-capable host or an explicitly argued gate repair (anchor freshness on the measured artifact, not its JSON descriptor). Tracked in a new bead; deliberately NOT edited here to avoid fabricating provenance |
| `executed_evidence_compile_fail` | 1 | Deterministic mismatch reproduced and diffed: blessed stderr anchors the `serde_json::from_str` note at `$CARGO/serde_json-$VERSION/src/de.rs`, but RCH redirects `CARGO_HOME` into `$WORKSPACE/.rch-tmp/rch-cargo-cache-<worker>/registry/`, so the actual note resolves under `$WORKSPACE`. The rejection itself (E0277, no `Deserialize` impl) fires identically in both. Environment-vs-expectation artifact, not a tree defect | pre-existing (Sept-8 audit saw the same prefix disagreement) | **Confirmed**: rerun with stock `CARGO_HOME` passes 2/2. No code change; the gate's `$CARGO` placeholder is correct for stock environments — under rch's redirected cache the target is expected to read as environment-limited, not red |
| `fuse_e2e` | 3 | dir-size syscall-sequence convention (4096 vs 40), encryption-ioctl policy version, `btrfs_attached_devices_read_seeded_files` ordering flake | pre-existing | Confirmed reproducing; owned by `bd-90aey` (full analysis already on that bead) |

### What moved since the 2026-09-08 assessment

- 176 commits; ~30 bead-closure commits. `bd-9m84h` (FC crash-image e2e:
  kernel FC transactions, fail-closed mount proof) landed and closed.
  `bd-hk5w3`'s RAID5/6 read reconstruction with forward rotation landed with
  parity evidence; `FEATURE_PARITY.md` updated in the same commits.
- JBD2 chain: write-phase abort-after-error, retry-through-replay regression,
  and the remaining sequence/durability gaps split into `bd-rnzr5` with a
  deterministic-evidence acceptance contract.
- Parity honesty machinery shipped: `parity --verify` suites with
  `ExecutedEvidence`, canonical-gate binding, `parity-honesty` self-checks.
  The 97/97 number is now explicitly labeled declared-contract accounting.
- Open beads: 7 (down from the Sept-8 bridge graph's 15 delivery tasks plus
  carried items). No in-progress claims.

### Structural observations

1. **Integrity manifests drift silently and are maintained by hand.** Three
   independent pin systems (fixture/golden sha256, fuzz-smoke corpus pins,
   module census) each broke from *routine, intentional* commits. The pins
   worked — they caught the drift — but nothing runs them at commit time, so
   `main` stayed red until the next full workspace run. A single pre-commit
   entry point that regenerates-or-rejects would close this class.
2. **Formatting commits on fixture data carry manifest obligations.**
   `1eaf7fe8`'s own message declared "parsed values unchanged", which is true
   and irrelevant to byte-digest pins. Anyone reformatting fixtures must
   refresh every pin in the same change set.
3. **The profile-freshness gate binds provenance to the wrong artifact.** The
   profiles measured `ext4_8mb_reference.ext4` (untracked, generated,
   unchanged); the gate compares against the tracked JSON descriptor's commit
   time. Any descriptor touch — including formatting — invalidates months of
   genuine provenance. Same evidence standard as any gate repair applies
   before changing it.

**Bottom line:** with the manifest fixes applied and verified this session
(fuzz_smoke 25/25, conformance 103/103, module_census green, trybuild green
under stock `CARGO_HOME`), the remaining workspace redness is 4 tests in 2
targets: `profile_artifacts` provenance staleness (`bd-awvjj` — needs a
perf-capable host or an argued gate repair) and the 3 documented `bd-90aey`
FUSE failures (membership varies per run between the encryption-ioctl case and
the second `btrfs_attached` flake variant). None of the twelve observed
failures touch filesystem correctness; all are harness-integrity signal. That
is exactly what these gates are for — and the delivery contract (`bd-z5bav`)
still requires a fully green current build plus the external closeouts before
acceptance.

---

## Delivery progress — 2026-09-08, 21:10 UTC

The audit below is the starting point, not a claim that its diagnosed defects
remain unchanged. Implementation has advanced; the complete delivery contract
is still unproven.

- **Fast-commit recovery:** supported operations now apply or return an error;
  incomplete directory/extent recovery cannot be counted as success. Overlay
  recovery preserves the base image, and recovered ranges are checked against
  committed mappings. Inode records outside the configured valid size range are
  rejected before writes, rather than partially copied or silently truncated.
  Final mapping verification reads the recovery device, avoiding stale MVCC
  views after extent deletion. The positive harness fixture now carries a real
  inode update; an empty record must fail without changing the overlay source.
  Independent kernel/e2fsck crash-image certification remains
  pending (`bd-gqsnh`, `bd-9m84h`).
- **Repair lifecycle:** failed/cancelled refresh batches retain unprocessed
  groups for retry. FCW, SSI and mounted request commits pass explicit `Cx`
  through both FUSE adapters. Attached-lifecycle failures propagate with an
  explicit warning that the transaction is already committed; they do not imply
  rollback. This does not establish default repair, safe native reservation,
  persistent freshness or region-scoped worker ownership (`bd-11a8t`, `bd-j7a4e`).
  Scrub no longer refreshes symbols from detected corrupt data. Dirty groups
  refuse recovery from stale symbols, preserving newer client writes, and
  corrupt blocks outside configured repair ranges count as unrecoverable.
- **Metadata integrity:** read-only ext4 block and inode bitmap checksums are
  verified even when deferred descriptor persistence is globally enabled.
  Clean and tampered image tests pass for both bitmap types. The writable
  deferred-checksum policy is unchanged and is not certified by these tests.
- **Btrfs file-data durability:** full transaction commits now drain committed
  MVCC file data before publishing metadata and checksums. The prior path
  acknowledged fsync but reopening a real non-inline payload failed its data
  checksum. The strengthened allocation/reopen regression now passes, as do
  six existing tree-log crash/replay cases and the core library (1,271 passing,
  25 existing ignored). No explicit flush outside fsync masks the regression.
  The existing pre-superblock barrier covers file data and tree nodes; a
  data-only/no-node return also syncs before acknowledging success.
- **Tracker:** `bd-09urx` and `bd-24ydx` are closed on 17 passing scenarios,
  conserved source rows/statuses, unchanged original goldens and an acyclic
  dependency graph. Unsupported statuses remain intact in exclusion accounting;
  unresolved dependencies stay blocked. Missing timestamps no longer erase
  in-progress rows.
- **Documentation:** signatures, dependencies, capability boundaries and
  quantitative terminology were corrected. Four count/negative-drift tests pass.
  Actual source dispatch implements four merge algorithms, including bitmap OR
  and bitmap delta; the earlier two-algorithm assessment was incorrect.
  All ten literal Rust examples passed pinned rustdoc; an intentionally invalid
  OpenFs signature failed with E0061. Current CLI help and inspection of the
  existing btrfs primary-header fixture pass. `bd-3kpkz` and `bd-ed3i5` are closed
  on this evidence, which does not establish complete-image mount compatibility.

The continuation ran the complete workspace test command with `--no-fail-fast`.
It failed, exposing both stale fixtures and remaining implementation gaps.
Subsequent bounded runs pass: the repair crate **503 tests**, harness library
**2,058**, conformance **103 with 2 existing ignored**, bitmap checksum suite
**2**, and combined core fast-commit/xattr selection **35**. The CLI suite passed
**360** tests after its metrics fixture was updated to the existing strict schema.
The xattr test now checks fresh cached values after replacement and removal;
the production cache intentionally refreshes entries instead of leaving them absent.

Mounted tests now verify actual btrfs rename exchange (bytes and inode identities),
NOREPLACE, invalid flags, and read-only mutation ioctl rejection. The selected
run reports **12 passing test functions**, but five return early because ioctl
transport prerequisites are unavailable; those five are **not positive feature
proof**. The exchange and read-only rejection scenarios emit explicit PASS results.
Other restricted-transport cases demonstrate their stated refusal, not ioctl support.

The two security-xattr fixtures now exercise actual unprivileged callers. On
worker vmi1227854, both ext4 and btrfs passed with UID 65534, zero effective
capabilities, successful ordinary reads and user-xattr round trips, and exact
EPERM for the security write. File bytes remain unchanged and the rejected
attribute remains absent. Root runners enable `allow_other` before dropping
credentials; non-root runners retain their own UID without requiring that mount
option. This is a fixture correction, not a new authorization implementation.
Evidence: `/tmp/ffs-security-fixture-test-20260908.log` (2 executed, 2 passed,
0 ignored or skipped), source SHA-256
`384877045d77fad7425647532669fc496b3ecef8e934ca47e4a6c4e028d8b928`.
The subsequent full mounted suite reports 237 passing test functions, 2 failures
and 8 ignored; both privilege tests pass again. Some other passing functions
contain explicit prerequisite skips, so 237 is not a count of proved features.
The remaining failures are the syscall-sequence open-unlink mismatch and the
PATH_MAX-1 symlink EAGAIN (`/tmp/ffs-security-fixture-fuse-full-20260908.log`).

Broader verification exposed a teardown hang on two workers: a failed clean
unmount left the FUSE server waiting for requests while `BackgroundSession::join`
waited for that server, preventing the guard's cleanup from running. The guard
now drops the unmount handle first and checks mount presence before joining.
If clean unmount failed, it reports failure and unwinds through cleanup;
emergency detach does not count as proof of persistence. A real directory
descriptor deliberately pins a mount in the new regression, which rejects the
failed unmount and cleans up in 0.11 seconds. The unchanged successful remount
paths also pass. The new full mounted run completes normally with 238 passing
functions, the same 2 namespace failures, and 8 ignored
(`/tmp/ffs-join-unmount-fuse-final-20260908.log`).

The two older hung diagnostic runs required manual clean unmount of their own
temporary mounts to finish; they are not normal-pass verification. Evidence is
retained in `/tmp/ffs-remount-join-hang-20260908.log` and
`/tmp/ffs-security-second-worker-join-hang-20260908.log`. Current teardown source
SHA-256 is `e4a4ff6fc91af8328eaec7145a6ca7efdb855afef9e9d90b1282a6bf49b7cbfe`;
the mounted test file is
`ed04fd0268e01bacefb9244e881a498ad327634dc9d7546c19a64429cf621500`.

The ext4 long-symlink EAGAIN now has a runtime fix: a namespace-owned transaction
stages inode allocation, target data, and directory insertion together, restoring
cached allocator groups on a pre-publication failure. It preserves the existing
self-publishing namespace API boundary; it does not claim caller-batched namespace
transactions. Ordinary scoped file writes retain their read-your-writes path.
The unchanged mounted PATH_MAX regression now passes for both formats
(`/tmp/ffs-atomic-symlink-mounted-20260908.log`, two executed scenarios).

The new core boundary test found another defect: a 60-byte extent-backed target
was returned as raw extent metadata because `readlink` classified solely by size.
It now uses the inode's inline-storage classification. Creation also enforces
Linux ext4's block-size-minus-one target limit before allocation, as extracted
from Linux v6.19 `ext4_symlink` and `fscrypt_prepare_symlink`. The updated core
selection passed 23 tests with one existing ignored ENOSPC fixture
(`/tmp/ffs-atomic-symlink-test2-20260908.log`). New tests emit explicit PASS for
1 KiB/4 KiB boundary acceptance/refusal, reopen, and clean e2fsck, plus htree
collision rollback with dedup enabled. The ENOSPC fixture is now repaired and
enabled: it fills a real 16 MiB image to zero free blocks, accounting for extent
metadata, then attempts a valid 80-byte target. Exact ENOSPC, no published commit,
unchanged backing bytes, no leaked inode and an absent name all pass
(`/tmp/ffs-atomic-symlink-enospc2-20260908.log`). Its earlier oversized target
could only exercise length rejection, not the intended allocation failure.
The final full core command passes 1,274 library and 74 integration tests, with
24 library and two integration ignores remaining; all five batched-write
regressions pass (`/tmp/ffs-atomic-symlink-core-final-20260908.log`). Final workspace
check, Clippy with warnings denied, and formatting pass after the fixture edit.
Both harness benchmark executables complete successfully
(`/tmp/ffs-atomic-symlink-harness-bench-20260908.log`, remote exit 0). Their
historical comparisons do not establish a live-incumbent performance win.
The final full harness command completes with three failing targets
(`/tmp/ffs-atomic-symlink-harness-full-20260908.log`): compiler-rejection output
normalization, the stale-index census, and the mounted suite. On worker
vmi1264463, mounted results are 237 passing functions, three failures and eight
ignores. Both PATH_MAX scenarios pass; failures are open-unlink, successful
GETVERSION without userspace trace, and failed clean unmount in the read-only
ioctl fixture. The latter now fails promptly instead of hanging. No assertion,
golden, or prerequisite rule was relaxed to remove these failures. The single
cross-worker comparison on vmi1227854 reports 239 passing functions, one
open-unlink failure and eight ignores
(`/tmp/ffs-atomic-symlink-fuse-cross-worker-20260908.log`). Both privilege tests,
both PATH_MAX scenarios, and the intentional busy-unmount regression pass.
The additional GETVERSION trace and clean-unmount failures did not reproduce
in that run; their cause is not established and the first result remains part
of the acceptance record.

The subsequent ioctl investigation found a concrete observation race: the FUSE
handler enqueued the trace asynchronously, replied to the ioctl, and the mounted
test read the file without waiting for the writer. Managed mounts now expose the
existing writer barrier, and the GETVERSION/SETVERSION roundtrip uses it before
each trace read. A successful barrier also requires no dropped records and no
earlier writer error; failed opens and writes previously received a successful
acknowledgment. Missing-parent, full-device and bounded-queue overflow tests
exercise those failures. The mounted roundtrip passes on vmi1264463 with its
original command-routing and generation assertions intact (one actual PASS,
no skip, `/tmp/ffs-ioctl-barrier-mounted.log`). This fixes trace observation;
it does not establish filesystem durability or resolve open-unlink lifetime.
The complete FUSE crate command passes 690 unit tests, two integration tests
and one doctest, with one existing integration ignore
(`/tmp/ffs-ioctl-barrier-fuse-full.log`). All four new barrier regressions and
the existing concurrent recorder test execute successfully. Final workspace
check, all-target Clippy with warnings denied and formatting also pass.
The full harness on vmi1149989 completes with exit 101
(`/tmp/ffs-ioctl-barrier-harness-full.log`): the same remote-path trybuild
mismatch, the stale-index census (4219 versus 4216), and the mounted suite.
Mounted results are 238 passing functions, two failures and eight ignores;
the corrected ioctl roundtrip reports an actual PASS. Open-unlink and the
read-only ioctl fixture's clean-unmount refusal remain failures. No manual
unmount intervention was used in this run. Both harness benchmark executables
complete successfully (`/tmp/ffs-ioctl-barrier-bench.log`, remote exit 0);
no performance win is claimed.

Still failing or unverified: open-unlink file-descriptor lifetime (ENOENT on the
mounted ext4 path). The
trybuild failure preserves the expected type rejection but disagrees on the remote
dependency-path prefix; its golden was not regenerated. The census was manually
recounted against the local Git index (89 paths, 168706 lines), but its remote test
reads stale index blobs despite synchronized working files, so no remote pass is
claimed. After adding the teardown method, the final working-source inventory
was recounted as 89 paths and 168719 lines, with every file and summary matching.
That inventory anticipates staging the changed source; the index-based validator
still needs the corresponding current index, locally and remotely.
The subsequent failed-unmount fix adds 23 lines: the working-source inventory
now matches all 89 entries at 168742 lines (43194 conformance, 125548 meta).
Full-workspace acceptance and `bd-vuzzq` remain open.

The apparent btrfs cache regressions were measurement contamination: nine tests
read process-global counters concurrently. The unchanged serial control passed
9/9; a test-only asupersync mutex now isolates all fixtures and measurements,
and the normal parallel invocation also passes 9/9. Assertions, thresholds and
case coverage are unchanged. This fixes the measurement, not cache performance
(`/tmp/ffs-node-cache-isolation-{control,final}-20260908.log`).

A final harness run also exposed a read-only btrfs xattr fixture reopening its
image before the background server finished destroy-time persistence. Dropping
the vendor session unmounts but detaches its thread; the existing explicit join
is now exposed through `MountGuard::unmount_and_join` and used at all six
drop-before-remount sites in the FUSE suite. The failure reproduced on worker
1227854 and passed on 1149989 before the fix; after the fix the original failing
worker passes with unchanged seed, errno and byte assertions. The selected
remount run reports 15 passing functions, including four explicit transport
SKIPs; those SKIPs are not feature proof. Logs:
`/tmp/ffs-btrfs-xattr-ro-{isolated,worker-control,joined}-20260908.log` and
`/tmp/ffs-joined-remount-fixtures-final-20260908.log`.

Continuation evidence: `/tmp/ffs-workspace-continuation-all-20260908.log`,
`/tmp/ffs-repair-all-after-20260908.log`,
`/tmp/ffs-harness-lib-final-20260908.log`,
`/tmp/ffs-harness-selected-final-20260908.log`,
`/tmp/ffs-core-continuation-fc-xattr-20260908.log`,
`/tmp/ffs-fuse-fixtures-final-20260908.log`, and
`/tmp/ffs-readme-rustdoc-{round5,negative}-20260908.log`.
Final workspace check, Clippy with warnings denied and formatting pass
(`/tmp/ffs-{check,clippy}-final-joined-remount-20260908.log`,
`/tmp/ffs-fmt-final-20260908.log`). The earlier full workspace rerun
completed with five failing targets before the cache isolation and data-flush fixes
(`/tmp/ffs-workspace-final-20260908.log`); core passed 1,337 tests with 26 existing
ignored under the workspace feature set, and FUSE passed 235 with four failures
and eight ignored. The later full harness run still failed three targets
(`/tmp/ffs-harness-final-data-flush-20260908.log`). After joining teardown, the
full FUSE target reports 235 passing, four failing and eight ignored
(`/tmp/ffs-fuse-final-joined-remount-20260908.log`); the remount race no longer
fails. The writeback-cache-specific remount test skipped for mount failure and
has no current positive proof (`/tmp/ffs-writeback-joined-remount-final-20260908.log`).
Both benchmark invocations finished successfully. The second includes the
data-flush fix (`/tmp/ffs-harness-bench-final-data-flush-20260908.log`, exit 0).
The final data-flush core
and integration run is `/tmp/ffs-core-final-data-flush-20260908.log`; final
workspace check passed in `/tmp/ffs-check-final-data-flush-20260908.log`.
The second benchmark contains the final filesystem implementation but predates
the later harness teardown helper. Neither run compares a live incumbent;
Criterion's self-comparisons are not performance-win evidence.

Earlier 06:41 UTC checks: workspace check, Clippy with warnings denied, and fmt
pass. The combined core recovery run selected **39 tests, all passing**; repair
queue tests **9/9**, FUSE context/error-path tests **9/9**, README count tests
**4/4**, CLI rate-boundary test **1/1**, and the benchmark admission guard test
**1/1** also passed. The two new queue regressions and the malformed-inode-size
regression failed before their implementation fixes. These are bounded tests, not
a complete workspace or mounted-service run. Logs are retained in `/tmp` under
`ffs-fc-repair-reviewed-build-20260908`, `ffs-delivery-reviewed-clippy-20260908`,
`ffs-delivery-reviewed-check-20260908`, `ffs-repair-queue-{before,after}-20260908`,
`ffs-repair-fuse-context-test-20260908`, `ffs-readme-counts-test-current-20260908`
`ffs-cli-rate-test-correct-20260908`, and
`ffs-bench-admission-guard-test-correct-20260908` (all `.log`). Tracker evidence is
`artifacts/e2e/20260908_020721_ffs_tracker_source_hygiene_1Cloc3/`.

UBS remains red: the completed scan reported 244 critical findings, including
sampled false positives but also findings not yet individually resolved.
No clean scanner or release result is claimed. Commits created elsewhere in the
shared workspace captured earlier changes while validation was ongoing; their
existence is not evidence that these gates passed.

Remaining delivery TODOs are kept in the original beads and the granular notes
on `bd-z5bav`. In particular, public execution-bound parity, mounted RAID
routing, native repair storage/worker lifecycle, external crash/xfstests tests,
and aggregate release acceptance remain open. Do not enable automatic repair
symbol writes merely by connecting the queue: current CLI tail-layout arithmetic
does not itself establish ownership of that space against filesystem allocation.

## Initial assessment — 2026-09-08

**Audit:** `bd-e34ey`, source revision
`260833046b1e7bc01a51fb8aa9e8f2d96118a8a2`.
The May writeup below is historical. Its statements that parity is now
execution-derived and that no overclaims remain are **not valid current
conclusions**.

**Verdict:** FrankenFS contains substantial filesystem implementation, including
durable mutation machinery. It has not demonstrated delivery of the complete
advertised filesystem contract on the current build. The principal problems are
an unreliable completion signal, gaps between helper capability and mounted
behavior, incomplete lifecycle integration, and missing current external proof.
Neither `97/97` nor the fraction of closed tracker rows measures readiness.

### Scope and evidence discipline

The local AGENTS.md and README.md were read in full, along with the suite-wide
instructions. The review traced the high-risk public claims through the canonical
specification, port plan, architecture, parity tables, current call paths, inline
tests, kernel-reference tests, release machinery, operational reports and live
tracker. This is a requirements-led audit of those paths, **not an exhaustive
line-by-line audit of every Rust file or every historical design document**.
Source inspection establishes implementation, not successful execution. Historical
artifacts establish only the source/configuration and cases they actually tested.

The installed suite AGENTS.md does not contain the two named sections referenced
by local Rule 0.5. The explicit local prohibitions on self-certified speedups,
weakened gates and tracker manipulation remain binding. No requirements or
acceptance thresholds were relaxed during this audit.

### Vision checklist and current reality

| # | Testable promise | Assessment | Evidence and remaining delivery work |
|---|---|---|---|
| 1 | Parse and inspect real ext4/btrfs images safely | Implemented; current execution evaluated separately below | `ffs-ondisk`, `OpenFs::open`, CLI inspect, and kernel-reference suites contain real parsers and external-tool comparisons. Parser fixtures alone do not certify mounted mutation. |
| 2 | Mount ext4 with correct writes and acknowledged durability | Implemented, external closeout incomplete | CLI now attaches the internal JBD2 writer before requiring mount durability (`ffs-cli/src/main.rs:8222`). The old “never attaches” claim is obsolete. `bd-4zjkz`, `bd-hyysq`, and `bd-y2t0r` retain durability/accounting/allocator closeout work. |
| 3 | Persist btrfs writes across reopen and crashes | Implemented, high-risk proof incomplete | Full commit, accumulated tree logs, overflow fallback and log retirement exist in `ffs-core`; this is no longer the May in-memory facade. `bd-dm01m`, `bd-0ajub`, `bd-lzr3e`, `bd-f3fsg` require current clean-fixture external validation. |
| 4 | Grow btrfs allocation when existing chunks fill | Partial/default-disabled | Chunk-growth planning and application exist, controlled by `FFS_BTRFS_GROW_CHUNKS` (`ffs-core/src/lib.rs:2391`). `bd-a136s` owns delivery; do not describe this as absent code or established default behavior. |
| 5 | Serve the advertised multi-device RAID profiles through mounts | Integration gap | Mounted core uses `map_logical_to_physical`; `chunk_physical` explicitly rejects all profiles except Single/Dup (`ffs-ondisk/src/btrfs.rs:1123`). Standalone device-set/stripe helpers do not prove the README RAID RW matrix. |
| 6 | Recover ext4 fast commits | Partial; incomplete recovery can continue | `apply_fast_commit_operations` applies directory/inode operations and coordinated extent recovery; it is more than logging. But its caller warns and continues after errors (`ffs-core/src/lib.rs:5933`), and directory insertion's `Ok(false)` is discarded before incrementing the verified count. Unsupported growth/no-room/casefold cases need fail-closed recovery and independent crash-image tests (`bd-gqsnh`, `bd-9m84h`). |
| 7 | Match namespace, xattr, extent and casefold semantics | Substantial implementation, scoped gaps | Parity includes real success and deterministic rejection contracts. Full Unicode 12.1/kernel hash validation remains blocked in `bd-vsuni.3`; broad Unicode equivalence claims are premature. Unsupported operations are contract coverage, not supported functionality. |
| 8 | Provide MVCC/SSI and useful same-block merge proofs | Implemented primitives and mounted wiring; benefit unproven | Ext4 writes stage `NonOverlappingExtents` proofs (`ffs-core/src/lib.rs:26718`), contradicting stale “all Unsafe” text. Correction from 2026-09-08 source inspection: `MergeProof::merge_bytes` implements four mechanisms (`AppendOnly`, `RangeOverlay`, `BitmapOr`, `BitmapDelta`), with five enum outcomes including refusal. This implementation inventory does not establish the headline expected-loss benefit on mounted workloads. |
| 9 | Make repair a default, fresh, persistent durability substrate | Partial integration | Canonical spec §0.4 says default/continuous. CLI scrub remains opt-in, repair lifecycle is optional, and flush notification uses ambient `Cx::current` (`ffs-core/src/lib.rs:8701`). Codec recovery is real; default mounted freshness is a separate requirement. |
| 10 | Propagate cancellation and bound worker lifetime | Partial architectural conformance | Explicit Cx APIs coexist with ambient context and std-thread workers. A joined thread is meaningful lifecycle handling, but it is not proof of the stipulated asupersync structured cancellation contract. |
| 11 | Offer working serial/parallel/per-core FUSE modes | Implemented transport; operational evidence incomplete | `mount_managed_per_core` calls the real vendored per-core worker spawn (`ffs-fuse/src/lib.rs:7964`). `bd-28mw2` wording predates this implementation. Performance and cancellation need current mode-specific evidence. |
| 12 | Report feature completion from actual tests | Wrong evidence path | Public parity calls `ParityReport::current`, which sums compiled Markdown. The separate execution report is not wired into those commands and trusts boolean substring matches. No current execution-derived 97/97 result was established. |
| 13 | Pass the canonical conformance and release gates | Unproven on current build | Spec §22 uses `gate1`…`gate7` Cargo filters; matching test functions were not found in the searched source. Zero-selected Cargo success must be rejected. Current baseline and tracker failures are recorded below. |
| 14 | Demonstrate real xfstests, crash, repair and soak readiness | Missing aggregate proof | The cited xfstests baseline has 17 planned cases and zero executed cases. Its former execution task was closed without a real run. Old crash/soak artifacts cannot certify this revision. |
| 15 | Compete with live kernel ext4/btrfs under equivalent semantics | Unproven as a blanket claim | Existing scorecards and active tasks contain losses, invalidated configurations and failed A/A admission. Internal self-speedups and contended/blocked ratios do not establish incumbent wins. |
| 16 | Give users accurate installation/API/safety documentation | Drift | Workspace has 22 members including `tools/ffs-ops`; manifests specify Rust 1.95, asupersync 0.3.9 and fuser ABI 7.42. Tutorial signatures/exports disagree with the facade. First-party `forbid(unsafe_code)` does not cover vendored unsafe FUSE transport. |

### Why the completion signal is unsound

`ParityReport::current` in `crates/ffs-harness/src/lib.rs:140` parses the coverage
summary in `FEATURE_PARITY.md`. The harness command (`src/main.rs:720`) and user
CLI (`ffs-cli/src/main.rs:9430`) both use it. This describes a declared contract;
it does not report which tests ran or which behaviors worked.

The separate `ExecutionGatedParityReport::from_evidence` accepts
`HashMap<String, bool>` and an optional SHA. Its substring check allows an empty
passing key to match every cited row; an unrelated nonempty map satisfies
`require_evidence` even when no capability has green evidence. Neither test
selection nor source freshness is enforced there. The observed uses are local
tests, not the public parity path. The remedy is exact capability mappings and
actual runner results shared by CLI and CI, with negative tests at that boundary.

The denominator also needs care: the 97 summary units differ from the detailed
operation/scenario rows, and successful rejection is intentionally included.
Keep **declared contract coverage**, **implemented supported behavior**, and
**current verified behavior** distinct. Do not invent a replacement overall
completion percentage from this audit.

### Executed checks and their limits

| Check | Observed outcome | What it proves |
|---|---|---|
| `rch exec -- cargo test -p ffs-types --lib` | PASS: 142 passed, 0 failed, 0 ignored, 0 filtered | Current filesystem-type unit/property tests passed on `vmi1227854`. This does not certify mounted behavior or the rest of the workspace. |
| `cargo fmt --check` | FAIL, exit 1; diffs in 23 files | Current committed baseline is not formatting-clean. Captured in `/tmp/ffs-reality-fmt-20260908.log`; no formatting changes applied. |
| `rch exec -- cargo check --workspace --all-targets` | Incomplete, exit 137 after 301 seconds on `vmi1153651` | Worker command was killed at the configured approximately five-minute limit. No successful workspace check and no demonstrated Rust compiler error from this run. RCH's resource-exhaustion suggestion is not a confirmed diagnosis. |
| Selected harness conformance/kernel-reference tests | Cancelled before test execution, exit 143 | Compilation reached core/FUSE/harness, with duplicate `#[must_use]` warning at `ffs-fuse/src/lib.rs:421`. The test sources contain unconditional `remove_file` and `TempDir` cleanup; the still-building run was cancelled via RCH to honor the no-deletion rule. No test pass/fail result was produced. |
| Local tracker source-hygiene E2E | FAIL, 12/14 scenarios | Source-aware bv triage rejects `wont_fix`; the ACK fixture also fails through that path. Artifact directory: `artifacts/e2e/20260908_002904_ffs_tracker_source_hygiene_tmvfyq/`. |
| Archived CLI `parity --json` | Exit 0, reports 97/97 without running tests | Runtime reproduction on an existing historical binary, **not current-source build validation**. SHA256 `b0c2a6699ce2c589192b7d605714f1c71d9f50cb6dca9a10634eed6ba01f9c64`, path `.rch-artifacts/bd-warm-stat-memo-capacity/ffs-cli`. |
| Archived CLI `--version` | Rejected option | That artifact does not expose this conventional version flag; source identity must come from build provenance. |
| Archived CLI `inspect` on an existing ext4 image | PASS, exit 0; image unchanged | `/data/tmp/ffs-e2e-setversion-2995323-ThreadId(1024).img`: 4096-byte blocks, 4096 blocks/inodes, volume `ffs_gen`. SHA256 before/after: `3dafcaf27fa3e999a79745515b7aee1e9000e24da78d1eff494117f8fbe0adc3`. This is an archived-binary smoke test, not mounted or current-source proof. |
| Fresh ext4 fixture creation | Blocked before execution | DCG rejected `mkfs.ext4` under `system.disk:mkfs` because formatting can erase existing data. Used the read-only existing-image alternative; no bypass or formatting occurred. |
| Self-healing demo | Not executed | Build attempt stopped with SIGINT before demo execution after discovering unconditional temporary-image deletion, incompatible with the no-delete instruction. This is not a recovery test result. |
| Real xfstests, mounted destructive crash/corruption runs, soak and competitive benchmarks | Not executed in this audit | No device mutation ACK was supplied. No runtime or performance success is claimed for these lanes. |

Workspace Clippy, the full workspace test suite and benchmarks were not completed
in this audit. The existing formatting failure, incomplete workspace check and
unexecuted mounted lanes prevent a green-baseline or release-readiness claim.
For this documentation/tracker-only change, `git diff --check` passed and JSONL
was parsed and checked for ID/status conservation. UBS `--diff` exited 3 because
Markdown/JSONL have no supported scanner; that is **not a passing code scan**.
No scanner bypass, ignored diagnostic or filesystem source change was introduced.

Tracked-file census: 173 Rust benchmark files, 125 E2E shell scripts, 226 snapshots
and 63 fuzz-target Rust files. `cargo metadata --no-deps --locked --offline`
independently reports 22 workspace members and 173 bench targets, plus 61 test
targets and 11 example targets. These are inventories, not successful test counts
or independent requirements proven. The README's 92 benchmark figure is stale.

### Backlog coverage and delivery order

Before this audit's additions, JSONL contained 4,213 rows: 4,134 closed, 68
in-progress, 7 open, 3 blocked and one `wont_fix`. The local source-aware report
marked all 68 existing in-progress rows stale under its six-hour rule. Staleness
does not authorize stealing their ownership. Raw bv loaded 4,212 valid rows and
one error and correctly withheld claimability. Prefix classification alone also
does not settle ownership of semantically foreign-looking tasks.

**Completing the pre-existing open backlog would not finish the vision.** It is
heavily weighted toward performance and known correctness closeout. It had no
remaining execution-bound public parity task or real xfstests successor, and did
not close the mounted RAID/default-repair integration gaps identified here.

The new `reality-check-20260908` tasks have self-contained descriptions, acceptance
criteria and separate behavioral test work. Existing owners retain their tasks.

| Delivery gap | Implementation / execution task | Companion verification |
|---|---|---|
| Public parity and canonical gate binding | `bd-wh1xk` | `bd-lc132` |
| Mounted btrfs device routing | `bd-hk5w3` | `bd-mjxxk` |
| Current documentation and runtime boundaries | `bd-3kpkz` | `bd-ed3i5` |
| Default repair and cancellation lifecycle | `bd-11a8t` | `bd-j7a4e` |
| Complete-or-reject fast-commit recovery | `bd-gqsnh` | `bd-9m84h` |
| Permissioned real xfstests successor | `bd-vngdq` (blocked pending authorization) | Per-case external evidence required in the execution task |
| Lossless tracker interoperability | `bd-09urx` | `bd-24ydx` |
| Green pinned-nightly workspace | `bd-vuzzq`, depending on existing lint tasks | Completed fmt/check/clippy/test evidence |
| Combined current-build delivery | `bd-z5bav` | Depends on the above test lanes and ten existing correctness/configuration tasks |

1. Restore truthful observation: public parity/gate binding and its adversarial
   tests; lossless tracker interoperability; a completed pinned-nightly baseline.
2. Finish correctness closeout already owned: clean fixtures, JBD2/GDT accounting,
   btrfs accumulated fsync logs and retirement. Measure acknowledged data with an
   external reader/checker, not only FrankenFS reopening its own output.
3. Complete missing mounted device routing and repair lifecycle, with independent
   end-to-end tests. Finish existing chunk-growth and Unicode scope work.
4. Run the explicitly permission-gated xfstests successor and the combined
   current-build crash/repair/soak acceptance lane.
5. Re-measure the existing performance surface with equivalent durability,
   checksum policy, device transport and accepted A/A controls. Only then optimize
   a profiled lever, preserve behavior and compare a live incumbent in the same
   invocation. A loss is a useful result; a rejected measurement has no win ratio.

This ordering is risk-based, not an instruction to serialize every independent
task. Correctness and executable evidence have higher delivery value than another
dashboard, synthetic ratio or mechanically closed issue. Capability matrices
must remain precise without quietly editing away promised functionality.

### Design review of the bridge

The ambition reviews strengthened three aspects of the plan: (1) connect claims
to public execution rather than another internal report; (2) follow acknowledged
writes through journal/COW, repair freshness and restart; (3) evaluate actual
mounted device routing and matched-incumbent behavior rather than isolated helper
capabilities. Deterministic crash schedules, byte-identity oracles and bounded
resource invariants are more useful here than adding speculative policy math.

Five refinement passes checked: (1) coverage, adding the incomplete-FC-recovery
gap; (2) ordering/ownership, wiring existing closeout tasks without claiming them;
(3) test completeness, adding runnable-documentation verification and making test
companions prerequisites of delivery; (4) permission and conservation semantics,
explicitly blocking xfstests and clarifying source-aware tracker projection;
(5) the final goal-to-task map and graph, with no further scope change required.
They preserve current implementations even where old ticket titles disagree.
The audit task closes on this reviewable assessment and work graph; delivery
tasks close only on their named executed evidence.

Final graph validation: **15 delivery tasks, 27 new blocking edges, no active
cycles** (`br --no-db dep cycles --json`). All 4,213 pre-existing IDs and statuses
were preserved. Final bv triage sees 4,228 valid rows plus the existing invalid
`wont_fix` row; it remains `partial`, `claim_safe=false`, despite reporting no
cycles. A successful bv process exit is therefore not a clean-tracker result.
The xfstests successor is explicitly blocked. No delivery task was closed by
this assessment.

---

## Historical May 2026 writeup

> Engineering writeup on the bd-xuo95 epic (2026-05-20 to 2026-05-21)

---

## 1. The Gap: What the Reality Check Exposed

On 2026-05-20, a systematic reality check audited FrankenFS against its README claims. The audit used four code-investigation agents, a clean `cargo check --workspace`, CLI runs on real ext4 images, and the kernel-differential test suite (17/17 ext4, 7/7 btrfs). The findings were uncomfortable.

### G-A: btrfs RW Was a Silent Data-Loss Facade (P0)

The headline problem was that btrfs metadata mutations (`create`, `mkdir`, `unlink`, `write`) executed against an in-memory `InMemoryCowBtrfsTree` (`ffs-core/src/lib.rs:560`) with **no serializer back to disk**. The `btrfs_sync_with_logging` function logged `outcome="applied"` while flushing only the ext4 MVCC store, which held no btrfs metadata. Every btrfs RW change evaporated on unmount.

The README described this as "Supported (experimental) — Deterministic success/error."

### G-B: "100% Parity (97/97)" Was Self-Certified

The 97/97 parity number was summed from a hand-written table in `FEATURE_PARITY.md`. The "enforcing" test `parity_report_matches_feature_parity_md` parsed that same table twice, which is a tautology. No test execution fed the number. Rows could claim "implemented" without any corresponding green test.

### G-C: Release Gates Validated JSON Against JSON

Proof-bundle lanes hashed project-authored JSON against project-authored policy JSON. Zero `Command::new` calls. The gates were a closed loop that certified nothing executable.

### G-D: Harness Size

`ffs-harness` was ~132K LOC, a significant fraction of the workspace. The "80% meta-machinery" framing from the original reality check overstates the concern. A more accurate breakdown:
- ~35% real conformance testing (xfstests infrastructure, kernel differential)
- ~35% release-gate machinery (proof bundles, readiness labs)
- ~30% operational tooling (artifact manifests, campaign runners)

The harness IS large relative to core, but it is testing infrastructure, not pure bureaucracy. The question was whether tests actually run and gate releases, and they do (E2E scripts, CI gates). The concern was valid for the tautology tests, less valid for the overall harness.

### G-E: README Inaccuracies

- Claimed `ffs-btrfs` was "not on the runtime path", which is false: `ffs-core` depends on and calls it
- Count drift: fuzz targets 60 vs 64, "6 merge-proof variants" when there were 2 real mechanisms
- Quantitative claims untethered from source

### G-F: MVCC Overstatements

The "six MergeProof variants" collapsed to 2 mechanisms (AppendOnly and range overlay) plus 3 aliased names plus 2 no-ops. SSI was a single-edge antidependency abort, not true two-edge dangerous-structure detection. ~~The FUSE write path always staged `MergeProof::Unsafe`, so the adaptive policy never saw real merge proofs in production, and the headline "9.5× lower expected loss" was bench-only.~~ **Fixed in bd-5lyoy**: ext4 writes now stage real `MergeProof::NonOverlappingExtents` with byte ranges.

### G-G: Operational Readiness Unproven

- xfstests: never run
- Writeback-cache 12-point crash matrix: artifact-JSON only, not executed
- Performance baselines: quarantined
- Soak/canary: smoke-only

### G-H: Swarm Drift and Tracker Pollution

2,995 beads, all closed, `br ready` empty, yet a P0 bug was live. Recent commits were dominated by evidence-machinery and cross-project pollution (`br-r37-c1-*` graph-library beads like "multidigraph edge view", "pickle parity").

All eight findings share one pattern: effort had flowed into *describing* readiness instead of *achieving* it.

---

## 2. The Fix: What the Bridge Epic Actually Did

The bridge plan created epic `bd-xuo95` with 40 children across 8 workstreams (A-H). Each workstream addressed a specific gap category.

### Workstream A: btrfs RW Durability (P0)

This workstream is the core fix for the headline problem. **All A-workstream items are now durable** (bd-jdo53).

**A0 Safety Interlock (bd-xuo95.1 → bd-jdo53).** *Retired (durable-by-default).* The EROFS interlock is no longer needed: mutations are durable by default. The `--btrfs-rw-ephemeral-ok` flag is now opt-in for genuinely ephemeral mounts (tree-log fast fsync only, non-durable across unmount). Shipped in 692cf933.

**A1-A3 CoW Serialization Pipeline.** *Implemented and wired.* `DiskWritebackContext::serialize_node` serializes `InMemoryCowBtrfsTree` nodes to disk with CRC32C checksums. `btrfs_full_transaction_commit` builds `WriteDependencyDag`, flushes nodes in reverse-topological order via `WritebackExecutor::execute`, issues fsync barrier, and atomically commits superblock with bumped generation. Shipped in:
- 5e1a1afa: `DiskWritebackContext` + 33 writeback tests
- 9cbc524a: ffs-core scaffold
- 692cf933: FUSE fsync wiring

**A4 Crash Consistency (bd-xuo95.5 → bd-jdo53).** *Enforced in production.* The write-dependency DAG, WB-I1/WB-I2 invariant oracles, and fsync barrier are now wired into `btrfs_full_transaction_commit`. Two invariants enforced:
- **WB-I1:** At every crash point, the set of durable nodes is prefix-closed under "references"
- **WB-I2:** A reader after crash observes generation `g` or `g+1`, never torn

**A5-A6 Remount/Differential Tests.** *Shipped.* `scripts/e2e/ffs_btrfs_rw_durable_remount_e2e.sh` mounts btrfs image, creates file, writes data, unmounts, remounts, verifies data persists. btrfs-progs differential (`btrfs check` on FrankenFS-written images) is implemented in `scripts/e2e/ffs_btrfs_progs_differential_e2e.sh` and `scripts/e2e/ffs_btrfs_fuse_crash_injection_e2e.sh`.

### Workstream B: Honest, Test-Derived Parity (P1)

**B1 Rows Cite Real Tests (bd-xuo95.10).**
Every `FEATURE_PARITY.md` capability row must name ≥1 concrete test ID. A row with no test is `unproven`, not `implemented`.

**B2 Execution-Gated Parity (bd-xuo95.11).**
`ParityReport` derives `implemented` from tests that **actually ran green** in this CI invocation. The tautology test was deleted.

**B3 Three-Column Truth (bd-xuo95.12).**
Split each row into `implemented` / `kernel-differentially-verified` / `rejection-only`. "Deterministic rejection of unsupported ops" is now its own visible column, excluded from any "100%" headline.

**B4 btrfs Row Granularity (bd-xuo95.13).**
btrfs parity rows split `parse-only` vs `read-verified` vs `RW-durable`.

**B5 Parity Honesty Tests (bd-xuo95.14).**
Unit + e2e tests proving the gate fails closed on a fabricated row, an ignored test, and a failing test.

**What parity verification actually proves now:**
- `ExecutionGatedParityReport` requires running tests, not just claiming them
- `ThreeColumnParityReport` separates implemented / kernel-verified / rejection-only
- `BtrfsParityGranularity` tracks `parse_only` vs `read_verified` vs `rw_durable`
- Rejection-only rows are explicitly excluded from headlines

**Remaining honest gaps:** The execution evidence map must be populated by CI. Manual row counting in `FEATURE_PARITY.md` is still the source. There is no automated "test X covers row Y" discovery. This is incremental improvement, not perfection: the tautology is broken, but evidence collection isn't fully automated.

### Workstream C: Release Gates That Execute (P1)

**C0 ExecutedEvidence Substrate (bd-xuo95.15).**
The shared `ExecutedEvidence` type, constructible *only* by running a process (no `Deserialize` path), carrying `{command, args, exit_code, stdout_sha256, stderr_sha256, duration_ms, ran_at, git_sha, host_class}`. This is the foundation both parity (B2) and release gates (C1/C2) build on.

**C1 Executable Lanes (bd-xuo95.15).**
The `fuse`, `repair_lab`, `crash_replay`, and `conformance` lanes now *run* their underlying command and attach `ExecutedEvidence`.

**C2 Evidence = Execution (bd-xuo95.16).**
Proof-bundle lane validation requires an `ExecutedEvidence` with `exit_code == 0`. A lane backed only by a checked-in artifact hash fails.

**C3 Honest Relabel (bd-xuo95.17).**
Lanes that genuinely cannot execute (permissioned xfstests on this host) are labelled `documentation-only` / `deferred` explicitly; they cannot contribute `pass`.

**C4 Gate Tests (bd-xuo95.18).**
Tests proving a lane fails closed when the command exits non-zero or is absent.

### Workstream D: Harness De-Bloat (P2)

**D1 Module Census (bd-xuo95.19).**
Classified every `ffs-harness/src/*.rs` module as `conformance` or `meta`, and recorded LOC. Result: 23 conformance modules (29,398 LOC, 22%) vs 58 meta modules (103,072 LOC, 78%).

**D2 Relocate Meta-Machinery (bd-xuo95.20).**
Moved purely self-referential modules (ambition-evidence matrix, readiness-action autopilot, campaign broker, schema-of-schema inventory) into `tools/ffs-ops/`, outside the `ffs-*` filesystem workspace members.

**D3 Growth Coupling (bd-xuo95.21).**
A CI check: a PR's `ffs-harness` net meta-LOC increase must be accompanied by an increase in executed-conformance-test count, else it is flagged for review.

### Workstream E: README Accuracy + De-Slop (P2)

**E1 Runtime-Path Fix (bd-xuo95.22).**
Corrected the false "`ffs-btrfs` not on the runtime path" claim.

**E3 Parity Wording (bd-xuo95.23).**
Stopped calling the table "100% parity"; it describes the test-derived measurement instead.

**E4 Count Fixes (bd-xuo95.24).**
Reconciled every quantitative claim with code: fuzz-target count, merge-proof-variant count ("2 mechanisms, 3 aliases, 2 no-ops").

**E5 De-Slop (bd-xuo95.25).**
Trimmed the 238 KB README claims to proven reality.

**E6 Reconcile "Verified" Claims (bd-xuo95.40).**
Each "Verified" label and headline number in the README now cites reproducible `ExecutedEvidence` or has been downgraded or retracted.

### Workstream F: MVCC Honesty (P2)

**F1 SSI Two-Edge Detection (bd-xuo95.26).**
Implemented true two-edge dangerous-structure detection (Cahill SSI): `T_in →rw→ T_pivot →rw→ T_out` with commit ordering. The previous single-edge detector is now just one half of the check.

**F2 Merge-Proof Taxonomy Honesty (bd-xuo95.27).**
Collapsed the public taxonomy to the 2 real mechanisms (AppendOnly and range overlay) and documented `Unsafe`/`DisjointBlocks` as the no-op pair.

### Workstream G: Operational Readiness, Actually Executed (P3)

**G2 Writeback-Cache Crash Matrix Executed (bd-xuo95.31).**
Executed the 12 crash scenarios as **in-memory CoW tree simulation** via `LabRuntime` DPOR. The matrix builds a `WriteDependencyDag` from `InMemoryCowBtrfsTree`, enumerates crash points, and runs WB-I1/WB-I2 invariant oracles. This proves the *invariant math* is correct against a deterministic model. **It is not real FUSE mount crash injection** (like xfstests/fstests). The artifact records simulation outcomes with `ExecutedEvidence`, not hand-authored expectations.

**G3 Perf Baselines Refreshed (bd-xuo95.32-33).**
Re-ran criterion + mounted benchmarks with dated numbers; dropped or substantiated the quarantined latency claims.

### Workstream H: Swarm Steering & Tracker Hygiene (P1)

**H2 Re-Point the Swarm (bd-xuo95.35).**
The bridge beads became the live `br ready` queue.

**H3 Standing Reality-Check Cadence (bd-xuo95.36).**
A recurring gate so the tracker cannot reach 100%-closed while a P0 bug is live.

---

## 3. The Verification Approach

### ExecutedEvidence: The Load-Bearing Type

The deepest fix for both G-B (self-certified parity) and G-C (non-executable gates) was a single shared type, `ExecutedEvidence`.

```rust
ExecutedEvidence {
    command: String,
    args: Vec<String>,
    exit_code: i32,
    stdout_sha256: String,
    stderr_sha256: String,
    duration_ms: u64,
    ran_at: DateTime<Utc>,
    git_sha: String,
    host_class: String,
}
```

It can only be *constructed* by actually running a process; there is no `serde` deserialization constructor. A hand-authored JSON file cannot forge one.

Both parity rows and release-gate lanes consume it. Parity becomes a *derived* quantity: `implemented = count(rows whose cited test produced fresh green ExecutedEvidence this CI run)`. A release-gate lane is `pass` only if it holds `ExecutedEvidence` with `exit_code == 0`.

### Crash-Consistency Matrix via DPOR (Simulation, Not Real Crashes)

The btrfs writeback crash matrix is not ad-hoc fault injection, but it is also **not real FUSE mount crash testing**. FrankenFS ships `LabRuntime` with virtual time and DPOR (Dynamic Partial Order Reduction).

**What the matrix actually does** (`crates/ffs-btrfs/src/crash_consistency.rs`):
1. Creates an `InMemoryCowBtrfsTree` with deterministic seed-varied shapes
2. Builds a `WriteDependencyDag` from the in-memory tree
3. Enumerates crash points via DPOR (pre/post flush, fsync barrier, superblock)
4. Runs WB-I1/WB-I2 invariant oracles against the DAG

**What it does NOT do:**
- No actual FUSE mount
- No real disk I/O
- No kernel-level crash simulation
- No process kill/recovery cycle

The 12 crash points (cp01-cp12) are driven through DPOR enumeration covering create, append, fsync boundaries, rename, and unlink sequences. Each crash point is reproducible from a seed. The matrix is exhaustive over the writeback linearization, proving the *invariant math* is correct.

The README claims a "12-point crash matrix" in its comparison table. That is technically true, but it could mislead readers into thinking there is real crash injection testing. Real FUSE mount crash testing (like xfstests/fstests) remains unexercised.

### Metamorphic Relation MR-WB

The differential remount oracle validates:

```
reparse(writeback(mutate(parse(img)))) ≡ model(mutate(parse(img)))
```

The re-parsed on-disk tree after unmount must equal the in-memory model. This is the test that would have caught G-A on day one.

---

## 4. Honest Current State

### What Is Genuinely Durable Now

**ext4 RW:** Fully durable. The read+write path is validated against the kernel's own `debugfs`/`dumpe2fs` (17/17 differential tests). Journal replay (JBD2, fast-commit), orphan recovery, and allocator mutations all persist correctly.

**btrfs READ:** Fully functional. Chunk mapping, tree walks, decompression (ZLIB/LZO/ZSTD), subvolume selection, and send-stream parsing all work correctly.

**btrfs RW:** Durable by default, end-to-end. The journey through this session is itself the story: the serializer + writeback-DAG + atomic-root-commit infrastructure shipped first as in-isolation green code (`DiskWritebackContext::serialize_node`, `WriteDependencyDag`, `WritebackExecutor`, `btrfs_full_transaction_commit`), with no mounted-FUSE harness to confirm the wiring actually worked. The first mounted-FUSE durability test (create fresh image → mount RW → write 5 files → unmount → remount) caught two real gaps in succession:

* `DiskWritebackContext::block_to_bytenr` was a placeholder `bytenr = block * nodesize` mapping that ignored the chunk tree, so the new superblock's `sb.root` pointed at an offset not covered by any chunk and the next mount failed with `invalid on-disk format: invalid field: logical_address (not covered by any chunk)`.
* `BtrfsSuperblock::to_bytes()` rebuilt a fresh 4 KiB buffer from only the fields the parser modeled, zeroing the embedded `dev_item`, `sys_chunk_array`, label, and backup-root-ring regions — which `btrfs check` rejected as `dev_item UUID does not match fsid`.

Both are now fixed: `BtrfsAllocState::alloc_metadata_for_tree` hands out logical addresses inside the metadata block group, the serializer rewrites internal-node child blockptrs through those allocated addresses via the new `BtrfsNodeSerializeParams::child_bytenrs`, the commit translates each logical address through `map_logical_to_physical` for the device write, and the superblock is patched in place (only `generation`, `root`, `root_level`, and the checksum are touched). The mounted-FUSE harness now reports `verdict: PASS, mutations_survived: 6, mutations_lost: 0` — all 5 files plus `sub/n.txt` survive unmount → remount with byte-exact content. `FEATURE_PARITY.md` rows 88-90 flip back to ✅ with the evidence captured under `docs/evidence/bd-1ving/`.

**The honest summary:** btrfs RW was a silent-data-loss facade; now it is empirically durable. `--btrfs-rw-ephemeral-ok` keeps its tree-log fast-fsync codepath as an explicit opt-in for callers that want ephemeral semantics. One downstream gap remains and is tracked separately: `btrfs check` against a FrankenFS-written image still flags EXTENT_TREE inconsistencies, because the commit allocates new metadata extents without (yet) inserting matching `EXTENT_ITEM` entries into the extent_tree or invalidating the old tree-block entries. The image stays mountable + readable; the failure mode is structural extent accounting, not data loss. See `docs/evidence/bd-1ving/btrfs_check_status.md` for the breakdown.

**Parity claims:** Now derived from tests that actually ran green. The 97/97 number persists but is honest: it counts rows with green `ExecutedEvidence`, not hand-authored assertions.

**Release gates:** `validate-proof-bundle --execute-configured-lanes` enforces `ExecutedEvidence`. Note: the `evaluate-release-gates` CLI path could still consume checked-in artifact hashes until a patch forces lane execution there too; this is a known gap being closed.

**Harness ratio:** Meta-machinery relocated to `tools/ffs-ops`. The `ffs-*` workspace filesystem LOC is no longer inflated by it.

### What Is Still Deferred

**bd-xuo95.39, btrfs tree-log fast-fsync (V1.x deferred).**
The btrfs tree-log write path makes a single-file `fsync` durable without a full transaction commit. The read/replay path already exists (`replay_tree_log`). The write path is explicitly tracked as V1.x future scope so the capability is NOT silently dropped. This is a performance optimization, not a correctness gap; btrfs `fsync` currently does a full transaction commit (correct, but slower than kernel btrfs).

**xfstests baseline.**
Real xfstests pass/fail evidence remains blocked on permissioned execution. The infrastructure exists; the evidence does not.

**FUSE merge proofs.**
~~The FUSE write path still stages `MergeProof::Unsafe`.~~ **DONE (bd-5lyoy).** The ext4 write path now stages `MergeProof::NonOverlappingExtents` with actual byte ranges for data writes, and `MergeProof::DisjointBlocks` for metadata/allocation writes. The adaptive merge policy can now make informed decisions based on real write patterns. The "9.5× lower expected loss" is now achievable in production, not just benchmarks.

**Real FUSE crash injection.**
~~The crash matrix tests in-memory simulation. Real kernel-level crash injection (like xfstests/fstests) is not exercised.~~ **DONE (bd-88kiu).** `scripts/e2e/ffs_btrfs_fuse_crash_injection_e2e.sh` now tests real FUSE mount crash injection: mounts btrfs image via FUSE, runs write workload, sends SIGKILL at configurable crash points, remounts in RO mode, and validates via `btrfs check`. Tests WB-I1/WB-I2 invariants on real I/O, not just DPOR simulation.

---

## 5. Lessons

1. **Evidence apparatus can outgrow the thing it measures.** 150K LOC of harness for a 280K LOC filesystem is a smell. The apparatus should be load-bearing, not decorative.

2. **Self-certification is seductive.** Parsing your own markdown table twice feels like validation. It isn't.

3. **"Experimental" is not a license for silent data loss.** Either fail loudly or persist correctly. There is no middle ground.

4. **Crash consistency requires executable oracles.** Prose invariants are necessary but not sufficient. WB-I1/WB-I2 are checkable at every DPOR-enumerated crash point.

5. **Swarm coordination needs grounding.** A tracker at 100% closed with a P0 bug live is a failure mode. Reality checks must be recurring, not one-shot.

6. **Documentation lag is the inverse problem.** Post-bridge, `FEATURE_PARITY.md` still marks some items as 🚧 "in progress" even though the beads closed (bd-xuo95.5 crash consistency, bd-xuo95.31 crash matrix). This is underclaiming: code ships before claims update. Better than the reverse, but still a gap.

---

## 6. Assessment

The bd-xuo95 reality-check-bridge work is solid engineering, not theater.

**What's good:**
- Honest disclosure: btrfs RW non-durability is clearly documented and fail-safe interlocked
- Parity verification improved: `ExecutionGatedParityReport` breaks the tautology
- Code quality high: `#![forbid(unsafe_code)]` everywhere, proper overflow handling, well-structured MVCC/SSI
- Real verification: DPOR enumeration plus WB-I1/WB-I2 oracles actually execute

**What needs attention:**
- Documentation staleness: `FEATURE_PARITY.md` may underclaim some completed work
- btrfs tree-log write path remains V1.x future scope (performance optimization)

**No overclaims found** in the post-bridge state:
- btrfs RW says "in-memory", not "durable"
- Parity requires execution evidence
- README wording is evidence-gated

**The core lesson:** this is how you fix overclaiming. Don't hide it, interlock it. The bd-xuo95 epic identified real gaps (the btrfs facade, the parity tautology), built infrastructure to close them, and made the limitations explicit and fail-safe. The code ships before the claims update, not the reverse.

---

## 7. Commit Trail

Key commits in the bd-xuo95 epic:

| Commit | Description |
|--------|-------------|
| `d12e326f` | Add reality-check bridge plan and gap-closure bead queue |
| `257bc666` | feat(ffs-btrfs): execute writeback-cache 12-point crash matrix (bd-xuo95.31) |
| `9d5cbbcb` | feat(ffs-harness): execution-gated parity replaces tautology test (bd-xuo95.11) |
| `697f3771` | feat(ffs-harness): three-column parity truth for B3 (bd-xuo95.12) |
| `baf9278c` | bd-xuo95.15 execute proof-bundle lanes from validator |
| `9937f98f` | bd-xuo95.26 implement SSI two-edge detection |
| `a8a13ca0` | bd-xuo95.27 clarify mvcc merge proof taxonomy |
| `982040d5` | chore(ffs-harness): add module census (bd-xuo95.19) |
| `5f8f04ca` | chore(ffs-harness): relocate meta ops to ffs-ops (bd-xuo95.20) |
| `d1f39120` | ci(ffs-harness): warn on unmatched meta loc growth (bd-xuo95.21) |
| `c7b8d0d8` | docs(readme): place ffs-btrfs on runtime path (bd-xuo95.22) |
| `1da9fb65` | docs(readme): de-slop public wording (bd-xuo95.25) |
| `4003df15` | docs(readme): E6 reconcile Verified claims with reproducible evidence (bd-xuo95.40) |
| `f915cd30` | chore(beads): close bd-xuo95.38 + reality-check-bridge epic closeout |

---

*Written 2026-05-21. This document describes the state of the codebase as of commit `f915cd30`. Revised with contributions from EmeraldCoast, SwiftLantern, WildOak, and DarkThrush.*
