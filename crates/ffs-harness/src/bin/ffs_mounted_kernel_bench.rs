#![forbid(unsafe_code)]

//! Real mounted-kernel versus FrankenFS FUSE comparator.
//!
//! The harness owns four live mounts in one invocation:
//! two byte-identical kernel filesystems and two byte-identical FrankenFS FUSE
//! filesystems. A balanced physical-arm crossover interleaves all four mounts,
//! so the two kernel mounts provide an incumbent A/A null and the two FUSE
//! mounts provide a candidate A/A null without confounding either null with a
//! fixed image or loop-device effect. Competitive latency is reported only
//! when both crossover-block null confidence intervals are tight, mount
//! identity is proven at runtime, the FUSE daemons self-report their executing
//! ELF SHA-256, and untimed content and metadata parity pass.

/// Whether `path` appears as a mount point in `/proc/self/mounts` content.
///
/// Pure so it can be tested without a mount: the field layout is
/// `source mountpoint fstype options ...`, and only the SECOND field is a mount
/// point. Matching anywhere in the line would treat a device or an option string
/// that merely contains the path as a mount, which is the kind of false positive
/// that would make the seeding path refuse to run at all.
/// How many times the pre-measurement guard check may resample before failing.
///
/// The guard runs after six mounts are already up, so failing on one sample
/// throws away the whole setup. Bounded so a genuinely busy host still fails in
/// finite time rather than spinning.
const GUARD_RESAMPLE_ATTEMPTS: usize = 5;

/// The first guard CPU over its limit, described, or `None` when all are clear.
///
/// Pure so the limit logic is testable without a host: the driver and FUSE arms
/// have DIFFERENT ceilings (0.20 and 0.35), and applying one arm's limit to the
/// other would either refuse runs that should proceed or admit a busy driver
/// core, which is the arm the timing is most sensitive to.
/// Sort key for placement candidates: eligible first, then FASTEST, then index.
///
/// Returns `(ineligible, -mhz, cpu)`, so a plain ascending sort puts the eligible
/// cores first and, among them, the fastest first.
///
/// The busy limit keeps its meaning exactly: a core above it sorts after every
/// eligible core and is never chosen while any eligible core exists. What changes
/// is the order WITHIN the eligible set. Sorting those by ascending busy picks
/// the argmin, and on a `powersave` host the least-busy core is the one parked at
/// minimum frequency -- so the old key volunteered for the slowest core available
/// and the busy-based guard could not object, a parked core being maximally
/// quiet.
///
/// A CPU with no clock reading sorts as if parked rather than as if fast: an
/// unknown clock must not win a tie-break it might not deserve.
fn rank_placement_candidate(
    cpu: usize,
    busy: f64,
    clock: &BTreeMap<usize, f64>,
    busy_limit: f64,
) -> (bool, f64, usize) {
    let ineligible = busy > busy_limit;
    let mhz = clock.get(&cpu).copied().unwrap_or(0.0);
    (ineligible, -mhz, cpu)
}

fn guard_offender(
    contention: &BTreeMap<usize, f64>,
    driver_guard_cpus: &BTreeSet<usize>,
    fuse_guard_cpus: &BTreeSet<usize>,
    driver_limit: f64,
    fuse_limit: f64,
) -> Option<String> {
    for &cpu in driver_guard_cpus {
        match contention.get(&cpu) {
            None => {
                return Some(format!(
                    "driver guard cpu{cpu} disappeared before measurement"
                ));
            }
            Some(&load) if load > driver_limit => {
                return Some(format!(
                    "driver guard cpu{cpu} became {:.1}% busy before measurement",
                    load * 100.0
                ));
            }
            Some(_) => {}
        }
    }
    for &cpu in fuse_guard_cpus {
        match contention.get(&cpu) {
            None => {
                return Some(format!(
                    "FUSE guard cpu{cpu} disappeared before measurement"
                ));
            }
            Some(&load) if load > fuse_limit => {
                return Some(format!(
                    "FUSE cpu{cpu} became {:.1}% busy before measurement",
                    load * 100.0
                ));
            }
            Some(_) => {}
        }
    }
    None
}

fn path_is_mounted(mounts: &str, path: &std::path::Path) -> bool {
    let needle = path.to_string_lossy();
    mounts
        .lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .any(|mount_point| mount_point == needle)
}

use anyhow::{Context, Result, anyhow, bail, ensure};
use nix::libc;
use nix::sched::{CpuSet, sched_getcpu, sched_setaffinity};
use nix::unistd::Pid;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::hint::black_box;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BOOTSTRAP_RESAMPLES: usize = 20_000;
const MAXIMUM_NULL_MEDIAN_DEVIATION: f64 = 0.02;
/// Free bytes the host keeps no matter how small the run is (bd-btrfs-warm-stat-5x-9pxn1).
///
/// This replaces a flat `MIN_FREE_BYTES = 120 GiB`, which was wrong in BOTH
/// directions because it was not derived from anything the run does. The guard's
/// own neighbouring comment puts the arm images and fixture tree at 5-11 GiB, so
/// at default settings the old constant demanded roughly fifteen times the space
/// the run consumes — and refused every comparator row on this host for an entire
/// session while 82 GiB sat free. In the other direction it was too permissive:
/// `--image-size-mib 2048` with six arms on two filesystems stages ~28 GiB, and a
/// flat 120 GiB floor would happily start that run with 121 GiB free.
///
/// The replacement is `reserve + safety x (what this configuration will actually
/// write)`. It is STRICTER than the old constant for large configurations and
/// looser only where the old number was arbitrary. It is a disk-safety guard, not
/// a measurement-validity gate — nothing about which rows are admissible changes.
const ABSOLUTE_FREE_RESERVE_BYTES: u64 = 40 * 1024 * 1024 * 1024;
/// Margin over the computed working set. Four times the space the run needs, on
/// top of the reserve, so a mis-estimate here cannot fill the disk.
const SCRATCH_SAFETY_FACTOR: u64 = 4;
/// Every arm gets its own full clone of the base image, and the base is kept.
const IMAGES_PER_FILESYSTEM: u64 = 1 + 6;
const MAX_IMAGE_MIB: u64 = 2048;
const PAYLOAD_BYTES: usize = 1024 * 1024;
const MOUNT_READY_TIMEOUT: Duration = Duration::from_secs(20);
const CHILD_EXIT_TIMEOUT: Duration = Duration::from_secs(10);
/// A mutating syscall can block forever when a FUSE daemon deadlocks. Run each
/// serial durability batch in a child so the parent still owns every mount and
/// can drop them on timeout (bd-xtnk1).
const MUTATING_BATCH_TIMEOUT: Duration = Duration::from_secs(60);
const CPU_SAMPLE_INTERVAL_MS: u64 = 1_000;
const CPU_SAMPLE_INTERVAL: Duration = Duration::from_millis(CPU_SAMPLE_INTERVAL_MS);
const MAX_DRIVER_PREFLIGHT_BUSY: f64 = 0.20;
const MAX_FUSE_PREFLIGHT_BUSY: f64 = 0.35;
const DEFAULT_HOST_QUIET_SAMPLES: usize = 5;
const DEFAULT_HOST_QUIET_TIMEOUT_MS: u64 = 300_000;
const DEFAULT_INVOCATION_DEADLINE_SECS: u64 = 3_600;
const MAX_HOST_QUIET_SAMPLES: usize = 60;
const MAX_HOST_QUIET_TIMEOUT_MS: u64 = 900_000;
/// Where arm mountpoints live.
///
/// `/tmp` is not a style choice: AppArmor's `fusermount3` profile permits mounts
/// only under `$HOME/**`, `/mnt/**`, `/media/**`, `/tmp/**` and
/// `$XDG_RUNTIME_DIR/**` (with `nosuid,nodev` and no `allow_other`). A mountpoint
/// anywhere else fails with `fusermount3: mount failed: Permission denied` and the
/// real reason appears only in `dmesg` as `apparmor="DENIED" ... info="failed
/// mntpnt match"`, which reads like a permissions bug in the caller. The same rule
/// applies to any ad-hoc `ffs mount` used to reproduce a fixture defect.
const MOUNT_ROOT: &str = "/tmp/frankenfs-mounted-kernel-mounts";
const DEFAULT_PARALLEL_THREADS: usize = 8;
/// One daemon CPU is what every banked row was measured at; see `Config::fuse_cpu_count`.
const DEFAULT_FUSE_CPUS: usize = 1;
const MAX_CLIENT_THREADS: usize = 4096;
const PARALLEL_READ_FILE_BYTES: usize = 256 * 1024;
const BULK_DURABLE_FILE: &str = "bulk-durable.bin";
const DIRECT_DURABLE_FILE: &str = "direct-durable.bin";
const BULK_DURABLE_CHUNK_BYTES: usize = 1024 * 1024;
const DIRECT_DURABLE_ALIGNMENT: usize = 4096;
const BULK_DURABLE_IMAGE_HEADROOM_BYTES: u64 = 64 * 1024 * 1024;
const XATTR_INLINE_FILE: &str = "xattr-inline.bin";
const XATTR_EXTERNAL_FILE: &str = "xattr-external.bin";
const XATTR_MANY_FILE: &str = "xattr-many.bin";
const XATTR_INLINE_NAME: &str = "user.inline";
const XATTR_EXTERNAL_NAME: &str = "user.external";
const XATTR_ABSENT_NAME: &str = "user.absent";
const XATTR_INLINE_VALUE: &[u8] = b"inline-value";
const XATTR_EXTERNAL_VALUE_BYTES: usize = 512;
const XATTR_MANY_NAMES: usize = 24;
const WARMUP_ROUNDS: usize = 8;
const PHYSICAL_ROLE_CROSSOVER_ROUNDS: usize = 2;
const ESTIMATOR_BLOCK_ROUNDS: usize = 4;
const ESTIMATOR_BLOCK_DIVISOR: f64 = 4.0;
const MAX_ARM_SETTLE_MS: u64 = 10_000;
const MAX_PRE_MEASUREMENT_SETTLE_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FilesystemKind {
    Ext4,
    Btrfs,
}

impl FilesystemKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Btrfs => "btrfs",
        }
    }

    const fn kernel_module(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Btrfs => "btrfs",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RequestedFilesystems {
    Ext4,
    Btrfs,
    Both,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PlacementScope {
    SameLlc,
    HostWide,
    /// Busy-host mode: use the balanced crossover schedule and post-hoc A/A
    /// nulls instead of an unsatisfiable host-wide quiet precondition.
    BalancedSquare,
}

impl PlacementScope {
    const fn label(self) -> &'static str {
        match self {
            Self::SameLlc => "same_llc",
            Self::HostWide => "host_wide",
            Self::BalancedSquare => "balanced_square",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Workload {
    WarmStat,
    RandRead4k,
    RandRead4kColdCache,
    ParallelMetadataWrite,
    ParallelRead8,
    ParallelRead8ColdCache,
    CreateDeleteStorm,
    ReaddirStat8,
    FsyncJournalCommit,
    BulkDurableWrite,
    DirectDurableWrite,
    XattrGetListReport,
}

impl Workload {
    const fn label(self) -> &'static str {
        match self {
            Self::WarmStat => "warm_stat",
            Self::RandRead4k => "rand_read_4k",
            Self::RandRead4kColdCache => "rand_read_4k_cold_cache",
            Self::ParallelMetadataWrite => "parallel_metadata_write",
            Self::ParallelRead8 => "parallel_read_multifile_8t",
            Self::ParallelRead8ColdCache => "parallel_read_multifile_8t_cold_cache",
            Self::CreateDeleteStorm => "small_file_create_delete_storm",
            Self::ReaddirStat8 => "large_directory_readdir_stat_8t",
            Self::FsyncJournalCommit => "fsync_journal_commit",
            Self::BulkDurableWrite => "bulk_durable_write",
            Self::DirectDurableWrite => "direct_durable_write",
            Self::XattrGetListReport => "xattr_get_list_report",
        }
    }

    const fn is_mutating(self) -> bool {
        matches!(
            self,
            Self::ParallelMetadataWrite
                | Self::CreateDeleteStorm
                | Self::FsyncJournalCommit
                | Self::BulkDurableWrite
                | Self::DirectDurableWrite
        )
    }

    /// Whether `--client-threads` reaches this workload at all (bd-zth9k).
    ///
    /// Only `parallel-metadata-write` is parameterised by client concurrency.
    /// The `*8t` workloads are DEFINED at 8 threads — the count is in their name
    /// and in every banked row's identity — and the single-threaded workloads at
    /// 1, so honouring the flag would silently redefine the workload and make
    /// rows non-comparable across runs. The flag is therefore refused rather
    /// than obeyed; see `validate_config`.
    const fn honours_client_threads(self) -> bool {
        matches!(self, Self::ParallelMetadataWrite)
    }

    const fn client_threads(self, configured: usize) -> usize {
        match self {
            Self::ParallelMetadataWrite => configured,
            Self::ParallelRead8 | Self::ParallelRead8ColdCache | Self::ReaddirStat8 => {
                DEFAULT_PARALLEL_THREADS
            }
            Self::WarmStat
            | Self::RandRead4k
            | Self::RandRead4kColdCache
            | Self::CreateDeleteStorm
            | Self::FsyncJournalCommit
            | Self::BulkDurableWrite
            | Self::DirectDurableWrite
            | Self::XattrGetListReport => 1,
        }
    }

    /// Pairs this workload needs before its A/A nulls can be PROVEN tight, when
    /// the caller did not say (bd-ynqwx).
    ///
    /// This is a precision floor, not a gate. Measured on this host 2026-08-17
    /// (PlumBeacon, seven certification attempts): every BLOCKED_NULL was blocked on
    /// the null CI SPREAD and never on the null MEDIAN — all six medians landed
    /// within 1.4% of 1.0 against a 2% limit, while the spreads sat at 1.0256-1.0434
    /// against a 1.025 limit. The estimates were in the right place; at 96 pairs the
    /// instrument could not prove it. At 192 the same row's spreads fell to
    /// 1.0157-1.0173 and it ADMITTED.
    ///
    /// A bootstrap CI narrows as sqrt(n), so this buys precision arithmetically
    /// rather than by moving the 1.025 limit — widening that limit is gate
    /// self-weakening, which the standing orders ban by name, and it is what makes
    /// an admitted row mean anything.
    ///
    /// Scoped to fsync ALONE on purpose. A peer measured the opposite on btrfs
    /// readdir+stat (CreamTrout, 06f76c71a, bd-btrfs-readdir-stat-8x-8y7vp):
    /// doubling the pairs made that row's FUSE A/A null WORSE and flipped its sign,
    /// so pairs do not buy every row and this must not be generalised without its
    /// own measurement. 192 is legal in both schedules — a multiple of 4 for the
    /// four-arm run and of 12 for the six-arm one.
    const fn default_pairs(self) -> Option<usize> {
        match self {
            Self::FsyncJournalCommit => Some(192),
            Self::WarmStat
            | Self::RandRead4k
            | Self::RandRead4kColdCache
            | Self::ParallelMetadataWrite
            | Self::ParallelRead8
            | Self::ParallelRead8ColdCache
            | Self::CreateDeleteStorm
            | Self::ReaddirStat8
            | Self::BulkDurableWrite
            | Self::DirectDurableWrite
            | Self::XattrGetListReport => None,
        }
    }

    const fn durability(self) -> &'static str {
        match self {
            Self::ParallelMetadataWrite => "create_then_fsync_each_worker_directory",
            Self::CreateDeleteStorm => "create_fsyncdir_delete_fsyncdir",
            Self::FsyncJournalCommit => "write_4k_then_fsync_each_operation",
            Self::BulkDurableWrite => "overwrite_1m_chunks_then_single_file_fsync",
            Self::DirectDurableWrite => {
                "overwrite_preallocated_1m_chunks_with_o_direct_then_single_file_fsync"
            }
            Self::WarmStat
            | Self::RandRead4k
            | Self::RandRead4kColdCache
            | Self::ParallelRead8
            | Self::ParallelRead8ColdCache
            | Self::ReaddirStat8
            | Self::XattrGetListReport => "read_only_no_mutation",
        }
    }

    const fn observation_reducer(self) -> &'static str {
        if self.is_mutating() { "single" } else { "min" }
    }

    const fn worker_thread_observation_method(self) -> &'static str {
        match self {
            Self::ParallelMetadataWrite
            | Self::ParallelRead8
            | Self::ParallelRead8ColdCache
            | Self::ReaddirStat8 => "unique Linux TIDs reported by workers inside each timed batch",
            Self::WarmStat
            | Self::RandRead4k
            | Self::RandRead4kColdCache
            | Self::CreateDeleteStorm
            | Self::FsyncJournalCommit
            | Self::BulkDurableWrite
            | Self::DirectDurableWrite
            | Self::XattrGetListReport => {
                "single Linux benchmark-driver TID observed before and after each timed batch"
            }
        }
    }

    fn job_statement(self, operations: usize, client_threads: usize) -> String {
        match self {
            Self::WarmStat => format!(
                "one warm-cache metadata report job: issue {operations} stat calls for one \
                 mounted file and aggregate the observed metadata"
            ),
            Self::RandRead4k => format!(
                "one warm-cache random 4 KiB read job: open payload.bin once and issue \
                 {operations} deterministic pseudo-random 4096-byte aligned preads ({} total \
                 bytes) and aggregate a content digest",
                operations.saturating_mul(4096)
            ),
            Self::RandRead4kColdCache => format!(
                "one cold-cache random 4 KiB read job: before every timed batch, sync and write \
                 3 to /proc/sys/vm/drop_caches; then open payload.bin and issue {operations} \
                 deterministic pseudo-random 4096-byte aligned preads ({} total bytes) and \
                 aggregate a content digest",
                operations.saturating_mul(4096)
            ),
            Self::ParallelMetadataWrite => format!(
                "one parallel namespace job: {client_threads} workers create exactly \
                 {operations} empty files across private directories and fsync every worker \
                 directory"
            ),
            Self::ParallelRead8 => format!(
                "one warm-cache multi-file read job: enumerate and byte-sort {operations} \
                 separate {PARALLEL_READ_FILE_BYTES}-byte files, then {client_threads} workers \
                 open and pread every file exactly once ({} total bytes) and aggregate a \
                 content digest",
                operations.saturating_mul(PARALLEL_READ_FILE_BYTES)
            ),
            Self::ParallelRead8ColdCache => format!(
                "one cold-cache multi-file read job: before every timed batch, sync and write 3 \
                 to /proc/sys/vm/drop_caches; then enumerate and byte-sort {operations} separate \
                 {PARALLEL_READ_FILE_BYTES}-byte files, and have {client_threads} workers open \
                 and pread every file exactly once ({} total bytes) and aggregate a content digest",
                operations.saturating_mul(PARALLEL_READ_FILE_BYTES)
            ),
            Self::CreateDeleteStorm => format!(
                "one small-file namespace transaction job: serially create {operations} empty \
                 files, fsync the parent directory, delete all {operations} files, and fsync \
                 the parent directory again"
            ),
            Self::ReaddirStat8 => format!(
                "one warm-cache large-directory report job: enumerate {operations} zero-byte \
                 entries, then {client_threads} workers read metadata for every entry exactly \
                 once and aggregate a metadata digest"
            ),
            Self::FsyncJournalCommit => format!(
                "one durability job: perform {operations} 4096-byte positioned writes to one \
                 mounted file and fsync after every write"
            ),
            Self::BulkDurableWrite => format!(
                "one bulk durable output job: overwrite one preallocated file with {operations} \
                 sequential {BULK_DURABLE_CHUNK_BYTES}-byte positioned writes ({} total bytes), \
                 then fsync the file once",
                operations.saturating_mul(BULK_DURABLE_CHUNK_BYTES)
            ),
            Self::DirectDurableWrite => format!(
                "one direct durable output job: open one preallocated file with O_DIRECT, \
                 overwrite it with {operations} sequential {BULK_DURABLE_CHUNK_BYTES}-byte \
                 4096-byte-aligned positioned writes ({} total bytes), then fsync the file once",
                operations.saturating_mul(BULK_DURABLE_CHUNK_BYTES)
            ),
            Self::XattrGetListReport => format!(
                "one warm-cache xattr report job: repeat {operations} complete five-call \
                 reports, each reading one inline value, reading one external-block value, \
                 checking one absent name, listing one name, and listing {XATTR_MANY_NAMES} \
                 names"
            ),
        }
    }

    fn chooser_statement(
        self,
        filesystem: FilesystemKind,
        operations: usize,
        requested_threads: usize,
        observed_threads: Option<usize>,
    ) -> String {
        let observed = observed_threads
            .map_or_else(|| "not admitted".to_owned(), |threads| threads.to_string());
        format!(
            "For operators choosing between FrankenFS FUSE and Linux kernel {} for \
             workload={} on the recorded host, ISA, frequency policy, mount options, and \
             {} regime: this result applies only to operations={operations}, \
             requested_worker_threads={requested_threads}, \
             observed_worker_threads={observed}, and durability={}; do not generalize it to \
             other filesystem, working-set, cache, thread, durability, mount, or hardware \
             shapes.",
            filesystem.label(),
            self.label(),
            self.cache_regime_label(),
            self.durability()
        )
    }

    fn semantic_work_contract(self, operations: usize, client_threads: usize) -> Value {
        let common = json!({
            "operations_parameter": operations,
            "requested_worker_threads": client_threads,
            "same_driver_implementation_for_all_four_arms": true,
            "exact_work_required_for_admission": true,
        });
        let detail = match self {
            Self::WarmStat => json!({
                "stat_calls": operations,
                "input_files": 1,
            }),
            Self::RandRead4k => json!({
                "positioned_reads": operations,
                "bytes_per_read": 4096,
                "total_bytes_read": operations.saturating_mul(4096),
                "input_files": 1,
            }),
            Self::RandRead4kColdCache => json!({
                "positioned_reads": operations,
                "bytes_per_read": 4096,
                "total_bytes_read": operations.saturating_mul(4096),
                "input_files": 1,
                "cache_clear_before_every_timed_batch": "sync; write 3 to /proc/sys/vm/drop_caches",
                "warmup_batches": 0,
            }),
            Self::ParallelMetadataWrite => json!({
                "files_created": operations,
                "worker_directories_fsynced": client_threads,
                "deterministic_remainder_partition": true,
            }),
            Self::ParallelRead8 => json!({
                "files_enumerated": operations,
                "files_opened": operations,
                "positioned_reads": operations,
                "bytes_per_file": PARALLEL_READ_FILE_BYTES,
                "total_bytes_read": operations.saturating_mul(PARALLEL_READ_FILE_BYTES),
            }),
            Self::ParallelRead8ColdCache => json!({
                "files_enumerated": operations,
                "files_opened": operations,
                "positioned_reads": operations,
                "bytes_per_file": PARALLEL_READ_FILE_BYTES,
                "total_bytes_read": operations.saturating_mul(PARALLEL_READ_FILE_BYTES),
                "cache_clear_before_every_timed_batch": "sync; write 3 to /proc/sys/vm/drop_caches",
                "warmup_batches": 0,
            }),
            Self::CreateDeleteStorm => json!({
                "empty_files_created": operations,
                "empty_files_deleted": operations,
                "parent_directory_fsyncs": 2,
            }),
            Self::ReaddirStat8 => json!({
                "directory_entries_enumerated": operations,
                "metadata_reads": operations,
                "fixture_entry_bytes": 0,
            }),
            Self::FsyncJournalCommit => json!({
                "positioned_writes": operations,
                "bytes_per_write": 4096,
                "file_fsyncs": operations,
                "total_bytes_written": operations.saturating_mul(4096),
            }),
            Self::BulkDurableWrite => json!({
                "positioned_writes": operations,
                "bytes_per_write": BULK_DURABLE_CHUNK_BYTES,
                "file_fsyncs": 1,
                "total_bytes_written": operations.saturating_mul(BULK_DURABLE_CHUNK_BYTES),
                "preallocated_fixed_length_file": true,
                "entire_file_overwritten": true,
                "final_bytes_and_sha256_validated_outside_timing": true,
            }),
            Self::DirectDurableWrite => json!({
                "positioned_writes": operations,
                "bytes_per_write": BULK_DURABLE_CHUNK_BYTES,
                "file_fsyncs": 1,
                "total_bytes_written": operations.saturating_mul(BULK_DURABLE_CHUNK_BYTES),
                "preallocated_fixed_length_file": true,
                "entire_file_overwritten": true,
                "open_flag": "O_DIRECT",
                "buffer_and_offsets_alignment_bytes": DIRECT_DURABLE_ALIGNMENT,
                "final_bytes_and_sha256_validated_outside_timing": true,
            }),
            Self::XattrGetListReport => json!({
                "complete_reports": operations,
                "xattr_api_calls_per_report": 5,
                "total_xattr_api_calls": operations.saturating_mul(5),
                "inline_get_hits": operations,
                "external_block_get_hits": operations,
                "absent_get_lookups": operations,
                "single_name_lists": operations,
                "many_name_lists": operations,
                "many_list_names": XATTR_MANY_NAMES,
                "returned_names_and_values_validated_outside_timing": true,
            }),
        };
        json!({
            "common": common,
            "workload_specific": detail,
        })
    }

    const fn uses_cold_cache(self) -> bool {
        matches!(
            self,
            Self::ParallelRead8ColdCache | Self::RandRead4kColdCache
        )
    }

    const fn warmup_rounds(self) -> usize {
        if self.uses_cold_cache() {
            0
        } else {
            WARMUP_ROUNDS
        }
    }

    const fn cache_regime_label(self) -> &'static str {
        if self.uses_cold_cache() {
            "cold-cache (sync then write 3 to /proc/sys/vm/drop_caches before every timed batch)"
        } else {
            "warm-cache"
        }
    }

    const fn cache_regime_provenance(self) -> &'static str {
        if self.uses_cold_cache() {
            "cold-cache: warmups disabled; before every timed batch run sync, then write 3 to /proc/sys/vm/drop_caches outside the timed interval"
        } else {
            "identical balanced warm-cache rounds; no global cache drop"
        }
    }
}

#[derive(Clone, Debug)]
struct Config {
    ffs_cli: PathBuf,
    /// bd-w2u82: put the FUSE arm's image behind a loop device, as the kernel arm
    /// already is, so the two arms cross the SAME transport.
    ///
    /// Default `false` is the pre-bd-w2u82 shape and every banked row's shape. The
    /// kernel arm has no choice — kernel ext4/btrfs cannot mount a plain file — so
    /// it pays a block-layer and loop-worker hop per I/O that the FUSE arm does
    /// not, and on durability-bound rows that is a credible share of the ratio.
    fuse_transport_loop: bool,
    artifact_root: PathBuf,
    /// Reusable root for the bulk scratch (arm images + fixture tree).
    ///
    /// Defaults to `<artifact_root>/scratch` and is CLEARED at the start of
    /// every run, so disk sits at one run's worth instead of growing 5-11 GiB
    /// per invocation (bd-v0igv). The per-run directory still holds the report.
    scratch_root: Option<PathBuf>,
    filesystems: RequestedFilesystems,
    workload: Workload,
    pairs: usize,
    operations: usize,
    observation_repeats: usize,
    /// UNTIMED batches appended to each kernel-arm visit (bd-fj2dg).
    kernel_occupancy_padding: usize,
    /// UNTIMED batches appended to each FrankenFS-arm visit (bd-fj2dg).
    fuse_occupancy_padding: usize,
    image_size_mib: u64,
    maximum_null_ratio: f64,
    arm_settle_ms: u64,
    pre_measurement_settle_ms: u64,
    client_threads: usize,
    /// Did `--client-threads` appear on the command line? (bd-zth9k)
    ///
    /// The value alone cannot say: it defaults to `DEFAULT_PARALLEL_THREADS`, so
    /// an explicit `--client-threads 8` is indistinguishable from the default by
    /// value. Without this the refusal below could not tell a deliberate
    /// invocation from an absent one.
    client_threads_explicit: bool,
    /// Logical CPUs the FrankenFS daemon is pinned to.
    ///
    /// The default of one reproduces every banked row. It is also an asymmetry:
    /// in the kernel arm the filesystem executes inside the client threads, so
    /// in-kernel ext4 gets one CPU of filesystem capacity per client thread
    /// while the FUSE arm gets one in total. Raising this matches the two arms'
    /// filesystem CPU budgets; both placements must be published side by side,
    /// and a number taken at one of them never replaces a number taken at the
    /// other.
    fuse_cpu_count: usize,
    /// Optional FUSE request-dispatch worker count for the candidate daemon.
    ///
    /// Omitted preserves the banked serial dispatcher. When specified, the
    /// value is injected into both FUSE A/A arms, so the null gate still
    /// exercises exactly the candidate configuration being compared to Linux.
    fuse_workers: Option<usize>,
    /// Whether btrfs FUSE mounts verify data checksums on reads.
    btrfs_verify_data_on_read: bool,
    /// Explicitly permit a non-PGO candidate for a remeasurement that records
    /// non-production provenance. The default remains the production PGO gate.
    allow_non_pgo_candidate: bool,
    /// Second candidate configuration mounted in the same window (bd-3tqgc).
    ///
    /// Omitted keeps the banked four-arm shape byte for byte. When present the
    /// harness mounts two more FUSE arms from the SAME ELF, differing only by
    /// the recorded runtime knobs, and reports a within-window paired
    /// candidate-vs-candidate ratio in which the window effect cancels the way
    /// the kernel arm already cancels host drift for `fuse_over_kernel`.
    candidate_comparison: Option<CandidateComparison>,
    placement_scope: PlacementScope,
    host_quiet_samples: usize,
    host_quiet_timeout_ms: u64,
    /// Machine that produced the driver ELF, and the one that produced the
    /// candidate ELF. `rch exec` has no artifact-retrieval mechanism, so both
    /// binaries are built on a remote worker and copied here; a binary of
    /// unknown origin is not evidence, so both are mandatory and recorded.
    harness_builder: String,
    candidate_builder: String,
    /// How the large fixture directory is constructed (bd-pb85e).
    ///
    /// Defaults to the only bankable form. `Baked` restores the pre-bd-plkzd
    /// unindexed construction so both can be measured in one window on one ELF,
    /// and forces `BLOCKED_UNFAIR_FIXTURE` so it can never be quoted as a row.
    fixture_construction: FixtureConstruction,
    /// Build and validate the fixture, then stop (bd-y0hzq).
    ///
    /// Fixture construction is load-independent — it creates files and checks the
    /// resulting image — but the comparator normally reaches it only AFTER the
    /// placement preflight, so a fixture-level defect cannot be diagnosed on a
    /// host that is too busy to admit a measurement. This mode runs the same
    /// `create_base_image` / `seed_fixture_through_mount` / `validate_image` calls,
    /// reports their outcome, and exits. It takes no timing, mounts no arm, and
    /// cannot produce a bankable row.
    fixture_only: bool,
    /// bd-xtnk1: overall fail-closed bound for one invocation. A hang costs
    /// one timeout plus a reap, never an operator's attention.
    invocation_deadline_secs: u64,
    output: Option<PathBuf>,
}

/// Pure-transport FUSE reference arm (`bd-risyk`) mounted on `CandidateBA`/`CandidateBB`
/// from the SAME ELF to separate `/dev/fuse` + vendored `fuser` transport cost from
/// FrankenFS engine cost in the same 6-arm Williams-square invocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReferenceArm {
    Passthrough,
    Null,
}

impl ReferenceArm {
    const fn label(self) -> &'static str {
        match self {
            Self::Passthrough => "passthrough",
            Self::Null => "null",
        }
    }

    const fn cli_subcommand(self) -> &'static str {
        match self {
            Self::Passthrough => "mount-passthrough",
            Self::Null => "mount-null",
        }
    }
}

fn parse_reference_arm(value: &str) -> Result<ReferenceArm> {
    match value {
        "passthrough" => Ok(ReferenceArm::Passthrough),
        "null" => Ok(ReferenceArm::Null),
        other => bail!("unsupported --reference-arm {other}; expected passthrough|null"),
    }
}

/// The second candidate configuration of a same-window A/B (bd-3tqgc) or a
/// pure-transport FUSE reference arm (`bd-risyk`).
///
/// Both arms execute ONE ELF, differing only by recorded runtime knobs or
/// self-reported `reference_backend` (`frankenfs` vs `passthrough`/`null`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct CandidateComparison {
    /// Extra environment applied only to the candidate-B daemons.
    env: Vec<(String, String)>,
    /// Optional pure-transport FUSE reference arm (`bd-risyk`).
    reference_arm: Option<ReferenceArm>,
    /// True if `--candidate-aa` was explicitly requested (conflicts with `--reference-arm`).
    explicit_aa: bool,
}

impl CandidateComparison {
    /// Whether the two candidate configurations are meant to differ at all.
    ///
    /// Empty env + no reference arm means the run is the estimator's own A/A
    /// null control: four FUSE arms with identical configuration, where the
    /// candidate-vs-candidate ratio must come out at 1.0 or the instrument is
    /// not trustworthy.
    fn configurations_differ(&self) -> bool {
        !self.env.is_empty() || self.reference_arm.is_some()
    }

    fn env_json(&self) -> Value {
        Value::Object(
            self.env
                .iter()
                .map(|(key, value)| (key.clone(), json!(value)))
                .collect(),
        )
    }
}

impl Config {
    const fn client_threads(&self) -> usize {
        self.workload.client_threads(self.client_threads)
    }

    /// Where the bulk scratch lives: `--scratch-root` if given, else a fixed
    /// `scratch` directory beside the per-run report directories.
    fn scratch_root(&self) -> PathBuf {
        self.scratch_root
            .clone()
            .unwrap_or_else(|| self.artifact_root.join("scratch"))
    }

    const fn compares_candidates(&self) -> bool {
        self.candidate_comparison.is_some()
    }

    fn reference_arm(&self) -> Option<ReferenceArm> {
        self.candidate_comparison
            .as_ref()
            .and_then(|comparison| comparison.reference_arm)
    }

    /// Whether the two candidate configurations are meant to differ.
    ///
    /// False for a four-arm run (there is only one candidate configuration) and
    /// for the estimator's A/A null control.
    fn candidate_configurations_differ(&self) -> bool {
        self.candidate_comparison
            .as_ref()
            .is_some_and(CandidateComparison::configurations_differ)
    }

    /// Environment applied to the daemons of a given arm.
    fn arm_env(&self, arm: Arm) -> &[(String, String)] {
        match (arm, self.candidate_comparison.as_ref()) {
            (Arm::CandidateBA | Arm::CandidateBB, Some(comparison)) => &comparison.env,
            _ => &[],
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            ffs_cli: PathBuf::new(),
            fuse_transport_loop: false,
            artifact_root: PathBuf::from("/data/tmp/frankenfs-mounted-kernel"),
            scratch_root: None,
            filesystems: RequestedFilesystems::Both,
            workload: Workload::WarmStat,
            pairs: 32,
            operations: 2_000,
            observation_repeats: 3,
            kernel_occupancy_padding: 0,
            fuse_occupancy_padding: 0,
            image_size_mib: 256,
            maximum_null_ratio: 1.025,
            arm_settle_ms: 100,
            pre_measurement_settle_ms: 1_000,
            client_threads: DEFAULT_PARALLEL_THREADS,
            client_threads_explicit: false,
            fuse_cpu_count: DEFAULT_FUSE_CPUS,
            fuse_workers: None,
            btrfs_verify_data_on_read: true,
            allow_non_pgo_candidate: false,
            candidate_comparison: None,
            placement_scope: PlacementScope::SameLlc,
            host_quiet_samples: DEFAULT_HOST_QUIET_SAMPLES,
            host_quiet_timeout_ms: DEFAULT_HOST_QUIET_TIMEOUT_MS,
            invocation_deadline_secs: DEFAULT_INVOCATION_DEADLINE_SECS,
            harness_builder: String::new(),
            candidate_builder: String::new(),
            fixture_construction: FixtureConstruction::Seeded,
            fixture_only: false,
            output: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Arm {
    KernelA,
    KernelB,
    FuseA,
    FuseB,
    /// First replica of the second candidate configuration (bd-3tqgc).
    CandidateBA,
    /// Second replica of the second candidate configuration (bd-3tqgc).
    CandidateBB,
}

impl Arm {
    const fn label(self) -> &'static str {
        match self {
            Self::KernelA => "kernel_a",
            Self::KernelB => "kernel_b",
            Self::FuseA => "fuse_a",
            Self::FuseB => "fuse_b",
            Self::CandidateBA => "fuse_candidate_b_a",
            Self::CandidateBB => "fuse_candidate_b_b",
        }
    }

    /// Whether this arm runs the kernel filesystem (bd-fj2dg).
    ///
    /// Occupancy padding is chosen per SIDE, not per replica: the A and B
    /// replicas of one side must stay interchangeable or the crossover stops
    /// being balanced.
    const fn is_kernel(self) -> bool {
        matches!(self, Self::KernelA | Self::KernelB)
    }

    const fn crossover_peer(self) -> Self {
        match self {
            Self::KernelA => Self::KernelB,
            Self::KernelB => Self::KernelA,
            Self::FuseA => Self::FuseB,
            Self::FuseB => Self::FuseA,
            Self::CandidateBA => Self::CandidateBB,
            Self::CandidateBB => Self::CandidateBA,
        }
    }
}

const BALANCED_ORDERS: [[Arm; 4]; 4] = [
    [Arm::KernelA, Arm::FuseA, Arm::KernelB, Arm::FuseB],
    [Arm::FuseB, Arm::KernelB, Arm::FuseA, Arm::KernelA],
    [Arm::KernelB, Arm::FuseB, Arm::KernelA, Arm::FuseA],
    [Arm::FuseA, Arm::KernelA, Arm::FuseB, Arm::KernelB],
];

/// Six-arm schedule for a same-window candidate-vs-candidate comparison.
///
/// A Williams square over the six arms: every arm occupies every position
/// exactly once (so position bias cancels the way it does in the four-arm
/// schedule), and every ordered pair of arms is adjacent exactly once (so
/// first-order carryover between neighbouring arms cancels too). Both
/// properties are asserted in the unit tests rather than trusted.
///
/// Constructed from the zig-zag base row `0,1,5,2,4,3` cyclically shifted; its
/// adjacent index differences are `1,4,3,2,5`, all five non-zero residues, which
/// is exactly the Williams condition.
const CANDIDATE_BALANCED_ORDERS: [[Arm; 6]; 6] = [
    [
        Arm::KernelA,
        Arm::FuseA,
        Arm::CandidateBB,
        Arm::CandidateBA,
        Arm::FuseB,
        Arm::KernelB,
    ],
    [
        Arm::FuseA,
        Arm::CandidateBA,
        Arm::KernelA,
        Arm::KernelB,
        Arm::CandidateBB,
        Arm::FuseB,
    ],
    [
        Arm::CandidateBA,
        Arm::KernelB,
        Arm::FuseA,
        Arm::FuseB,
        Arm::KernelA,
        Arm::CandidateBB,
    ],
    [
        Arm::KernelB,
        Arm::FuseB,
        Arm::CandidateBA,
        Arm::CandidateBB,
        Arm::FuseA,
        Arm::KernelA,
    ],
    [
        Arm::FuseB,
        Arm::CandidateBB,
        Arm::KernelB,
        Arm::KernelA,
        Arm::CandidateBA,
        Arm::FuseA,
    ],
    [
        Arm::CandidateBB,
        Arm::KernelA,
        Arm::FuseB,
        Arm::FuseA,
        Arm::KernelB,
        Arm::CandidateBA,
    ],
];

/// Order in which the Williams rows are visited across one schedule period.
///
/// Deliberately not a plain repetition of `0..6`. [`physical_arm_for`]
/// exchanges physical roles on odd rounds, so with six rows each row would be
/// pinned to a fixed round parity: physical `kernel_a` would then only ever
/// occupy the positions where logical `kernel_a` sits on even rows or logical
/// `kernel_b` sits on odd rows — three of six positions, measured. The
/// schedule would still look balanced by logical arm while quietly favouring
/// one image. Rotating the row index on the second pass gives every row one
/// even and one odd round, so every physical arm reaches every position.
const CANDIDATE_ROW_SEQUENCE: [usize; 12] = [0, 1, 2, 3, 4, 5, 1, 2, 3, 4, 5, 0];

const FOUR_ARM_SET: [Arm; 4] = [Arm::KernelA, Arm::KernelB, Arm::FuseA, Arm::FuseB];
const SIX_ARM_SET: [Arm; 6] = [
    Arm::KernelA,
    Arm::KernelB,
    Arm::FuseA,
    Arm::FuseB,
    Arm::CandidateBA,
    Arm::CandidateBB,
];
const CANDIDATE_A_ARMS: [Arm; 2] = [Arm::FuseA, Arm::FuseB];
const CANDIDATE_B_ARMS: [Arm; 2] = [Arm::CandidateBA, Arm::CandidateBB];
const KERNEL_ARMS: [Arm; 2] = [Arm::KernelA, Arm::KernelB];
const BOTH_CANDIDATE_FUSE_ARMS: [Arm; 4] =
    [Arm::FuseA, Arm::FuseB, Arm::CandidateBA, Arm::CandidateBB];

/// Every mounted arm of a run, in a stable order.
const fn measured_arms(candidate_comparison: bool) -> &'static [Arm] {
    if candidate_comparison {
        &SIX_ARM_SET
    } else {
        &FOUR_ARM_SET
    }
}

/// The FUSE arms of a run: two daemons normally, four when a second candidate
/// configuration is mounted alongside the first.
const fn fuse_arms(candidate_comparison: bool) -> &'static [Arm] {
    if candidate_comparison {
        &BOTH_CANDIDATE_FUSE_ARMS
    } else {
        &CANDIDATE_A_ARMS
    }
}

/// Balanced visiting order for one measured round.
fn balanced_order(candidate_comparison: bool, round: usize) -> &'static [Arm] {
    if candidate_comparison {
        &CANDIDATE_BALANCED_ORDERS[CANDIDATE_ROW_SEQUENCE[round % CANDIDATE_ROW_SEQUENCE.len()]]
    } else {
        &BALANCED_ORDERS[round % BALANCED_ORDERS.len()]
    }
}

/// Rounds after which the balanced schedule repeats.
const fn balanced_order_count(candidate_comparison: bool) -> usize {
    if candidate_comparison {
        CANDIDATE_ROW_SEQUENCE.len()
    } else {
        BALANCED_ORDERS.len()
    }
}

/// Round count that completes both the balanced schedule and the estimator
/// blocks it is chunked into, so `--pairs` must be a multiple of it.
const fn schedule_period(candidate_comparison: bool) -> usize {
    let orders = balanced_order_count(candidate_comparison);
    let mut multiple = orders;
    while !multiple.is_multiple_of(ESTIMATOR_BLOCK_ROUNDS) {
        multiple += orders;
    }
    multiple
}

#[derive(Clone, Copy, Debug)]
struct BootstrapMedianCi {
    median: f64,
    low: f64,
    high: f64,
}

impl BootstrapMedianCi {
    fn symmetric_spread(self) -> f64 {
        self.high.max(1.0 / self.low)
    }

    fn median_within_null_bias_limit(self) -> bool {
        ((1.0 - MAXIMUM_NULL_MEDIAN_DEVIATION)..=(1.0 + MAXIMUM_NULL_MEDIAN_DEVIATION))
            .contains(&self.median)
    }

    /// Telemetry only: CI straddling is deliberately not an admission input.
    fn contains_null(self) -> bool {
        self.low <= 1.0 && self.high >= 1.0
    }
}

fn null_control_is_clear(ci: BootstrapMedianCi, maximum_null_ratio: f64) -> bool {
    ci.median_within_null_bias_limit() && ci.symmetric_spread() <= maximum_null_ratio
}

/// Largest per-visit wall-time ratio between the two arms at which ABBA's drift
/// cancellation is still treated as exact (bd-fj2dg).
///
/// ABBA counterbalancing removes a linear host drift EXACTLY only when the two
/// arms occupy equal wall time per visit; when they do not, the arm that takes
/// longer absorbs more of the drift and the ratio inherits the difference. On
/// readdir+stat the control arm has run ~3.5x the lever arm's wall time per visit
/// (13.8 us/op vs 3.6 us/op), which is the condition under which two cells each
/// produced a HIGHER ratio on the run whose FrankenFS null failed POSITIVE
/// (ext4 3.517254x -> 3.839485x, btrfs 3.148580x -> 3.525402x).
///
/// 1.10 is a REPORTING threshold, not an admission gate. Nothing is refused on
/// it: the mechanism is inferred from four runs and its one duration-matched test
/// was inconclusive, so the honest action is to make the exposure visible on every
/// row rather than to start rejecting rows on an unconfirmed model.
const MAXIMUM_ABBA_DURATION_RATIO: f64 = 1.10;

/// Whether this row's two arms are equal enough in duration for ABBA to cancel
/// drift exactly, and whether the drift is pushing the ratio UP (bd-fj2dg).
#[derive(Debug, Clone, Copy, PartialEq)]
struct AbbaSymmetry {
    /// `max(kernel, fuse) / min(kernel, fuse)` of per-visit median wall time.
    /// 1.0 is perfectly matched arms.
    arm_duration_ratio: f64,
    /// Which arm occupies more wall time per visit, and therefore absorbs more
    /// drift.
    slower_arm: &'static str,
    /// Arms matched within [`MAXIMUM_ABBA_DURATION_RATIO`].
    exact_cancellation: bool,
    /// Arms are NOT matched AND the SLOWER arm's own null failed positive — that
    /// arm was slower on its second visit, i.e. the host warmed during the run.
    ///
    /// ⚠️ THE SLOWER ARM, NOT ALWAYS THE FrankenFS ARM. The first version of this
    /// inspected the FUSE null unconditionally, which made it structurally blind
    /// to every WIN in the bank: on all four admitted honest_win rows the KERNEL
    /// arm is the slower one, so the drift lands there. Drift on the slower arm
    /// inflates the MAGNITUDE of the effect whichever way the effect points — a
    /// slower FUSE arm makes a loss look worse, a slower KERNEL arm makes our win
    /// look better — so skepticism has to follow the duration, not the side.
    ///
    /// Mechanises the interim rule this bead adopted by hand, generalised to that
    /// symmetry: a positive null on the longer arm of an unequal pair is a reason
    /// to suspect the effect is INFLATED rather than merely noisy.
    inflation_suspected: bool,
}

/// Compute [`AbbaSymmetry`] from figures the run already collects.
///
/// Deliberately derived from the diagnostic medians rather than from new
/// measurement: every banked report that carries `kernel_median_wall_ns` and
/// `fuse_median_wall_ns` can be re-scored for this after the fact.
fn abba_symmetry(
    kernel_median_wall_ns: f64,
    fuse_median_wall_ns: f64,
    kernel_null_median: f64,
    fuse_null_median: f64,
) -> AbbaSymmetry {
    // A non-finite or non-positive median means the arm did not produce a usable
    // duration; report the most conservative thing rather than an infinity or a
    // NaN that would silently compare false everywhere.
    let usable = kernel_median_wall_ns.is_finite()
        && fuse_median_wall_ns.is_finite()
        && kernel_median_wall_ns > 0.0
        && fuse_median_wall_ns > 0.0;
    if !usable {
        return AbbaSymmetry {
            arm_duration_ratio: f64::NAN,
            slower_arm: "unknown",
            exact_cancellation: false,
            inflation_suspected: false,
        };
    }
    let slower = kernel_median_wall_ns.max(fuse_median_wall_ns);
    let faster = kernel_median_wall_ns.min(fuse_median_wall_ns);
    let arm_duration_ratio = slower / faster;
    let exact_cancellation = arm_duration_ratio <= MAXIMUM_ABBA_DURATION_RATIO;
    let kernel_is_slower = kernel_median_wall_ns >= fuse_median_wall_ns;
    // The drift that ABBA fails to cancel lands on the arm that occupies more wall
    // time, so that arm's own A/A null is the one that carries the signal.
    let slower_arm_null = if kernel_is_slower {
        kernel_null_median
    } else {
        fuse_null_median
    };
    AbbaSymmetry {
        arm_duration_ratio,
        slower_arm: if kernel_is_slower { "kernel" } else { "fuse" },
        exact_cancellation,
        // Strictly greater than one: a null exactly at 1.0 shows no drift, and a
        // null BELOW one is drift in the other direction, which would shrink the
        // measured effect rather than inflate it.
        inflation_suspected: !exact_cancellation
            && slower_arm_null.is_finite()
            && slower_arm_null > 1.0,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct MountInfo {
    major_minor: String,
    root: String,
    mountpoint: PathBuf,
    mount_options: BTreeSet<String>,
    filesystem_type: String,
    source: String,
    super_options: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, Default)]
struct CpuTicks {
    total: u64,
    /// Idle ticks INCLUDING iowait — `/proc/stat` fields 4 and 5 summed, exactly
    /// as this has always been computed.
    ///
    /// Deliberately left alone. Every busy fraction this harness has ever
    /// produced, and the `EXTERNAL_BUSY_CPU_FRACTION` threshold calibrated
    /// against two real windows, are defined in terms of this sum. Narrowing it
    /// to true idle would silently re-scale `peak_off_placement_mean_busy` and
    /// move a refusal threshold under banked rows, which is the bd-6kpp4 failure
    /// mode: a default changed underneath a scorecard. `iowait` below is
    /// therefore ADDITIVE evidence, not a redefinition.
    idle: u64,
    /// iowait ticks alone (`/proc/stat` field 5).
    ///
    /// Split out because a host can be pinned at 50%+ iowait while every CPU
    /// reports as idle above, so neither the busy fractions nor the load guard
    /// can see an I/O storm. That is not hypothetical here: parallel filesystem
    /// image builds are the routine way this box goes to ~53% iowait, and image
    /// builds are exactly what a filesystem comparator's fixtures need.
    iowait: u64,
}

#[derive(Clone, Debug)]
struct CpuPlacement {
    driver_cpu: usize,
    driver_cpus: Vec<usize>,
    fuse_cpus: Vec<usize>,
    driver_guard_cpus: BTreeSet<usize>,
    fuse_guard_cpus: BTreeSet<usize>,
    /// How the daemon's CPUs relate to the clients', so a report can never be
    /// read as if the two placements were interchangeable.
    fuse_cpu_isolation: &'static str,
    last_level_cache_cpus: BTreeSet<usize>,
    allowed_cpus: BTreeSet<usize>,
    busy_fractions: BTreeMap<usize, f64>,
    initial_host_quiet_window: Option<HostQuietWindow>,
}

#[derive(Clone, Debug)]
struct HostQuietWindow {
    busy_fractions: BTreeMap<usize, f64>,
    samples_observed: usize,
    elapsed_ms: u64,
}

#[derive(Clone, Debug)]
struct HostProvenance {
    hostname: String,
    cpu_model: String,
    online_cpus: BTreeSet<usize>,
    allowed_cpus_before_pin: BTreeSet<usize>,
    cgroup_cpuset_effective: Option<String>,
    physical_cores: usize,
    memory_bytes: u64,
    numa_nodes: usize,
    runtime_features: BTreeSet<&'static str>,
    cpu_frequency_policy: CpuFrequencyPolicy,
}

#[derive(Clone, Debug)]
struct CpuFrequencyPolicy {
    drivers: BTreeMap<usize, String>,
    governors: BTreeMap<usize, String>,
    energy_performance_preferences: BTreeMap<usize, String>,
}

impl CpuFrequencyPolicy {
    fn governor_warning(&self) -> bool {
        self.governors
            .values()
            .any(|governor| governor != "performance")
    }
}

struct DriverPlacementContext<'a> {
    scope: PlacementScope,
    ranked: &'a [(usize, f64)],
    busy: &'a BTreeMap<usize, f64>,
    driver_domain: &'a BTreeSet<usize>,
    fuse_guard_cpus: &'a BTreeSet<usize>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParityWitness {
    file_sha256: String,
    len: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct TreeWitness {
    sha256: String,
    entries: u64,
    regular_files: u64,
    directories: u64,
    bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct XattrWitness {
    sha256: String,
    inline_value_bytes: usize,
    external_value_bytes: usize,
    single_list_names: usize,
    many_list_names: usize,
    absent_lookup_none: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct BulkDurableWriteWitness {
    sha256: String,
    bytes: u64,
    uniform_byte: Option<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FfsBinaryIdentity {
    binary_sha256: String,
    pgo_profile_sha256: String,
}

const NON_PGO_PROFILE_SENTINEL: &str = "none";

/// Everything a mounted FUSE daemon reports about itself at startup.
#[derive(Clone, Debug, Eq, PartialEq)]
struct FfsMountSelfReport {
    identity: FfsBinaryIdentity,
    /// Verbatim `mount_candidate_knobs,...` line: the effective values of the
    /// runtime knobs, resolved by the daemon through the functions its hot
    /// paths call rather than echoed back from its environment.
    runtime_knobs: String,
}

/// Cumulative daemon-side request-scope timings emitted only by a benchmarked
/// FUSE mount at clean shutdown. They deliberately exclude client/FUSE-kernel
/// transport time, making the remainder of a mounted row attributable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FfsDispatchMetrics {
    getattr_dispatch_count: u64,
    getattr_dispatch_nanos: u64,
    getxattr_dispatch_count: u64,
    getxattr_request_count: u64,
    getxattr_dispatch_nanos: u64,
    lookup_dispatch_count: u64,
    lookup_dispatch_nanos: u64,
    readdir_dispatch_count: u64,
    readdir_dispatch_nanos: u64,
    /// Counters a NEWER daemon emits; `None` when the ELF under test predates them.
    ///
    /// `Option`, never a defaulted `0`. A counter the binary does not export is not
    /// a counter that measured zero, and rendering absence as zero is how a lower
    /// bound gets published as an attribution — the exact defect bd-i353e was opened
    /// for. `None` serialises as JSON `null`, so a reader can tell "this ELF did not
    /// report it" from "it reported nothing happened".
    mutation_dispatch_count: Option<u64>,
    mutation_dispatch_nanos: Option<u64>,
    other_dispatch_count: Option<u64>,
    other_dispatch_nanos: Option<u64>,
    /// Whole-handler timing (bd-4zokj). The `*_dispatch_nanos` above bracket only the
    /// inner ops call; this brackets the entire FUSE callback, so `handler - dispatch`
    /// bounds the work the dispatch counters cannot see — measured at 59.2%-98.8% of
    /// daemon CPU. A report carrying dispatch WITHOUT this lets a reader compute a
    /// daemon share that is a lower bound while looking complete.
    handler_total_count: Option<u64>,
    handler_total_nanos: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct KernelEngineIdentity {
    release: String,
    artifact: PathBuf,
    artifact_sha256: String,
    runtime_notes_sha256: String,
}

#[derive(Debug)]
struct WorkloadBatch {
    elapsed_ns: u64,
    digest: u64,
    observed_worker_threads: Option<usize>,
    /// CPUs the timed threads were actually running on after being bound.
    observed_worker_cpus: BTreeSet<usize>,
}

#[derive(Debug)]
struct Observation {
    elapsed_ns: u64,
    /// Wall time this visit OCCUPIED the host, timed batches plus untimed
    /// occupancy padding (bd-fj2dg).
    ///
    /// Distinct from `elapsed_ns` on purpose. `elapsed_ns` is what the row
    /// reports; this is what the arm cost the machine. Occupancy padding moves
    /// only the latter — which is why `arm_duration_ratio`, computed from the
    /// reported medians, cannot respond to the knob and is the wrong thing to
    /// tune against.
    occupancy_ns: u64,
    digest: u64,
    observed_worker_threads: BTreeSet<usize>,
    observed_worker_cpus: BTreeSet<usize>,
}

#[derive(Debug)]
struct TimedSamples {
    /// Samples indexed by the counterbalanced logical A/B assignment.
    values: BTreeMap<Arm, Vec<u64>>,
    /// The same samples indexed by the physical image/mount that executed.
    physical_values: BTreeMap<Arm, Vec<u64>>,
    digests: BTreeMap<Arm, u64>,
    /// Runtime-observed Linux worker-TID counts for each logical arm.
    observed_worker_threads: BTreeMap<Arm, BTreeSet<usize>>,
    /// Runtime-observed running CPUs for each logical arm's timed threads.
    observed_worker_cpus: BTreeMap<Arm, BTreeSet<usize>>,
    /// Total wall time each PHYSICAL arm occupied the host, timed plus untimed
    /// padding (bd-fj2dg).
    ///
    /// Keyed physically because occupancy is a property of the machine the arm
    /// held, not of the logical A/B label it was counterbalanced into. This is
    /// what `--kernel-occupancy-padding` actually moves, and reporting it is what
    /// makes that knob tunable: without it the report carries only the REQUESTED
    /// batch count and an operator cannot tell whether the arms ended up matched.
    physical_occupancy_ns: BTreeMap<Arm, u64>,
    /// Last sequence actually executed by every physical arm.
    last_sequence: usize,
}

#[derive(Debug)]
struct MountedArm {
    arm: Arm,
    mountpoint: PathBuf,
    image: PathBuf,
    mount_info: MountInfo,
    kind: MountedArmKind,
    /// bd-w2u82: loop device backing a FUSE arm, when `--fuse-transport loop` put
    /// one there. `None` is the default and the pre-bd-w2u82 shape.
    ///
    /// Owned by the arm so teardown is symmetric with the kernel arm's, which the
    /// mount option `loop` attaches and `umount` detaches implicitly. Ours is
    /// explicit because `fusermount3 -u` knows nothing about it, and a leaked loop
    /// device pins the image file and silently breaks the NEXT run's fixture.
    loop_device: Option<String>,
    /// Private kernel backing mount owned by a `passthrough` reference FUSE arm
    /// (`bd-risyk`). Unmounted AFTER the FUSE daemon exits so the kernel mount
    /// is never busy at teardown.
    backing_mount: Option<Box<Self>>,
}

#[derive(Debug)]
enum MountedArmKind {
    Kernel,
    Fuse {
        child: Child,
        stdout_log: PathBuf,
        stderr_log: PathBuf,
        self_reported_sha256: String,
        proc_exe_sha256: String,
        pgo_profile_sha256: String,
        /// Effective runtime knobs this daemon reported at startup.
        runtime_knobs: String,
        /// Environment this arm was launched with beyond the shared baseline.
        candidate_env: Vec<(String, String)>,
    },
}

impl MountedArm {
    fn workload_root(&self) -> &Path {
        &self.mountpoint
    }

    /// bd-xtnk1: publish this arm to the watchdog registry so a fail-closed
    /// deadline can unmount and kill it even if the main thread is stuck.
    fn register_live(&self) {
        enter_phase(Phase::ArmMount);
        let pid = match &self.kind {
            MountedArmKind::Kernel => None,
            MountedArmKind::Fuse { child, .. } => Some(child.id()),
        };
        register_live_arm(self.arm.label(), &self.mountpoint, pid);
    }

    fn unregister_live(&self) {
        unregister_live_arm(&self.mountpoint);
    }

    fn unmount(&mut self) -> Result<()> {
        match &mut self.kind {
            MountedArmKind::Kernel => {
                let status = Command::new("sudo")
                    .args(["-n", "umount"])
                    .arg(&self.mountpoint)
                    .status()
                    .with_context(|| format!("unmount kernel arm {}", self.mountpoint.display()))?;
                ensure!(
                    status.success(),
                    "kernel unmount failed for {}: {status}",
                    self.mountpoint.display()
                );
            }
            MountedArmKind::Fuse { child, .. } => {
                let unmount = Command::new("fusermount3")
                    .args(["-u", "--"])
                    .arg(&self.mountpoint)
                    .status()
                    .with_context(|| format!("unmount FUSE arm {}", self.mountpoint.display()))?;
                ensure!(
                    unmount.success(),
                    "FUSE unmount failed for {}: {unmount}",
                    self.mountpoint.display()
                );
                wait_for_child(child, CHILD_EXIT_TIMEOUT).with_context(|| {
                    format!("wait for FUSE daemon at {}", self.mountpoint.display())
                })?;
            }
        }
        // bd-w2u82: detach AFTER the filesystem is down, never before — the daemon
        // holds the device open, and detaching a busy loop leaks it silently.
        if let Some(device) = self.loop_device.take() {
            let detach = Command::new("sudo")
                .args(["-n", "losetup", "-d", &device])
                .status()
                .with_context(|| format!("losetup -d {device}"))?;
            ensure!(detach.success(), "losetup -d failed for {device}: {detach}");
        }
        ensure!(
            find_mount(&self.mountpoint)?.is_none(),
            "mount remained active after cleanup: {}",
            self.mountpoint.display()
        );
        self.unregister_live();
        if let Some(mut backing) = self.backing_mount.take() {
            backing.unmount()?;
        }
        Ok(())
    }

    fn identity_json(&self) -> Value {
        let base = json!({
            "arm": self.arm.label(),
            "image": self.image,
            "mountpoint": self.mountpoint,
            "major_minor": self.mount_info.major_minor,
            "root": self.mount_info.root,
            "mount_options": self.mount_info.mount_options,
            "filesystem_type": self.mount_info.filesystem_type,
            "source": self.mount_info.source,
            "super_options": self.mount_info.super_options,
        });
        match &self.kind {
            MountedArmKind::Kernel => base,
            MountedArmKind::Fuse {
                child,
                stdout_log,
                stderr_log,
                self_reported_sha256,
                proc_exe_sha256,
                pgo_profile_sha256,
                runtime_knobs,
                candidate_env,
            } => {
                let mut object = base.as_object().cloned().unwrap_or_default();
                object.insert("stdout_log".to_owned(), json!(stdout_log));
                object.insert("stderr_log".to_owned(), json!(stderr_log));
                object.insert("pid".to_owned(), json!(child.id()));
                object.insert(
                    "self_reported_sha256".to_owned(),
                    json!(self_reported_sha256),
                );
                object.insert("proc_exe_sha256".to_owned(), json!(proc_exe_sha256));
                object.insert("pgo_profile_sha256".to_owned(), json!(pgo_profile_sha256));
                object.insert(
                    "self_reported_runtime_knobs".to_owned(),
                    json!(runtime_knobs),
                );
                object.insert(
                    "candidate_env".to_owned(),
                    Value::Object(
                        candidate_env
                            .iter()
                            .map(|(key, value)| (key.clone(), json!(value)))
                            .collect(),
                    ),
                );
                Value::Object(object)
            }
        }
    }
}

impl Drop for MountedArm {
    fn drop(&mut self) {
        self.unregister_live();
        // bd-w2u82: the loop device must be released even when the mount is
        // already gone — that is precisely the aborted-run case this guard exists
        // for, and the early return below would otherwise leak it. A leaked loop
        // pins the image file and breaks the NEXT run's fixture, silently.
        let mut release_loop = || {
            if let Some(device) = self.loop_device.take() {
                let _ = Command::new("sudo")
                    .args(["-n", "losetup", "-d", &device])
                    .status();
            }
        };
        let Ok(Some(_)) = find_mount(&self.mountpoint) else {
            release_loop();
            return;
        };
        match &mut self.kind {
            MountedArmKind::Kernel => {
                let _ = Command::new("sudo")
                    .args(["-n", "umount"])
                    .arg(&self.mountpoint)
                    .status();
            }
            MountedArmKind::Fuse { child, .. } => {
                let _ = Command::new("fusermount3")
                    .args(["-u", "--"])
                    .arg(&self.mountpoint)
                    .status();
                if wait_for_child(child, Duration::from_secs(2)).is_err() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        release_loop();
    }
}

// ── bd-xtnk1: invocation deadline, phase progress, abnormal-exit reap ──────
//
// A 6-arm mutating comparator once hung for 12 minutes with zero daemon CPU:
// no gate bounded the whole invocation, and the operator's only remedy was an
// external SIGKILL that skipped every Drop guard and left four rw FUSE mounts
// plus a loop device orphaned on a shared box. The watchdog below fails
// closed instead: it names the phase it died in, lazily unmounts and kills
// every arm still registered, and exits nonzero. Any hang now costs one
// timeout, never an operator's attention.

/// Default bound for one bench invocation. Generous against the slowest
/// admitted runs (fixture build plus rounds measured in minutes) while still
/// bounded; `--invocation-deadline-secs` overrides it.
const MAX_INVOCATION_DEADLINE_SECS: u64 = 86_400;

/// Coarse phases a hang can be attributed to. Kept as a flat table so the
/// watchdog can name a phase without touching shared state that a stuck
/// thread might hold.
#[derive(Clone, Copy)]
enum Phase {
    Identity,
    FixtureBuild,
    Placement,
    ArmMount,
    HostQuiet,
    WorkloadRounds,
    Collection,
    Report,
}

impl Phase {
    const fn name(self) -> &'static str {
        match self {
            Self::Identity => "identity_and_provenance",
            Self::FixtureBuild => "fixture_build",
            Self::Placement => "cpu_placement",
            Self::ArmMount => "arm_mount",
            Self::HostQuiet => "host_quiet_gate",
            Self::WorkloadRounds => "workload_rounds",
            Self::Collection => "collection",
            Self::Report => "report",
        }
    }
}

fn current_phase() -> &'static str {
    const NAMES: [&str; 8] = [
        Phase::Identity.name(),
        Phase::FixtureBuild.name(),
        Phase::Placement.name(),
        Phase::ArmMount.name(),
        Phase::HostQuiet.name(),
        Phase::WorkloadRounds.name(),
        Phase::Collection.name(),
        Phase::Report.name(),
    ];
    let index = CURRENT_PHASE
        .load(Ordering::Relaxed)
        .try_into()
        .unwrap_or(0usize);
    NAMES.get(index).copied().unwrap_or("unknown")
}

fn enter_phase(phase: Phase) {
    CURRENT_PHASE.store(phase as u64, Ordering::Relaxed);
    let elapsed = invocation_epoch()
        .map(|start| start.elapsed().as_secs())
        .unwrap_or_default();
    eprintln!("[bench] phase={},elapsed_s={elapsed}", phase.name());
}

fn invocation_epoch() -> Option<Instant> {
    INVOCATION_EPOCH.get().copied()
}

static INVOCATION_EPOCH: OnceLock<Instant> = OnceLock::new();
static CURRENT_PHASE: AtomicU64 = AtomicU64::new(0);

/// One still-mounted arm the watchdog must be able to tear down without the
/// (possibly stuck) main thread. `pid` is the FUSE daemon when the arm has
/// one; kernel arms are torn down by mountpoint alone.
#[derive(Debug, Clone)]
struct LiveArmRecord {
    label: String,
    mountpoint: PathBuf,
    pid: Option<u32>,
}

static LIVE_ARMS: Mutex<Vec<LiveArmRecord>> = Mutex::new(Vec::new());

fn register_live_arm(label: &str, mountpoint: &Path, pid: Option<u32>) {
    LIVE_ARMS
        .lock()
        .map(|mut arms| {
            arms.push(LiveArmRecord {
                label: label.to_owned(),
                mountpoint: mountpoint.to_path_buf(),
                pid,
            });
        })
        .ok();
}

fn unregister_live_arm(mountpoint: &Path) {
    LIVE_ARMS
        .lock()
        .map(|mut arms| arms.retain(|arm| arm.mountpoint != mountpoint))
        .ok();
}

/// Best-effort teardown of every registered arm: lazy-unmount the mountpoint
/// (both the fusermount3 and kernel spellings, since a record does not carry
/// its kind), then SIGKILL the daemon. Errors are ignored on purpose — a
/// watchdog that dies on the first stale record reaps nothing.
fn reap_live_arm_records() -> usize {
    let arms = LIVE_ARMS
        .lock()
        .map(|arms| arms.clone())
        .unwrap_or_default();
    for arm in &arms {
        let _ = Command::new("fusermount3")
            .args(["-u", "-z", "--"])
            .arg(&arm.mountpoint)
            .status();
        let _ = Command::new("sudo")
            .args(["-n", "umount", "-l"])
            .arg(&arm.mountpoint)
            .status();
        if let Some(pid) = arm.pid {
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
        }
        eprintln!(
            "[bench] watchdog reaped arm={} mountpoint={}",
            arm.label,
            arm.mountpoint.display()
        );
    }
    arms.len()
}

fn spawn_invocation_watchdog(deadline_secs: u64) -> Option<std::thread::JoinHandle<()>> {
    let start = invocation_epoch()?;
    Some(std::thread::spawn(move || {
        let deadline = Duration::from_secs(deadline_secs);
        loop {
            std::thread::sleep(Duration::from_secs(1));
            if start.elapsed() >= deadline {
                let phase = current_phase();
                let elapsed = start.elapsed().as_secs();
                let reaped = reap_live_arm_records();
                eprintln!(
                    "[bench] INVOCATION_DEADLINE exceeded after {elapsed}s in \
                     phase={phase}; reaped {reaped} arm(s); failing closed"
                );
                std::process::exit(2);
            }
        }
    }))
}

fn usage() {
    println!(
        "Usage: ffs-mounted-kernel-bench --ffs-cli PATH [OPTIONS]\n\
         \n\
         Options:\n\
           --filesystem ext4|btrfs|both   Filesystem arm(s), default both\n\
           --workload NAME                warm-stat | parallel-metadata-write |\n\
                                          parallel-read-8t | parallel-read-8t-cold-cache |\n\
                                          create-delete-storm |\n\
                                          readdir-stat-8t | fsync-journal-commit |\n\
                                          bulk-durable-write | direct-durable-write |\n\
                                          xattr-get-list-report\n\
           --artifact-root PATH           Persistent artifacts under /data/tmp\n\
           --pairs N                      Paired rounds, multiple of 4 and >= 12 (default 32;\n\
                                          with a candidate comparison the schedule period is\n\
                                          12, so pairs must be a multiple of 12, default 36;\n\
                                          fsync-journal-commit defaults to 192 -- it cannot\n\
                                          prove its A/A null spread at fewer, bd-ynqwx)\n\
           --fuse-transport file|loop     How the FUSE arm reaches its image (default file).\n\
`loop` puts it behind a loop device so BOTH arms cross\n\
the same block layer; the kernel arm always does, which\n\
is a transport it pays and we otherwise do not (bd-w2u82)\n\
--candidate-b-env K=V          Mount two MORE FUSE arms from the same ELF with this\n\
                                          extra environment, and report a within-window paired\n\
                                          candidate-vs-candidate ratio (repeatable; keys must\n\
                                          start with FFS_)\n\
           --candidate-aa                 Same six-arm shape with IDENTICAL candidate\n\
                                          configurations: the estimator's own A/A null control\n\
           --reference-arm passthrough|null  Mount a pure-transport FUSE reference arm on\n\
                                          CandidateB from the same ELF for 3-way decomposition\n\
                                          (FFS/kernel, reference/kernel, FFS/reference; bd-risyk)\n\
           --allow-non-pgo-candidate      Explicitly allow a non-PGO candidate and record it as
                                          non-production; the default PGO gate is unchanged\n\
           --operations N                 Workload operations per observation (default 2000)\n\
           --client-threads N             Actual parallel-metadata worker threads (default 8)\n\
           --fuse-cpus N                  CPUs pinned to the FrankenFS daemon (default 1;\n\
                                          every banked row was taken at 1, and the kernel\n\
                                          arm runs its filesystem on all client CPUs)\n\
           --fuse-workers N               FUSE request-dispatch workers for both FUSE A/A arms\n\
                                          (default serial dispatcher; 0 selects serial explicitly)\n\
           --placement-scope SCOPE        same-llc | host-wide | balanced-square (default same-llc)\n\
           --fixture-construction MODE    seeded | baked (default seeded). `baked` restores the\n\
                                          pre-bd-plkzd unindexed fixture for ATTRIBUTION ONLY and\n\
                                          FORCES the BLOCKED_UNFAIR_FIXTURE verdict (bd-pb85e)\n\
           --fixture-only                 Build and validate the fixture, print the result, and\n\
                                          exit: no placement preflight, no arms, no timing, no\n\
                                          bankable row. Fixture work is load-independent, which is\n\
                                          what makes a fixture defect diagnosable on a busy host\n\
           --observation-repeats N        min-of-N repeats for read-only workloads (default 3)\n\
           --kernel-occupancy-padding N   UNTIMED extra batches per kernel-arm visit (default 0)\n\
           --fuse-occupancy-padding N     UNTIMED extra batches per FrankenFS-arm visit (default 0)\n\
                                          bd-fj2dg: duration-match the arms so ABBA can cancel\n\
                                          drift. Untimed on purpose - see occupancy_padding_for.\n\
           --image-size-mib N             Per-image size, <= 2048 (default 256)\n\
           --maximum-null-ratio R         Max symmetric A/A CI spread (default 1.025)\n\
           --arm-settle-ms N              Untimed delay after every arm (default 100)\n\
           --pre-measurement-settle-ms N  Untimed delay after durable fixture setup (default 1000)\n\
           --host-quiet-samples N         Consecutive clear host-wide samples (default 5)\n\
           --host-quiet-timeout-ms N      Fail-closed quiet-window timeout (default 300000)\n\
           --invocation-deadline-secs N   Overall fail-closed invocation bound; on expiry every\n\
                                          mounted arm is unmounted and killed (default 3600)\n\
           --harness-builder ID           Machine that built this driver ELF (required unless\n\
                                          --fixture-only)\n\
           --candidate-builder ID         Machine that built the candidate ELF (required unless\n\
                                          --fixture-only)\n\
           --out PATH                     JSON report path (default inside run dir)\n\
           -h, --help                     Show this help\n\
\n\
         Environment notes, all measured on hosts this ran on:\n\
\n\
         * Mountpoints are created under /tmp/frankenfs-mounted-kernel-mounts. That is\n\
           not a preference: AppArmor's fusermount3 profile allows mounts only under\n\
           $HOME/**, /mnt/**, /media/**, /tmp/** and $XDG_RUNTIME_DIR/**. Elsewhere the\n\
           mount fails with a bare \"Permission denied\" whose cause is only in dmesg.\n\
         * A host with NO cpufreq interface (a VM where the hypervisor owns frequency\n\
           selection) is allowed to run. It records cpu_frequency_drivers and\n\
           scaling_governors as `unavailable`, which is a different claim from\n\
           `performance`; a host where SOME CPUs expose the interface and others do not\n\
           is still refused, because that is an anomaly rather than a host class.\n\
         * The disk floor is 4 x (filesystems x 7 images x --image-size-mib) plus a\n\
           40 GiB absolute reserve, checked before anything is created. --fixture-only\n\
           needs one image per filesystem instead of the arm set.\n\
         * --fixture-only needs no candidate ELF, no builders and no quiet window: it\n\
           builds and validates the fixture only, takes no timing, and cannot be banked."
    );
}

fn parse_value<T: std::str::FromStr>(args: &[String], index: &mut usize, name: &str) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    *index += 1;
    let value = args
        .get(*index)
        .ok_or_else(|| anyhow!("missing value for {name}"))?;
    value
        .parse::<T>()
        .map_err(|error| anyhow!("invalid value for {name}: {value}: {error}"))
}

/// How the two ELFs under measurement reached the host that executed them.
///
/// `rch exec` has no artifact-retrieval mechanism, so an ELF built on a remote
/// worker has to be copied here — that is the usual case and it used to be the
/// only one the report could express, as a hardcoded string. A build that runs
/// ON the executing host is equally legitimate (the mounted run is local-only
/// anyway), and a report that claims it was copied from a worker records a
/// provenance that did not happen. A false provenance line is worse than a
/// coarse one: it is the field a later reader uses to decide whether two rows
/// share a binary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RetrievalProvenance {
    /// Both ELFs were built somewhere else and copied here.
    ScpFromBuilder,
    /// Both ELFs were built on the machine that ran the measurement.
    BuiltInPlace,
    /// One of each — recorded distinctly rather than rounded to either.
    Mixed,
}

impl RetrievalProvenance {
    /// Classify by comparing each builder name against the executing host.
    fn classify(harness_builder: &str, candidate_builder: &str, executing_host: &str) -> Self {
        let local = |builder: &str| builder.trim().eq_ignore_ascii_case(executing_host.trim());
        match (local(harness_builder), local(candidate_builder)) {
            (true, true) => Self::BuiltInPlace,
            (false, false) => Self::ScpFromBuilder,
            _ => Self::Mixed,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::ScpFromBuilder => "scp_from_rch_worker",
            Self::BuiltInPlace => "built_in_place_on_executing_host",
            Self::Mixed => "mixed_scp_from_rch_worker_and_built_in_place",
        }
    }

    const fn note(self) -> &'static str {
        match self {
            Self::ScpFromBuilder => {
                "rch exec has no artifact-retrieval mechanism; both ELFs are built on a remote \
                 worker and copied to the executing host"
            }
            Self::BuiltInPlace => {
                "both ELFs were built on the machine that executed the measurement; nothing was \
                 copied in"
            }
            Self::Mixed => {
                "one ELF was built on the executing host and the other on a remote worker and \
                 copied in; compare the per-ELF builder fields, not this summary"
            }
        }
    }
}

fn parse_workload(value: &str) -> Result<Workload> {
    match value {
        "warm-stat" => Ok(Workload::WarmStat),
        "rand-read-4k" => Ok(Workload::RandRead4k),
        "rand-read-4k-cold-cache" => Ok(Workload::RandRead4kColdCache),
        "parallel-metadata-write" | "parallel-metadata-write-8t" => {
            Ok(Workload::ParallelMetadataWrite)
        }
        "parallel-read-8t" => Ok(Workload::ParallelRead8),
        "parallel-read-8t-cold-cache" => Ok(Workload::ParallelRead8ColdCache),
        "create-delete-storm" => Ok(Workload::CreateDeleteStorm),
        "readdir-stat-8t" => Ok(Workload::ReaddirStat8),
        "fsync-journal-commit" => Ok(Workload::FsyncJournalCommit),
        "bulk-durable-write" => Ok(Workload::BulkDurableWrite),
        "direct-durable-write" => Ok(Workload::DirectDurableWrite),
        "xattr-get-list-report" => Ok(Workload::XattrGetListReport),
        _ => bail!(
            "unsupported --workload {value}; expected warm-stat|rand-read-4k|rand-read-4k-cold-cache|parallel-metadata-write|parallel-read-8t|parallel-read-8t-cold-cache|create-delete-storm|readdir-stat-8t|fsync-journal-commit|bulk-durable-write|direct-durable-write|xattr-get-list-report"
        ),
    }
}

fn parse_placement_scope(value: &str) -> Result<PlacementScope> {
    match value {
        "same-llc" => Ok(PlacementScope::SameLlc),
        "host-wide" => Ok(PlacementScope::HostWide),
        "balanced-square" => Ok(PlacementScope::BalancedSquare),
        _ => bail!(
            "unsupported --placement-scope {value}; expected same-llc|host-wide|balanced-square"
        ),
    }
}

fn bulk_durable_total_bytes(operations: usize) -> Result<usize> {
    operations
        .checked_mul(BULK_DURABLE_CHUNK_BYTES)
        .ok_or_else(|| anyhow!("bulk durable write byte count overflow for {operations} chunks"))
}

/// `rch exec` has no artifact-retrieval mechanism, so both ELFs are built on
/// a remote worker and copied to this host. Record which worker produced
/// each one: a binary of unknown origin is not evidence.
fn validate_builder_provenance(config: &Config) -> Result<()> {
    if config.fixture_only {
        return Ok(());
    }
    for (value, flag) in [
        (&config.harness_builder, "--harness-builder"),
        (&config.candidate_builder, "--candidate-builder"),
    ] {
        ensure!(
            !value.trim().is_empty(),
            "{flag} is required: name the machine that built the ELF"
        );
    }
    Ok(())
}

/// Candidate-vs-candidate env keys must name runtime knobs (not ambient process
/// environment) and each key may be given only once.
fn validate_candidate_comparison(comparison: &CandidateComparison) -> Result<()> {
    ensure!(
        !(comparison.explicit_aa && comparison.reference_arm.is_some()),
        "--reference-arm conflicts with --candidate-aa (A/A null control requires identical arms)"
    );
    let mut keys = BTreeSet::new();
    for (key, _) in &comparison.env {
        ensure!(
            key.starts_with("FFS_"),
            "--candidate-b-env key {key} must start with FFS_: the two candidate arms differ \
             by a FrankenFS runtime knob on one ELF, not by their process environment at large"
        );
        ensure!(
            keys.insert(key.clone()),
            "--candidate-b-env {key} was given more than once"
        );
    }
    Ok(())
}

/// bd-fj2dg: padding runs the workload for real, so a mutating workload would
/// have its state advanced by batches nothing accounts for. Refuse rather than
/// silently changing what a mutating row measures. Mutating rows also require a
/// single repeat so every timed row has one durability boundary.
fn validate_mutating_workload_rules(config: &Config) -> Result<()> {
    // Both rules below protect TIMED rows: padding would advance filesystem state
    // outside the timed contract, and a single repeat is what gives each mutating
    // row one durability boundary. `--fixture-only` takes no timing at all, so a
    // mutating workload there is only a fixture shape.
    if config.fixture_only {
        return Ok(());
    }
    ensure!(
        !config.workload.is_mutating()
            || (config.kernel_occupancy_padding == 0 && config.fuse_occupancy_padding == 0),
        "occupancy padding is read-only-workload only: a mutating workload's padding batches would \
         advance filesystem state outside the timed contract"
    );
    ensure!(
        !config.workload.is_mutating() || config.observation_repeats == 1,
        "mutating workloads require --observation-repeats 1 so every timed row has one durability boundary"
    );
    Ok(())
}

/// The host-quiet budget must cover its own sampling cadence.
fn validate_host_quiet_budget(config: &Config) -> Result<()> {
    ensure!(
        (1..=MAX_HOST_QUIET_SAMPLES).contains(&config.host_quiet_samples),
        "--host-quiet-samples must be in 1..={MAX_HOST_QUIET_SAMPLES}"
    );
    ensure!(
        config.host_quiet_timeout_ms <= MAX_HOST_QUIET_TIMEOUT_MS,
        "--host-quiet-timeout-ms must be at most {MAX_HOST_QUIET_TIMEOUT_MS}"
    );
    ensure!(
        (1..=MAX_INVOCATION_DEADLINE_SECS).contains(&config.invocation_deadline_secs),
        "--invocation-deadline-secs must be in 1..={MAX_INVOCATION_DEADLINE_SECS}"
    );
    ensure!(
        config.host_quiet_timeout_ms
            >= CPU_SAMPLE_INTERVAL_MS.saturating_mul(config.host_quiet_samples as u64),
        "--host-quiet-timeout-ms must cover at least --host-quiet-samples one-second samples"
    );
    Ok(())
}

/// Both durable-overwrite rows stage the payload plus fixed fixture/headroom
/// bytes, so the image must actually hold them. Overflow fails CLOSED rather
/// than wrapping.
fn validate_durable_overwrite_image_capacity(config: &Config) -> Result<()> {
    if !matches!(
        config.workload,
        Workload::BulkDurableWrite | Workload::DirectDurableWrite
    ) {
        return Ok(());
    }
    let payload_bytes = u64::try_from(bulk_durable_total_bytes(config.operations)?)
        .context("bulk durable byte count does not fit u64")?;
    let required_bytes = payload_bytes
        .checked_add(u64::try_from(PAYLOAD_BYTES).expect("payload size fits u64"))
        .and_then(|bytes| bytes.checked_add(BULK_DURABLE_IMAGE_HEADROOM_BYTES))
        .ok_or_else(|| anyhow!("bulk durable fixture size overflow"))?;
    let image_bytes = config
        .image_size_mib
        .checked_mul(1024 * 1024)
        .ok_or_else(|| anyhow!("image byte count overflow"))?;
    ensure!(
        required_bytes <= image_bytes,
        "{} requires at least {} image bytes for {} payload bytes plus fixed fixture/headroom, but --image-size-mib={} provides {image_bytes}",
        config.workload.label(),
        required_bytes,
        payload_bytes,
        config.image_size_mib
    );
    Ok(())
}

fn validate_config(config: &Config) -> Result<()> {
    // `--fixture-only` never executes a candidate: it builds and validates an
    // image. Requiring a production ELF (and its builder pedigree) for that would
    // be exactly the coupling this mode exists to remove, so those checks are
    // skipped when the run cannot produce a measurement at all.
    if !config.fixture_only {
        ensure!(
            !config.ffs_cli.as_os_str().is_empty(),
            "--ffs-cli is required"
        );
        ensure!(
            config.ffs_cli.is_file(),
            "ffs-cli does not exist: {}",
            config.ffs_cli.display()
        );
    }
    validate_builder_provenance(config)?;
    // bd-zth9k: refuse an invocation whose --client-threads cannot take effect.
    // It used to be parsed, validated and silently discarded, so the run executed
    // a different experiment than the one requested. That cost a 1/2/4/8 thread
    // sweep in which every cell ran at 8 threads, and the wrong answer it implied
    // was only caught because a second, independent error in the same analysis
    // forced a re-check. Fail closed and name the one workload the flag reaches.
    ensure!(
        !config.client_threads_explicit || config.workload.honours_client_threads(),
        "--client-threads does not apply to {}: that workload runs at a fixed {}          thread(s) and the value would be silently discarded. Only          parallel-metadata-write is parameterised by client concurrency. The          effective count is always reported as requested_client_threads in the          run output.",
        config.workload.label(),
        config.workload.client_threads(config.client_threads),
    );
    let period =
        balanced_scope_schedule_period(config.placement_scope, config.compares_candidates());
    ensure!(
        config.pairs >= 12 && config.pairs.is_multiple_of(period),
        "--pairs must be a multiple of {period} and at least 12"
    );
    ensure!(
        balanced_scope_allows_candidates(config.placement_scope, config.compares_candidates()),
        "balanced-square does not support six-arm candidate comparison"
    );
    if let Some(comparison) = &config.candidate_comparison {
        validate_candidate_comparison(comparison)?;
    }
    ensure!(config.operations > 0, "--operations must be positive");
    ensure!(
        config.observation_repeats > 0,
        "--observation-repeats must be positive"
    );
    validate_mutating_workload_rules(config)?;
    ensure!(
        (1..=MAX_CLIENT_THREADS).contains(&config.client_threads()),
        "--client-threads must be in 1..={MAX_CLIENT_THREADS}"
    );
    ensure!(
        (1..=MAX_CLIENT_THREADS).contains(&config.fuse_cpu_count),
        "--fuse-cpus must be in 1..={MAX_CLIENT_THREADS}"
    );
    ensure!(
        config
            .fuse_workers
            .is_none_or(|workers| workers <= MAX_CLIENT_THREADS),
        "--fuse-workers must be in 0..={MAX_CLIENT_THREADS}"
    );
    ensure!(
        config.operations >= config.client_threads(),
        "{} requires at least one operation per requested client thread",
        config.workload.label()
    );
    ensure!(
        (1..=MAX_IMAGE_MIB).contains(&config.image_size_mib),
        "--image-size-mib must be in 1..={MAX_IMAGE_MIB}"
    );
    ensure!(
        config.maximum_null_ratio > 1.0,
        "--maximum-null-ratio must exceed 1.0"
    );
    ensure!(
        balanced_square_margin_is_valid(config.placement_scope, config.maximum_null_ratio),
        "balanced-square requires --maximum-null-ratio <= 1.02"
    );
    ensure!(
        config.arm_settle_ms <= MAX_ARM_SETTLE_MS,
        "--arm-settle-ms must be at most {MAX_ARM_SETTLE_MS}"
    );
    ensure!(
        config.pre_measurement_settle_ms <= MAX_PRE_MEASUREMENT_SETTLE_MS,
        "--pre-measurement-settle-ms must be at most {MAX_PRE_MEASUREMENT_SETTLE_MS}"
    );
    validate_host_quiet_budget(config)?;
    ensure!(
        config.workload != Workload::XattrGetListReport
            || config.filesystems == RequestedFilesystems::Ext4,
        "xattr-get-list-report currently requires --filesystem ext4 because its inline/external storage-shape proof is ext4-specific"
    );
    validate_durable_overwrite_image_capacity(config)?;
    Ok(())
}

// `matches!` rather than `==`/`!=`: `PartialEq::eq` is not callable in a `const
// fn` (E0015), while a pattern match on a fieldless enum is. Same predicate,
// same result, and it keeps both helpers `const` so the schedule period stays a
// compile-time constant.
const fn balanced_scope_schedule_period(scope: PlacementScope, compares_candidates: bool) -> usize {
    if matches!(scope, PlacementScope::BalancedSquare) {
        schedule_period(false)
    } else {
        schedule_period(compares_candidates)
    }
}

const fn balanced_scope_allows_candidates(scope: PlacementScope, compares: bool) -> bool {
    !matches!(scope, PlacementScope::BalancedSquare) || !compares
}

fn balanced_square_margin_is_valid(scope: PlacementScope, maximum_null_ratio: f64) -> bool {
    scope != PlacementScope::BalancedSquare || maximum_null_ratio <= 1.02
}

fn parse_args() -> Result<Option<Config>> {
    let args: Vec<String> = env::args().skip(1).collect();
    parse_config_args(&args)
}

fn parse_candidate_env_assignment(value: &str) -> Result<(String, String)> {
    let (key, assigned) = value
        .split_once('=')
        .ok_or_else(|| anyhow!("--candidate-b-env expects KEY=VALUE, got {value}"))?;
    ensure!(
        !key.is_empty(),
        "--candidate-b-env expects a non-empty key, got {value}"
    );
    Ok((key.to_owned(), assigned.to_owned()))
}

/// Apply one structural CLI flag to `config`, consuming its value from `args`
/// at `index`. Returns `Ok(None)` when the flag was `-h/--help` and usage has
/// been printed; scalar knobs are delegated to [`apply_config_knob`].
fn apply_config_flag(
    args: &[String],
    index: &mut usize,
    config: &mut Config,
    pairs_explicit: &mut bool,
    flag: &str,
) -> Result<Option<()>> {
    match flag {
        "-h" | "--help" => {
            usage();
            return Ok(None);
        }
        "--ffs-cli" => {
            config.ffs_cli = parse_value::<PathBuf>(args, index, "--ffs-cli")?;
        }
        "--fixture-only" => {
            config.fixture_only = true;
        }
        "--fuse-transport" => {
            let value = parse_value::<String>(args, index, "--fuse-transport")?;
            config.fuse_transport_loop = match value.as_str() {
                "file" => false,
                "loop" => true,
                other => bail!("unsupported --fuse-transport {other}; expected file|loop"),
            };
        }
        "--artifact-root" => {
            config.artifact_root = parse_value::<PathBuf>(args, index, "--artifact-root")?;
        }
        "--scratch-root" => {
            config.scratch_root = Some(parse_value::<PathBuf>(args, index, "--scratch-root")?);
        }
        "--filesystem" => {
            let value = parse_value::<String>(args, index, "--filesystem")?;
            config.filesystems = match value.as_str() {
                "ext4" => RequestedFilesystems::Ext4,
                "btrfs" => RequestedFilesystems::Btrfs,
                "both" => RequestedFilesystems::Both,
                _ => bail!("unsupported --filesystem {value}; expected ext4|btrfs|both"),
            };
        }
        "--workload" => {
            let value = parse_value::<String>(args, index, "--workload")?;
            config.workload = parse_workload(&value)?;
        }
        "--pairs" => {
            config.pairs = parse_value(args, index, "--pairs")?;
            *pairs_explicit = true;
        }
        "--candidate-b-env" => {
            let value = parse_value::<String>(args, index, "--candidate-b-env")?;
            config
                .candidate_comparison
                .get_or_insert_with(CandidateComparison::default)
                .env
                .push(parse_candidate_env_assignment(&value)?);
        }
        "--candidate-aa" => {
            config
                .candidate_comparison
                .get_or_insert_with(CandidateComparison::default)
                .explicit_aa = true;
        }
        "--reference-arm" => {
            let value = parse_value::<String>(args, index, "--reference-arm")?;
            let arm = parse_reference_arm(&value)?;
            config
                .candidate_comparison
                .get_or_insert_with(CandidateComparison::default)
                .reference_arm = Some(arm);
        }
        "--allow-non-pgo-candidate" => {
            config.allow_non_pgo_candidate = true;
        }
        "--client-threads" => {
            config.client_threads = parse_value(args, index, "--client-threads")?;
            config.client_threads_explicit = true;
        }
        "--fixture-construction" => {
            let value = parse_value::<String>(args, index, "--fixture-construction")?;
            config.fixture_construction = parse_fixture_construction(&value)?;
        }
        "--placement-scope" => {
            let value = parse_value::<String>(args, index, "--placement-scope")?;
            config.placement_scope = parse_placement_scope(&value)?;
        }
        _ => return apply_config_knob(args, index, config, flag).map(Some),
    }
    Ok(Some(()))
}

/// Apply one scalar CLI knob — a `--name <value>` pair parsed straight into a
/// single `Config` field.
fn apply_config_knob(
    args: &[String],
    index: &mut usize,
    config: &mut Config,
    flag: &str,
) -> Result<()> {
    match flag {
        "--operations" => {
            config.operations = parse_value(args, index, "--operations")?;
        }
        "--fuse-cpus" => {
            config.fuse_cpu_count = parse_value(args, index, "--fuse-cpus")?;
        }
        "--fuse-workers" => {
            config.fuse_workers = Some(parse_value(args, index, "--fuse-workers")?);
        }
        "--btrfs-verify-data-on-read" => {
            config.btrfs_verify_data_on_read =
                parse_value(args, index, "--btrfs-verify-data-on-read")?;
        }
        "--observation-repeats" => {
            config.observation_repeats = parse_value(args, index, "--observation-repeats")?;
        }
        "--kernel-occupancy-padding" => {
            config.kernel_occupancy_padding =
                parse_value(args, index, "--kernel-occupancy-padding")?;
        }
        "--fuse-occupancy-padding" => {
            config.fuse_occupancy_padding = parse_value(args, index, "--fuse-occupancy-padding")?;
        }
        "--image-size-mib" => {
            config.image_size_mib = parse_value(args, index, "--image-size-mib")?;
        }
        "--maximum-null-ratio" => {
            config.maximum_null_ratio = parse_value(args, index, "--maximum-null-ratio")?;
        }
        "--arm-settle-ms" => {
            config.arm_settle_ms = parse_value(args, index, "--arm-settle-ms")?;
        }
        "--pre-measurement-settle-ms" => {
            config.pre_measurement_settle_ms =
                parse_value(args, index, "--pre-measurement-settle-ms")?;
        }
        "--harness-builder" => {
            config.harness_builder = parse_value(args, index, "--harness-builder")?;
        }
        "--candidate-builder" => {
            config.candidate_builder = parse_value(args, index, "--candidate-builder")?;
        }
        "--host-quiet-samples" => {
            config.host_quiet_samples = parse_value(args, index, "--host-quiet-samples")?;
        }
        "--host-quiet-timeout-ms" => {
            config.host_quiet_timeout_ms = parse_value(args, index, "--host-quiet-timeout-ms")?;
        }
        "--invocation-deadline-secs" => {
            config.invocation_deadline_secs =
                parse_value(args, index, "--invocation-deadline-secs")?;
        }
        "--out" => {
            config.output = Some(parse_value(args, index, "--out")?);
        }
        other => bail!("unknown argument: {other}"),
    }
    Ok(())
}

fn parse_config_args(args: &[String]) -> Result<Option<Config>> {
    let mut config = Config::default();
    let mut pairs_explicit = false;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_str();
        if apply_config_flag(args, &mut index, &mut config, &mut pairs_explicit, flag)?.is_none() {
            return Ok(None);
        }
        index += 1;
    }

    // Some workloads cannot prove their own A/A nulls at the generic default and
    // need pairs bought for them (bd-ynqwx). An explicit --pairs always wins, so
    // this raises the FLOOR for an unflagged run and never overrides an operator.
    if !pairs_explicit && let Some(floor) = config.workload.default_pairs() {
        config.pairs = floor;
    }

    // The six-arm schedule only closes on a multiple of 12 rounds, so the
    // four-arm default of 32 is not expressible there. Take the smallest legal
    // count above it rather than silently running an unbalanced schedule. A
    // workload floor that is already a multiple of 12 is left alone -- lowering it
    // to 36 here would silently undo the precision it was chosen to buy.
    if config.compares_candidates() && !pairs_explicit && config.pairs % 12 != 0 {
        config.pairs = 36;
    }

    validate_config(&config)?;
    Ok(Some(config))
}

fn sha256_reader(mut reader: impl Read) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 128 * 1024];
    loop {
        let read = reader.read(&mut buffer).context("read for SHA-256")?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn file_sha256(path: &Path) -> Result<String> {
    let file = File::open(path).with_context(|| format!("open {} for SHA-256", path.display()))?;
    sha256_reader(file)
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn current_elf_sha256() -> Result<String> {
    let executable = env::current_exe().context("resolve current executable")?;
    file_sha256(&executable)
        .with_context(|| format!("self-hash executing ELF {}", executable.display()))
}

fn privileged_file_sha256(path: &Path) -> Result<String> {
    if let Ok(sha256) = file_sha256(path) {
        return Ok(sha256);
    }
    let output = Command::new("sudo")
        .args(["-n", "sha256sum", "--"])
        .arg(path)
        .output()
        .with_context(|| format!("hash privileged artifact {}", path.display()))?;
    ensure!(
        output.status.success(),
        "privileged SHA-256 failed for {}: status={} stderr={}",
        path.display(),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let stdout =
        String::from_utf8(output.stdout).context("privileged sha256sum output is not UTF-8")?;
    let sha256 = stdout
        .split_ascii_whitespace()
        .next()
        .ok_or_else(|| anyhow!("privileged sha256sum returned no digest"))?
        .to_owned();
    ensure!(
        is_sha256(&sha256),
        "privileged sha256sum returned invalid digest for {}: {sha256}",
        path.display()
    );
    Ok(sha256)
}

fn kernel_engine_identity(kind: FilesystemKind) -> Result<KernelEngineIdentity> {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .context("read running kernel release")?
        .trim()
        .to_owned();
    let module_artifact = Command::new("modinfo")
        .args(["-n", kind.kernel_module()])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|path| PathBuf::from(path.trim()))
        .filter(|path| path.is_file());
    let artifact = module_artifact
        .or_else(|| {
            [
                PathBuf::from(format!("/boot/vmlinuz-{release}")),
                PathBuf::from(format!("/usr/lib/modules/{release}/vmlinuz")),
            ]
            .into_iter()
            .find(|path| path.is_file())
        })
        .ok_or_else(|| anyhow!("running kernel artifact for {release} is unavailable"))?;
    let runtime_notes = PathBuf::from(format!(
        "/sys/module/{}/notes/.note.gnu.build-id",
        kind.kernel_module()
    ));
    let runtime_notes = if runtime_notes.is_file() {
        runtime_notes
    } else {
        PathBuf::from("/sys/kernel/notes")
    };
    let artifact_sha256 = privileged_file_sha256(&artifact)?;
    let runtime_notes_sha256 = file_sha256(&runtime_notes)
        .with_context(|| format!("hash runtime kernel notes {}", runtime_notes.display()))?;
    ensure!(
        is_sha256(&artifact_sha256) && is_sha256(&runtime_notes_sha256),
        "kernel engine provenance did not produce two SHA-256 identities"
    );
    Ok(KernelEngineIdentity {
        release,
        artifact,
        artifact_sha256,
        runtime_notes_sha256,
    })
}

fn unique_prefixed_line<'a>(content: &'a str, prefix: &str, label: &str) -> Result<&'a str> {
    optional_prefixed_line(content, prefix, label)?
        .ok_or_else(|| anyhow!("{label} was not reported"))
}

/// A line the log is allowed to omit, but never allowed to make ambiguous.
///
/// Absence is a fact about the emitting binary that a caller may legitimately
/// tolerate. Two disagreeing lines is a broken log, and silently picking one of
/// them would be inventing an observation, so that stays an error either way.
fn optional_prefixed_line<'a>(
    content: &'a str,
    prefix: &str,
    label: &str,
) -> Result<Option<&'a str>> {
    let mut matches = content
        .lines()
        .filter_map(|line| line.strip_prefix(prefix))
        .map(str::trim);
    let Some(value) = matches.next() else {
        return Ok(None);
    };
    ensure!(
        matches.next().is_none(),
        "{label} was reported more than once"
    );
    Ok(Some(value))
}

fn inspect_ffs_binary(path: &Path, allow_non_pgo: bool) -> Result<FfsBinaryIdentity> {
    let output = Command::new(path)
        .arg("bench-evidence")
        .env("RUST_LOG", "off")
        .output()
        .with_context(|| format!("run {} bench-evidence", path.display()))?;
    ensure!(
        output.status.success(),
        "{} bench-evidence failed: {}",
        path.display(),
        output.status
    );
    let stdout = String::from_utf8(output.stdout).context("bench-evidence stdout is not UTF-8")?;
    let binary_sha256 = unique_prefixed_line(
        &stdout,
        "bench_evidence,binary_sha256=",
        "candidate ELF SHA-256",
    )?
    .to_owned();
    ensure!(
        is_sha256(&binary_sha256),
        "candidate reported invalid ELF SHA-256: {binary_sha256}"
    );
    ensure!(
        file_sha256(path)? == binary_sha256,
        "candidate bench-evidence SHA-256 differs from its on-disk path"
    );
    let codegen = stdout
        .lines()
        .find(|line| line.starts_with("codegen_isa,"))
        .ok_or_else(|| anyhow!("candidate codegen ISA was not reported"))?;
    for required in [
        "target_arch=x86_64",
        "compile_sse4_2=true",
        "compile_avx2=true",
        "compile_fma=true",
    ] {
        ensure!(
            codegen.split(',').any(|field| field == required),
            "candidate is not the x86-64-v3 production ISA: missing {required}"
        );
    }
    let pgo_profile_sha256 = unique_prefixed_line(
        &stdout,
        "build_profile,pgo_profile_sha256=",
        "candidate PGO profile SHA-256",
    )?
    .to_owned();
    ensure!(
        is_sha256(&pgo_profile_sha256)
            || (allow_non_pgo && pgo_profile_sha256 == NON_PGO_PROFILE_SENTINEL),
        "candidate is not a PGO production build: {pgo_profile_sha256}"
    );
    Ok(FfsBinaryIdentity {
        binary_sha256,
        pgo_profile_sha256,
    })
}

fn write_deterministic_payload(path: &Path) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create fixture payload {}", path.display()))?;
    let mut block = [0_u8; 4096];
    for (index, byte) in block.iter_mut().enumerate() {
        *byte = u8::try_from((index * 131 + 17) % 251).expect("fixture byte fits u8");
    }
    for _ in 0..(PAYLOAD_BYTES / block.len()) {
        file.write_all(&block)
            .with_context(|| format!("write fixture payload {}", path.display()))?;
    }
    file.sync_all()
        .with_context(|| format!("sync fixture payload {}", path.display()))
}

fn write_fixture_file(path: &Path, bytes: usize, seed: usize) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create fixture file {}", path.display()))?;
    let mut block = [0_u8; 4096];
    for (index, byte) in block.iter_mut().enumerate() {
        *byte = u8::try_from((index * 131 + seed * 29 + 17) % 251).expect("fixture byte fits u8");
    }
    let full_blocks = bytes / block.len();
    let tail = bytes % block.len();
    for _ in 0..full_blocks {
        file.write_all(&block)
            .with_context(|| format!("write fixture file {}", path.display()))?;
    }
    file.write_all(&block[..tail])
        .with_context(|| format!("write fixture tail {}", path.display()))
}

fn create_fixture_tree(run_dir: &Path, config: &Config) -> Result<PathBuf> {
    let root = run_dir.join("fixture-root");
    fs::create_dir(&root).with_context(|| format!("create {}", root.display()))?;
    write_deterministic_payload(&root.join("payload.bin"))?;
    let nested = root.join("nested");
    fs::create_dir(&nested).with_context(|| format!("create {}", nested.display()))?;
    fs::write(
        nested.join("sentinel.txt"),
        b"frankenfs-mounted-kernel-v1\n",
    )
    .context("write fixture sentinel")?;
    match config.workload {
        Workload::WarmStat | Workload::RandRead4k | Workload::RandRead4kColdCache => {}
        Workload::ParallelMetadataWrite => {
            let parent = root.join("parallel-metadata");
            fs::create_dir(&parent).with_context(|| format!("create {}", parent.display()))?;
            for worker in 0..config.client_threads() {
                let path = parent.join(format!("worker-{worker}"));
                fs::create_dir(&path).with_context(|| format!("create {}", path.display()))?;
            }
        }
        Workload::ParallelRead8 | Workload::ParallelRead8ColdCache => {
            // EMPTY on purpose (bd-c5210), for exactly the reason `large-directory`
            // below is. Baking the 256 files in here means `mke2fs -d` writes them
            // into linear directory blocks and never builds the htree — measured:
            // the same 256 `read-%06d.bin` entries come back "Not a hash-indexed
            // directory" when baked and "Hash Version: 1" when created through a
            // mount, at 8192 bytes, i.e. two blocks and past the threshold where a
            // real ext4 indexes. btrfs has no analogue, so the two arms were again
            // built by mechanisms with different indexing outcomes. This matters
            // inside the timed region: `parallel_read_batch` starts its clock, then
            // does one `File::open` per file — 256 path lookups measured.
            //
            // Caller-owned for the same reason as `large-directory`: a fresh mkfs
            // root is uid 0 and `mke2fs -d` preserves the host tree's ownership, so
            // creating it here as the caller is what lets the seeding step write
            // into it without running as root.
            let parent = root.join("parallel-read");
            fs::create_dir(&parent).with_context(|| format!("create {}", parent.display()))?;
            bake_fixture_entries_if_requested(config, SeededFixture::ParallelRead, &parent)?;
        }
        Workload::CreateDeleteStorm => {
            let path = root.join("create-delete-storm");
            fs::create_dir(&path).with_context(|| format!("create {}", path.display()))?;
        }
        Workload::ReaddirStat8 => {
            // EMPTY on purpose (bd-plkzd). Populating it here means the entries
            // are baked in by `mke2fs -d`, which writes linear directory blocks
            // and never builds the htree — measured: `debugfs htree_dump` on a
            // 32,768-entry fixture built that way reports "Not a hash-indexed
            // directory" even though `dir_index` is in the feature set. Every
            // lookup in the ext4 arm then degrades to an O(N) scan, so the sweep
            // is O(N^2) and the row describes a directory shape no real ext4
            // filesystem has. btrfs has no analogue (DIR_ITEM/DIR_INDEX are
            // inherent to the format), so the two arms were not the same
            // filesystem shape.
            //
            // The entries are created through a kernel mount instead, by
            // `seed_readdir_fixture_through_mount`, before the base image is
            // cloned to the arms. The directory must be caller-owned — a fresh
            // mkfs root is uid 0, and `mke2fs -d` preserves the host tree's
            // ownership, so creating it here as the caller is what lets the
            // seeding step write into it without running as root.
            let parent = root.join("large-directory");
            fs::create_dir(&parent).with_context(|| format!("create {}", parent.display()))?;
            bake_fixture_entries_if_requested(config, SeededFixture::LargeDirectory, &parent)?;
        }
        Workload::FsyncJournalCommit => {
            write_fixture_file(&root.join("fsync.bin"), 4096, 0xF5)?;
        }
        Workload::BulkDurableWrite | Workload::DirectDurableWrite => {
            let file = match config.workload {
                Workload::BulkDurableWrite => BULK_DURABLE_FILE,
                Workload::DirectDurableWrite => DIRECT_DURABLE_FILE,
                _ => unreachable!("durable fixture workload was matched above"),
            };
            write_fixture_file(
                &root.join(file),
                bulk_durable_total_bytes(config.operations)?,
                0xB7,
            )?;
        }
        Workload::XattrGetListReport => {
            for name in [XATTR_INLINE_FILE, XATTR_EXTERNAL_FILE, XATTR_MANY_FILE] {
                File::create(root.join(name))
                    .with_context(|| format!("create xattr fixture file {name}"))?;
            }
        }
    }
    Ok(root)
}

/// Populate a fixture directory in the HOST tree under `--fixture-construction
/// baked`, so `mke2fs -d` writes the entries into the base image (bd-pb85e).
///
/// Under the default `seeded` this is a no-op and the directory is left empty for
/// `seed_fixture_through_mount`, exactly as bd-plkzd left it. The entries are
/// produced by `SeededFixture::create_entry` — the SAME code the seeded path uses
/// — so the two constructions differ in mechanism and in nothing else. That is
/// what makes the A/B an attribution rather than another confounded comparison:
/// same names, same bytes, same count, same everything except who wrote them.
fn bake_fixture_entries_if_requested(
    config: &Config,
    fixture: SeededFixture,
    parent: &Path,
) -> Result<()> {
    if config.fixture_construction != FixtureConstruction::Baked {
        return Ok(());
    }
    for index in 0..config.operations {
        fixture.create_entry(parent, index)?;
    }
    Ok(())
}

fn create_sized_file(path: &Path, size_mib: u64) -> Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create image {}", path.display()))?;
    file.set_len(size_mib * 1024 * 1024)
        .with_context(|| format!("size image {}", path.display()))
}

fn sync_image(path: &Path) -> Result<()> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("open image for durability sync {}", path.display()))?
        .sync_all()
        .with_context(|| format!("durability sync image {}", path.display()))
}

fn run_checked(command: &mut Command, label: &str) -> Result<()> {
    let status = command.status().with_context(|| format!("spawn {label}"))?;
    ensure!(status.success(), "{label} failed: {status}");
    Ok(())
}

fn xattr_many_name(index: usize) -> String {
    format!("user.item{index:02}")
}

fn xattr_external_value() -> Vec<u8> {
    (0..XATTR_EXTERNAL_VALUE_BYTES)
        .map(|index| b'A' + u8::try_from(index % 26).expect("alphabet index fits u8"))
        .collect()
}

fn debugfs_set_xattr(image: &Path, file: &str, name: &str, value: &[u8]) -> Result<()> {
    let value = std::str::from_utf8(value).context("debugfs fixture xattr must be ASCII")?;
    run_checked(
        Command::new("debugfs")
            .args(["-w", "-R", &format!("ea_set /{file} {name} {value}")])
            .arg(image)
            .stdout(Stdio::null()),
        &format!("debugfs set {name} on {file}"),
    )
}

fn debugfs_file_acl_block(image: &Path, file: &str) -> Result<u64> {
    let output = Command::new("debugfs")
        .args(["-R", &format!("stat /{file}")])
        .arg(image)
        .output()
        .with_context(|| format!("debugfs stat xattr fixture {file}"))?;
    ensure!(
        output.status.success(),
        "debugfs stat xattr fixture {file} failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let stdout = String::from_utf8(output.stdout).context("debugfs stat output is not UTF-8")?;
    stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("File ACL:"))
        .ok_or_else(|| anyhow!("debugfs stat for {file} omitted File ACL"))
        .and_then(|value| {
            value
                .trim()
                .parse::<u64>()
                .with_context(|| format!("parse debugfs File ACL for {file}"))
        })
}

fn seed_ext4_xattr_fixture(image: &Path) -> Result<()> {
    debugfs_set_xattr(
        image,
        XATTR_INLINE_FILE,
        XATTR_INLINE_NAME,
        XATTR_INLINE_VALUE,
    )?;
    debugfs_set_xattr(
        image,
        XATTR_EXTERNAL_FILE,
        XATTR_EXTERNAL_NAME,
        &xattr_external_value(),
    )?;
    for index in 0..XATTR_MANY_NAMES {
        let name = xattr_many_name(index);
        let value = format!("{index:02}");
        debugfs_set_xattr(image, XATTR_MANY_FILE, &name, value.as_bytes())?;
    }
    ensure!(
        debugfs_file_acl_block(image, XATTR_INLINE_FILE)? == 0,
        "single small xattr unexpectedly escaped the ext4 inode body"
    );
    ensure!(
        debugfs_file_acl_block(image, XATTR_EXTERNAL_FILE)? != 0,
        "large xattr did not allocate an ext4 external xattr block"
    );
    ensure!(
        debugfs_file_acl_block(image, XATTR_MANY_FILE)? != 0,
        "24-name list fixture did not allocate an ext4 external xattr block"
    );
    Ok(())
}

fn create_base_image(
    kind: FilesystemKind,
    fixture_root: &Path,
    run_dir: &Path,
    config: &Config,
) -> Result<PathBuf> {
    // Images are deterministic intermediates rebuilt on every invocation. Keep
    // one reusable image directory beside the per-run report directory so
    // repeated comparator runs cannot grow scratch space without bound
    // (bd-v0igv). Concurrent runs are unsupported by the host-quiet gate.
    let image_dir = scratch_image_dir(run_dir)?;
    fs::create_dir_all(&image_dir)
        .with_context(|| format!("create image directory {}", image_dir.display()))?;
    let image = image_dir.join(format!("{}.base.img", kind.label()));
    create_sized_file(&image, config.image_size_mib)?;
    match kind {
        FilesystemKind::Ext4 => {
            let mut command = Command::new("mke2fs");
            command.args(["-t", "ext4", "-F", "-q", "-b", "4096"]);
            if config.workload == Workload::ParallelMetadataWrite
                || SeededFixture::for_workload(config.workload).is_some()
            {
                // A 2 GiB sweep image must retain enough inodes for
                // (warmup + measured rounds) * operations unique creates.
                //
                // The seeded workloads need this for a reason bd-plkzd introduced
                // and bd-c5210 inherited: their entries are now created AFTER
                // mkfs, through a mount, so mke2fs sizes the inode table from its
                // default ratio (one inode per 16 KiB) with no idea how many files
                // are coming. A 32,768-entry readdir-stat run on the 256 MiB
                // default image gets ~16k inodes and dies MID-SEED with ENOSPC,
                // after the mkfs and the mount — the most expensive place to fail.
                // Before bd-plkzd, `mke2fs -d` saw the populated tree and sized or
                // refused up front, so the failure mode did not exist.
                command.args(["-i", "4096"]);
            }
            run_checked(
                command.arg("-d").arg(fixture_root).arg(&image),
                "mke2fs ext4 fixture",
            )?;
            if config.workload == Workload::XattrGetListReport {
                seed_ext4_xattr_fixture(&image)?;
            }
        }
        FilesystemKind::Btrfs => run_checked(
            Command::new("mkfs.btrfs")
                .args(["-f", "-q", "-r"])
                .arg(fixture_root)
                .arg(&image),
            "mkfs.btrfs fixture",
        )?,
    }
    validate_image(kind, &image)?;
    sync_image(&image)?;
    Ok(image)
}

/// Whether `debugfs htree_dump` output describes a hash-indexed directory.
///
/// Split out from the command invocation so the decision is unit-testable
/// without root, a loop device, or e2fsprogs. debugfs prints its banner to the
/// same stream, and reports a plain `htree_dump: Not a hash-indexed directory`
/// for a linear one, so presence of the root-node `Hash Version` line is the
/// discriminator (bd-plkzd).
fn htree_dump_reports_indexed(output: &str) -> bool {
    output.lines().any(|line| line.contains("Hash Version"))
}

/// The block size `create_base_image` formats ext4 with. An ext4 directory only
/// converts to an htree once it outgrows a single block, so this is also the
/// threshold below which "not indexed" is the CORRECT state, not a defect.
const EXT4_FIXTURE_BLOCK_BYTES: u64 = 4096;

/// Directory byte size from `debugfs stat`, used to decide whether an htree is
/// expected at all.
fn debugfs_directory_size(image: &Path, dir: &str) -> Result<u64> {
    let output = Command::new("debugfs")
        .arg("-R")
        .arg(format!("stat /{dir}"))
        .arg(image)
        .output()
        .with_context(|| format!("run debugfs stat /{dir} on {}", image.display()))?;
    let combined = String::from_utf8_lossy(&output.stdout);
    combined
        .split_whitespace()
        .skip_while(|token| !token.starts_with("Size:"))
        .nth(1)
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| anyhow!("debugfs stat /{dir} reported no parsable Size:\n{combined}"))
}

/// Fail closed unless an ext4 fixture directory that is BIG ENOUGH TO BE INDEXED
/// genuinely is (bd-plkzd, generalized for bd-c5210).
///
/// `dir_index` in the superblock feature set only says the filesystem MAY have
/// htrees; it says nothing about whether this directory got one. Asserting the
/// directory itself is the whole point: the fixture defect this guards against
/// was invisible for exactly as long as nobody looked past the feature flag.
///
/// The size precondition is not a loophole, it is the control's correctness. ext4
/// converts a directory to an htree only once it outgrows one block, so a small
/// directory is legitimately unindexed and a real ext4 would leave it that way —
/// measured: a 3-entry directory comes back "Not a hash-indexed directory" whether
/// it was baked by `mke2fs -d` or created through a mount, while a 256-entry one
/// (8192 bytes, two blocks) differs between them. Asserting unconditionally would
/// fail a legitimately small `--operations` run; asserting only above one block
/// makes the check track the actual ext4 rule.
fn ensure_ext4_directory_is_htree_indexed(image: &Path, dir: &str) -> Result<()> {
    let size = debugfs_directory_size(image, dir)?;
    if size <= EXT4_FIXTURE_BLOCK_BYTES {
        // Fits in one block: ext4 would not index it either. Say so out loud, so a
        // silently-skipped control is never mistaken for a passing one.
        eprintln!(
            "note: ext4 /{dir} is {size} bytes (<= one {EXT4_FIXTURE_BLOCK_BYTES}-byte block), \
             so no htree is expected and none is required; the index control does not apply \
             at this --operations count"
        );
        return Ok(());
    }
    let output = Command::new("debugfs")
        .arg("-R")
        .arg(format!("htree_dump /{dir}"))
        .arg(image)
        .output()
        .with_context(|| format!("run debugfs htree_dump on {}", image.display()))?;
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&output.stderr));
    ensure!(
        htree_dump_reports_indexed(&combined),
        "ext4 /{dir} is {size} bytes — past the one-block threshold, so a real ext4 would \
         have built an htree — but it is NOT hash-indexed, so every lookup is an O(N) scan \
         and this row would describe a directory shape no real ext4 filesystem has \
         (bd-plkzd / bd-c5210). debugfs said:\n{combined}"
    );
    Ok(())
}

/// A fixture directory whose entries must be created THROUGH a mount rather than
/// baked in with `mke2fs -d`, because `mke2fs -d` writes linear directory blocks
/// and never builds ext4's htree (bd-plkzd for readdir+stat, bd-c5210 for
/// parallel read).
/// How a large fixture directory's entries are put into the base image.
///
/// This exists to ATTRIBUTE a measurement, not to offer a choice (bd-pb85e).
/// bd-plkzd replaced the baked construction with through-mount seeding because
/// `mke2fs -d` writes linear directory blocks and never builds ext4's htree, and
/// the ext4 readdir+stat row moved ~18% IN FRANKENFS'S FAVOUR across that change.
/// Four things moved at once (fixture, candidate ELF, PGO profile, kernel), so no
/// one can say how much of the 18% the fixture was — and a movement in our own
/// favour is exactly the kind that must not be banked on a confounded comparison.
///
/// Restoring the baked path lets both constructions run in ONE window on ONE ELF,
/// which removes every confounder except the fixture. That is the entire purpose.
///
/// ⛔ `Baked` is KNOWN-UNFAIR and can never produce a bankable row: it is exactly
/// the defect bd-plkzd fixed. The harness therefore fails closed — a baked run is
/// forced to the `BLOCKED_UNFAIR_FIXTURE` verdict regardless of how the numbers
/// come out, so it can be read for attribution and never quoted as a scorecard
/// row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum FixtureConstruction {
    /// Entries created through a kernel mount of the base image, so each
    /// filesystem builds its own native directory index. The only bankable form.
    #[default]
    Seeded,
    /// Entries baked into the host tree so `mke2fs -d` writes them — the
    /// pre-bd-plkzd construction. Measurement-only, never bankable.
    Baked,
}

impl FixtureConstruction {
    const fn label(self) -> &'static str {
        match self {
            Self::Seeded => "seeded",
            Self::Baked => "baked",
        }
    }

    const fn is_bankable(self) -> bool {
        matches!(self, Self::Seeded)
    }

    const fn bankability_reason(self) -> &'static str {
        match self {
            Self::Seeded => "seeded_through_mount",
            Self::Baked => "baked_with_mke2fs_d_known_unfair",
        }
    }
}

fn parse_fixture_construction(value: &str) -> Result<FixtureConstruction> {
    match value {
        "seeded" => Ok(FixtureConstruction::Seeded),
        "baked" => Ok(FixtureConstruction::Baked),
        other => bail!(
            "--fixture-construction must be `seeded` or `baked`, got `{other}`. \
             `baked` restores the pre-bd-plkzd unindexed fixture for ATTRIBUTION ONLY \
             (bd-pb85e) and forces the BLOCKED_UNFAIR_FIXTURE verdict."
        ),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SeededFixture {
    /// `large-directory`: `operations` empty entries (bd-plkzd).
    LargeDirectory,
    /// `parallel-read`: `operations` files of `PARALLEL_READ_FILE_BYTES` carrying
    /// the SAME deterministic per-index payload `write_fixture_file` baked in
    /// before (bd-c5210). The bytes are load-bearing, not incidental —
    /// `parallel_read_batch` folds them into a content digest that four-arm parity
    /// compares, so any change here shows up as a parity failure, not a silent
    /// drift.
    ParallelRead,
}

impl SeededFixture {
    const fn for_workload(workload: Workload) -> Option<Self> {
        match workload {
            Workload::ReaddirStat8 => Some(Self::LargeDirectory),
            Workload::ParallelRead8 | Workload::ParallelRead8ColdCache => Some(Self::ParallelRead),
            _ => None,
        }
    }

    const fn dir_name(self) -> &'static str {
        match self {
            Self::LargeDirectory => "large-directory",
            Self::ParallelRead => "parallel-read",
        }
    }

    fn create_entry(self, parent: &Path, index: usize) -> Result<()> {
        match self {
            Self::LargeDirectory => File::create(parent.join(format!("entry-{index:08}")))
                .map(drop)
                .with_context(|| format!("create large-directory entry {index} through the mount")),
            Self::ParallelRead => write_fixture_file(
                &parent.join(format!("read-{index:06}.bin")),
                PARALLEL_READ_FILE_BYTES,
                index,
            )
            .with_context(|| format!("create parallel-read file {index} through the mount")),
        }
    }
}

/// Create a fixture directory's entries THROUGH a kernel mount of the base image,
/// so each filesystem builds its own native directory index (bd-plkzd, bd-c5210).
///
/// Seeding through the KERNEL rather than through FrankenFS is deliberate: the
/// incumbent is the reference implementation of the on-disk layout, and it keeps
/// the candidate out of fixture construction entirely — otherwise a FrankenFS
/// write defect could shape the very fixture the FrankenFS read arm is then
/// measured on. Runs on the base image BEFORE it is cloned to the arms, so all
/// four arms still measure a byte-identical filesystem.
fn seed_fixture_through_mount(
    kind: FilesystemKind,
    image: &Path,
    fixture: SeededFixture,
    operations: usize,
    interrupted: &AtomicBool,
) -> Result<()> {
    let mount_dir = image
        .parent()
        .ok_or_else(|| anyhow!("base image {} has no parent", image.display()))?
        .join("seed-mnt");
    // bd-seed-mnt: tolerate OUR OWN leftover directory, but never a leftover
    // MOUNT. `fs::create_dir` failed with EEXIST whenever a previous run aborted
    // between creating this directory and removing it, and since the abort paths
    // include every gate refusal, one refused run poisoned every later run on the
    // box. Observed twice in a row: the ext4 phase certified, the btrfs phase
    // then died on `File exists (os error 17)` left by the ext4 phase's own
    // earlier abort. Each occurrence costs a quiet window, which on this host is
    // the scarcest thing there is.
    //
    // Reusing an empty directory is safe and deletes nothing. Reusing a directory
    // that is STILL MOUNTED is not: the seeding writes would land in the old
    // filesystem, and the fixture would be built somewhere other than the image
    // under test. So that case fails loudly, and says what to do about it.
    if mount_dir.exists() {
        let mounts = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
        ensure!(
            !path_is_mounted(&mounts, &mount_dir),
            "seed mountpoint {} is STILL MOUNTED from an earlier run. Seeding into it \
             would write to the old filesystem rather than the image under test. \
             Unmount it and re-run.",
            mount_dir.display()
        );
    }
    fs::create_dir_all(&mount_dir)
        .with_context(|| format!("create seed mountpoint {}", mount_dir.display()))?;

    let options = match kind {
        FilesystemKind::Ext4 => "loop,rw,noatime,nodev,nosuid,data=ordered",
        FilesystemKind::Btrfs => "loop,rw,noatime,nodev,nosuid",
    };
    run_checked(
        Command::new("sudo")
            .args(["-n", "mount", "-t", kind.label(), "-o", options])
            .arg(image)
            .arg(&mount_dir),
        &format!(
            "mount {} to seed the {} fixture",
            kind.label(),
            fixture.dir_name()
        ),
    )?;
    wait_for_mount(&mount_dir, None, interrupted)?;

    let parent = mount_dir.join(fixture.dir_name());
    let seed_result = (0..operations).try_for_each(|index| fixture.create_entry(&parent, index));

    // Unmount before reporting a seeding failure, or the loop device leaks and
    // every later arm inherits a broken scratch dir.
    let synced = seed_result.and_then(|()| {
        run_checked(
            &mut Command::new("sync"),
            "sync after seeding the fixture directory",
        )
    });
    let unmounted = run_checked(
        Command::new("sudo").args(["-n", "umount"]).arg(&mount_dir),
        "unmount fixture seed mount",
    );
    synced?;
    unmounted?;

    Ok(())
}

fn validate_image(kind: FilesystemKind, image: &Path) -> Result<()> {
    match kind {
        FilesystemKind::Ext4 => {
            let status = Command::new("e2fsck")
                .args(["-fn"])
                .arg(image)
                .stdout(Stdio::null())
                .status()
                .with_context(|| format!("run e2fsck on {}", image.display()))?;
            ensure!(
                status.code() == Some(0),
                "e2fsck did not report clean image {}: {status}",
                image.display()
            );
        }
        FilesystemKind::Btrfs => run_checked(
            Command::new("btrfs")
                .args(["check", "--readonly"])
                .arg(image)
                .stdout(Stdio::null()),
            "btrfs check --readonly",
        )?,
    }
    Ok(())
}

/// How many filesystem images this run stages (bd-btrfs-warm-stat-5x-9pxn1).
const fn requested_filesystem_count(requested: RequestedFilesystems) -> u64 {
    match requested {
        RequestedFilesystems::Ext4 | RequestedFilesystems::Btrfs => 1,
        RequestedFilesystems::Both => 2,
    }
}

/// Upper bound on the fixture tree staged on `/data` before it is baked into an
/// image (bd-btrfs-warm-stat-5x-9pxn1).
///
/// `large-directory` creates `operations` EMPTY files, so its cost is one block
/// of metadata each rather than file data; `parallel-read` creates `operations`
/// files of `PARALLEL_READ_FILE_BYTES`. Both are bounded by `operations`, and a
/// workload with no seeded fixture stages nothing. The per-entry figure is
/// rounded up to a full block so the empty-entry case is never underestimated.
fn fixture_tree_bytes(config: &Config) -> u64 {
    const BLOCK_BYTES: u64 = 4096;
    let Some(fixture) = SeededFixture::for_workload(config.workload) else {
        return 0;
    };
    let per_entry = match fixture {
        SeededFixture::LargeDirectory => BLOCK_BYTES,
        SeededFixture::ParallelRead => {
            u64::try_from(PARALLEL_READ_FILE_BYTES).unwrap_or(u64::MAX) + BLOCK_BYTES
        }
    };
    u64::try_from(config.operations)
        .unwrap_or(u64::MAX)
        .saturating_mul(per_entry)
}

/// Free-space floor for a full arm set, as the floor tests pin it.
///
/// Production code computes the image count explicitly (see
/// [`required_free_bytes_with_images`]) because `--fixture-only` stages one image
/// per filesystem instead of the arm set, so this wrapper is only reached from
/// tests now.
#[cfg(test)]
fn required_free_bytes(config: &Config) -> Result<u64> {
    required_free_bytes_with_images(config, IMAGES_PER_FILESYSTEM)
}

/// Free bytes `/data` must have before this configuration may start
/// (bd-btrfs-warm-stat-5x-9pxn1).
///
/// Derived rather than fixed, so the guard tracks the run: see
/// [`ABSOLUTE_FREE_RESERVE_BYTES`] for why a flat constant was wrong in both
/// directions. Saturating throughout — an overflow here must fail CLOSED (an
/// unreachably large floor), never wrap to a small one.
///
/// `--fixture-only` stages one base image per filesystem instead of the full arm
/// set, so it must not be held to the arm-set floor it never fills.
fn required_free_bytes_with_images(config: &Config, images_per_filesystem: u64) -> Result<u64> {
    let image_bytes = config
        .image_size_mib
        .checked_mul(1024 * 1024)
        .ok_or_else(|| anyhow!("image byte count overflow"))?;
    let staged = requested_filesystem_count(config.filesystems)
        .saturating_mul(images_per_filesystem)
        .saturating_mul(image_bytes)
        .saturating_add(fixture_tree_bytes(config));
    Ok(staged
        .saturating_mul(SCRATCH_SAFETY_FACTOR)
        .saturating_add(ABSOLUTE_FREE_RESERVE_BYTES))
}

fn clone_images(
    kind: FilesystemKind,
    base: &Path,
    run_dir: &Path,
    arms: &[Arm],
) -> Result<BTreeMap<Arm, PathBuf>> {
    let expected_sha = file_sha256(base)?;
    let image_dir = scratch_image_dir(run_dir)?;
    fs::create_dir_all(&image_dir)
        .with_context(|| format!("create image directory {}", image_dir.display()))?;
    let mut images = BTreeMap::new();
    for &arm in arms {
        let path = image_dir.join(format!("{}.{}.img", kind.label(), arm.label()));
        fs::copy(base, &path)
            .with_context(|| format!("clone {} to {}", base.display(), path.display()))?;
        sync_image(&path)?;
        let actual_sha = file_sha256(&path)?;
        ensure!(
            actual_sha == expected_sha,
            "image clone digest mismatch for {}",
            path.display()
        );
        images.insert(arm, path);
    }
    Ok(images)
}

fn scratch_image_dir(run_dir: &Path) -> Result<PathBuf> {
    run_dir
        .parent()
        .map(|parent| parent.join("images"))
        .ok_or_else(|| anyhow!("artifact run directory has no scratch parent"))
}

fn mountinfo_unescape(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && index + 3 < bytes.len()
            && bytes[index + 1..=index + 3].iter().all(u8::is_ascii_digit)
        {
            let octal = (bytes[index + 1] - b'0') * 64
                + (bytes[index + 2] - b'0') * 8
                + (bytes[index + 3] - b'0');
            output.push(octal);
            index += 4;
        } else {
            output.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn option_set(value: &str) -> BTreeSet<String> {
    value
        .split(',')
        .filter(|option| !option.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_mountinfo_line(line: &str) -> Result<MountInfo> {
    let (left, right) = line
        .split_once(" - ")
        .ok_or_else(|| anyhow!("mountinfo row has no separator"))?;
    let left_fields: Vec<&str> = left.split_ascii_whitespace().collect();
    let right_fields: Vec<&str> = right.split_ascii_whitespace().collect();
    ensure!(
        left_fields.len() >= 6 && right_fields.len() >= 3,
        "mountinfo row is too short"
    );
    Ok(MountInfo {
        major_minor: left_fields[2].to_owned(),
        root: mountinfo_unescape(left_fields[3]),
        mountpoint: PathBuf::from(mountinfo_unescape(left_fields[4])),
        mount_options: option_set(left_fields[5]),
        filesystem_type: right_fields[0].to_owned(),
        source: mountinfo_unescape(right_fields[1]),
        super_options: option_set(right_fields[2]),
    })
}

fn is_fuse_mountinfo_type(filesystem_type: &str) -> bool {
    matches!(filesystem_type, "fuse" | "fuse.ffs")
}

fn find_mount(mountpoint: &Path) -> Result<Option<MountInfo>> {
    let target = fs::canonicalize(mountpoint)
        .with_context(|| format!("canonicalize mountpoint {}", mountpoint.display()))?;
    let file = File::open("/proc/self/mountinfo").context("open /proc/self/mountinfo")?;
    for line in BufReader::new(file).lines() {
        let line = line.context("read /proc/self/mountinfo")?;
        let parsed = parse_mountinfo_line(&line)?;
        if parsed.mountpoint == target {
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

fn wait_for_mount(
    mountpoint: &Path,
    mut child: Option<&mut Child>,
    interrupted: &AtomicBool,
) -> Result<MountInfo> {
    let deadline = Instant::now() + MOUNT_READY_TIMEOUT;
    loop {
        ensure!(
            !interrupted.load(Ordering::Relaxed),
            "interrupted while waiting for mount"
        );
        if let Some(info) = find_mount(mountpoint)? {
            fs::metadata(mountpoint)
                .with_context(|| format!("stat ready mount {}", mountpoint.display()))?;
            return Ok(info);
        }
        if let Some(process) = child.as_deref_mut()
            && let Some(status) = process.try_wait().context("poll FUSE mount process")?
        {
            bail!("FUSE mount process exited before readiness: {status}");
        }
        ensure!(
            Instant::now() < deadline,
            "mount readiness timed out at {}",
            mountpoint.display()
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn assert_common_mount_options(info: &MountInfo, label: &str, read_write: bool) -> Result<()> {
    let access = if read_write { "rw" } else { "ro" };
    for required in [access, "noatime", "nodev", "nosuid"] {
        ensure!(
            info.mount_options.contains(required) || info.super_options.contains(required),
            "{label} mount missing required option {required}: mount={:?} super={:?}",
            info.mount_options,
            info.super_options
        );
    }
    let forbidden = if read_write { "ro" } else { "rw" };
    ensure!(
        !info.mount_options.contains(forbidden) && !info.super_options.contains(forbidden),
        "{label} unexpectedly reports {forbidden} mount options"
    );
    Ok(())
}

fn loop_backing_path(info: &MountInfo) -> Result<PathBuf> {
    let loop_name = Path::new(&info.source)
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            anyhow!(
                "kernel source has no UTF-8 loop device name: {}",
                info.source
            )
        })?;
    let loop_index = loop_name
        .strip_prefix("loop")
        .ok_or_else(|| anyhow!("kernel source is not a loop device: {}", info.source))?;
    ensure!(
        !loop_index.is_empty() && loop_index.bytes().all(|byte| byte.is_ascii_digit()),
        "kernel source has invalid loop device name: {}",
        info.source
    );
    let path = PathBuf::from("/sys/class/block")
        .join(loop_name)
        .join("loop/backing_file");
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("read loop backing file {}", path.display()))?;
    let trimmed = raw.trim();
    let absolute = if trimmed.starts_with('/') {
        PathBuf::from(trimmed)
    } else {
        PathBuf::from("/").join(trimmed)
    };
    fs::canonicalize(&absolute)
        .with_context(|| format!("canonicalize loop backing file {}", absolute.display()))
}

fn mount_kernel(
    kind: FilesystemKind,
    arm: Arm,
    image: &Path,
    mountpoint: &Path,
    read_write: bool,
    interrupted: &AtomicBool,
) -> Result<MountedArm> {
    fs::create_dir(mountpoint)
        .with_context(|| format!("create kernel mountpoint {}", mountpoint.display()))?;
    let canonical_mountpoint = fs::canonicalize(mountpoint)
        .with_context(|| format!("canonicalize mountpoint {}", mountpoint.display()))?;
    let expected_image = fs::canonicalize(image)
        .with_context(|| format!("canonicalize image {}", image.display()))?;
    let options = match (kind, read_write) {
        (FilesystemKind::Ext4, false) => "loop,ro,noload,noatime,nodev,nosuid",
        (FilesystemKind::Ext4, true) => "loop,rw,noatime,nodev,nosuid,data=ordered",
        (FilesystemKind::Btrfs, false) => "loop,ro,noatime,nodev,nosuid",
        (FilesystemKind::Btrfs, true) => "loop,rw,noatime,nodev,nosuid",
    };
    run_checked(
        Command::new("sudo")
            .args(["-n", "mount", "-t", kind.label(), "-o", options])
            .arg(image)
            .arg(mountpoint),
        &format!("mount kernel {}", kind.label()),
    )?;
    let info = wait_for_mount(mountpoint, None, interrupted)?;
    let mounted = MountedArm {
        arm,
        mountpoint: canonical_mountpoint,
        image: expected_image,
        mount_info: info,
        kind: MountedArmKind::Kernel,
        // `mount -o loop` attaches and `umount` detaches this one implicitly.
        loop_device: None,
        backing_mount: None,
    };
    mounted.register_live();
    assert_common_mount_options(&mounted.mount_info, arm.label(), read_write)?;
    ensure!(
        mounted.mount_info.filesystem_type == kind.label(),
        "{} incumbent identity mismatch: expected {}, observed {}",
        arm.label(),
        kind.label(),
        mounted.mount_info.filesystem_type
    );
    ensure!(
        mounted.mount_info.source.starts_with("/dev/loop"),
        "{} incumbent source is not a loop device: {}",
        arm.label(),
        mounted.mount_info.source
    );
    ensure!(
        loop_backing_path(&mounted.mount_info)? == mounted.image,
        "{} loop device does not reference its declared image",
        arm.label()
    );
    Ok(mounted)
}

/// What a daemon that never reported its effective knobs is recorded as.
///
/// Never an empty string and never a plausible-looking knob list: a reader must
/// be able to tell "this ELF predates knob self-reporting" from "these were the
/// knobs", because the second would be a fabricated observation.
const UNREPORTED_RUNTIME_KNOBS: &str = "unreported_by_this_elf";

fn parse_mount_self_report(
    log_path: &Path,
    knobs_required: bool,
    allow_non_pgo: bool,
) -> Result<FfsMountSelfReport> {
    let content = fs::read_to_string(log_path)
        .with_context(|| format!("read FUSE mount log {}", log_path.display()))?;
    let binary_sha256 = unique_prefixed_line(
        &content,
        "mount_bench_evidence,binary_sha256=",
        "FUSE mount executing ELF SHA-256",
    )?
    .to_owned();
    ensure!(
        is_sha256(&binary_sha256),
        "invalid FUSE mount ELF SHA-256: {binary_sha256}"
    );
    let pgo_profile_sha256 = unique_prefixed_line(
        &content,
        "mount_build_profile,pgo_profile_sha256=",
        "FUSE mount PGO profile SHA-256",
    )?
    .to_owned();
    ensure!(
        is_sha256(&pgo_profile_sha256)
            || (allow_non_pgo && pgo_profile_sha256 == NON_PGO_PROFILE_SENTINEL),
        "FUSE mount is not running a PGO production build: {pgo_profile_sha256}"
    );
    // A daemon that cannot report which knob values it actually resolved must
    // never be an arm of a candidate-vs-candidate comparison: an ELF too old to
    // emit the line is exactly the bd-d9378 failure this evidence exists to
    // catch, where the requested override reached nothing the ELF reads. A
    // single-configuration run has no divergence to prove, so it may mount such
    // an ELF — the only way a historical build can be re-measured at all — and
    // records the absence instead of a knob list.
    let runtime_knobs = if let Some(knobs) = optional_prefixed_line(
        &content,
        "mount_candidate_knobs,",
        "FUSE mount effective runtime knobs",
    )? {
        knobs.to_owned()
    } else {
        ensure!(
            !knobs_required,
            "FUSE mount effective runtime knobs was not reported: this ELF predates knob \
             self-reporting, so it cannot be an arm of a candidate-vs-candidate comparison"
        );
        UNREPORTED_RUNTIME_KNOBS.to_owned()
    };
    // The xattr switch resolves INSIDE the mount, after the knob line above has
    // already been printed, so the daemon reports it separately and it is folded
    // in here (bd-ha71t). It has to be part of `runtime_knobs` rather than a
    // field of its own because that is the string `candidate_knob_divergence`
    // compares: left out, an `FFS_FUSE_XATTR_NO_SUPPORT` A/B resolves identical
    // knob lines and fails closed as "the override never reached a knob this ELF
    // reads" — which was true of the harness, not of the ELF.
    let runtime_knobs = if let Some(xattr) = optional_prefixed_line(
        &content,
        "mount_candidate_xattr,",
        "FUSE mount resolved xattr suppression",
    )? {
        // Appended, not substituted: an arm still has to agree with its replica
        // on every OTHER knob too.
        format!("{runtime_knobs},{xattr}")
    } else {
        // Absent means an ELF from before this line existed. That is only fatal
        // for a candidate-vs-candidate run, and it is the same fail-closed rule
        // the knob line itself uses.
        ensure!(
            !knobs_required,
            "FUSE mount resolved xattr suppression was not reported: this ELF predates \
             xattr-suppression self-reporting, so a candidate-vs-candidate comparison \
             could not tell an ACTIVE suppression from a REFUSED one"
        );
        runtime_knobs
    };
    // bd-t0xoq's capability short-circuit is a SECOND, independent switch: the
    // suppression above tells the kernel to stop probing, while this answers the
    // probes that still arrive without reading the inode. It carries its own
    // prefix precisely because two lines under one prefix cannot be
    // disambiguated -- reporting both through `mount_candidate_xattr,` is what
    // made every mounted run die on "was reported more than once" before it
    // measured anything.
    //
    // Folded into `runtime_knobs` for the same reason the xattr line is: that
    // string is what `candidate_knob_divergence` compares, and a bd-t0xoq A/B
    // that left it out would resolve identical knob lines and fail closed as
    // "the override never reached a knob this ELF reads".
    //
    // Absent is tolerated rather than fatal: an ELF built before bd-t0xoq has no
    // such line, and that is a fact about the binary, not a broken log.
    let runtime_knobs = match optional_prefixed_line(
        &content,
        "mount_candidate_shortcircuit,",
        "FUSE mount capability short-circuit",
    )? {
        Some(shortcircuit) => format!("{runtime_knobs},{shortcircuit}"),
        None => runtime_knobs,
    };
    Ok(FfsMountSelfReport {
        identity: FfsBinaryIdentity {
            binary_sha256,
            pgo_profile_sha256,
        },
        runtime_knobs,
    })
}

fn mount_dispatch_metric_value<'a>(payload: &'a str, name: &str) -> Result<&'a str> {
    let mut values = payload
        .split(',')
        .filter_map(|field| field.split_once('='))
        .filter_map(|(key, value)| (key == name).then_some(value));
    let value = values
        .next()
        .ok_or_else(|| anyhow!("FUSE dispatch metrics omitted {name}"))?;
    ensure!(
        values.next().is_none(),
        "FUSE dispatch metrics reported {name} more than once"
    );
    Ok(value)
}

fn parse_mount_dispatch_metrics(
    log_path: &Path,
    expected_filesystem: FilesystemKind,
) -> Result<Option<FfsDispatchMetrics>> {
    let content = fs::read_to_string(log_path)
        .with_context(|| format!("read FUSE mount log {}", log_path.display()))?;
    let Some(payload) =
        optional_prefixed_line(&content, "mount_dispatch_metrics,", "FUSE dispatch metrics")?
    else {
        return Ok(None);
    };
    ensure!(
        mount_dispatch_metric_value(payload, "filesystem")? == expected_filesystem.label(),
        "FUSE dispatch metrics filesystem does not match mounted image"
    );
    let parse = |name| {
        mount_dispatch_metric_value(payload, name)?
            .parse::<u64>()
            .with_context(|| format!("parse FUSE dispatch metric {name}"))
    };
    // Absent -> None, NOT 0. An older daemon simply does not emit these, and a
    // defaulted zero would be indistinguishable from a real measurement of zero.
    let parse_optional = |name: &str| -> Option<u64> {
        mount_dispatch_metric_value(payload, name)
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
    };
    Ok(Some(FfsDispatchMetrics {
        getattr_dispatch_count: parse("getattr_dispatch_count")?,
        getattr_dispatch_nanos: parse("getattr_dispatch_nanos")?,
        getxattr_dispatch_count: parse("getxattr_dispatch_count")?,
        getxattr_request_count: parse("getxattr_request_count")?,
        getxattr_dispatch_nanos: parse("getxattr_dispatch_nanos")?,
        lookup_dispatch_count: parse("lookup_dispatch_count")?,
        lookup_dispatch_nanos: parse("lookup_dispatch_nanos")?,
        readdir_dispatch_count: parse("readdir_dispatch_count")?,
        readdir_dispatch_nanos: parse("readdir_dispatch_nanos")?,
        mutation_dispatch_count: parse_optional("mutation_dispatch_count"),
        mutation_dispatch_nanos: parse_optional("mutation_dispatch_nanos"),
        other_dispatch_count: parse_optional("other_dispatch_count"),
        other_dispatch_nanos: parse_optional("other_dispatch_nanos"),
        handler_total_count: parse_optional("handler_total_count"),
        handler_total_nanos: parse_optional("handler_total_nanos"),
    }))
}

/// The invoking user's numeric uid, for chowning a loop node the daemon must open.
///
/// Read from `id -u` rather than a libc call: this binary is `#![forbid(unsafe_code)]`
/// and `getuid()` would need an FFI hop for a value a subprocess reports exactly.
fn whoami_uid() -> String {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map_or_else(
            || "1000".to_owned(),
            |o| String::from_utf8_lossy(&o.stdout).trim().to_owned(),
        )
}

/// Resolve the `FFS_AUTO_UNMOUNT` value for a FUSE arm (`bd-jlkk8`).
///
/// Classic FUSE arms keep `FFS_AUTO_UNMOUNT=0` because the harness unmounts its
/// own arms, while FUSE-over-`io_uring` requires `auto_unmount=1` (otherwise
/// Linux rejects the mount with `EINVAL`). Uses `.rfind` so last-assignment-wins
/// semantics match POSIX / Rust `Command::env`.
fn auto_unmount_for_candidate_env(candidate_env: &[(String, String)]) -> &'static str {
    let wants_io_uring = candidate_env
        .iter()
        .rfind(|(key, _)| key == "FFS_FUSE_IO_URING")
        .is_some_and(|(_, value)| ffs_fuse::io_uring_config::enabled_from_value(Some(value)));
    if wants_io_uring { "1" } else { "0" }
}

struct FuseMountSpec<'a> {
    kind: FilesystemKind,
    expected_identity: &'a FfsBinaryIdentity,
    arm: Arm,
    image: &'a Path,
    mountpoint: &'a Path,
    fuse_cpus: &'a [usize],
}

// Keep the lifecycle linear: every identity check must remain visibly between
// daemon spawn and the cleanup guard that owns it.
#[allow(clippy::too_many_lines)]
fn mount_fuse(
    config: &Config,
    spec: &FuseMountSpec<'_>,
    interrupted: &AtomicBool,
) -> Result<MountedArm> {
    let FuseMountSpec {
        kind,
        expected_identity,
        arm,
        image,
        mountpoint,
        fuse_cpus,
    } = *spec;
    fs::create_dir(mountpoint)
        .with_context(|| format!("create FUSE mountpoint {}", mountpoint.display()))?;
    let canonical_mountpoint = fs::canonicalize(mountpoint)
        .with_context(|| format!("canonicalize mountpoint {}", mountpoint.display()))?;
    let canonical_image = fs::canonicalize(image)
        .with_context(|| format!("canonicalize image {}", image.display()))?;

    let reference_arm = matches!(arm, Arm::CandidateBA | Arm::CandidateBB)
        .then(|| config.reference_arm())
        .flatten();

    // bd-w2u82: optionally put a FrankenFS arm behind a loop device so it
    // crosses the same block layer the kernel arm always does. Reference arms
    // (`passthrough` / `null`) mount a private kernel backing/seed mount
    // instead, so they never attach a second loop device directly here.
    let fuse_loop_device: Option<String> = if reference_arm.is_none() && config.fuse_transport_loop
    {
        let attach = Command::new("sudo")
            .args(["-n", "losetup", "--find", "--show"])
            .arg(&canonical_image)
            .output()
            .with_context(|| format!("losetup {}", canonical_image.display()))?;
        ensure!(
            attach.status.success(),
            "losetup failed for {}: {}",
            canonical_image.display(),
            String::from_utf8_lossy(&attach.stderr).trim()
        );
        let device = String::from_utf8_lossy(&attach.stdout).trim().to_owned();
        ensure!(!device.is_empty(), "losetup returned no device path");
        // The daemon runs unprivileged; the loop node is root:disk.
        let chown = Command::new("sudo")
            .args([
                "-n",
                "chown",
                &std::env::var("UID").unwrap_or_else(|_| whoami_uid()),
                &device,
            ])
            .status()
            .with_context(|| format!("chown {device}"))?;
        ensure!(chown.success(), "chown failed for {device}: {chown}");
        Some(device)
    } else {
        None
    };

    // bd-risyk: prepare the backing host directory for pure-transport reference
    // arms. `passthrough` owns a live private kernel mount of `image` for the
    // lifetime of the arm; `null` mounts a temporary read-only kernel seed
    // mount that is unmounted immediately after `wait_for_mount` confirms the
    // in-memory tree is seeded and serving.
    let (mut backing_mount, mut temp_seed_mount, daemon_source): (
        Option<MountedArm>,
        Option<MountedArm>,
        PathBuf,
    ) = match reference_arm {
        None => (
            None,
            None,
            fuse_loop_device
                .as_deref()
                .map_or_else(|| canonical_image.clone(), PathBuf::from),
        ),
        Some(ReferenceArm::Passthrough) => {
            let backing_dir = mountpoint.with_extension("backing");
            let backing = mount_kernel(
                kind,
                arm,
                &canonical_image,
                &backing_dir,
                config.workload.is_mutating(),
                interrupted,
            )
            .with_context(|| {
                format!(
                    "mount private kernel backing directory for {} passthrough arm",
                    arm.label()
                )
            })?;
            let source = backing.mountpoint.clone();
            (Some(backing), None, source)
        }
        Some(ReferenceArm::Null) => {
            let seed_dir = mountpoint.with_extension("seed");
            let seed = mount_kernel(kind, arm, &canonical_image, &seed_dir, false, interrupted)
                .with_context(|| {
                    format!(
                        "mount temporary read-only kernel seed directory for {} null arm",
                        arm.label()
                    )
                })?;
            let source = seed.mountpoint.clone();
            (None, Some(seed), source)
        }
    };

    let stdout_log = mountpoint.with_extension("stdout.log");
    let stderr_log = mountpoint.with_extension("stderr.log");
    let stdout = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&stdout_log)
        .with_context(|| format!("create {}", stdout_log.display()))?;
    let stderr = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&stderr_log)
        .with_context(|| format!("create {}", stderr_log.display()))?;
    let cpu_list = fuse_cpus
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let candidate_env = config.arm_env(arm).to_vec();
    let auto_unmount = auto_unmount_for_candidate_env(&candidate_env);
    let subcommand = reference_arm.map_or("mount", ReferenceArm::cli_subcommand);
    let mut command = Command::new("taskset");
    command
        .args(["-c", &cpu_list])
        .arg(&config.ffs_cli)
        .arg(subcommand);
    apply_fuse_dispatch_workers(&mut command, config.fuse_workers);
    for (key, value) in &candidate_env {
        command.env(key, value);
    }
    if config.workload.is_mutating() {
        command.arg("--rw");
    }
    command
        .arg("--btrfs-verify-data-on-read")
        .arg(config.btrfs_verify_data_on_read.to_string());
    let mut child = command
        .arg("--no-background-scrub")
        .arg(&daemon_source)
        .arg(mountpoint)
        .env("FFS_AUTO_UNMOUNT", auto_unmount)
        .env("FFS_MOUNT_BENCH_EVIDENCE", "1")
        .env("RUST_LOG", "off")
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .with_context(|| format!("spawn FrankenFS FUSE arm {}", arm.label()))?;
    let wait_res = wait_for_mount(mountpoint, Some(&mut child), interrupted);
    // Always tear down the temporary `null` seed mount right after readiness
    // (or failure) so zero extra kernel/loop mounts remain during timed runs.
    let seed_unmount = temp_seed_mount.as_mut().map(MountedArm::unmount);
    let info = match wait_res {
        Ok(info) => info,
        Err(err) => {
            if let Some(mut backing) = backing_mount.take() {
                let _ = backing.unmount();
            }
            let log = fs::read_to_string(&stderr_log).unwrap_or_default();
            return Err(err)
                .with_context(|| format!("wait for {} FUSE mount; stderr={log}", arm.label()));
        }
    };
    if let Some(res) = seed_unmount {
        res.with_context(|| format!("unmount temporary null seed for {}", arm.label()))?;
    }
    let mut mounted = MountedArm {
        arm,
        mountpoint: canonical_mountpoint,
        image: canonical_image,
        mount_info: info,
        kind: MountedArmKind::Fuse {
            child,
            stdout_log,
            stderr_log,
            self_reported_sha256: String::new(),
            proc_exe_sha256: String::new(),
            pgo_profile_sha256: String::new(),
            runtime_knobs: String::new(),
            candidate_env,
        },
        loop_device: fuse_loop_device,
        backing_mount: backing_mount.map(Box::new),
    };
    mounted.register_live();
    assert_common_mount_options(
        &mounted.mount_info,
        arm.label(),
        config.workload.is_mutating(),
    )?;
    // Linux mountinfo may expose the requested FUSE subtype (`fuse.ffs`) or
    // collapse it to the generic `fuse` type. Exact source, child PID/ELF,
    // in-process SHA/PGO, image, and option checks below remain mandatory.
    ensure!(
        is_fuse_mountinfo_type(&mounted.mount_info.filesystem_type),
        "{} FUSE identity mismatch: expected fuse or fuse.ffs, observed {}",
        arm.label(),
        mounted.mount_info.filesystem_type
    );
    ensure!(
        mounted.mount_info.source == "frankenfs",
        "{} FUSE source mismatch: expected frankenfs, observed {}",
        arm.label(),
        mounted.mount_info.source
    );
    ensure!(
        !mounted.mount_info.mount_options.contains("writeback_cache")
            && !mounted.mount_info.super_options.contains("writeback_cache"),
        "{} unexpectedly enabled FUSE writeback_cache",
        arm.label()
    );
    let (child_id, stderr_log) = match &mounted.kind {
        MountedArmKind::Fuse {
            child, stderr_log, ..
        } => (child.id(), stderr_log.clone()),
        MountedArmKind::Kernel => unreachable!("constructed FUSE mount"),
    };
    let self_report = parse_mount_self_report(
        &stderr_log,
        config.compares_candidates(),
        config.allow_non_pgo_candidate,
    )?;
    let proc_exe_sha256 = file_sha256(&PathBuf::from(format!("/proc/{child_id}/exe")))
        .with_context(|| format!("hash mapped FUSE executable for pid {child_id}"))?;
    ensure!(
        self_report.identity.binary_sha256 == proc_exe_sha256,
        "{} self-reported ELF differs from /proc/{child_id}/exe",
        arm.label(),
    );
    ensure!(
        &self_report.identity == expected_identity,
        "{} runtime daemon identity differs from the v3+PGO preflight",
        arm.label()
    );
    let MountedArmKind::Fuse {
        self_reported_sha256: reported,
        proc_exe_sha256: mapped,
        pgo_profile_sha256: pgo,
        runtime_knobs: knobs,
        ..
    } = &mut mounted.kind
    else {
        unreachable!("constructed FUSE mount");
    };
    *reported = self_report.identity.binary_sha256;
    *mapped = proc_exe_sha256;
    *pgo = self_report.identity.pgo_profile_sha256;
    *knobs = self_report.runtime_knobs;
    Ok(mounted)
}

/// Proof that the two candidate configurations are what the run claims.
///
/// The estimator's whole value comes from both arms executing one ELF and
/// differing only by a runtime knob. Two ways that can silently fail: the
/// replicas of one configuration disagree with each other (then the "A/A" null
/// is not a null), or the two configurations agree (then a supposed A/B is
/// measuring nothing — the bd-d9378 failure, where the ELF predated the flag
/// and ignored it). Both are checked against what the daemons resolved, not
/// against what the harness intended.
fn candidate_knob_divergence(
    mounts: &[MountedArm],
    configurations_differ: bool,
) -> Result<(String, String)> {
    let knobs_for = |arms: &[Arm], label: &str| -> Result<String> {
        let reported: BTreeSet<String> = mounts
            .iter()
            .filter(|mount| arms.contains(&mount.arm))
            .filter_map(|mount| match &mount.kind {
                MountedArmKind::Fuse { runtime_knobs, .. } => Some(runtime_knobs.clone()),
                MountedArmKind::Kernel => None,
            })
            .collect();
        ensure!(
            reported.len() == 1,
            "candidate {label} replicas reported different effective runtime knobs: {reported:?}"
        );
        reported
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("candidate {label} reported no runtime knobs"))
    };
    let candidate_a = knobs_for(&CANDIDATE_A_ARMS, "A")?;
    let candidate_b = knobs_for(&CANDIDATE_B_ARMS, "B")?;
    if configurations_differ {
        ensure!(
            candidate_a != candidate_b,
            "the two candidate configurations resolved IDENTICAL runtime knobs ({candidate_a}); \
             the requested override never reached a knob this ELF reads, so the run would compare \
             a configuration against itself"
        );
    } else {
        ensure!(
            candidate_a == candidate_b,
            "the candidate A/A null control resolved DIFFERENT runtime knobs: {candidate_a} vs \
             {candidate_b}"
        );
    }
    Ok((candidate_a, candidate_b))
}

fn apply_fuse_dispatch_workers(command: &mut Command, fuse_workers: Option<usize>) {
    if let Some(fuse_workers) = fuse_workers {
        command.env("FFS_FUSE_WORKERS", fuse_workers.to_string());
    }
}

fn parity_witness(path: &Path) -> Result<ParityWitness> {
    let metadata = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    Ok(ParityWitness {
        file_sha256: file_sha256(path)?,
        len: metadata.len(),
        mode: metadata.mode(),
        uid: metadata.uid(),
        gid: metadata.gid(),
        nlink: metadata.nlink(),
    })
}

fn tree_witness(root: &Path) -> Result<TreeWitness> {
    let mut hasher = Sha256::new();
    let mut pending = vec![root.to_path_buf()];
    let mut entries = 0_u64;
    let mut regular_files = 0_u64;
    let mut directories = 0_u64;
    let mut bytes = 0_u64;
    let mut buffer = vec![0_u8; 128 * 1024];
    while let Some(path) = pending.pop() {
        if path != root && path.file_name().is_some_and(|name| name == "lost+found") {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("tree parity metadata {}", path.display()))?;
        let relative = path
            .strip_prefix(root)
            .with_context(|| format!("tree parity path escaped root: {}", path.display()))?;
        hasher.update(relative.as_os_str().as_bytes());
        hasher.update([0]);
        hasher.update(metadata.mode().to_le_bytes());
        hasher.update(metadata.uid().to_le_bytes());
        hasher.update(metadata.gid().to_le_bytes());
        hasher.update(metadata.nlink().to_le_bytes());
        entries = entries.saturating_add(1);
        if metadata.is_dir() {
            // Directory st_size is an implementation-specific allocation detail:
            // ext4 legitimately retains grown directory blocks after unlink.
            directories = directories.saturating_add(1);
            let mut children = fs::read_dir(&path)
                .with_context(|| format!("tree parity readdir {}", path.display()))?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<std::io::Result<Vec<_>>>()
                .with_context(|| format!("tree parity collect {}", path.display()))?;
            children.sort_by(|left, right| {
                left.as_os_str()
                    .as_bytes()
                    .cmp(right.as_os_str().as_bytes())
            });
            pending.extend(children.into_iter().rev());
        } else if metadata.is_file() {
            hasher.update(metadata.len().to_le_bytes());
            regular_files = regular_files.saturating_add(1);
            bytes = bytes.saturating_add(metadata.len());
            let mut file = File::open(&path)
                .with_context(|| format!("tree parity open {}", path.display()))?;
            loop {
                let read = file
                    .read(&mut buffer)
                    .with_context(|| format!("tree parity read {}", path.display()))?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
            }
        } else {
            bail!(
                "tree parity fixture contains unsupported non-file entry {}",
                path.display()
            );
        }
        hasher.update([0xFF]);
    }
    Ok(TreeWitness {
        sha256: hex::encode(hasher.finalize()),
        entries,
        regular_files,
        directories,
        bytes,
    })
}

fn bulk_durable_sequence_byte(sequence: usize) -> u8 {
    u8::try_from(((sequence % 251) * 37 + 113) % 251).expect("bulk durable sequence byte fits u8")
}

fn durable_write_witness(
    root: &Path,
    file_name: &str,
    expected_bytes: usize,
    expected_uniform_byte: Option<u8>,
) -> Result<BulkDurableWriteWitness> {
    let path = root.join(file_name);
    let mut file = File::open(&path)
        .with_context(|| format!("open bulk durable witness {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("stat bulk durable witness {}", path.display()))?;
    let expected_bytes_u64 =
        u64::try_from(expected_bytes).context("bulk durable witness length does not fit u64")?;
    ensure!(
        metadata.len() == expected_bytes_u64,
        "bulk durable witness length is {}, expected {expected_bytes}",
        metadata.len()
    );
    let mut hasher = Sha256::new();
    let mut total_read = 0_usize;
    let mut buffer = vec![0_u8; 128 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("read bulk durable witness {}", path.display()))?;
        if read == 0 {
            break;
        }
        if let Some(expected) = expected_uniform_byte {
            ensure!(
                buffer[..read].iter().all(|byte| *byte == expected),
                "bulk durable witness contains a byte other than {expected}"
            );
        }
        hasher.update(&buffer[..read]);
        total_read = total_read.saturating_add(read);
    }
    ensure!(
        total_read == expected_bytes,
        "bulk durable witness read {total_read} bytes, expected {expected_bytes}"
    );
    Ok(BulkDurableWriteWitness {
        sha256: hex::encode(hasher.finalize()),
        bytes: metadata.len(),
        uniform_byte: expected_uniform_byte,
    })
}

fn bulk_durable_write_witness(
    root: &Path,
    expected_bytes: usize,
    expected_uniform_byte: Option<u8>,
) -> Result<BulkDurableWriteWitness> {
    durable_write_witness(
        root,
        BULK_DURABLE_FILE,
        expected_bytes,
        expected_uniform_byte,
    )
}

fn direct_durable_write_witness(
    root: &Path,
    expected_bytes: usize,
    expected_uniform_byte: Option<u8>,
) -> Result<BulkDurableWriteWitness> {
    durable_write_witness(
        root,
        DIRECT_DURABLE_FILE,
        expected_bytes,
        expected_uniform_byte,
    )
}

fn durable_write_witness_for_workload(
    workload: Workload,
    root: &Path,
    expected_bytes: usize,
    expected_uniform_byte: Option<u8>,
) -> Result<BulkDurableWriteWitness> {
    match workload {
        Workload::BulkDurableWrite => {
            bulk_durable_write_witness(root, expected_bytes, expected_uniform_byte)
        }
        Workload::DirectDurableWrite => {
            direct_durable_write_witness(root, expected_bytes, expected_uniform_byte)
        }
        _ => unreachable!("only durable overwrite workloads have durable-write witnesses"),
    }
}

fn list_xattr_names(path: &Path) -> Result<Vec<Vec<u8>>> {
    let mut names = xattr::list(path)
        .with_context(|| format!("list xattrs for {}", path.display()))?
        .map(OsStringExt::into_vec)
        .collect::<Vec<_>>();
    names.sort();
    Ok(names)
}

fn required_xattr(path: &Path, name: &str) -> Result<Vec<u8>> {
    xattr::get(path, name)
        .with_context(|| format!("get xattr {name} from {}", path.display()))?
        .ok_or_else(|| anyhow!("required xattr {name} absent from {}", path.display()))
}

fn hash_length_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(bytes);
}

fn xattr_witness(root: &Path) -> Result<XattrWitness> {
    let inline_path = root.join(XATTR_INLINE_FILE);
    let external_path = root.join(XATTR_EXTERNAL_FILE);
    let many_path = root.join(XATTR_MANY_FILE);
    let inline_value = required_xattr(&inline_path, XATTR_INLINE_NAME)?;
    let external_value = required_xattr(&external_path, XATTR_EXTERNAL_NAME)?;
    let absent_lookup_none = xattr::get(&inline_path, XATTR_ABSENT_NAME)
        .with_context(|| format!("get absent xattr from {}", inline_path.display()))?
        .is_none();
    let single_names = list_xattr_names(&inline_path)?;
    let many_names = list_xattr_names(&many_path)?;
    let expected_many_names = (0..XATTR_MANY_NAMES)
        .map(|index| xattr_many_name(index).into_bytes())
        .collect::<Vec<_>>();
    ensure!(
        inline_value == XATTR_INLINE_VALUE,
        "inline xattr value differs from fixture contract"
    );
    ensure!(
        external_value == xattr_external_value(),
        "external-block xattr value differs from fixture contract"
    );
    ensure!(
        absent_lookup_none,
        "absent xattr lookup unexpectedly returned a value"
    );
    ensure!(
        single_names == [XATTR_INLINE_NAME.as_bytes().to_vec()],
        "single-name xattr list differs from fixture contract: {single_names:?}"
    );
    ensure!(
        many_names == expected_many_names,
        "{XATTR_MANY_NAMES}-name xattr list differs from fixture contract"
    );

    let mut hasher = Sha256::new();
    hash_length_prefixed(&mut hasher, &inline_value);
    hash_length_prefixed(&mut hasher, &external_value);
    hasher.update([u8::from(absent_lookup_none)]);
    for name in &single_names {
        hash_length_prefixed(&mut hasher, name);
    }
    for name in &many_names {
        hash_length_prefixed(&mut hasher, name);
    }
    Ok(XattrWitness {
        sha256: hex::encode(hasher.finalize()),
        inline_value_bytes: inline_value.len(),
        external_value_bytes: external_value.len(),
        single_list_names: single_names.len(),
        many_list_names: many_names.len(),
        absent_lookup_none,
    })
}

fn assert_independent_arms(mounts: &[MountedArm], expected_fuse_arms: usize) -> Result<()> {
    let expected = 2 + expected_fuse_arms;
    ensure!(
        mounts.len() == expected,
        "independence proof requires {expected} mounts, found {}",
        mounts.len()
    );
    let images: BTreeSet<PathBuf> = mounts.iter().map(|mount| mount.image.clone()).collect();
    let mountpoints: BTreeSet<PathBuf> = mounts
        .iter()
        .map(|mount| mount.mountpoint.clone())
        .collect();
    ensure!(
        images.len() == expected && mountpoints.len() == expected,
        "mounted arms do not own {expected} distinct images and mountpoints"
    );

    let kernel_devices: BTreeSet<String> = mounts
        .iter()
        .filter(|mount| matches!(&mount.kind, MountedArmKind::Kernel))
        .map(|mount| mount.mount_info.major_minor.clone())
        .collect();
    let kernel_sources: BTreeSet<String> = mounts
        .iter()
        .filter(|mount| matches!(&mount.kind, MountedArmKind::Kernel))
        .map(|mount| mount.mount_info.source.clone())
        .collect();
    ensure!(
        kernel_devices.len() == 2 && kernel_sources.len() == 2,
        "kernel A/A arms share a mounted superblock or loop source"
    );

    let fuse_devices: BTreeSet<String> = mounts
        .iter()
        .filter(|mount| matches!(&mount.kind, MountedArmKind::Fuse { .. }))
        .map(|mount| mount.mount_info.major_minor.clone())
        .collect();
    let fuse_pids: BTreeSet<u32> = mounts
        .iter()
        .filter_map(|mount| match &mount.kind {
            MountedArmKind::Fuse { child, .. } => Some(child.id()),
            MountedArmKind::Kernel => None,
        })
        .collect();
    ensure!(
        fuse_devices.len() == expected_fuse_arms && fuse_pids.len() == expected_fuse_arms,
        "FUSE arms share a mount device or daemon process"
    );
    Ok(())
}

fn stat_batch(path: &Path, operations: usize) -> Result<(u64, u64)> {
    let mut digest = 0x9E37_79B9_7F4A_7C15_u64;
    let started = Instant::now();
    for index in 0..operations {
        let metadata = fs::metadata(black_box(path))
            .with_context(|| format!("timed stat {}", path.display()))?;
        let row = metadata.len().wrapping_mul(0xD6E8_FEB8_6659_FD93)
            ^ u64::from(metadata.mode()).rotate_left(17)
            ^ metadata.nlink().rotate_left(31)
            ^ u64::try_from(index).unwrap_or(u64::MAX);
        digest = digest.rotate_left(9) ^ row;
    }
    let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    black_box(digest);
    Ok((elapsed, digest))
}

fn rand_read_4k_batch(path: &Path, operations: usize) -> Result<(u64, u64)> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let block_count = u64::try_from(PAYLOAD_BYTES / 4096).unwrap_or(256);
    let mut rng = 0x5241_4E44_344B_5F31_u64;
    let mut digest = 0x9E37_79B9_7F4A_7C15_u64;
    let mut buf = [0_u8; 4096];
    let started = Instant::now();
    for index in 0..operations {
        rng = rng
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let blk = (rng >> 32) % block_count;
        file.read_exact_at(&mut buf, blk * 4096)
            .with_context(|| format!("timed 4 KiB pread {}", path.display()))?;
        let head = u64::from_le_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let tail = u64::from_le_bytes([
            buf[4088], buf[4089], buf[4090], buf[4091], buf[4092], buf[4093], buf[4094], buf[4095],
        ]);
        digest = digest.rotate_left(11)
            ^ head.wrapping_mul(0xBF58_476D_1CE4_E5B9)
            ^ tail.rotate_left(23)
            ^ u64::try_from(index).unwrap_or(u64::MAX);
    }
    let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    black_box(digest);
    Ok((elapsed, digest))
}

fn fold_xattr_bytes(mut digest: u64, bytes: &[u8]) -> u64 {
    digest ^= u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    digest = digest.wrapping_mul(0x0000_0100_0000_01B3);
    for byte in bytes {
        digest = (digest ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01B3);
    }
    digest
}

fn fold_xattr_names(mut digest: u64, names: &[Vec<u8>]) -> u64 {
    digest ^= u64::try_from(names.len()).unwrap_or(u64::MAX);
    for name in names {
        digest = fold_xattr_bytes(digest, name);
    }
    digest
}

/// Where one xattr report job's time went, bucket by bucket (bd-4sull phase-split
/// of the worst standing loss).
///
/// The six buckets TILE the timed region: every nanosecond between the start and
/// end of a loop iteration belongs to exactly one of them, so they close against
/// the batch's own elapsed total rather than merely summing to something smaller.
/// That is the whole point — a decomposition whose parts do not add up to the whole
/// is an attribution with an unexplained residual, and this campaign has already
/// been bitten by publishing one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct XattrPhaseSplit {
    get_inline_ns: u64,
    get_external_ns: u64,
    get_absent_ns: u64,
    list_single_ns: u64,
    list_many_ns: u64,
    fold_ns: u64,
    records: u64,
}

impl XattrPhaseSplit {
    const fn attributed_ns(self) -> u64 {
        self.get_inline_ns
            .saturating_add(self.get_external_ns)
            .saturating_add(self.get_absent_ns)
            .saturating_add(self.list_single_ns)
            .saturating_add(self.list_many_ns)
            .saturating_add(self.fold_ns)
    }

    fn as_json(self, elapsed_ns: u64) -> Value {
        json!({
            "xattr_phase_split": {
                "get_inline_ns": self.get_inline_ns,
                "get_external_ns": self.get_external_ns,
                "get_absent_ns": self.get_absent_ns,
                "list_single_ns": self.list_single_ns,
                "list_many_ns": self.list_many_ns,
                "fold_ns": self.fold_ns,
                "records": self.records,
                "attributed_ns": self.attributed_ns(),
                "elapsed_ns": elapsed_ns,
                "unattributed_ns": elapsed_ns.saturating_sub(self.attributed_ns()),
            }
        })
    }
}

/// Is the per-phase split enabled? Default OFF (`bd-4sull`).
///
/// OFF by design, not caution: the banked `6.059387x` row was measured without
/// these clock reads, and enabling them by default would move the very absolutes
/// the split exists to explain. With the knob off the loop pays one predictable
/// branch per call and takes no timestamp; that cost is stated rather than claimed
/// to be zero, and any row published with the split ON must say so.
fn xattr_phase_split_requested() -> bool {
    env::var("FFS_XATTR_PHASE_SPLIT").is_ok_and(|value| value == "1")
}

fn xattr_get_list_report_batch(root: &Path, operations: usize) -> Result<(u64, u64)> {
    let (elapsed, digest, split) =
        xattr_get_list_report_batch_split(root, operations, xattr_phase_split_requested())?;
    if let Some(split) = split {
        println!("{}", split.as_json(elapsed));
    }
    Ok((elapsed, digest))
}

/// The batch, plus the per-phase split when it is enabled.
///
/// The digest is computed identically on both paths and is asserted equal across
/// them by test, because an instrument that changes the result it measures is not
/// an instrument.
fn xattr_get_list_report_batch_split(
    root: &Path,
    operations: usize,
    timed: bool,
) -> Result<(u64, u64, Option<XattrPhaseSplit>)> {
    let inline_path = root.join(XATTR_INLINE_FILE);
    let external_path = root.join(XATTR_EXTERNAL_FILE);
    let many_path = root.join(XATTR_MANY_FILE);
    let mut digest = 0xCBF2_9CE4_8422_2325_u64;
    let mut split = XattrPhaseSplit::default();
    // `None` on the fast path, so a disabled split takes no timestamp at all.
    let mut mark = timed.then(Instant::now);
    let lap = |split_bucket: &mut u64, mark: &mut Option<Instant>| {
        if let Some(previous) = mark {
            let now = Instant::now();
            *split_bucket = split_bucket.saturating_add(
                u64::try_from(now.duration_since(*previous).as_nanos()).unwrap_or(u64::MAX),
            );
            *mark = Some(now);
        }
    };
    let started = Instant::now();
    for report in 0..operations {
        let inline = xattr::get(black_box(&inline_path), XATTR_INLINE_NAME)
            .with_context(|| format!("timed getxattr {}", inline_path.display()))?;
        lap(&mut split.get_inline_ns, &mut mark);
        let external = xattr::get(black_box(&external_path), XATTR_EXTERNAL_NAME)
            .with_context(|| format!("timed getxattr {}", external_path.display()))?;
        lap(&mut split.get_external_ns, &mut mark);
        let absent = xattr::get(black_box(&inline_path), XATTR_ABSENT_NAME)
            .with_context(|| format!("timed absent getxattr {}", inline_path.display()))?;
        lap(&mut split.get_absent_ns, &mut mark);
        let single_names = list_xattr_names(black_box(&inline_path))?;
        lap(&mut split.list_single_ns, &mut mark);
        let many_names = list_xattr_names(black_box(&many_path))?;
        lap(&mut split.list_many_ns, &mut mark);

        digest ^= u64::try_from(report).unwrap_or(u64::MAX).rotate_left(17);
        digest = fold_xattr_bytes(digest, inline.as_deref().unwrap_or_default());
        digest = fold_xattr_bytes(digest, external.as_deref().unwrap_or_default());
        digest ^= if absent.is_none() {
            0xA11C_E000_0000_0001
        } else {
            0xA11C_E000_0000_0000
        };
        digest = fold_xattr_names(digest, &single_names);
        digest = fold_xattr_names(digest, &many_names);
        lap(&mut split.fold_ns, &mut mark);
        split.records = split.records.saturating_add(u64::from(timed));
    }
    let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    black_box(digest);
    Ok((elapsed, digest, timed.then_some(split)))
}

fn digest_path(path: &Path) -> u64 {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .as_bytes()
        .iter()
        .fold(0xCBF2_9CE4_8422_2325_u64, |digest, byte| {
            (digest ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01B3)
        })
}

fn current_linux_tid() -> Result<u32> {
    let target = fs::read_link("/proc/thread-self").context("resolve current Linux thread ID")?;
    target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("current Linux thread link has no TID: {}", target.display()))?
        .parse::<u32>()
        .with_context(|| format!("parse current Linux TID from {}", target.display()))
}

/// Distinct Linux TIDs and running CPUs reported by one batch's timed threads.
#[derive(Debug)]
struct WorkerObservation {
    threads: usize,
    cpus: BTreeSet<usize>,
}

impl WorkerObservation {
    fn collect(receiver: mpsc::Receiver<(u32, usize)>) -> Self {
        let reported = receiver.into_iter().collect::<Vec<_>>();
        let threads = reported
            .iter()
            .map(|&(tid, _)| tid)
            .collect::<BTreeSet<_>>()
            .len();
        Self {
            threads,
            cpus: reported.into_iter().map(|(_, cpu)| cpu).collect(),
        }
    }

    fn ensure_non_empty(&self, label: &str) -> Result<()> {
        ensure!(self.threads > 0, "{label} batch observed no worker threads");
        ensure!(
            !self.cpus.is_empty(),
            "{label} batch observed no worker CPUs"
        );
        Ok(())
    }
}

fn worker_operation_count(operations: usize, client_threads: usize, worker: usize) -> usize {
    debug_assert!(client_threads > 0);
    debug_assert!(worker < client_threads);
    operations / client_threads + usize::from(worker < operations % client_threads)
}

fn parallel_metadata_write_batch(
    root: &Path,
    operations: usize,
    sequence: usize,
    client_threads: usize,
    pinning: &WorkerPinning,
) -> Result<WorkloadBatch> {
    let parent = root.join("parallel-metadata");
    let (thread_id_sender, thread_id_receiver) = mpsc::channel();
    let started = Instant::now();
    let (digest, observed) = thread::scope(|scope| -> Result<(u64, WorkerObservation)> {
        let mut handles = Vec::with_capacity(client_threads);
        for worker in 0..client_threads {
            let worker_dir = parent.join(format!("worker-{worker}"));
            let worker_operations = worker_operation_count(operations, client_threads, worker);
            let thread_id_sender = thread_id_sender.clone();
            handles.push(scope.spawn(move || -> Result<u64> {
                // Bind first: a freshly spawned thread inherits the driver
                // thread's single-CPU mask, so this must be its first action to
                // keep that window to one syscall.
                let cpu = pinning.bind_current_thread(worker)?;
                thread_id_sender
                    .send((current_linux_tid()?, cpu))
                    .context("report parallel metadata worker TID")?;
                let mut digest = 0_u64;
                for index in 0..worker_operations {
                    let path = worker_dir.join(format!("r{sequence:06}-{index:06}"));
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)
                        .with_context(|| format!("parallel metadata create {}", path.display()))?;
                    digest ^= u64::try_from(index + 1)
                        .unwrap_or(u64::MAX)
                        .rotate_left(u32::try_from(worker * 7).unwrap_or(0));
                }
                Ok(digest)
            }));
        }
        drop(thread_id_sender);
        let mut digest = 0_u64;
        for handle in handles {
            digest ^= handle
                .join()
                .map_err(|_| anyhow!("parallel metadata worker panicked"))??;
        }
        Ok((digest, WorkerObservation::collect(thread_id_receiver)))
    })?;
    observed.ensure_non_empty("parallel metadata")?;
    for worker in 0..client_threads {
        let worker_dir = File::open(parent.join(format!("worker-{worker}")))
            .with_context(|| format!("open metadata worker directory {worker}"))?;
        worker_dir
            .sync_all()
            .with_context(|| format!("fsync metadata worker directory {worker}"))?;
    }
    let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    black_box(digest);
    Ok(WorkloadBatch {
        elapsed_ns: elapsed,
        digest: digest ^ u64::try_from(operations).unwrap_or(u64::MAX),
        observed_worker_threads: Some(observed.threads),
        observed_worker_cpus: observed.cpus,
    })
}

fn reset_parallel_metadata_write_batch(
    root: &Path,
    operations: usize,
    sequence: usize,
    client_threads: usize,
) -> Result<()> {
    let parent = root.join("parallel-metadata");
    let removed = thread::scope(|scope| -> Result<usize> {
        let mut handles = Vec::with_capacity(client_threads);
        for worker in 0..client_threads {
            let worker_dir = parent.join(format!("worker-{worker}"));
            let worker_operations = worker_operation_count(operations, client_threads, worker);
            handles.push(scope.spawn(move || -> Result<usize> {
                for index in 0..worker_operations {
                    let path = worker_dir.join(format!("r{sequence:06}-{index:06}"));
                    fs::remove_file(&path).with_context(|| {
                        format!("reset parallel metadata file {}", path.display())
                    })?;
                }
                Ok(worker_operations)
            }));
        }
        let mut removed = 0_usize;
        for handle in handles {
            removed += handle
                .join()
                .map_err(|_| anyhow!("parallel metadata reset worker panicked"))??;
        }
        Ok(removed)
    })?;
    ensure!(
        removed == operations,
        "parallel metadata reset removed {removed} files, expected {operations}"
    );
    for worker in 0..client_threads {
        let worker_dir = parent.join(format!("worker-{worker}"));
        ensure!(
            fs::read_dir(&worker_dir)
                .with_context(|| format!("inspect reset directory {}", worker_dir.display()))?
                .next()
                .transpose()
                .with_context(|| format!("read reset directory {}", worker_dir.display()))?
                .is_none(),
            "parallel metadata reset left entries in {}",
            worker_dir.display()
        );
    }
    Ok(())
}

fn reset_workload_state(root: &Path, config: &Config, sequence: usize) -> Result<()> {
    if config.workload == Workload::ParallelMetadataWrite {
        reset_parallel_metadata_write_batch(
            root,
            config.operations,
            sequence,
            config.client_threads(),
        )?;
    }
    Ok(())
}

fn parallel_read_batch(
    root: &Path,
    operations: usize,
    pinning: &WorkerPinning,
) -> Result<WorkloadBatch> {
    let parent = root.join("parallel-read");
    let (thread_id_sender, thread_id_receiver) = mpsc::channel();
    let started = Instant::now();
    let mut paths = fs::read_dir(&parent)
        .with_context(|| format!("parallel read readdir {}", parent.display()))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("parallel read collect {}", parent.display()))?;
    paths.sort_by(|left, right| {
        left.as_os_str()
            .as_bytes()
            .cmp(right.as_os_str().as_bytes())
    });
    ensure!(
        paths.len() == operations,
        "parallel read fixture has {} files, expected {operations}",
        paths.len()
    );
    let digest = thread::scope(|scope| -> Result<u64> {
        let mut handles = Vec::with_capacity(DEFAULT_PARALLEL_THREADS);
        for worker in 0..DEFAULT_PARALLEL_THREADS {
            let paths = &paths;
            let thread_id_sender = thread_id_sender.clone();
            handles.push(scope.spawn(move || -> Result<u64> {
                let cpu = pinning.bind_current_thread(worker)?;
                thread_id_sender
                    .send((current_linux_tid()?, cpu))
                    .context("report parallel read worker TID")?;
                let mut buffer = vec![0_u8; PARALLEL_READ_FILE_BYTES];
                let mut digest = 0_u64;
                for index in (worker..paths.len()).step_by(DEFAULT_PARALLEL_THREADS) {
                    let path = &paths[index];
                    let file = File::open(path)
                        .with_context(|| format!("parallel read open {}", path.display()))?;
                    file.read_exact_at(&mut buffer, 0)
                        .with_context(|| format!("parallel pread {}", path.display()))?;
                    let row = u64::from(buffer[0])
                        | (u64::from(buffer[buffer.len() / 2]) << 8)
                        | (u64::from(buffer[buffer.len() - 1]) << 16)
                        | u64::try_from(buffer.len())
                            .unwrap_or(u64::MAX)
                            .rotate_left(29)
                        | u64::try_from(index).unwrap_or(u64::MAX).rotate_left(41);
                    digest = digest.rotate_left(11) ^ row;
                    black_box(&buffer);
                }
                Ok(digest)
            }));
        }
        drop(thread_id_sender);
        let mut digest = 0_u64;
        for handle in handles {
            digest ^= handle
                .join()
                .map_err(|_| anyhow!("parallel read worker panicked"))??;
        }
        Ok(digest)
    })?;
    let observed = WorkerObservation::collect(thread_id_receiver);
    observed.ensure_non_empty("parallel read")?;
    let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    black_box(digest);
    Ok(WorkloadBatch {
        elapsed_ns: elapsed,
        digest,
        observed_worker_threads: Some(observed.threads),
        observed_worker_cpus: observed.cpus,
    })
}

fn create_delete_storm_batch(root: &Path, operations: usize) -> Result<(u64, u64)> {
    let parent = root.join("create-delete-storm");
    let started = Instant::now();
    let mut digest = 0_u64;
    for index in 0..operations {
        let path = parent.join(format!("storm-{index:08}"));
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("storm create {}", path.display()))?;
        digest ^= digest_path(&path);
    }
    File::open(&parent)
        .with_context(|| format!("open storm directory {}", parent.display()))?
        .sync_all()
        .with_context(|| format!("fsync storm directory after create {}", parent.display()))?;
    for index in 0..operations {
        let path = parent.join(format!("storm-{index:08}"));
        fs::remove_file(&path).with_context(|| format!("storm delete {}", path.display()))?;
    }
    File::open(&parent)
        .with_context(|| format!("open storm directory {}", parent.display()))?
        .sync_all()
        .with_context(|| format!("fsync storm directory after delete {}", parent.display()))?;
    let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    black_box(digest);
    Ok((
        elapsed,
        digest ^ u64::try_from(operations).unwrap_or(u64::MAX),
    ))
}

/// Decode the deliberately tiny child protocol used to bound a mutating FUSE
/// batch. Keeping this separate from the workload result makes a partial line
/// from a killed child a hard error rather than a zero-duration observation.
/// Parse `elapsed,digest[,sequence]` from a bounded mutating batch child.
///
/// `expected_sequence` is the sequence the PARENT handed the child. When the
/// child echoes one back it MUST match, and that check is the whole reason the
/// third field exists (bd-xtnk1).
///
/// WHY AN ECHO IS NECESSARY HERE, and why the harness's existing gates do not
/// cover it. Routing a workload through a subprocess is per-WORKLOAD, not
/// per-arm, so kernel and FUSE arms alike run the same child. A child that
/// dropped or mangled `sequence` would therefore produce the same wrong result
/// on every arm, and:
///   - the arm-parity gate compares arms against each other, so a UNIFORM bug
///     passes it;
///   - the cross-round gate requires digest STABILITY, which a dropped sequence
///     makes easier to satisfy, not harder;
///   - the sequence-advance gate validates the PARENT's counters and says
///     nothing about the child's use of the value.
///
/// The failure mode would be silently wrong fsync and bulk-durable-write
/// timings that pass every existing check. Echoing the sequence back turns that
/// into a fail-closed error.
///
/// The two-field form stays accepted so a workload that genuinely has no
/// sequence (create-delete-storm) is unchanged.
fn parse_mutating_batch_result(line: &str, expected_sequence: Option<usize>) -> Result<(u64, u64)> {
    let trimmed = line.trim();
    let mut fields = trimmed.split(',');
    let elapsed = fields
        .next()
        .ok_or_else(|| anyhow!("mutating batch child emitted malformed result {line:?}"))?;
    let digest = fields
        .next()
        .ok_or_else(|| anyhow!("mutating batch child emitted malformed result {line:?}"))?;
    let echoed = fields.next();
    ensure!(
        fields.next().is_none(),
        "mutating batch child emitted too many fields in {line:?}"
    );
    let elapsed = elapsed
        .parse::<u64>()
        .with_context(|| format!("parse mutating batch elapsed {elapsed:?}"))?;
    let digest = digest
        .parse::<u64>()
        .with_context(|| format!("parse mutating batch digest {digest:?}"))?;
    ensure!(
        elapsed > 0,
        "mutating batch child reported a zero elapsed duration"
    );
    if let Some(expected) = expected_sequence {
        let echoed = echoed.ok_or_else(|| {
            anyhow!(
                "mutating batch child did not echo its sequence; the parent passed \
                 {expected} and cannot confirm the child used it, so the timing is \
                 not trustworthy (bd-xtnk1)"
            )
        })?;
        let echoed: usize = echoed
            .parse()
            .with_context(|| format!("parse mutating batch echoed sequence {echoed:?}"))?;
        ensure!(
            echoed == expected,
            "mutating batch child echoed sequence {echoed} but the parent passed \
             {expected}: the child is not running the sequence it was given, which \
             would silently mis-time this workload on every arm at once (bd-xtnk1)"
        );
    }
    Ok((elapsed, digest))
}

/// Execute the only currently serial multi-arm mutating acceptance workload in
/// a subprocess. The parent retains `MountedArm`s, so a deadline failure
/// unwinds through their existing Drop cleanup instead of leaving rw mounts
/// owned by a stuck workload thread.
fn create_delete_storm_batch_bounded(root: &Path, operations: usize) -> Result<(u64, u64)> {
    mutating_batch_bounded("create-delete-storm", root, operations, None)
}

/// Run a serial MUTATING workload in a bounded subprocess (bd-xtnk1).
///
/// Generalised from the create-delete-storm-only version. `FsyncJournalCommit`
/// and `BulkDurableWrite` were still running in-process and unbounded, and both
/// mutate a `--rw` mount, so both were exposed to the same hang class this bead
/// reports: the root cause was a `fuse_reverse_inval_entry` deadlock that fired
/// on the FIRST WRITE TO ANY `--rw` mount (fixed in 805115c65), which is not
/// specific to create/delete.
///
/// `sequence` is threaded through and ECHOED BACK by the child, then verified by
/// `parse_mutating_batch_result`. Without that echo a child that dropped the
/// value would mis-time the workload identically on every arm and pass every
/// existing gate — see that function's comment for why arm-parity, cross-round
/// and sequence-advance all miss it.
fn mutating_batch_bounded(
    workload: &str,
    root: &Path,
    operations: usize,
    sequence: Option<usize>,
) -> Result<(u64, u64)> {
    let executable = env::current_exe().context("resolve mounted comparator executable")?;
    let mut command = Command::new(executable);
    command
        .arg("--mutating-batch-child")
        .arg(workload)
        .arg(root)
        .arg(operations.to_string());
    if let Some(sequence) = sequence {
        command.arg(sequence.to_string());
    }
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawn bounded {workload} batch for {}", root.display()))?;
    let deadline = Instant::now() + MUTATING_BATCH_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().context("poll mutating batch child")? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let status = child
                .wait()
                .context("wait for killed mutating batch child")?;
            bail!(
                "mutating workload deadline elapsed after {} ms in phase={workload}, root={}; child killed with status {status}; mounted arms will now be unmounted and reaped",
                MUTATING_BATCH_TIMEOUT.as_millis(),
                root.display(),
            );
        }
        thread::sleep(Duration::from_millis(20));
    };
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .expect("child stdout was piped")
        .read_to_string(&mut stdout)
        .context("read mutating batch child stdout")?;
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("child stderr was piped")
        .read_to_string(&mut stderr)
        .context("read mutating batch child stderr")?;
    ensure!(
        status.success(),
        "mutating batch child failed in phase={workload}: status={status}; stderr={}",
        stderr.trim()
    );
    parse_mutating_batch_result(&stdout, sequence)
}

/// Child side of the bounded mutating batch (bd-xtnk1).
///
/// Protocol: `--mutating-batch-child <workload> <root> <operations> [sequence]`.
/// The workload name is dispatched explicitly and an unknown one is REFUSED —
/// silently accepting it would let the parent think it timed workload A while
/// the child ran workload B.
///
/// When a sequence is supplied it is ECHOED BACK as a third output field so the
/// parent can verify the child actually used the value it was handed. See
/// `parse_mutating_batch_result` for why none of the harness's existing gates
/// would catch a child that dropped it.
fn run_mutating_batch_child(args: &[String]) -> Result<ExitCode> {
    ensure!(
        (4..=5).contains(&args.len()),
        "invalid --mutating-batch-child arguments: expected \
         <workload> <root> <operations> [sequence], got {:?}",
        &args[1..]
    );
    let workload = args[1].as_str();
    let root = Path::new(&args[2]);
    let operations = args[3]
        .parse::<usize>()
        .with_context(|| format!("parse child operations {:?}", args[3]))?;
    let sequence = match args.get(4) {
        Some(raw) => Some(
            raw.parse::<usize>()
                .with_context(|| format!("parse child sequence {raw:?}"))?,
        ),
        None => None,
    };

    let (elapsed, digest) = match (workload, sequence) {
        ("create-delete-storm", None) => create_delete_storm_batch(root, operations)?,
        ("fsync-journal-commit", Some(sequence)) => {
            fsync_journal_batch(root, operations, sequence)?
        }
        ("bulk-durable-write", Some(sequence)) => {
            bulk_durable_write_batch(root, operations, sequence)?
        }
        ("direct-durable-write", Some(sequence)) => {
            direct_durable_write_batch(root, operations, sequence)?
        }
        // A workload that needs a sequence but was given none (or vice versa) is
        // a protocol error, not something to paper over with a default: running
        // with the wrong sequence is exactly the silent mis-timing this design
        // exists to prevent.
        (name, seq) => bail!(
            "unsupported --mutating-batch-child workload {name:?} with sequence \
             {seq:?}; create-delete-storm takes no sequence, fsync-journal-commit \
             bulk-durable-write, and direct-durable-write require one"
        ),
    };

    match sequence {
        Some(sequence) => println!("{elapsed},{digest},{sequence}"),
        None => println!("{elapsed},{digest}"),
    }
    Ok(ExitCode::SUCCESS)
}

fn readdir_stat_batch(
    root: &Path,
    operations: usize,
    pinning: &WorkerPinning,
) -> Result<WorkloadBatch> {
    let parent = root.join("large-directory");
    let (thread_id_sender, thread_id_receiver) = mpsc::channel();
    let started = Instant::now();
    let paths = fs::read_dir(&parent)
        .with_context(|| format!("large-directory readdir {}", parent.display()))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("large-directory collect {}", parent.display()))?;
    ensure!(
        paths.len() == operations,
        "large-directory fixture has {} entries, expected {operations}",
        paths.len()
    );
    let digest = thread::scope(|scope| -> Result<u64> {
        let mut handles = Vec::with_capacity(DEFAULT_PARALLEL_THREADS);
        for worker in 0..DEFAULT_PARALLEL_THREADS {
            let paths = &paths;
            let thread_id_sender = thread_id_sender.clone();
            handles.push(scope.spawn(move || -> Result<u64> {
                let cpu = pinning.bind_current_thread(worker)?;
                thread_id_sender
                    .send((current_linux_tid()?, cpu))
                    .context("report readdir+stat worker TID")?;
                let mut digest = 0_u64;
                for index in (worker..paths.len()).step_by(DEFAULT_PARALLEL_THREADS) {
                    let path = &paths[index];
                    let metadata = fs::symlink_metadata(path)
                        .with_context(|| format!("large-directory stat {}", path.display()))?;
                    let row = metadata.len().wrapping_mul(0xD6E8_FEB8_6659_FD93)
                        ^ u64::from(metadata.mode()).rotate_left(17)
                        ^ metadata.nlink().rotate_left(31)
                        ^ digest_path(path);
                    digest = digest.wrapping_add(row);
                }
                Ok(digest)
            }));
        }
        drop(thread_id_sender);
        let mut digest = 0_u64;
        for handle in handles {
            digest = digest.wrapping_add(
                handle
                    .join()
                    .map_err(|_| anyhow!("readdir+stat worker panicked"))??,
            );
        }
        Ok(digest)
    })?;
    let observed = WorkerObservation::collect(thread_id_receiver);
    observed.ensure_non_empty("readdir+stat")?;
    let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    black_box(digest);
    Ok(WorkloadBatch {
        elapsed_ns: elapsed,
        digest,
        observed_worker_threads: Some(observed.threads),
        observed_worker_cpus: observed.cpus,
    })
}

fn write_all_at(file: &File, mut bytes: &[u8], mut offset: u64, path: &Path) -> Result<()> {
    while !bytes.is_empty() {
        let written = file
            .write_at(bytes, offset)
            .with_context(|| format!("positioned write {}", path.display()))?;
        ensure!(
            written > 0,
            "positioned write returned zero for {}",
            path.display()
        );
        bytes = &bytes[written..];
        offset = offset.saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
    }
    Ok(())
}

fn fsync_journal_batch(root: &Path, operations: usize, sequence: usize) -> Result<(u64, u64)> {
    let path = root.join("fsync.bin");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .with_context(|| format!("open fsync workload {}", path.display()))?;
    let started = Instant::now();
    let mut digest = 0_u64;
    for index in 0..operations {
        let value = u8::try_from((sequence * 37 + index * 17) % 251).expect("fsync byte fits u8");
        let payload = [value; 4096];
        write_all_at(&file, &payload, 0, &path)?;
        file.sync_all()
            .with_context(|| format!("fsync workload {}", path.display()))?;
        digest ^= u64::from(value).rotate_left(u32::try_from(index % 64).unwrap_or(0));
    }
    let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    black_box(digest);
    Ok((
        elapsed,
        u64::try_from(operations)
            .unwrap_or(u64::MAX)
            .wrapping_mul(4096),
    ))
}

fn bulk_durable_write_batch(root: &Path, operations: usize, sequence: usize) -> Result<(u64, u64)> {
    let path = root.join(BULK_DURABLE_FILE);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .with_context(|| format!("open bulk durable workload {}", path.display()))?;
    let total_bytes = bulk_durable_total_bytes(operations)?;
    let total_bytes_u64 =
        u64::try_from(total_bytes).context("bulk durable byte count does not fit u64")?;
    ensure!(
        file.metadata()
            .with_context(|| format!("stat bulk durable workload {}", path.display()))?
            .len()
            == total_bytes_u64,
        "bulk durable workload file length differs from its exact work contract"
    );
    let value = bulk_durable_sequence_byte(sequence);
    let payload = vec![value; BULK_DURABLE_CHUNK_BYTES];
    let started = Instant::now();
    for index in 0..operations {
        let offset = index
            .checked_mul(BULK_DURABLE_CHUNK_BYTES)
            .ok_or_else(|| anyhow!("bulk durable write offset overflow"))?;
        write_all_at(
            &file,
            black_box(&payload),
            u64::try_from(offset).context("bulk durable write offset does not fit u64")?,
            &path,
        )?;
    }
    file.sync_all()
        .with_context(|| format!("fsync bulk durable workload {}", path.display()))?;
    let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    black_box(&payload);
    Ok((elapsed, total_bytes_u64))
}

/// Return storage plus the range whose address is suitable for Linux `O_DIRECT`.
///
/// The direct row intentionally proves its alignment in safe Rust rather than
/// assuming a `Vec` allocation happens to be page aligned. The file offsets and
/// chunk size are also multiples of this alignment.
fn direct_durable_aligned_payload(value: u8) -> Result<(Vec<u8>, usize)> {
    let payload = vec![value; BULK_DURABLE_CHUNK_BYTES + DIRECT_DURABLE_ALIGNMENT];
    let offset = payload.as_ptr().align_offset(DIRECT_DURABLE_ALIGNMENT);
    ensure!(
        offset != usize::MAX,
        "could not construct a {DIRECT_DURABLE_ALIGNMENT}-byte-aligned direct-I/O payload"
    );
    let end = offset
        .checked_add(BULK_DURABLE_CHUNK_BYTES)
        .ok_or_else(|| anyhow!("direct durable payload range overflow"))?;
    ensure!(
        end <= payload.len(),
        "direct durable aligned payload exceeds its backing allocation"
    );
    Ok((payload, offset))
}

fn direct_durable_write_batch(
    root: &Path,
    operations: usize,
    sequence: usize,
) -> Result<(u64, u64)> {
    let path = root.join(DIRECT_DURABLE_FILE);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_DIRECT)
        .open(&path)
        .with_context(|| format!("open O_DIRECT durable workload {}", path.display()))?;
    let total_bytes = bulk_durable_total_bytes(operations)?;
    let total_bytes_u64 =
        u64::try_from(total_bytes).context("direct durable byte count does not fit u64")?;
    ensure!(
        file.metadata()
            .with_context(|| format!("stat direct durable workload {}", path.display()))?
            .len()
            == total_bytes_u64,
        "direct durable workload file length differs from its exact work contract"
    );
    let value = bulk_durable_sequence_byte(sequence);
    let (payload_backing, payload_offset) = direct_durable_aligned_payload(value)?;
    let payload_end = payload_offset
        .checked_add(BULK_DURABLE_CHUNK_BYTES)
        .ok_or_else(|| anyhow!("direct durable payload end overflow"))?;
    let payload = &payload_backing[payload_offset..payload_end];
    ensure!(
        (payload.as_ptr() as usize).is_multiple_of(DIRECT_DURABLE_ALIGNMENT),
        "direct durable payload address is not {DIRECT_DURABLE_ALIGNMENT}-byte aligned"
    );
    let started = Instant::now();
    for index in 0..operations {
        let offset = index
            .checked_mul(BULK_DURABLE_CHUNK_BYTES)
            .ok_or_else(|| anyhow!("direct durable write offset overflow"))?;
        write_all_at(
            &file,
            black_box(payload),
            u64::try_from(offset).context("direct durable write offset does not fit u64")?,
            &path,
        )?;
    }
    file.sync_all()
        .with_context(|| format!("fsync O_DIRECT durable workload {}", path.display()))?;
    let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    black_box(payload_backing);
    Ok((elapsed, total_bytes_u64))
}

fn workload_batch(
    root: &Path,
    config: &Config,
    sequence: usize,
    pinning: &WorkerPinning,
) -> Result<WorkloadBatch> {
    match config.workload {
        Workload::ParallelMetadataWrite => {
            return parallel_metadata_write_batch(
                root,
                config.operations,
                sequence,
                config.client_threads(),
                pinning,
            );
        }
        Workload::ParallelRead8 | Workload::ParallelRead8ColdCache => {
            return parallel_read_batch(root, config.operations, pinning);
        }
        Workload::ReaddirStat8 => return readdir_stat_batch(root, config.operations, pinning),
        Workload::WarmStat
        | Workload::RandRead4k
        | Workload::RandRead4kColdCache
        | Workload::CreateDeleteStorm
        | Workload::FsyncJournalCommit
        | Workload::BulkDurableWrite
        | Workload::DirectDurableWrite
        | Workload::XattrGetListReport => {}
    }
    // The driver thread is bound once at startup; reaffirm and capture it here
    // so a serial batch still proves which CPU it ran on.
    let driver_cpu = pinning.bind_driver_thread()?;
    let driver_tid_before = current_linux_tid()?;
    let (elapsed_ns, digest) = match config.workload {
        Workload::WarmStat => stat_batch(&root.join("payload.bin"), config.operations)?,
        Workload::RandRead4k | Workload::RandRead4kColdCache => {
            rand_read_4k_batch(&root.join("payload.bin"), config.operations)?
        }
        Workload::ParallelMetadataWrite
        | Workload::ParallelRead8
        | Workload::ParallelRead8ColdCache
        | Workload::ReaddirStat8 => {
            unreachable!("parallel workloads handled above")
        }
        Workload::CreateDeleteStorm => create_delete_storm_batch_bounded(root, config.operations)?,
        // bd-xtnk1: both of these mutate a --rw mount and were previously run
        // in-process with NOTHING bounding them, so a recurrence of the
        // first-write deadlock would hang the comparator indefinitely while
        // holding rw FUSE mounts on a shared host. Bounded now, on the same
        // subprocess path create-delete-storm already used.
        Workload::FsyncJournalCommit => mutating_batch_bounded(
            "fsync-journal-commit",
            root,
            config.operations,
            Some(sequence),
        )?,
        Workload::BulkDurableWrite => mutating_batch_bounded(
            "bulk-durable-write",
            root,
            config.operations,
            Some(sequence),
        )?,
        Workload::DirectDurableWrite => mutating_batch_bounded(
            "direct-durable-write",
            root,
            config.operations,
            Some(sequence),
        )?,
        Workload::XattrGetListReport => xattr_get_list_report_batch(root, config.operations)?,
    };
    let driver_tid_after = current_linux_tid()?;
    ensure!(
        driver_tid_before == driver_tid_after,
        "serial workload moved between Linux threads: {driver_tid_before} -> {driver_tid_after}"
    );
    let driver_cpu_after = observed_running_cpu()?;
    ensure!(
        driver_cpu == driver_cpu_after,
        "serial workload migrated from cpu{driver_cpu} to cpu{driver_cpu_after}"
    );
    Ok(WorkloadBatch {
        elapsed_ns,
        digest,
        observed_worker_threads: Some(1),
        observed_worker_cpus: BTreeSet::from([driver_cpu]),
    })
}

/// Untimed batches to append to this arm's visit, for duration matching
/// (bd-fj2dg).
///
/// ⚠️ THE PADDING MUST BE UNTIMED, and this is the whole reason it is a separate
/// count rather than simply a larger `observation_repeats` for the fast arm.
/// `observe` reduces by MIN over its timed repeats, and min-of-N is N-DEPENDENT:
/// sampling more draws lowers the minimum. Padding the fast arm with extra TIMED
/// repeats would therefore make it report an even faster time, biasing the ratio
/// in the very act of trying to protect it. Timed repeats stay equal across arms
/// so the estimator is untouched; only wall-clock OCCUPANCY is matched.
fn occupancy_padding_for(config: &Config, arm: Arm) -> usize {
    if arm.is_kernel() {
        config.kernel_occupancy_padding
    } else {
        config.fuse_occupancy_padding
    }
}

fn observe(
    root: &Path,
    config: &Config,
    sequence: usize,
    pinning: &WorkerPinning,
    physical_arm: Arm,
) -> Result<Observation> {
    let mut best = u64::MAX;
    let mut expected_digest = None;
    let mut observed_worker_threads = BTreeSet::new();
    let mut observed_worker_cpus = BTreeSet::new();
    // bd-fj2dg: starts BEFORE the timed loop and is read AFTER the padding loop,
    // so it spans everything this visit does to the host.
    let occupancy_start = Instant::now();
    enter_phase(Phase::WorkloadRounds);
    for repeat in 0..config.observation_repeats {
        let current_sequence = sequence
            .saturating_mul(config.observation_repeats)
            .saturating_add(repeat);
        if config.workload.uses_cold_cache() {
            clear_linux_page_cache()?;
        }
        let batch = workload_batch(root, config, current_sequence, pinning)?;
        if let Some(expected) = expected_digest {
            ensure!(
                batch.digest == expected,
                "timed workload digest changed within one arm"
            );
        } else {
            expected_digest = Some(batch.digest);
        }
        if let Some(observed) = batch.observed_worker_threads {
            observed_worker_threads.insert(observed);
        }
        observed_worker_cpus.extend(batch.observed_worker_cpus);
        best = best.min(batch.elapsed_ns);
    }
    // bd-fj2dg: occupancy padding. ABBA cancels a linear host drift only for
    // arms of EQUAL duration, and in this instrument the duration ratio is
    // essentially the effect size — so every large-effect row is exposed by
    // construction and cannot be rescued by scheduling. Giving the FASTER arm
    // untimed extra batches equalises how long each visit occupies the host
    // without touching what is reported.
    //
    // Deliberately AFTER the timed loop and outside `best`: these batches are
    // work, not measurements. Their digests are not checked against
    // `expected_digest` either, because a padding batch that legitimately mutates
    // sequence state is not a parity violation — only timed batches carry the
    // digest contract.
    for pad in 0..occupancy_padding_for(config, physical_arm) {
        let padding_sequence = sequence
            .saturating_mul(config.observation_repeats)
            .saturating_add(config.observation_repeats)
            .saturating_add(pad);
        let _ = workload_batch(root, config, padding_sequence, pinning)?;
    }
    Ok(Observation {
        elapsed_ns: best,
        occupancy_ns: u64::try_from(occupancy_start.elapsed().as_nanos()).unwrap_or(u64::MAX),
        digest: expected_digest.unwrap_or(0),
        observed_worker_threads,
        observed_worker_cpus,
    })
}

const fn physical_arm_for(logical_arm: Arm, round: usize) -> Arm {
    if round.is_multiple_of(PHYSICAL_ROLE_CROSSOVER_ROUNDS) {
        logical_arm
    } else {
        logical_arm.crossover_peer()
    }
}

fn quiesce_arm(root: &Path, config: &Config) -> Result<()> {
    if config.workload.is_mutating() {
        let output = Command::new("sync")
            .arg("-f")
            .arg(root)
            .output()
            .with_context(|| format!("syncfs quiescence for {}", root.display()))?;
        ensure!(
            output.status.success(),
            "syncfs quiescence failed for {}: status={} stderr={}",
            root.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    thread::sleep(Duration::from_millis(config.arm_settle_ms));
    Ok(())
}

/// Untimed warmup on the same balanced crossover schedule as the measured
/// rounds. Cold-cache workloads intentionally skip these reads so no timed
/// batch receives a cache residency advantage from harness warmup.
fn run_warmup_rounds(
    roots: &BTreeMap<Arm, PathBuf>,
    config: &Config,
    pinning: &WorkerPinning,
    next_sequences: &mut BTreeMap<Arm, usize>,
) -> Result<()> {
    enter_phase(Phase::WorkloadRounds);
    for round in 0..config.workload.warmup_rounds() {
        for &logical_arm in balanced_order(config.compares_candidates(), round) {
            let physical_arm = physical_arm_for(logical_arm, round);
            let root = roots
                .get(&physical_arm)
                .ok_or_else(|| anyhow!("missing workload root for {}", physical_arm.label()))?;
            let sequence = next_sequences[&physical_arm];
            let batch = workload_batch(root, config, sequence, pinning)?;
            *next_sequences
                .get_mut(&physical_arm)
                .expect("all arms initialized") += 1;
            black_box(batch.digest);
            reset_workload_state(root, config, sequence)?;
            quiesce_arm(root, config)?;
        }
    }
    Ok(())
}

/// Clear the Linux page cache before a cold-cache timed batch. This is
/// deliberately outside the measured interval and fails closed when the
/// harness lacks the privilege required to write the global cache control.
fn clear_linux_page_cache() -> Result<()> {
    let sync = Command::new("sync")
        .output()
        .context("sync before cold-cache timed batch")?;
    ensure!(
        sync.status.success(),
        "sync before cold-cache timed batch failed: status={} stderr={}",
        sync.status,
        String::from_utf8_lossy(&sync.stderr).trim()
    );
    fs::write("/proc/sys/vm/drop_caches", "3\n")
        .context("write 3 to /proc/sys/vm/drop_caches before cold-cache timed batch")
}

fn collect_samples(
    roots: &BTreeMap<Arm, PathBuf>,
    config: &Config,
    pinning: &WorkerPinning,
    interrupted: &AtomicBool,
) -> Result<TimedSamples> {
    let arms = measured_arms(config.compares_candidates());
    let mut next_sequences: BTreeMap<Arm, usize> = arms.iter().map(|&arm| (arm, 0_usize)).collect();
    run_warmup_rounds(roots, config, pinning, &mut next_sequences)?;

    let mut values: BTreeMap<Arm, Vec<u64>> = arms
        .iter()
        .map(|&arm| (arm, Vec::with_capacity(config.pairs)))
        .collect();
    let mut physical_values: BTreeMap<Arm, Vec<u64>> = arms
        .iter()
        .map(|&arm| (arm, Vec::with_capacity(config.pairs)))
        .collect();
    // bd-fj2dg: pre-seeded for every arm so a physical arm that somehow took no
    // visit reports 0 rather than being absent, which would make the achieved
    // occupancy ratio silently undefined instead of visibly wrong.
    let mut physical_occupancy_ns: BTreeMap<Arm, u64> =
        arms.iter().map(|&arm| (arm, 0u64)).collect();
    let mut digests = BTreeMap::new();
    let mut observed_worker_threads: BTreeMap<Arm, BTreeSet<usize>> =
        arms.iter().map(|&arm| (arm, BTreeSet::new())).collect();
    let mut observed_worker_cpus: BTreeMap<Arm, BTreeSet<usize>> =
        arms.iter().map(|&arm| (arm, BTreeSet::new())).collect();
    for round in 0..config.pairs {
        ensure!(
            !interrupted.load(Ordering::Relaxed),
            "interrupted during timed workload"
        );
        for &logical_arm in balanced_order(config.compares_candidates(), round) {
            let physical_arm = physical_arm_for(logical_arm, round);
            let root = roots
                .get(&physical_arm)
                .ok_or_else(|| anyhow!("missing workload root for {}", physical_arm.label()))?;
            let sequence = next_sequences[&physical_arm];
            let observation = observe(root, config, sequence, pinning, physical_arm)?;
            *next_sequences
                .get_mut(&physical_arm)
                .expect("all arms initialized") += 1;
            values
                .get_mut(&logical_arm)
                .expect("all arms initialized")
                .push(observation.elapsed_ns);
            physical_values
                .get_mut(&physical_arm)
                .expect("all physical arms initialized")
                .push(observation.elapsed_ns);
            // bd-fj2dg: summed, not min-reduced. `elapsed_ns` takes a best-of to
            // reject noise from the reported number; occupancy is the opposite
            // question — how much of the host this arm consumed in total — so
            // every visit counts, padding included.
            let occupancy_slot = physical_occupancy_ns.entry(physical_arm).or_insert(0);
            *occupancy_slot = occupancy_slot.saturating_add(observation.occupancy_ns);
            observed_worker_threads
                .get_mut(&logical_arm)
                .expect("all arms initialized")
                .extend(observation.observed_worker_threads);
            observed_worker_cpus
                .get_mut(&logical_arm)
                .expect("all arms initialized")
                .extend(observation.observed_worker_cpus);
            if let Some(expected) = digests.insert(physical_arm, observation.digest) {
                ensure!(
                    expected == observation.digest,
                    "{} workload digest changed across rounds",
                    physical_arm.label()
                );
            }
            reset_workload_state(root, config, sequence)?;
            quiesce_arm(root, config)?;
        }
    }
    let expected_digest = digests
        .get(&Arm::KernelA)
        .copied()
        .ok_or_else(|| anyhow!("kernel A workload digest missing"))?;
    ensure!(
        digests.values().all(|digest| *digest == expected_digest),
        "workload result parity failed across mounted arms: {digests:?}"
    );
    let expected_next_sequence = config
        .workload
        .warmup_rounds()
        .checked_add(config.pairs)
        .ok_or_else(|| anyhow!("per-arm observation count overflow"))?;
    ensure!(
        next_sequences
            .values()
            .all(|sequence| *sequence == expected_next_sequence),
        "balanced schedule advanced physical arms unevenly: {next_sequences:?}"
    );
    Ok(TimedSamples {
        values,
        physical_values,
        physical_occupancy_ns,
        digests,
        observed_worker_threads,
        observed_worker_cpus,
        last_sequence: expected_next_sequence
            .checked_sub(1)
            .ok_or_else(|| anyhow!("per-arm final sequence underflow"))?,
    })
}

fn median(mut values: Vec<f64>) -> f64 {
    assert!(!values.is_empty(), "median requires samples");
    values.sort_by(f64::total_cmp);
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        values[middle - 1].midpoint(values[middle])
    } else {
        values[middle]
    }
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut value = *state;
    value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    value ^ (value >> 31)
}

fn bootstrap_median_ci(log_ratios: &[f64], seed: u64) -> BootstrapMedianCi {
    assert!(!log_ratios.is_empty(), "bootstrap requires samples");
    let mut state = seed ^ u64::try_from(log_ratios.len()).expect("sample count fits u64");
    let mut bootstrapped = Vec::with_capacity(BOOTSTRAP_RESAMPLES);
    for _ in 0..BOOTSTRAP_RESAMPLES {
        let mut sample = Vec::with_capacity(log_ratios.len());
        for _ in log_ratios {
            let draw =
                splitmix64(&mut state) % u64::try_from(log_ratios.len()).expect("length fits u64");
            sample.push(log_ratios[usize::try_from(draw).expect("draw fits usize")]);
        }
        bootstrapped.push(median(sample));
    }
    bootstrapped.sort_by(f64::total_cmp);
    let low_index = BOOTSTRAP_RESAMPLES * 25 / 1000;
    let high_index = (BOOTSTRAP_RESAMPLES * 975).div_ceil(1000).saturating_sub(1);
    BootstrapMedianCi {
        median: median(log_ratios.to_vec()).exp(),
        low: bootstrapped[low_index].exp(),
        high: bootstrapped[high_index].exp(),
    }
}

fn null_log_margin(kernel: BootstrapMedianCi, fuse: BootstrapMedianCi) -> f64 {
    [kernel.low, kernel.high, fuse.low, fuse.high]
        .into_iter()
        .map(|ratio| ratio.ln().abs())
        .fold(0.0_f64, f64::max)
}

fn clears_twice_null_margin(
    competitive: BootstrapMedianCi,
    kernel_null: BootstrapMedianCi,
    fuse_null: BootstrapMedianCi,
) -> bool {
    let required_log_margin = 2.0 * null_log_margin(kernel_null, fuse_null);
    competitive.low.ln() > required_log_margin || -competitive.high.ln() > required_log_margin
}

fn worker_thread_observation_is_clear(
    observed_by_arm: &BTreeMap<Arm, BTreeSet<usize>>,
    requested: usize,
    arms: &[Arm],
) -> bool {
    let expected = BTreeSet::from([requested]);
    arms.iter()
        .all(|arm| observed_by_arm.get(arm) == Some(&expected))
}

/// Every arm's timed threads must have run on exactly the bound CPU set.
///
/// A thread that reported any other CPU means the single-CPU binding did not
/// hold, which is the variance source the A/A nulls are sensitive to, so the
/// run is not admissible.
fn worker_cpu_pinning_is_clear(
    observed_by_arm: &BTreeMap<Arm, BTreeSet<usize>>,
    expected: &BTreeSet<usize>,
    arms: &[Arm],
) -> bool {
    arms.iter()
        .all(|arm| observed_by_arm.get(arm) == Some(expected))
}

/// Gate for the candidate-vs-candidate estimator itself.
///
/// When the two candidate configurations are deliberately identical, the
/// cross-pair ratio is a null and has to land at 1.0 within the same bar every
/// other A/A null clears — that null is what makes any later
/// candidate-vs-candidate number worth reading. When they differ the ratio is
/// the estimate, not a null, and this is vacuously true.
fn candidate_cross_null_is_clear(
    configurations_differ: bool,
    ratio: Option<BootstrapMedianCi>,
    maximum_null_ratio: f64,
) -> bool {
    if configurations_differ {
        return true;
    }
    ratio.is_none_or(|ratio| null_control_is_clear(ratio, maximum_null_ratio))
}

fn crossover_log_ratios(numerator: &[u64], denominator: &[u64]) -> Result<Vec<f64>> {
    ensure!(
        numerator.len() == denominator.len() && !numerator.is_empty(),
        "paired ratio arms must be non-empty and equal length"
    );
    ensure!(
        numerator.len().is_multiple_of(ESTIMATOR_BLOCK_ROUNDS),
        "paired ratio arms must contain complete crossover blocks"
    );
    let per_round = numerator
        .iter()
        .zip(denominator)
        .map(|(&num, &den)| {
            ensure!(num > 0 && den > 0, "timed samples must be positive");
            Ok((num as f64).ln() - (den as f64).ln())
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(per_round
        .as_chunks::<ESTIMATOR_BLOCK_ROUNDS>()
        .0
        .iter()
        .map(|block| block.iter().sum::<f64>() / ESTIMATOR_BLOCK_DIVISOR)
        .collect())
}

/// Within-window paired log ratio between two A/A arm pairs.
///
/// Each round contributes the difference of the two pairs' mean log wall time,
/// so anything common to the whole round — host drift, thermal state, whatever
/// else moved between windows — cancels before the ratio is formed. Blocks of
/// [`ESTIMATOR_BLOCK_ROUNDS`] rounds are then averaged so one bootstrap sample
/// is a complete balanced crossover block.
///
/// `fuse_over_kernel` uses it with the FUSE and kernel pairs; a
/// candidate-vs-candidate comparison uses it with the two candidate pairs, and
/// gets exactly the same cancellation for free. That is the whole point of
/// bd-3tqgc: the arms it compares ran in the SAME window, so the 4.71%
/// cross-window spread that swamped every remaining metadata lever never
/// enters the estimate.
fn paired_group_log_ratios(
    samples: &TimedSamples,
    numerator: [Arm; 2],
    denominator: [Arm; 2],
) -> Result<Vec<f64>> {
    let series = |arm: Arm| -> Result<&Vec<u64>> {
        samples
            .values
            .get(&arm)
            .ok_or_else(|| anyhow!("missing timed samples for {}", arm.label()))
    };
    let numerator_left = series(numerator[0])?;
    let numerator_right = series(numerator[1])?;
    let denominator_left = series(denominator[0])?;
    let denominator_right = series(denominator[1])?;
    ensure!(
        numerator_left.len() == numerator_right.len()
            && numerator_left.len() == denominator_left.len()
            && numerator_left.len() == denominator_right.len(),
        "paired arms must have equal sample counts"
    );
    ensure!(
        !numerator_left.is_empty() && numerator_left.len() % ESTIMATOR_BLOCK_ROUNDS == 0,
        "paired arms must contain complete crossover blocks"
    );
    let per_round = numerator_left
        .iter()
        .zip(numerator_right)
        .zip(denominator_left.iter().zip(denominator_right))
        .map(|((&num_left, &num_right), (&den_left, &den_right))| {
            ensure!(
                num_left > 0 && num_right > 0 && den_left > 0 && den_right > 0,
                "timed samples must be positive"
            );
            Ok(0.5
                * ((num_left as f64).ln() + (num_right as f64).ln()
                    - (den_left as f64).ln()
                    - (den_right as f64).ln()))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(per_round
        .as_chunks::<ESTIMATOR_BLOCK_ROUNDS>()
        .0
        .iter()
        .map(|block| block.iter().sum::<f64>() / ESTIMATOR_BLOCK_DIVISOR)
        .collect())
}

fn competitive_log_ratios(samples: &TimedSamples) -> Result<Vec<f64>> {
    paired_group_log_ratios(samples, CANDIDATE_A_ARMS, KERNEL_ARMS)
}

fn read_cpu_ticks() -> Result<BTreeMap<usize, CpuTicks>> {
    let content = fs::read_to_string("/proc/stat").context("read /proc/stat")?;
    let mut cpus = BTreeMap::new();
    for line in content.lines() {
        let mut fields = line.split_ascii_whitespace();
        let Some(label) = fields.next() else {
            continue;
        };
        let Some(suffix) = label.strip_prefix("cpu") else {
            continue;
        };
        if suffix.is_empty() || !suffix.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let cpu = suffix.parse::<usize>().context("parse CPU index")?;
        let ticks = fields
            .map(str::parse::<u64>)
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| format!("parse /proc/stat ticks for cpu{cpu}"))?;
        ensure!(ticks.len() >= 5, "cpu{cpu} /proc/stat row is too short");
        let total = ticks.iter().copied().sum();
        let idle = ticks[3].saturating_add(ticks[4]);
        // Field 5. The `ticks.len() >= 5` check above already guarantees it.
        let iowait = ticks[4];
        cpus.insert(
            cpu,
            CpuTicks {
                total,
                idle,
                iowait,
            },
        );
    }
    ensure!(!cpus.is_empty(), "no per-CPU rows in /proc/stat");
    Ok(cpus)
}

/// Per-device milliseconds spent doing I/O — `/proc/diskstats` field 10.
///
/// Every other field in that file counts REQUESTS or SECTORS, which say how much
/// work arrived, not whether the device could keep up. Field 10 is wall time the
/// request queue was non-empty, so a fraction built from it over the same window
/// is device UTILISATION: 1.0 means the queue never drained.
///
/// This exists because bd-xhl2g measured that iowait cannot stand in for it. In
/// 9 windows with `dm-0` at 0.98-1.00 utilisation, off-placement mean iowait read
/// 0.0165-0.2283, and 4 of those 9 sat INSIDE the quiet population's range
/// (max quiet 0.020123). iowait tracks how many tasks are blocked at once, not
/// how hard the device is being pushed — a saturated queue with few blocked
/// readers looks exactly like an idle host.
///
/// Errors are the caller's to swallow: this is evidence, never a gate input.
fn read_disk_io_ms() -> Result<BTreeMap<String, u64>> {
    let mut out = BTreeMap::new();
    for line in fs::read_to_string("/proc/diskstats")?.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Name is field 3 (1-indexed); io_ticks is field 13 (1-indexed), which is
        // the kernel's "field 10" in Documentation/admin-guide/iostats.rst because
        // that document numbers from the first STAT rather than the first column.
        if fields.len() < 13 {
            continue;
        }
        if let Ok(ms) = fields[12].parse::<u64>() {
            out.insert(fields[2].to_string(), ms);
        }
    }
    ensure!(!out.is_empty(), "no device rows in /proc/diskstats");
    Ok(out)
}

/// Per-device utilisation over a window, from two `read_disk_io_ms` snapshots.
///
/// `elapsed_ms` is measured rather than assumed, because the sampler's window is
/// `CPU_SAMPLE_INTERVAL` plus whatever the two `/proc` reads cost, and dividing
/// by the nominal interval would report utilisation above 1.0 on a pinned device.
/// Clamped to `1.0` regardless, since a device cannot be busier than the clock.
fn device_io_fractions(
    before: &BTreeMap<String, u64>,
    after: &BTreeMap<String, u64>,
    elapsed_ms: f64,
) -> BTreeMap<String, f64> {
    let mut out = BTreeMap::new();
    if elapsed_ms <= 0.0 {
        return out;
    }
    for (device, start) in before {
        let Some(end) = after.get(device) else {
            continue;
        };
        let busy_ms = end.saturating_sub(*start) as f64;
        out.insert(device.clone(), (busy_ms / elapsed_ms).min(1.0));
    }
    out
}

/// One sample of per-CPU busy AND iowait fractions over `CPU_SAMPLE_INTERVAL`.
///
/// Both come from the same tick pair, so they describe the same window and can
/// be compared without assuming the two sleeps saw the same host.
///
/// The busy half is arithmetically identical to what `sample_cpu_busy` returned
/// before iowait was recorded: `idle` still means idle+iowait, so a CPU blocked
/// on I/O still counts as NOT busy. That is a real limitation and it is left in
/// place rather than quietly fixed — see `CpuTicks::idle`. The iowait map is how
/// a reader now detects the case the busy map cannot express.
fn sample_cpu_load() -> Result<(BTreeMap<usize, f64>, BTreeMap<usize, f64>)> {
    let before = read_cpu_ticks()?;
    thread::sleep(CPU_SAMPLE_INTERVAL);
    let after = read_cpu_ticks()?;
    let mut busy = BTreeMap::new();
    let mut iowait = BTreeMap::new();
    for (cpu, start) in before {
        let end = after
            .get(&cpu)
            .ok_or_else(|| anyhow!("cpu{cpu} disappeared during load sample"))?;
        let total = end.total.saturating_sub(start.total);
        let idle = end.idle.saturating_sub(start.idle);
        let waited = end.iowait.saturating_sub(start.iowait);
        let (busy_fraction, iowait_fraction) = if total == 0 {
            (1.0, 0.0)
        } else {
            (
                total.saturating_sub(idle) as f64 / total as f64,
                waited as f64 / total as f64,
            )
        };
        busy.insert(cpu, busy_fraction);
        iowait.insert(cpu, iowait_fraction);
    }
    Ok((busy, iowait))
}

/// Busy fractions only, for the callers that gate on them.
fn sample_cpu_busy() -> Result<BTreeMap<usize, f64>> {
    Ok(sample_cpu_load()?.0)
}

/// A CPU outside the placement set counts as carrying EXTERNAL load above this
/// busy fraction (bd-bt2dy).
///
/// Calibrated against the two real windows that motivated this, both sampled by
/// the harness itself: the contended window had 5 off-placement CPUs above `0.2`
/// (one pinned at `1.000`, off-placement mean `0.081`), the quiet window had 0
/// (max `0.170`, mean `0.028`). `0.25` sits above the quiet window's worst CPU
/// and far below the contended window's, so the two separate cleanly.
const EXTERNAL_BUSY_CPU_FRACTION: f64 = 0.25;

/// How many off-placement CPUs may carry external load before a SAMPLE counts as
/// contended.
///
/// ⚠ RECALIBRATED 2026-09-01 from `2` to `4` (bd-d5pdz). The original `2` was not
/// wrong when it was set; the host it was calibrated against no longer exists.
/// It was derived when "quiet" meant ZERO busy off-placement CPUs, and on the
/// current fleet that state is unreachable — so the gate had stopped
/// discriminating and was refusing every window, the quietest ones included.
///
/// The recalibration is the same shape as the original: measure a genuinely-quiet
/// window and a genuinely-loaded one and put the threshold between them. Taken
/// with `scripts/external_load_calibration.py`, which replays this exact verdict
/// over a grid of thresholds, at `EXTERNAL_BUSY_CPU_FRACTION = 0.25`:
///
///   QUIET   4 windows x 40 samples, loadavg ~5 (this box's real floor)
///           per-sample counts 1-5, median 2, max 5
///           ALL FOUR were REFUSED at the old limit, contended fraction
///           0.225-0.375 against a 0.10 ceiling
///   LOADED  synthetic 8 spinners  min 11, median 14, max 19
///           synthetic 32 spinners min 33, median 35, max 47
///           real fleet (bd-xhl2g harvest) 11, 25, 48
///
/// The old `2` sat BELOW the quiet population's own MEDIAN, which is why nothing
/// could pass it: half of a quiet window's samples are at or over it by
/// construction.
///
/// WHY `4` AND NOT MORE. `4` is the SMALLEST limit that admits all four quiet
/// windows, and it is chosen deliberately over the looser values that also work:
///
///   L=3  quiet 2/4 admitted        — still refuses genuinely-quiet windows
///   L=4  quiet 4/4, fraction 0.000-0.050 against the 0.10 ceiling; loaded 0/2
///        at fraction 1.000; and the 2026 contended window (5 busy CPUs) is
///        STILL REFUSED, because 5 > 4
///   L>=5 admits the 2026 contended window and buys nothing — the loaded
///        windows are already refused outright at 1.000
///
/// So `4` is the only value that both makes the gate satisfiable and preserves
/// the refusal of the window that originally motivated the gate. That window is
/// pinned by `external_load_policy_separates_the_two_real_windows_bd_bt2dy`.
///
/// ⚠ THIS LOOSENS A REFUSAL CRITERION, and that direction is the safe one: every
/// row admitted under `2` is still admitted under `4`, so no banked ratio is
/// invalidated. Rows banked before this date were measured against a STRICTER
/// gate. It cannot manufacture a win either — every row this veto has refused
/// was an `HONEST_LOSS`.
///
/// ⚠ It does NOT make the fleet quiet, and does not close bd-8c9u0. That bead
/// removes the 11-48 band; it cannot remove the 1-5 floor measured above, which
/// is this box's irreducible background. The earlier assumption that bd-8c9u0
/// might make this recalibration unnecessary is refuted by the quiet population:
/// even at loadavg ~5 with no other benchmark running, the old limit refused
/// 4 windows out of 4.
const MAX_EXTERNAL_BUSY_CPUS: usize = 4;

/// The limit that still applies to a sample taken during an I/O STORM (bd-d5pdz).
///
/// Raising `MAX_EXTERNAL_BUSY_CPUS` from `2` to `4` is correct for CPU contention
/// and WRONG to extend to a storm, and that is not a guess — it was measured the
/// same afternoon. A real fleet window at loadavg **731** produced busy-CPU counts
/// of p50 `2`, p90 `4`, max `8`: statistically indistinguishable from the quiet
/// windows (p50 `2`, p90 `3-4`, max `5`). It looks quiet because it IS quiet by
/// this metric — the load is D-state, and `CpuTicks::idle` sums /proc/stat fields
/// 4+5, so iowait counts as IDLE in every busy fraction here.
///
/// The old limit of `2` refused that window, but only INCIDENTALLY: at a contended
/// fraction of 0.325/0.350 it was tripped by occasional count spikes, not by
/// seeing the storm. At `4` those windows come back CLEAN (0.050/0.025), so the
/// recalibration would have opened a hole that nobody decided to open — and an
/// I/O storm is the contention a FILESYSTEM comparator can least afford, since
/// bd-xhl2g measured the storm to be on our own backing store (dm-0 0.9999,
/// nvme0n1p3 0.9963).
///
/// So the relaxation is SCOPED rather than dropped: a storm sample keeps the old
/// limit. Note carefully what this is and is not. It is NOT the iowait GATE —
/// that decision is bd-xhl2g's and is deliberately left there. It never refuses a
/// sample the shipping code would have admitted; it only declines to extend a NEW
/// tolerance into windows that never had it. The set of refused runs is therefore
/// a strict subset of today's, which is why it can land without re-running a
/// single banked row.
const MAX_EXTERNAL_BUSY_CPUS_UNDER_IO_STORM: usize = 2;

/// Off-placement mean iowait above which a SAMPLE is treated as an I/O storm.
///
/// Calibrated from the two populations, which separate by two orders of
/// magnitude:
///
///   quiet   0.002057, 0.002199, 0.002369, 0.004484, 0.006937, 0.007649, 0.020123
///   storm   0.864447, 0.870921, 0.920051, 0.922171   (parallel-build windows)
///
/// ⚠ CORRECTED 2026-09-01 (bd-xhl2g). This comment previously listed three quiet
/// samples and claimed `0.10` sits "~25x above the worst quiet sample". Four more
/// quiet windows harvested at loadavg ~5-7 reached 0.020123, so the real margin is
/// **4.9x**, not 25x. The value is still defensible; the stated headroom was not.
///
/// ⚠ AND IT DETECTS THE WRONG THING, which matters more than the margin. This
/// threshold names itself an I/O-STORM detector, and bd-xhl2g measured that it is
/// not one. Across 9 windows with `dm-0` held at 0.98-1.00 utilisation by direct
/// reads, off-placement mean iowait read:
///
///   0.016519  0.016792  0.018185  0.020425  0.023634  0.041493  0.052810
///   0.066296  0.228283
///
/// Exactly ONE of the nine clears `0.10`. Four sit inside the quiet range above.
/// iowait is high when many tasks are blocked AT ONCE — the parallel-build storms
/// ran at loadavg 443-731 — and a fully saturated queue driven by three readers at
/// loadavg 9.9 is invisible to it.
///
/// So what this constant actually selects is HEAVY MULTI-TASK I/O LOAD, which is a
/// real and useful thing to withhold the busy relaxation from, and it is left in
/// place for that. It is not a device-contention gate and must not be described as
/// one. `peak_device_io_fraction` is the field that measures the queue.
const IO_STORM_OFF_PLACEMENT_MEAN_IOWAIT: f64 = 0.10;

/// Fraction of contended samples above which a run is refused.
///
/// ⚠ The first version of this gate refused a run on a SINGLE contended sample.
/// That was wrong, and it was measured to be wrong within the hour, on real runs:
///
///   synthetic sustained load (the shape that flipped a verdict)   23/23 = 100.0%
///   quiet box, warm-stat run 1                                     2/71 =   2.8%
///   quiet box, warm-stat run 2                                     1/70 =   1.4%
///
/// Both quiet-box runs were refused, and neither had a co-tenant — just ordinary
/// background churn on a 64-thread machine. Transient blips sit at or below 3%;
/// genuine contention sat at 100%. `0.10` separates them by more than 3x either
/// way.
///
/// This is a policy correction, not a convenience threshold, and the distinction
/// is real: a median-of-32-pairs crossover estimator is *designed* to absorb a
/// perturbation touching a couple of pairs, whereas sustained load biases every
/// pair. The two cases differ in kind, not merely in degree.
const MAX_CONTENDED_SAMPLE_FRACTION: f64 = 0.10;

/// Consecutive contended samples that refuse a run regardless of the fraction.
///
/// The fraction alone is blind to a short, dense burst inside a long run: three
/// back-to-back contended samples is a real event, not sampling noise, even when
/// it is 3% of a 100-sample run.
const MAX_CONSECUTIVE_CONTENDED_SAMPLES: usize = 3;

/// Verdict for one during-run external-load sample.
///
/// Split out as a pure function so the policy is testable without spawning a
/// thread or needing a busy machine.
fn external_busy_cpu_count(
    busy: &BTreeMap<usize, f64>,
    placement_cpus: &BTreeSet<usize>,
    limit_fraction: f64,
) -> usize {
    busy.iter()
        .filter(|(cpu, _)| !placement_cpus.contains(*cpu))
        .filter(|(_, load)| **load > limit_fraction)
        .count()
}

/// Accumulated external-load evidence for one run (bd-bt2dy).
#[derive(Debug, Default, Clone)]
struct ExternalLoadWitness {
    samples: usize,
    max_busy_cpus: usize,
    /// Samples whose busy-CPU count exceeded the limit.
    over_limit_samples: usize,
    /// Longest run of consecutive contended samples — the signal that separates a
    /// dense burst from scattered background churn.
    max_consecutive_over_limit: usize,
    /// Live counter feeding `max_consecutive_over_limit`.
    current_consecutive: usize,
    /// Samples that were treated as an I/O storm, and so were held to
    /// `MAX_EXTERNAL_BUSY_CPUS_UNDER_IO_STORM` rather than the relaxed limit.
    /// Evidence only — it says how often the scoping actually bound (bd-d5pdz).
    io_storm_samples: usize,
    /// Largest off-placement mean busy fraction seen in any single sample.
    peak_mean_busy: f64,
    /// Largest ON-placement mean busy fraction — OUR OWN arms (bd-arm-contention).
    ///
    /// franken_numpy confirmed 2026-08-16 that its own arm slows the incumbent it is
    /// measured against, and that an A/A null cannot catch it: an A/A compares an arm
    /// against ITSELF, so a bias hitting both halves cancels exactly.
    ///
    /// This harness had the same blind spot. `peak_mean_busy` above measures busy-ness
    /// OFF the placement set, and the placement set is precisely
    /// driver + driver_guard + fuse + fuse_guard — every CPU our own arms run on. So
    /// the witness that refuses runs for contention could not see contention we cause
    /// ourselves.
    ///
    /// Recorded SEPARATELY and deliberately NOT fed to the verdict. The external check
    /// stays the gate; this is evidence, so that "the run was quiet" can be
    /// distinguished from "the run was quiet apart from ourselves" after the fact.
    /// Gating on it would be a new refusal criterion smuggled in as a diagnostic.
    peak_placement_mean_busy: f64,
    /// Largest off-placement mean IOWAIT fraction seen in any single sample.
    ///
    /// The busy fields above cannot see an I/O storm at all, because iowait
    /// counts as idle in `CpuTicks`. A host at 53% iowait and 5% CPU therefore
    /// passes the external-load gate cleanly while every arm on it contends for
    /// the same disk queue.
    ///
    /// Recorded and deliberately NOT fed to the verdict, on the same reasoning
    /// as `peak_placement_mean_busy`: gating on it would smuggle a new refusal
    /// criterion in as a diagnostic, and would retroactively split banked rows
    /// into admitted and refused without re-running any of them. Whether it
    /// SHOULD gate is bd-xhl2g, which needs a calibration window of the kind
    /// `EXTERNAL_BUSY_CPU_FRACTION` got before a threshold means anything — and
    /// must also settle whether an iowait storm on a DIFFERENT device can hurt us
    /// at all, since a CPU in iowait is idle rather than stealing our cycles.
    ///
    /// ⚠ AMENDED 2026-09-01 (bd-d5pdz), and the amendment is narrow on purpose.
    /// Per-sample off-placement iowait now selects WHICH busy-CPU limit applies —
    /// see `MAX_EXTERNAL_BUSY_CPUS_UNDER_IO_STORM`. That is still not a gate: it
    /// can only withhold the relaxation introduced that day, never refuse a sample
    /// the previous code admitted, so it cannot retroactively split banked rows.
    /// Whether iowait should REFUSE a run remains bd-xhl2g, untouched.
    peak_mean_iowait: f64,
    /// Largest ON-placement mean iowait fraction — our own arms blocked on I/O.
    peak_placement_mean_iowait: f64,
    /// Lowest clock seen on ANY placement CPU during the timed region, MHz.
    ///
    /// `cpu_mhz_observed` samples once before the run and once after. Those two
    /// endpoints cannot answer the question the btrfs row actually turns on:
    /// whether an arm's core sat at the 1429 MHz floor WHILE it was being
    /// measured. A core that parks between the two snapshots is invisible to
    /// both. This is the floor actually observed across the measured region.
    ///
    /// `None` until the first clock sample, so a run whose sampler never fired
    /// reports absence rather than a fabricated 0.0.
    min_placement_mhz: Option<f64>,
    /// Highest clock seen on any placement CPU during the timed region, MHz.
    /// With the floor above this gives the DURING-run spread, which is the figure
    /// `cpu_mhz_observed.placement.spread` approximates from one instant.
    max_placement_mhz: Option<f64>,
    /// Clock samples taken. Zero means the two endpoint figures are all there is.
    clock_samples: usize,
    /// Highest single-device utilisation seen in any sample, and which device.
    ///
    /// bd-xhl2g: the mechanism by which I/O load hurts a mounted comparator is
    /// contention for the DEVICE QUEUE, and until now nothing in the report
    /// measured it — the harness read `/proc/stat` and never `/proc/diskstats`.
    /// iowait was the closest available proxy and was measured NOT to be one
    /// (see `read_disk_io_ms`).
    ///
    /// Recorded and deliberately NOT fed to the verdict, on exactly the reasoning
    /// that landed `peak_mean_iowait` as evidence: a new refusal criterion would
    /// retroactively split banked rows into admitted and refused without
    /// re-running any of them. Whether device utilisation SHOULD gate needs the
    /// one thing this campaign has never measured — whether a saturated queue
    /// actually moves a ratio — and that is bd-cljvq, not this field.
    peak_device_io_fraction: f64,
    busiest_device: Option<String>,
    /// Running sum of each device's per-sample utilisation, so a SUSTAINED figure
    /// can be reported beside the peak.
    ///
    /// Both are here because measurement said one is not enough (bd-cljvq). The
    /// PEAK is a burst detector and separates badly: on a quiet box at loadavg
    /// 4.3-8.2 it reached 0.061, 0.106, 0.133, 0.354, 0.496, 0.529 — so a quiet
    /// window can peak past HALF a pinned device, and against a saturated ~1.0
    /// that is under 2x with overlap. The window MEAN separates cleanly on the
    /// same evidence (quiet 0.023-0.125 vs saturated 0.983-1.000, ~7.8x, no
    /// overlap), because a single stalled second cannot move it.
    ///
    /// Neither gates. Recording both is what lets bd-cljvq ask whether a ratio
    /// moves with a BURST or with SUSTAINED pressure — different questions with
    /// different answers, and a single field would have silently picked one.
    device_io_sums: BTreeMap<String, f64>,
    /// Samples in which diskstats could be read at all. Zero means the two
    /// fields above are absence, not a measured quiet.
    device_samples: usize,
}

impl ExternalLoadWitness {
    fn observe(
        &mut self,
        busy: &BTreeMap<usize, f64>,
        iowait: &BTreeMap<usize, f64>,
        placement: &BTreeSet<usize>,
        limit: usize,
    ) {
        self.samples += 1;
        let count = external_busy_cpu_count(busy, placement, EXTERNAL_BUSY_CPU_FRACTION);
        self.max_busy_cpus = self.max_busy_cpus.max(count);
        // bd-d5pdz: a storm sample keeps the pre-relaxation limit. `min` is what
        // makes this incapable of tightening past the caller's limit, so a caller
        // passing a stricter limit than the storm value still gets its own.
        let off_iowait_mean = mean_off_placement(iowait, placement);
        let effective_limit = if off_iowait_mean > IO_STORM_OFF_PLACEMENT_MEAN_IOWAIT {
            self.io_storm_samples += 1;
            limit.min(MAX_EXTERNAL_BUSY_CPUS_UNDER_IO_STORM)
        } else {
            limit
        };
        if count > effective_limit {
            self.over_limit_samples += 1;
            self.current_consecutive += 1;
            self.max_consecutive_over_limit = self
                .max_consecutive_over_limit
                .max(self.current_consecutive);
        } else {
            self.current_consecutive = 0;
        }
        let off: Vec<f64> = busy
            .iter()
            .filter(|(cpu, _)| !placement.contains(*cpu))
            .map(|(_, load)| *load)
            .collect();
        let on: Vec<f64> = busy
            .iter()
            .filter(|(cpu, _)| placement.contains(*cpu))
            .map(|(_, load)| *load)
            .collect();
        if !on.is_empty() {
            let mean = on.iter().sum::<f64>() / on.len() as f64;
            if mean > self.peak_placement_mean_busy {
                self.peak_placement_mean_busy = mean;
            }
        }
        if !off.is_empty() {
            let mean = off.iter().sum::<f64>() / off.len() as f64;
            if mean > self.peak_mean_busy {
                self.peak_mean_busy = mean;
            }
        }
        let off_iowait: Vec<f64> = iowait
            .iter()
            .filter(|(cpu, _)| !placement.contains(*cpu))
            .map(|(_, waited)| *waited)
            .collect();
        let on_iowait: Vec<f64> = iowait
            .iter()
            .filter(|(cpu, _)| placement.contains(*cpu))
            .map(|(_, waited)| *waited)
            .collect();
        if !off_iowait.is_empty() {
            let mean = off_iowait.iter().sum::<f64>() / off_iowait.len() as f64;
            if mean > self.peak_mean_iowait {
                self.peak_mean_iowait = mean;
            }
        }
        if !on_iowait.is_empty() {
            let mean = on_iowait.iter().sum::<f64>() / on_iowait.len() as f64;
            if mean > self.peak_placement_mean_iowait {
                self.peak_placement_mean_iowait = mean;
            }
        }
    }

    /// Record device utilisation for one sample (bd-xhl2g).
    ///
    /// Separate from `observe` for the same reason `observe_clock` is: folding it
    /// in would touch every existing test call site for a field none of them
    /// exercise, and a host that cannot read `/proc/diskstats` must still be able
    /// to take CPU samples.
    ///
    /// Evidence, not a gate — nothing here can refuse a run.
    fn observe_device_io(&mut self, util: &BTreeMap<String, f64>) {
        if util.is_empty() {
            return;
        }
        self.device_samples += 1;
        for (device, fraction) in util {
            if *fraction > self.peak_device_io_fraction {
                self.peak_device_io_fraction = *fraction;
                self.busiest_device = Some(device.clone());
            }
            *self.device_io_sums.entry(device.clone()).or_insert(0.0) += *fraction;
        }
    }

    /// The busiest device's SUSTAINED utilisation, and its name.
    ///
    /// Mean over the samples actually taken, not over the run's wall time, so a
    /// sampler that missed reads reports the mean of what it saw rather than a
    /// figure diluted towards zero by its own gaps.
    fn mean_device_io(&self) -> (f64, Option<String>) {
        if self.device_samples == 0 {
            return (0.0, None);
        }
        let samples = self.device_samples as f64;
        self.device_io_sums
            .iter()
            .map(|(device, sum)| (sum / samples, device))
            .fold((0.0, None), |(best, name), (mean, device)| {
                if mean > best {
                    (mean, Some(device.clone()))
                } else {
                    (best, name)
                }
            })
    }

    /// Record the clocks of the CPUs our own arms occupy.
    ///
    /// Separate from `observe` on purpose: folding it in would mean touching
    /// eight test call sites for a field none of them exercise, and the two are
    /// genuinely independent readings that happen to share a sampler.
    ///
    /// Evidence, not a gate — nothing here refuses a run. A threshold would need
    /// its own calibration window, and the campaign has none for clock.
    fn observe_clock(&mut self, mhz: &BTreeMap<usize, f64>, placement: &BTreeSet<usize>) {
        let mut saw = false;
        for (_, clock) in mhz.iter().filter(|(cpu, _)| placement.contains(*cpu)) {
            saw = true;
            self.min_placement_mhz = Some(match self.min_placement_mhz {
                Some(current) if current <= *clock => current,
                _ => *clock,
            });
            self.max_placement_mhz = Some(match self.max_placement_mhz {
                Some(current) if current >= *clock => current,
                _ => *clock,
            });
        }
        if saw {
            self.clock_samples += 1;
        }
    }

    /// During-run clock spread on the arms' own cores, `max / min`.
    ///
    /// `None` when no clock sample landed, or when the floor is zero — a divide
    /// this must not perform silently.
    fn placement_mhz_spread(&self) -> Option<f64> {
        match (self.min_placement_mhz, self.max_placement_mhz) {
            (Some(min), Some(max)) if min > 0.0 => Some(max / min),
            _ => None,
        }
    }

    /// Fraction of samples that were contended.
    fn contended_fraction(&self) -> f64 {
        if self.samples == 0 {
            return 0.0;
        }
        self.over_limit_samples as f64 / self.samples as f64
    }

    /// A run is refused only for SUSTAINED contention: too large a share of the
    /// measured region, or a dense burst inside it. Scattered single samples on a
    /// busy-ish shared box are tolerated, because the crossover estimator absorbs
    /// a perturbation touching a couple of pairs.
    fn clean(&self) -> bool {
        self.contended_fraction() <= MAX_CONTENDED_SAMPLE_FRACTION
            && self.max_consecutive_over_limit < MAX_CONSECUTIVE_CONTENDED_SAMPLES
    }
}

/// Mean of the OFF-placement entries of a per-CPU map, or 0.0 when there are none.
fn mean_off_placement(values: &BTreeMap<usize, f64>, placement: &BTreeSet<usize>) -> f64 {
    let off: Vec<f64> = values
        .iter()
        .filter(|(cpu, _)| !placement.contains(*cpu))
        .map(|(_, v)| *v)
        .collect();
    if off.is_empty() {
        0.0
    } else {
        off.iter().sum::<f64>() / off.len() as f64
    }
}

fn busy_cpus_above_limit(
    busy: &BTreeMap<usize, f64>,
    allowed_cpus: &BTreeSet<usize>,
    limit: f64,
) -> Result<Vec<(usize, f64)>> {
    allowed_cpus
        .iter()
        .map(|cpu| {
            let load = busy
                .get(cpu)
                .copied()
                .ok_or_else(|| anyhow!("allowed cpu{cpu} disappeared during load sample"))?;
            Ok((*cpu, load))
        })
        .filter_map(|row: Result<(usize, f64)>| match row {
            Ok((cpu, load)) if load > limit => Some(Ok((cpu, load))),
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
        .collect()
}

fn format_busy_cpus(cpus: &[(usize, f64)]) -> String {
    if cpus.is_empty() {
        return "none".to_owned();
    }
    cpus.iter()
        .map(|(cpu, load)| format!("cpu{cpu}={:.1}%", load * 100.0))
        .collect::<Vec<_>>()
        .join(",")
}

fn wait_for_host_quiet(
    allowed_cpus: &BTreeSet<usize>,
    required_clear_samples: usize,
    timeout_ms: u64,
    phase: &str,
) -> Result<HostQuietWindow> {
    let started = Instant::now();
    let timeout = Duration::from_millis(timeout_ms);
    let mut samples_observed = 0;
    let mut consecutive_clear = 0;
    loop {
        let busy_fractions = sample_cpu_busy()?;
        samples_observed += 1;
        let busy_cpus =
            busy_cpus_above_limit(&busy_fractions, allowed_cpus, MAX_DRIVER_PREFLIGHT_BUSY)?;
        if busy_cpus.is_empty() {
            consecutive_clear += 1;
            if consecutive_clear >= required_clear_samples {
                return Ok(HostQuietWindow {
                    busy_fractions,
                    samples_observed,
                    elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                });
            }
        } else {
            consecutive_clear = 0;
        }
        if started.elapsed() >= timeout {
            bail!(
                "{phase} did not obtain {required_clear_samples} consecutive clear host-wide samples within {timeout_ms} ms after {samples_observed} samples; last busy CPUs above {:.1}%: {}",
                MAX_DRIVER_PREFLIGHT_BUSY * 100.0,
                format_busy_cpus(&busy_cpus)
            );
        }
    }
}

fn parse_cpu_list(value: &str) -> Result<BTreeSet<usize>> {
    let mut cpus = BTreeSet::new();
    for range in value.trim().split(',').filter(|part| !part.is_empty()) {
        if let Some((start, end)) = range.split_once('-') {
            let start = start.parse::<usize>().context("parse CPU range start")?;
            let end = end.parse::<usize>().context("parse CPU range end")?;
            ensure!(start <= end, "descending CPU range: {range}");
            cpus.extend(start..=end);
        } else {
            cpus.insert(range.parse::<usize>().context("parse CPU index")?);
        }
    }
    ensure!(!cpus.is_empty(), "CPU list is empty");
    Ok(cpus)
}

fn format_cpu_list(cpus: impl IntoIterator<Item = usize>) -> String {
    cpus.into_iter()
        .map(|cpu| cpu.to_string())
        .collect::<Vec<_>>()
        .join(":")
}

fn self_allowed_cpus() -> Result<BTreeSet<usize>> {
    let status = fs::read_to_string("/proc/self/status").context("read /proc/self/status")?;
    let allowed = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:\t"))
        .ok_or_else(|| anyhow!("Cpus_allowed_list missing from /proc/self/status"))?;
    parse_cpu_list(allowed)
}

fn self_cpu_affinity_mask() -> Result<String> {
    let status = fs::read_to_string("/proc/self/status").context("read /proc/self/status")?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed:\t"))
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("Cpus_allowed missing from /proc/self/status"))
}

fn cgroup_cpuset_effective() -> Option<String> {
    let cgroup = fs::read_to_string("/proc/self/cgroup").ok()?;
    let mut candidates = Vec::new();
    for line in cgroup.lines() {
        let mut fields = line.splitn(3, ':');
        let _hierarchy = fields.next()?;
        let controllers = fields.next()?;
        let relative = fields.next()?.trim_start_matches('/');
        if controllers.is_empty() {
            candidates.push(
                Path::new("/sys/fs/cgroup")
                    .join(relative)
                    .join("cpuset.cpus.effective"),
            );
        } else if controllers.split(',').any(|name| name == "cpuset") {
            candidates.push(
                Path::new("/sys/fs/cgroup/cpuset")
                    .join(relative)
                    .join("cpuset.cpus.effective"),
            );
            candidates.push(
                Path::new("/sys/fs/cgroup/cpuset")
                    .join(relative)
                    .join("cpuset.cpus"),
            );
        }
    }
    candidates
        .into_iter()
        .find_map(|path| fs::read_to_string(path).ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// How strictly a per-CPU frequency-provenance file must be readable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FrequencyProvenance {
    /// Every allowed CPU must expose the file.
    EveryCpu,
    /// Either every allowed CPU exposes the file, or none does.
    ///
    /// A virtualized host whose hypervisor owns frequency selection has no
    /// cpufreq interface at all, so there is no governor or driver policy to
    /// record. That is reported as `unavailable` — never as a policy that passed
    /// — and the run remains comparable only to runs that say the same thing.
    /// PARTIAL coverage stays a hard error: some CPUs exposing the interface and
    /// others not is a real anomaly, unlike a host class where it cannot exist.
    EveryCpuOrNone,
    /// Any subset may be missing.
    AnySubset,
}

/// Whether a provenance read satisfies its requirement.
///
/// Split out from the sysfs read so the accept/reject matrix is unit-testable on
/// hosts that have a cpufreq interface and on hosts that do not.
fn frequency_coverage_allowed(
    filename: &str,
    covered: usize,
    allowed: usize,
    requirement: FrequencyProvenance,
) -> Result<()> {
    ensure!(
        covered <= allowed,
        "{filename} provenance covers {covered} of {allowed} allowed CPUs"
    );
    match requirement {
        FrequencyProvenance::AnySubset => Ok(()),
        FrequencyProvenance::EveryCpu => {
            ensure!(
                covered == allowed,
                "{filename} provenance covers {covered} of {allowed} allowed CPUs"
            );
            Ok(())
        }
        FrequencyProvenance::EveryCpuOrNone => {
            ensure!(
                covered == 0 || covered == allowed,
                "{filename} provenance covers only {covered} of {allowed} allowed CPUs: partial \
                 coverage is an anomaly. A host with no cpufreq interface covers none"
            );
            Ok(())
        }
    }
}

fn per_cpu_frequency_value(
    cpus: &BTreeSet<usize>,
    filename: &str,
    requirement: FrequencyProvenance,
) -> Result<BTreeMap<usize, String>> {
    let mut values = BTreeMap::new();
    for &cpu in cpus {
        let path = PathBuf::from(format!(
            "/sys/devices/system/cpu/cpu{cpu}/cpufreq/{filename}"
        ));
        match fs::read_to_string(&path) {
            Ok(value) => {
                let value = value.trim();
                ensure!(
                    !value.is_empty(),
                    "CPU frequency policy file is empty: {}",
                    path.display()
                );
                values.insert(cpu, value.to_owned());
            }
            Err(error)
                if requirement != FrequencyProvenance::EveryCpu
                    && error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("read CPU frequency policy {}", path.display()));
            }
        }
    }
    frequency_coverage_allowed(filename, values.len(), cpus.len(), requirement)?;
    Ok(values)
}

fn cpu_frequency_policy(cpus: &BTreeSet<usize>) -> Result<CpuFrequencyPolicy> {
    let drivers =
        per_cpu_frequency_value(cpus, "scaling_driver", FrequencyProvenance::EveryCpuOrNone)?;
    let governors = per_cpu_frequency_value(
        cpus,
        "scaling_governor",
        FrequencyProvenance::EveryCpuOrNone,
    )?;
    ensure!(
        drivers.is_empty() == governors.is_empty(),
        "cpufreq driver and governor provenance disagree: {} driver values, {} governor values",
        drivers.len(),
        governors.len()
    );
    Ok(CpuFrequencyPolicy {
        drivers,
        governors,
        energy_performance_preferences: per_cpu_frequency_value(
            cpus,
            "energy_performance_preference",
            FrequencyProvenance::AnySubset,
        )?,
    })
}

/// Render the distinct provenance values, naming an absent interface out loud.
///
/// An empty map must never render as an empty string: that reads like a value
/// nobody filled in. `unavailable` says the host has no cpufreq interface, which
/// is a different claim from `performance` and has to look different.
fn distinct_frequency_values(values: &BTreeMap<usize, String>) -> String {
    if values.is_empty() {
        return "unavailable".to_owned();
    }
    values
        .values()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(":")
}

fn cpu_frequency_policy_json(policy: &CpuFrequencyPolicy) -> Value {
    json!({
        "drivers_by_cpu": policy.drivers,
        "governors_by_cpu": policy.governors,
        "energy_performance_preferences_by_cpu": policy.energy_performance_preferences,
        "distinct_drivers": distinct_frequency_values(&policy.drivers),
        "distinct_governors": distinct_frequency_values(&policy.governors),
        "distinct_energy_performance_preferences": distinct_frequency_values(
            &policy.energy_performance_preferences
        ),
        "non_performance_or_mixed_governor_warning": policy.governor_warning(),
    })
}

fn cpu_topology_id(cpu: usize, name: &str) -> Result<usize> {
    let path = PathBuf::from(format!("/sys/devices/system/cpu/cpu{cpu}/topology/{name}"));
    fs::read_to_string(&path)
        .with_context(|| format!("read CPU topology {}", path.display()))?
        .trim()
        .parse::<usize>()
        .with_context(|| format!("parse CPU topology {}", path.display()))
}

fn physical_core_count(cpus: &BTreeSet<usize>) -> Result<usize> {
    let mut cores = BTreeSet::new();
    for &cpu in cpus {
        cores.insert((
            cpu_topology_id(cpu, "physical_package_id")?,
            cpu_topology_id(cpu, "core_id")?,
        ));
    }
    ensure!(!cores.is_empty(), "host exposes no physical CPU cores");
    Ok(cores.len())
}

fn total_memory_bytes() -> Result<u64> {
    let meminfo = fs::read_to_string("/proc/meminfo").context("read /proc/meminfo")?;
    let kib = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|value| value.split_ascii_whitespace().next())
        .ok_or_else(|| anyhow!("MemTotal is missing from /proc/meminfo"))?
        .parse::<u64>()
        .context("parse MemTotal KiB")?;
    kib.checked_mul(1024)
        .ok_or_else(|| anyhow!("MemTotal byte count overflow"))
}

fn numa_node_count() -> Result<usize> {
    let nodes = parse_cpu_list(
        &fs::read_to_string("/sys/devices/system/node/online")
            .context("read online NUMA node list")?,
    )?;
    ensure!(!nodes.is_empty(), "host exposes no online NUMA nodes");
    Ok(nodes.len())
}

fn host_provenance() -> Result<HostProvenance> {
    let online_cpus = parse_cpu_list(
        &fs::read_to_string("/sys/devices/system/cpu/online").context("read online CPU list")?,
    )?;
    let allowed_cpus_before_pin = self_allowed_cpus()?;
    ensure!(
        allowed_cpus_before_pin.is_subset(&online_cpus),
        "process CPU allowance includes offline CPUs"
    );
    let cpu_info = fs::read_to_string("/proc/cpuinfo").context("read /proc/cpuinfo")?;
    let cpu_model = cpu_info
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            matches!(key.trim(), "model name" | "Hardware").then(|| value.trim().to_owned())
        })
        .ok_or_else(|| anyhow!("CPU model missing from /proc/cpuinfo"))?;
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    let detected_features = [
        ("sse2", std::is_x86_feature_detected!("sse2")),
        ("sse4.2", std::is_x86_feature_detected!("sse4.2")),
        ("avx", std::is_x86_feature_detected!("avx")),
        ("avx2", std::is_x86_feature_detected!("avx2")),
        ("f16c", std::is_x86_feature_detected!("f16c")),
        ("fma", std::is_x86_feature_detected!("fma")),
        ("avx512f", std::is_x86_feature_detected!("avx512f")),
        ("avx512bw", std::is_x86_feature_detected!("avx512bw")),
    ];
    #[cfg(target_arch = "aarch64")]
    let detected_features = [
        ("neon", std::arch::is_aarch64_feature_detected!("neon")),
        ("crc", std::arch::is_aarch64_feature_detected!("crc")),
        ("aes", std::arch::is_aarch64_feature_detected!("aes")),
        ("sha2", std::arch::is_aarch64_feature_detected!("sha2")),
        ("sve", std::arch::is_aarch64_feature_detected!("sve")),
        ("sve2", std::arch::is_aarch64_feature_detected!("sve2")),
    ];
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    let detected_features: [(&str, bool); 0] = [];
    let runtime_features = detected_features
        .into_iter()
        .filter_map(|(name, detected)| detected.then_some(name))
        .collect();
    let cpu_frequency_policy = cpu_frequency_policy(&allowed_cpus_before_pin)?;
    Ok(HostProvenance {
        hostname: fs::read_to_string("/proc/sys/kernel/hostname")
            .context("read hostname")?
            .trim()
            .to_owned(),
        cpu_model,
        physical_cores: physical_core_count(&online_cpus)?,
        memory_bytes: total_memory_bytes()?,
        numa_nodes: numa_node_count()?,
        online_cpus,
        allowed_cpus_before_pin,
        cgroup_cpuset_effective: cgroup_cpuset_effective(),
        runtime_features,
        cpu_frequency_policy,
    })
}

/// The kernel's 1/5/15-minute load averages, for the report (bd-loadavg-in-report).
///
/// Recorded because the fleet's 2026-08-16 finding is that host contention decides
/// whether a row certifies, and mermaid's refinement is that VOLATILITY rather than
/// absolute load is the blocker — a stable moderate window beats a brief quiet spike.
/// Both of those are only checkable after the fact if the load state is stored WITH
/// the row.
///
/// It was not. Every loadavg in this campaign's ledger was pasted in by hand from the
/// invoking shell, which means a row banked by anyone who did not do that by hand
/// cannot be re-examined against the finding at all. Capturing it here makes the
/// practice automatic rather than a convention someone has to remember.
///
/// The 1-minute-to-5-minute RATIO is the volatility signal: values close together mean
/// a settled host, a small ratio means load is collapsing and a large one means it is
/// spiking. Both readings are stored so the ratio can be recomputed rather than
/// trusted.
fn load_average() -> Option<(f64, f64, f64)> {
    let raw = std::fs::read_to_string("/proc/loadavg").ok()?;
    let mut parts = raw.split_whitespace();
    let one = parts.next()?.parse().ok()?;
    let five = parts.next()?.parse().ok()?;
    let fifteen = parts.next()?.parse().ok()?;
    Some((one, five, fifteen))
}

/// Whether a load sample looks like a settled window rather than a transient dip.
///
/// Encodes the fleet rule as a pure function so it is testable and so the report can
/// carry the verdict rather than only the raw numbers: certify when the 1-minute and
/// 5-minute averages are CLOSE and BOTH low. A brief quiet spike shows a small ratio
/// (1-min far below 5-min) and is exactly what mermaid identified as the trap.
///
/// This is advisory only — it does not gate anything. The measurement's own
/// pre-placement and post-hoc contention checks remain the gates; this records what
/// the load looked like so a refusal can be attributed later.
fn load_is_settled(one: f64, five: f64, low_threshold: f64, convergence: f64) -> bool {
    if one > low_threshold || five > low_threshold {
        return false;
    }
    let (lo, hi) = if one <= five {
        (one, five)
    } else {
        (five, one)
    };
    hi <= 0.0 || lo / hi >= convergence
}

/// Observed per-CPU clock in MHz, from `/proc/cpuinfo` (bd-cpu-mhz).
///
/// The report has always recorded the frequency POLICY — governor, EPP — and never the
/// frequency actually observed. On this `powersave` host that is a material gap: two
/// arms placed on different physical cores can run at different clocks, and a row that
/// records loadavg but not MHz cannot separate contention noise from frequency error
/// afterwards.
///
/// WHAT IS ESTABLISHED, from readings taken here rather than quoted:
///   loadavg 68.0  ->  3111.7-3917.5 MHz, cross-core spread 1.259x
///   loadavg 17.1  ->  3363.1-4242.4 MHz, cross-core spread 1.261x
///   loadavg 19.4  ->  1429.0-4114.3 MHz, cross-core spread 2.879x
///   three consecutive samples at that load: min 1429.0 every time, spread 2.78-2.88x
///
/// THE CROSS-CORE SPREAD REACHES ~2.9x, and it is the spread — not any load-to-frequency
/// direction — that threatens a ratio, because the two arms sit on DIFFERENT physical
/// cores. It dwarfs the worst row's entire unexplained dispersion (13.14% over eight
/// clean-null runs).
///
/// A CAUTION LEARNED THE HARD WAY HERE: the first two readings above showed minima of
/// 3111 and 3363 MHz and I concluded the range was narrow. They had simply never
/// sampled a parked core. A third reading found 1429 MHz, reproducibly, three samples
/// running. A single `/proc/cpuinfo` sweep understates the spread whenever every core
/// happens to be awake, so one sample is not evidence of a narrow range — only of a
/// narrow sample. This is why the value is recorded per run rather than argued from
/// spot checks.
///
/// STILL NOT ESTABLISHED: the direction or magnitude of any load-to-frequency
/// relationship. Readings here have gone both ways and single sweeps cannot settle it.
fn cpu_mhz() -> BTreeMap<usize, f64> {
    let Ok(raw) = std::fs::read_to_string("/proc/cpuinfo") else {
        return BTreeMap::new();
    };
    parse_cpu_mhz(&raw)
}

/// Strip a `/proc/cpuinfo` value off its key: `\t\t: 3423.725` -> `3423.725`.
///
/// THIS IS THE BUG THAT MADE EVERY PER-ARM CLOCK FIGURE NULL (bd-cpu-mhz). The
/// previous code did `trim_start_matches([':', ' '])` and then `trim()`. But
/// `/proc/cpuinfo` separates key from value with TABS, and a tab is in neither
/// the char set nor... it IS removed by `trim()` — except `trim()` ran second, so
/// by then the leading tabs had blocked the colon from ever being stripped. The
/// value stayed `": 3423.725"`, `parse::<f64>` failed, and the map came back
/// EMPTY. Both the `processor` line and the `cpu MHz` line hit it, so nothing
/// was ever collected.
///
/// Downstream that was silent: `cpu_mhz_summary` returns `None` for an empty
/// set, the JSON fields serialise as `null`, and five banked rows recorded "this
/// harness emits no MHz field" — a parse bug reported as a missing feature,
/// because a null field looks exactly like an absent one.
///
/// Order matters: whitespace first, THEN the colon, then whitespace again.
fn cpuinfo_value(raw: &str) -> &str {
    raw.trim().trim_start_matches(':').trim()
}

/// Pure half of [`cpu_mhz`], so the tab handling is testable without a host.
fn parse_cpu_mhz(raw: &str) -> BTreeMap<usize, f64> {
    let mut out = BTreeMap::new();
    let mut cpu: Option<usize> = None;
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("processor") {
            cpu = cpuinfo_value(v).parse().ok();
        } else if let Some(v) = line.to_ascii_lowercase().strip_prefix("cpu mhz")
            && let (Some(c), Ok(mhz)) = (cpu, cpuinfo_value(v).parse::<f64>())
        {
            out.insert(c, mhz);
        }
    }
    out
}

/// Summarise observed clocks over a CPU set: (min, max, mean, spread).
///
/// `spread` is max/min — the ratio an arm placed on the slowest core would see against
/// one placed on the fastest. Reported rather than gated: this is evidence for
/// attributing a ratio after the fact, not a new refusal criterion.
fn cpu_mhz_summary(
    mhz: &BTreeMap<usize, f64>,
    cpus: &BTreeSet<usize>,
) -> Option<(f64, f64, f64, f64)> {
    let vals: Vec<f64> = cpus.iter().filter_map(|c| mhz.get(c).copied()).collect();
    if vals.is_empty() {
        return None;
    }
    let min = vals.iter().copied().fold(f64::INFINITY, f64::min);
    let max = vals.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let mean = vals.iter().sum::<f64>() / vals.len() as f64;
    let spread = if min > 0.0 { max / min } else { 1.0 };
    Some((min, max, mean, spread))
}

fn runtime_isa_label(host: &HostProvenance) -> String {
    host.runtime_features
        .iter()
        .copied()
        .collect::<Vec<_>>()
        .join("+")
}

/// Whether a placement candidate has been stable long enough to trust (bd-placement-stability).
///
/// Mermaid's 2026-08-16 cross-project finding: the blocker is host VOLATILITY, not
/// absolute load — a stable moderate window beats a brief quiet spike. This gate had
/// exactly the defect that finding predicts. Placement retried until ONE sample
/// qualified and then proceeded, so a momentary dip was enough to start a run whose
/// measured region then got hit.
///
/// The evidence for that here is direct: runs starting at loadavg 9.81 and 10.28 were
/// still refused post-hoc with 48-50 CPUs busy DURING the measured region. A single
/// qualifying sample said nothing about the next thirty seconds.
///
/// So a candidate must qualify on `required` CONSECUTIVE samples before it is
/// accepted. This is strictly more conservative than accepting the first — it can
/// only reject placements the old code would have taken, never admit one it would
/// have refused.
const fn placement_is_stable(consecutive_qualifying: u32, required: u32) -> bool {
    consecutive_qualifying >= required
}

/// Whether placement selection may re-sample after a failed attempt (bd-placement-retry).
///
/// Encodes the two rules the retry loop must obey, as a pure function so they can
/// be tested without a live host:
///
/// 1. A `HostWide` window came from `wait_for_host_quiet`, which has ALREADY waited
///    for a settled observation. Re-sampling it would spin without changing the
///    input, so that path never retries.
/// 2. Otherwise retry only while inside the caller's quiet budget.
///
/// This changes WHEN placement gives up, never WHAT it accepts: every threshold and
/// every `ensure!` in the selection is untouched.
const fn placement_retry_permitted(
    is_settled_host_wide_window: bool,
    elapsed_ms: u64,
    budget_ms: u64,
) -> bool {
    !is_settled_host_wide_window && elapsed_ms < budget_ms
}

fn thread_siblings(cpu: usize) -> Result<BTreeSet<usize>> {
    let path = PathBuf::from(format!(
        "/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list"
    ));
    let value = fs::read_to_string(&path)
        .with_context(|| format!("read thread siblings {}", path.display()))?;
    parse_cpu_list(&value)
}

fn last_level_cache_siblings(cpu: usize) -> Result<BTreeSet<usize>> {
    let cache_root = PathBuf::from(format!("/sys/devices/system/cpu/cpu{cpu}/cache"));
    let mut highest: Option<(u32, BTreeSet<usize>)> = None;
    for entry in fs::read_dir(&cache_root)
        .with_context(|| format!("read CPU cache topology {}", cache_root.display()))?
    {
        let path = entry.context("read CPU cache topology entry")?.path();
        if !path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("index"))
        {
            continue;
        }
        let cache_type = fs::read_to_string(path.join("type"))
            .with_context(|| format!("read cache type {}", path.display()))?;
        if !matches!(cache_type.trim(), "Unified" | "Data") {
            continue;
        }
        let level = fs::read_to_string(path.join("level"))
            .with_context(|| format!("read cache level {}", path.display()))?
            .trim()
            .parse::<u32>()
            .with_context(|| format!("parse cache level {}", path.display()))?;
        let shared = parse_cpu_list(
            &fs::read_to_string(path.join("shared_cpu_list"))
                .with_context(|| format!("read shared CPU list {}", path.display()))?,
        )?;
        if highest.as_ref().is_none_or(|(current, _)| level > *current) {
            highest = Some((level, shared));
        }
    }
    let (level, siblings) =
        highest.ok_or_else(|| anyhow!("cpu{cpu} exposes no data or unified cache topology"))?;
    ensure!(
        siblings.contains(&cpu),
        "cpu{cpu} is absent from its L{level} shared CPU list: {siblings:?}"
    );
    Ok(siblings)
}

/// One preflight placement sample: the busy fractions over the allowed CPU set,
/// restricted to allowed CPUs, host-wide-checked, then ranked by the
/// bd-parked-core preference.
fn sample_placement_candidates(
    scope: PlacementScope,
    allowed_cpus: &BTreeSet<usize>,
    initial_host_quiet_window: Option<&HostQuietWindow>,
) -> Result<PlacementSample> {
    let busy = if let Some(window) = initial_host_quiet_window {
        window.busy_fractions.clone()
    } else {
        sample_cpu_busy()?
    };
    let mut ranked: Vec<(usize, f64)> = busy
        .iter()
        .filter(|(cpu, _)| allowed_cpus.contains(cpu))
        .map(|(&cpu, &load)| (cpu, load))
        .collect();
    ensure!(!ranked.is_empty(), "no allowed CPUs were sampled");
    if scope == PlacementScope::HostWide {
        ensure!(
            ranked.len() == allowed_cpus.len(),
            "host-wide placement sampled {} of {} allowed CPUs",
            ranked.len(),
            allowed_cpus.len()
        );
        ensure!(
            busy_cpus_above_limit(&busy, allowed_cpus, MAX_DRIVER_PREFLIGHT_BUSY)?.is_empty(),
            "host-wide quiet-window helper returned a busy final sample"
        );
    }
    // bd-parked-core: among cores that are QUIET ENOUGH, prefer the one
    // running FASTEST.
    //
    // Sorting purely by busy fraction takes the argmin -- the least busy core
    // -- and on this host's `powersave` governor the least busy core is the
    // one parked at the 1429 MHz minimum. Measured: a run that placed the
    // btrfs FUSE arm on a 1429.0 MHz core reported
    // fuse_over_kernel_median=1.181157 against 1.095278-1.106491 in three
    // runs whose arms were clocked normally -- 7.8% of pure frequency error,
    // on a 2.40x clock ratio. The guard could not catch it because the guard
    // checks BUSY, and a parked core is maximally quiet.
    //
    // So eligibility still comes first and is UNCHANGED: a core over
    // MAX_DRIVER_PREFLIGHT_BUSY can never be chosen, whatever its clock. Only
    // the order WITHIN the eligible set changes, from "least busy" to
    // "fastest". That cannot admit a busy core; it can only stop us
    // volunteering for the slowest one available.
    let clock = cpu_mhz();
    ranked.sort_by(|left, right| {
        rank_placement_candidate(left.0, left.1, &clock, MAX_DRIVER_PREFLIGHT_BUSY)
            .partial_cmp(&rank_placement_candidate(
                right.0,
                right.1,
                &clock,
                MAX_DRIVER_PREFLIGHT_BUSY,
            ))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    Ok((busy, ranked))
}

/// A CPU qualifies as the driver only when EVERY allowed SMT sibling of its
/// physical core is at or under the preflight busy limit.
fn qualifying_driver_cpu(
    cpu: usize,
    load: f64,
    busy: &BTreeMap<usize, f64>,
    allowed_cpus: &BTreeSet<usize>,
) -> Result<Option<(usize, f64, BTreeSet<usize>)>> {
    let siblings = thread_siblings(cpu)?
        .intersection(allowed_cpus)
        .copied()
        .collect::<BTreeSet<_>>();
    if siblings.iter().all(|sibling| {
        busy.get(sibling)
            .is_some_and(|value| *value <= MAX_DRIVER_PREFLIGHT_BUSY)
    }) {
        Ok(Some((cpu, load, siblings)))
    } else {
        Ok(None)
    }
}

/// Choose this sample's driver candidate: the incumbent while it still
/// qualifies, otherwise the first ranked CPU that does.
///
/// bd-placement-argmin: PREFER THE INCUMBENT while it still qualifies.
///
/// The stability rule wants the same candidate to qualify on consecutive
/// samples. It was fed by an argmin over busy%, and on a quiet many-core host
/// the argmin is the least stable thing available: measured on this box at
/// loadavg ~10, 42-50 of 64 CPUs sat at or under MAX_DRIVER_PREFLIGHT_BUSY in
/// EVERY sample, while the winner changed 9 times in 15 samples and the longest
/// run of one winner was 1. So the gate could never accumulate its consecutive
/// count and refused after 151 samples with "no physical core has every SMT
/// thread below the driver contention limit" -- a message that was false at the
/// moment it was printed, because ~45 CPUs satisfied exactly that.
///
/// This does NOT relax what is verified: the incumbent is re-checked against
/// the same limit, on the same siblings, on every sample, and is dropped the
/// moment it stops qualifying. It removes only the requirement that a
/// qualifying core also be the global MINIMUM, which was never the property the
/// gate meant to assert -- three projects reported this gate unachievable here,
/// and this is why.
fn pick_driver_candidate(
    last_driver: Option<usize>,
    busy: &BTreeMap<usize, f64>,
    ranked: &[(usize, f64)],
    allowed_cpus: &BTreeSet<usize>,
) -> Result<Option<(usize, f64, BTreeSet<usize>)>> {
    if let Some(incumbent) = last_driver
        && allowed_cpus.contains(&incumbent)
        && let Some(driver) = qualifying_driver_cpu(
            incumbent,
            busy.get(&incumbent).copied().unwrap_or(0.0),
            busy,
            allowed_cpus,
        )?
    {
        return Ok(Some(driver));
    }
    for &(cpu, load) in ranked {
        if let Some(driver) = qualifying_driver_cpu(cpu, load, busy, allowed_cpus)? {
            return Ok(Some(driver));
        }
    }
    Ok(None)
}

/// Sample candidates repeatedly until one driver candidate holds a settled
/// placement, then return (busy fractions, ranked CPUs, driver CPU, its busy
/// fraction, its guarded sibling set).
///
/// bd-placement-retry: RETRY the sample instead of failing on the first one.
///
/// The thresholds are UNCHANGED. MAX_DRIVER_PREFLIGHT_BUSY, the SMT-sibling
/// requirement and every ensure! are identical; the only difference is that a
/// transiently busy host now gets re-sampled within the quiet budget this
/// function already accepts, instead of aborting the run on one unlucky sample.
///
/// Why this is a defect rather than a preference: PlacementScope::HostWide
/// already calls wait_for_host_quiet() with host_quiet_timeout_ms, so the
/// waiting machinery exists and is wired. The SameLlc path — which is what the
/// mounted comparator actually uses — took a SINGLE sample_cpu_busy() and gave
/// up. The narrower, more commonly used path was the one with no patience.
///
/// Measured cost of that asymmetry on 2026-08-16: 20+ invocations of the worst
/// row refused before measuring, on a host whose load oscillated between 17 and
/// 94 on a minute timescale. An externally observed "quiet window" is stale by
/// the time a run starts — loadavg read 16.8 to an operator and 32.35 to the
/// process seconds later — so the sample must be taken by the process that then
/// immediately measures, retried until it holds or the budget expires.
fn settle_driver_placement(
    scope: PlacementScope,
    allowed_cpus: &BTreeSet<usize>,
    host_quiet_samples: usize,
    host_quiet_timeout_ms: u64,
    initial_host_quiet_window: Option<&HostQuietWindow>,
) -> Result<SettledDriverPlacement> {
    let start = std::time::Instant::now();
    let mut placement_attempts: u32 = 0;
    // Consecutive samples the SAME driver candidate must survive. Reuses the caller's
    // existing quiet-sample count so there is no new knob to keep consistent.
    let required_stable_samples = u32::try_from(host_quiet_samples).unwrap_or(1).max(1);
    let mut consecutive_ok: u32 = 0;
    let mut last_driver: Option<usize> = None;
    let (busy, ranked, driver_cpu, driver_busy, driver_guard_cpus) = loop {
        placement_attempts += 1;
        let (busy, ranked) =
            sample_placement_candidates(scope, allowed_cpus, initial_host_quiet_window)?;
        if let Some((driver_cpu, driver_busy, driver_guard_cpus)) =
            pick_driver_candidate(last_driver, &busy, &ranked, allowed_cpus)?
        {
            // bd-placement-stability: one qualifying sample is a spike, not a window.
            // Require the SAME candidate to qualify on consecutive samples before
            // committing a run to it. A settled HostWide window is exempt: it already
            // waited for consecutive quiet samples in wait_for_host_quiet.
            consecutive_ok = if last_driver == Some(driver_cpu) {
                consecutive_ok.saturating_add(1)
            } else {
                1
            };
            last_driver = Some(driver_cpu);
            if initial_host_quiet_window.is_some()
                || placement_is_stable(consecutive_ok, required_stable_samples)
            {
                break (busy, ranked, driver_cpu, driver_busy, driver_guard_cpus);
            }
        } else {
            consecutive_ok = 0;
            last_driver = None;
        }
        // A HostWide window is a single settled observation from
        // wait_for_host_quiet; re-sampling would not change it, so do not spin.
        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if !placement_retry_permitted(
            initial_host_quiet_window.is_some(),
            elapsed_ms,
            host_quiet_timeout_ms,
        ) {
            bail!(
                "no physical core has every SMT thread below the driver contention \
                 limit after {placement_attempts} sample(s) over {host_quiet_timeout_ms}ms"
            );
        }
        thread::sleep(CPU_SAMPLE_INTERVAL);
    };
    Ok((busy, ranked, driver_cpu, driver_busy, driver_guard_cpus))
}

/// Place the FUSE daemon CPUs and the client CPUs inside one placement domain.
///
/// One daemon CPU keeps the historical order: the daemon claims a private
/// physical core first, then the clients fill in around its guarded sibling
/// set. That is the placement every banked row was taken at, so its selection
/// must stay byte-identical.
///
/// More than one daemon CPU is tried the same way FIRST and only falls back
/// when the domain genuinely cannot supply it. Inside one last-level-cache
/// domain it usually cannot — C physical cores cannot host both a C-thread
/// client set and a C-CPU daemon privately — and then the clients are placed
/// first, exactly as they are today, with the daemon taking quiet CPUs they
/// did not claim, which in that domain are their SMT siblings.
///
/// The fallback is NOT a neutral choice, which is why the private attempt now
/// comes first: bd-svhrq measured the serial dispatcher failing its OWN A/A
/// null in 4 of 4 runs taken under the sibling-sharing placement, at 4 and 8
/// daemon CPUs, at both scopes, and worse at 48 pairs than at 24. Host-wide
/// scope on a 32-core box can seat 8 clients and 8 daemon CPUs on distinct
/// physical cores; refusing to even try meant no wide-cpuset run could be
/// admitted. Either way the placement is reported, so a row can never be read
/// as if the two placements were interchangeable.
fn place_clients_and_daemon(
    client_threads: usize,
    fuse_cpu_count: usize,
    driver_cpu: usize,
    driver_guard_cpus: BTreeSet<usize>,
    context: &PlacementContext<'_>,
) -> Result<ClientDaemonPlacement> {
    let PlacementContext {
        scope,
        ranked,
        busy,
        driver_domain,
        last_level_cache_cpus,
        allowed_cpus,
    } = *context;
    if fuse_cpu_count == 1 {
        let (fuse_cpus, fuse_guard_cpus) = select_fuse_cpus(
            ranked,
            busy,
            last_level_cache_cpus,
            &driver_guard_cpus,
            allowed_cpus,
        )?;
        let driver_context = DriverPlacementContext {
            scope,
            ranked,
            busy,
            driver_domain,
            fuse_guard_cpus: &fuse_guard_cpus,
        };
        let (driver_cpus, driver_guard_cpus) = select_driver_cpus(
            client_threads,
            driver_cpu,
            driver_guard_cpus,
            &driver_context,
        )?;
        Ok((
            fuse_cpus,
            fuse_guard_cpus,
            driver_cpus,
            driver_guard_cpus,
            "private_physical_core_clients_placed_after",
        ))
    } else if let Some((fuse_cpus, fuse_guard_cpus, driver_cpus, guarded)) =
        place_daemon_on_private_cores(
            fuse_cpu_count,
            client_threads,
            driver_cpu,
            &driver_guard_cpus,
            &PrivateCorePlacementContext {
                scope,
                ranked,
                busy,
                driver_domain,
                allowed_cpus,
            },
        )?
    {
        Ok((
            fuse_cpus,
            fuse_guard_cpus,
            driver_cpus,
            guarded,
            "private_physical_core_clients_placed_after",
        ))
    } else {
        let driver_context = DriverPlacementContext {
            scope,
            ranked,
            busy,
            driver_domain,
            fuse_guard_cpus: &BTreeSet::new(),
        };
        let (driver_cpus, driver_guard_cpus) = select_driver_cpus(
            client_threads,
            driver_cpu,
            driver_guard_cpus,
            &driver_context,
        )?;
        let claimed = driver_cpus.iter().copied().collect::<BTreeSet<_>>();
        let (fuse_cpus, fuse_guard_cpus) = select_multi_fuse_cpus(
            fuse_cpu_count,
            ranked,
            driver_domain,
            &claimed,
            allowed_cpus,
        )?;
        Ok((
            fuse_cpus,
            fuse_guard_cpus,
            driver_cpus,
            driver_guard_cpus,
            "shares_physical_cores_with_clients_placed_after",
        ))
    }
}

fn select_cpu_placement(
    client_threads: usize,
    fuse_cpu_count: usize,
    scope: PlacementScope,
    allowed_cpus: &BTreeSet<usize>,
    host_quiet_samples: usize,
    host_quiet_timeout_ms: u64,
) -> Result<CpuPlacement> {
    let initial_host_quiet_window = if scope == PlacementScope::HostWide {
        Some(wait_for_host_quiet(
            allowed_cpus,
            host_quiet_samples,
            host_quiet_timeout_ms,
            "initial placement",
        )?)
    } else {
        None
    };
    let (busy, ranked, driver_cpu, driver_busy, driver_guard_cpus) = settle_driver_placement(
        scope,
        allowed_cpus,
        host_quiet_samples,
        host_quiet_timeout_ms,
        initial_host_quiet_window.as_ref(),
    )?;
    let _ = &ranked;
    ensure!(
        driver_busy <= MAX_DRIVER_PREFLIGHT_BUSY,
        "quietest driver CPU cpu{driver_cpu} was {:.1}% busy, above {:.1}% limit",
        driver_busy * 100.0,
        MAX_DRIVER_PREFLIGHT_BUSY * 100.0
    );
    let last_level_cache_cpus = last_level_cache_siblings(driver_cpu)?
        .intersection(allowed_cpus)
        .copied()
        .collect::<BTreeSet<_>>();
    let driver_domain = match scope {
        // Balanced-square is a BUSY-HOST variant of same-LLC placement, not a
        // different placement: it changes how the schedule defends against
        // contention, not which CPUs the arms sit on. Sharing SameLlc's domain
        // keeps it consistent with the `same_llc` field the preflight line
        // already reports for both (bd-owajb).
        PlacementScope::SameLlc | PlacementScope::BalancedSquare => &last_level_cache_cpus,
        PlacementScope::HostWide => allowed_cpus,
    };
    let (fuse_cpus, fuse_guard_cpus, driver_cpus, driver_guard_cpus, fuse_cpu_isolation) =
        place_clients_and_daemon(
            client_threads,
            fuse_cpu_count,
            driver_cpu,
            driver_guard_cpus,
            &PlacementContext {
                scope,
                ranked: &ranked,
                busy: &busy,
                driver_domain,
                last_level_cache_cpus: &last_level_cache_cpus,
                allowed_cpus,
            },
        )?;
    Ok(CpuPlacement {
        driver_cpu,
        driver_cpus,
        fuse_cpus,
        driver_guard_cpus,
        fuse_guard_cpus,
        fuse_cpu_isolation,
        last_level_cache_cpus,
        allowed_cpus: allowed_cpus.clone(),
        busy_fractions: busy,
        initial_host_quiet_window,
    })
}

/// How many DISTINCT physical cores a CPU set occupies, and how many of its members are
/// SMT siblings of another member (bd-client-core-distinctness).
///
/// Client placement fills `driver_cpus` in two passes: first CPUs whose siblings are all
/// quiet, then — if that did not reach the requested thread count — a BACKFILL from
/// `driver_guard_cpus`, which is precisely the sibling set of the CPUs already chosen.
/// The backfill is deliberate and it is the right trade: refusing to run rather than
/// degrade would mean never measuring on a busy host. What was wrong is that it was
/// SILENT, so a row could not say whether its 8 threads had 8 cores or 4.
///
/// Audited 2026-08-16 over 13 clean-null runs of the worst row: ZERO achieved 8 threads
/// on 8 distinct cores — ten got 7, two got 6, one got 4. The degradation varied run to
/// run and was never recorded, which makes it an uncontrolled asymmetry rather than a
/// known cost.
///
/// Reported, not gated: the SMT-shared pair slows the client, and the client is a larger
/// fraction of the fast kernel arm than of the slow FUSE arm, so it depresses the ratio.
/// Recording it lets that be tested; refusing on it would simply stop measurement.
fn physical_core_occupancy(cpus: &BTreeSet<usize>) -> Result<(usize, usize)> {
    let mut cores: BTreeSet<BTreeSet<usize>> = BTreeSet::new();
    let mut shared = 0usize;
    for &cpu in cpus {
        let sibs = thread_siblings(cpu)?;
        if sibs.iter().any(|s| *s != cpu && cpus.contains(s)) {
            shared += 1;
        }
        cores.insert(sibs);
    }
    Ok((cores.len(), shared))
}

fn select_fuse_cpus(
    ranked: &[(usize, f64)],
    busy: &BTreeMap<usize, f64>,
    last_level_cache_cpus: &BTreeSet<usize>,
    driver_guard_cpus: &BTreeSet<usize>,
    allowed_cpus: &BTreeSet<usize>,
) -> Result<(Vec<usize>, BTreeSet<usize>)> {
    for &(cpu, load) in ranked {
        if !last_level_cache_cpus.contains(&cpu)
            || driver_guard_cpus.contains(&cpu)
            || load > MAX_FUSE_PREFLIGHT_BUSY
        {
            continue;
        }
        let siblings = thread_siblings(cpu)?
            .intersection(allowed_cpus)
            .copied()
            .collect::<BTreeSet<_>>();
        if siblings.iter().any(|sibling| {
            busy.get(sibling)
                .is_none_or(|value| *value > MAX_FUSE_PREFLIGHT_BUSY)
        }) {
            continue;
        }
        // Both identical FUSE daemons share one quiet physical CPU. The arms
        // execute serially, so this avoids cross-core scheduler asymmetry
        // without making the measured arms contend with each other. Requiring
        // the driver's LLC domain also avoids cross-CCD request/response bias.
        return Ok((vec![cpu], siblings));
    }
    bail!(
        "no non-sibling CPU in the driver's last-level-cache domain has every SMT thread below the FUSE contention limit"
    )
}

/// Places a multi-CPU FUSE daemon in the CPUs the clients did not claim.
///
/// Only the daemon's own CPUs are required to be quiet here. The single-CPU
/// selector additionally demands a quiet SMT sibling, but at this CPU count the
/// siblings are the benchmark's own client threads: load put there by the job
/// under measurement is the placement, not contamination. Foreign load is still
/// excluded, because every candidate CPU must clear the same busy limit — the
/// per-CPU load carried in `ranked`, which is the same measurement the quiet
/// window produced.
fn select_multi_fuse_cpus(
    count: usize,
    ranked: &[(usize, f64)],
    driver_domain: &BTreeSet<usize>,
    client_cpus: &BTreeSet<usize>,
    allowed_cpus: &BTreeSet<usize>,
) -> Result<(Vec<usize>, BTreeSet<usize>)> {
    let mut chosen = Vec::with_capacity(count);
    let mut used_cores = BTreeSet::new();
    // Two passes so the daemon spreads over distinct physical cores whenever the
    // domain still has them, and only doubles up on a core once it must.
    for require_free_core in [true, false] {
        for &(cpu, load) in ranked {
            if chosen.len() == count {
                break;
            }
            if !driver_domain.contains(&cpu)
                || client_cpus.contains(&cpu)
                || chosen.contains(&cpu)
                || load > MAX_FUSE_PREFLIGHT_BUSY
            {
                continue;
            }
            if require_free_core && used_cores.contains(&cpu) {
                continue;
            }
            used_cores.extend(thread_siblings(cpu)?.intersection(allowed_cpus).copied());
            chosen.push(cpu);
        }
    }
    ensure!(
        chosen.len() == count,
        "the driver's placement domain supplied only {} quiet non-client CPUs; {count} needed for the requested daemon CPU count",
        chosen.len(),
    );
    let mut guards = BTreeSet::new();
    for &cpu in &chosen {
        guards.extend(thread_siblings(cpu)?.intersection(allowed_cpus).copied());
    }
    chosen.sort_unstable();
    Ok((chosen, guards))
}

/// CPU sets produced by a daemon/client placement attempt: (fuse CPUs, fuse
/// guard CPUs, driver CPUs, driver guard CPUs).
type PlacementCpuSets = (Vec<usize>, BTreeSet<usize>, Vec<usize>, BTreeSet<usize>);

/// One preflight sample: busy fractions over the allowed set, plus the
/// allowed CPUs ranked by the bd-parked-core preference.
type PlacementSample = (BTreeMap<usize, f64>, Vec<(usize, f64)>);

/// A settled driver placement: final sample, ranking, chosen CPU, its busy
/// fraction, and its guarded SMT-sibling set.
type SettledDriverPlacement = (
    BTreeMap<usize, f64>,
    Vec<(usize, f64)>,
    usize,
    f64,
    BTreeSet<usize>,
);

/// Client/daemon seating outcome: fuse CPUs, fuse guard CPUs, driver CPUs,
/// driver guard CPUs, and the isolation label reported for the run.
type ClientDaemonPlacement = (
    Vec<usize>,
    BTreeSet<usize>,
    Vec<usize>,
    BTreeSet<usize>,
    &'static str,
);

/// Shared read-only inputs every client/daemon seating path needs.
struct PlacementContext<'a> {
    scope: PlacementScope,
    ranked: &'a [(usize, f64)],
    busy: &'a BTreeMap<usize, f64>,
    driver_domain: &'a BTreeSet<usize>,
    last_level_cache_cpus: &'a BTreeSet<usize>,
    allowed_cpus: &'a BTreeSet<usize>,
}

/// Everything `place_daemon_on_private_cores` needs that it does not own.
struct PrivateCorePlacementContext<'a> {
    scope: PlacementScope,
    ranked: &'a [(usize, f64)],
    busy: &'a BTreeMap<usize, f64>,
    driver_domain: &'a BTreeSet<usize>,
    allowed_cpus: &'a BTreeSet<usize>,
}

/// Try the one-daemon-CPU placement order for a multi-CPU daemon: the daemon
/// claims private physical cores first, then the clients fill in around the
/// guarded sibling set.
///
/// Returns `Ok(None)` — not an error — when the domain cannot supply that many
/// private cores, or when the clients then do not fit. Both are ordinary
/// outcomes inside one last-level-cache domain, and the caller falls back to the
/// clients-first placement rather than failing the run.
fn place_daemon_on_private_cores(
    fuse_cpu_count: usize,
    client_threads: usize,
    driver_cpu: usize,
    driver_guard_cpus: &BTreeSet<usize>,
    context: &PrivateCorePlacementContext<'_>,
) -> Result<Option<PlacementCpuSets>> {
    let mut siblings = BTreeMap::new();
    for &(cpu, _) in context.ranked {
        if context.driver_domain.contains(&cpu) {
            siblings.insert(
                cpu,
                thread_siblings(cpu)?
                    .intersection(context.allowed_cpus)
                    .copied()
                    .collect::<BTreeSet<_>>(),
            );
        }
    }
    let Some((fuse_cpus, fuse_guard_cpus)) = select_private_core_cpus(
        fuse_cpu_count,
        context.ranked,
        context.driver_domain,
        driver_guard_cpus,
        &siblings,
    ) else {
        return Ok(None);
    };
    let driver_context = DriverPlacementContext {
        scope: context.scope,
        ranked: context.ranked,
        busy: context.busy,
        driver_domain: context.driver_domain,
        fuse_guard_cpus: &fuse_guard_cpus,
    };
    // The clients not fitting around a private daemon is a reason to fall back,
    // not a reason to fail: the clients-first placement may still seat them.
    let Ok((driver_cpus, guarded)) = select_driver_cpus(
        client_threads,
        driver_cpu,
        driver_guard_cpus.clone(),
        &driver_context,
    ) else {
        return Ok(None);
    };
    Ok(Some((fuse_cpus, fuse_guard_cpus, driver_cpus, guarded)))
}

/// Pick `count` quiet CPUs on pairwise-distinct physical cores, avoiding every
/// CPU the driver thread already guards.
///
/// Pure so it can be tested without sysfs: `siblings` maps a CPU to its SMT
/// sibling set. `None` means the domain has no such placement — the caller must
/// treat that as "fall back", never as "good enough", because a daemon sharing a
/// physical core with the clients it serves is exactly the configuration whose
/// A/A null bd-svhrq found unstable.
fn select_private_core_cpus(
    count: usize,
    ranked: &[(usize, f64)],
    domain: &BTreeSet<usize>,
    reserved: &BTreeSet<usize>,
    siblings: &BTreeMap<usize, BTreeSet<usize>>,
) -> Option<(Vec<usize>, BTreeSet<usize>)> {
    let mut chosen = Vec::with_capacity(count);
    let mut guards = BTreeSet::new();
    for &(cpu, load) in ranked {
        if chosen.len() == count {
            break;
        }
        if !domain.contains(&cpu)
            || reserved.contains(&cpu)
            || guards.contains(&cpu)
            || load > MAX_FUSE_PREFLIGHT_BUSY
        {
            continue;
        }
        let core = siblings.get(&cpu)?;
        // A core is only private if NONE of its threads is spoken for.
        if core.iter().any(|sibling| reserved.contains(sibling)) {
            continue;
        }
        guards.extend(core.iter().copied());
        chosen.push(cpu);
    }
    if chosen.len() < count {
        return None;
    }
    chosen.sort_unstable();
    Some((chosen, guards))
}

fn select_driver_cpus(
    client_threads: usize,
    driver_cpu: usize,
    mut driver_guard_cpus: BTreeSet<usize>,
    context: &DriverPlacementContext<'_>,
) -> Result<(Vec<usize>, BTreeSet<usize>)> {
    let available_cpu_count = context
        .driver_domain
        .difference(context.fuse_guard_cpus)
        .count();
    let target_cpu_count = client_threads.min(available_cpu_count);
    ensure!(
        target_cpu_count > 0,
        "placement leaves no CPU for benchmark clients"
    );
    if context.scope == PlacementScope::SameLlc {
        ensure!(
            target_cpu_count == client_threads,
            "LLC domain has only {available_cpu_count} non-FUSE CPUs for a {client_threads}-thread workload"
        );
    }
    let mut driver_cpus = vec![driver_cpu];
    if target_cpu_count > 1 {
        for &(cpu, load) in context.ranked {
            if driver_cpus.len() >= target_cpu_count {
                break;
            }
            if !context.driver_domain.contains(&cpu)
                || context.fuse_guard_cpus.contains(&cpu)
                || driver_guard_cpus.contains(&cpu)
                || load > MAX_DRIVER_PREFLIGHT_BUSY
            {
                continue;
            }
            let siblings = thread_siblings(cpu)?
                .intersection(context.driver_domain)
                .copied()
                .collect::<BTreeSet<_>>();
            if siblings.iter().any(|sibling| {
                context
                    .busy
                    .get(sibling)
                    .is_none_or(|value| *value > MAX_DRIVER_PREFLIGHT_BUSY)
            }) {
                continue;
            }
            driver_cpus.push(cpu);
            driver_guard_cpus.extend(siblings);
        }
        for cpu in driver_guard_cpus.clone() {
            if driver_cpus.len() >= target_cpu_count {
                break;
            }
            if !driver_cpus.contains(&cpu)
                && !context.fuse_guard_cpus.contains(&cpu)
                && context
                    .busy
                    .get(&cpu)
                    .is_some_and(|load| *load <= MAX_DRIVER_PREFLIGHT_BUSY)
            {
                driver_cpus.push(cpu);
            }
        }
    }
    ensure!(
        driver_cpus.len() == target_cpu_count,
        "{} domain supplied only {} quiet client CPUs; {target_cpu_count} needed for {client_threads} requested client threads",
        context.scope.label(),
        driver_cpus.len(),
    );
    driver_cpus.sort_unstable();
    Ok((driver_cpus, driver_guard_cpus))
}

fn pin_current_process(cpus: &[usize]) -> Result<()> {
    let cpu_list = cpus
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(",");
    run_checked(
        Command::new("taskset")
            .args(["-pc", &cpu_list, &std::process::id().to_string()])
            .stdout(Stdio::null()),
        "pin mounted benchmark driver",
    )?;
    let status = fs::read_to_string("/proc/self/status").context("read /proc/self/status")?;
    let allowed = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:\t"))
        .ok_or_else(|| anyhow!("Cpus_allowed_list missing from /proc/self/status"))?;
    ensure!(
        parse_cpu_list(allowed)? == cpus.iter().copied().collect(),
        "driver affinity did not resolve to {cpu_list}: {allowed}"
    );
    Ok(())
}

/// Reads the CPU the calling thread is currently executing on.
///
/// `/proc/thread-self/stat` reports `processor` as field 39. The `comm` field
/// can contain spaces, so parsing starts after its closing parenthesis, where
/// the next token is `state` (field 3).
fn observed_running_cpu() -> Result<usize> {
    let stat = fs::read_to_string("/proc/thread-self/stat")
        .context("read /proc/thread-self/stat for the running CPU")?;
    let after_comm = stat
        .rsplit_once(')')
        .ok_or_else(|| anyhow!("/proc/thread-self/stat has no comm terminator"))?
        .1;
    after_comm
        .split_whitespace()
        .nth(36)
        .ok_or_else(|| anyhow!("/proc/thread-self/stat has no processor field"))?
        .parse::<usize>()
        .context("parse the running CPU from /proc/thread-self/stat")
}

/// One fixed CPU per timed thread.
///
/// `pin_current_process` only constrains the *process* to the placement's CPU
/// set. That leaves the kernel free to place, and then migrate, each freshly
/// spawned worker anywhere inside that set on every timed batch, so per-round
/// L1/L2/LLC residency and SMT pairing vary. The variation is independent
/// between the two same-type physical arms, so it does not cancel in the A/A
/// crossover difference the way host-wide common-mode noise does, and it was
/// what pushed the warm-cache A/A nulls past the admission gate. Binding worker
/// `w` to one fixed CPU removes that degree of freedom, and it is applied
/// identically in all four arms so it cannot bias the competitive ratio.
#[derive(Clone, Debug)]
struct WorkerPinning {
    cpus: Vec<usize>,
}

impl WorkerPinning {
    fn new(cpus: Vec<usize>) -> Result<Self> {
        ensure!(
            !cpus.is_empty(),
            "timed-worker pinning requires at least one placement CPU"
        );
        Ok(Self { cpus })
    }

    fn cpu_for(&self, worker: usize) -> usize {
        self.cpus[worker % self.cpus.len()]
    }

    /// The CPU set every timed thread of one batch is expected to report.
    fn expected_cpus(&self, client_threads: usize) -> BTreeSet<usize> {
        (0..client_threads).map(|w| self.cpu_for(w)).collect()
    }

    /// Binds the benchmark driver thread itself.
    ///
    /// The driver thread is not just a spawner: it enumerates directories, joins
    /// the workers, and — for the parallel metadata workload — performs every
    /// worker directory's `fsync` inside the timed region. On ext4 `data=ordered`
    /// each of those forces a journal commit, so that serial tail is a large
    /// fraction of the batch. Leaving it free to migrate across the placement set
    /// reintroduced exactly the per-round variance the worker binding removes,
    /// and it was what kept the parallel-metadata A/A null above the gate after
    /// the workers were bound.
    fn bind_driver_thread(&self) -> Result<usize> {
        self.bind_current_thread(0)
    }

    /// Binds the calling thread to exactly one CPU and returns the CPU it is
    /// running on afterwards, so the binding is proven rather than assumed.
    fn bind_current_thread(&self, worker: usize) -> Result<usize> {
        let cpu = self.cpu_for(worker);
        let mut set = CpuSet::new();
        set.set(cpu)
            .with_context(|| format!("build single-CPU affinity mask for cpu{cpu}"))?;
        sched_setaffinity(Pid::from_raw(0), &set)
            .with_context(|| format!("bind timed worker {worker} to cpu{cpu}"))?;
        // Parallel workers are spawned inside the timed region, so the
        // confirmation runs there too. `sched_getcpu` is vDSO-backed and costs
        // tens of nanoseconds; parsing `/proc/thread-self/stat` here would add
        // back a variable fixed cost of exactly the kind this pinning removes.
        let observed = sched_getcpu()
            .with_context(|| format!("read running CPU for timed worker {worker}"))?;
        ensure!(
            observed == cpu,
            "timed worker {worker} was bound to cpu{cpu} but is running on cpu{observed}"
        );
        Ok(observed)
    }
}

/// Free bytes on the filesystem that will actually hold this run's artifacts.
///
/// Previously hardcoded to `/data`, which made the guard measure a filesystem
/// the run might never write to: the images, fixture tree and scratch root all
/// live under `--artifact-root`, and pointing that elsewhere left the abort
/// floor policing an unrelated device. A free-space guard has to measure the
/// filesystem it is guarding, or it is simultaneously too strict (refusing a run
/// whose target has room) and too lax (admitting one whose target does not).
///
/// Reported against the artifact root's path so the failure message names the
/// device the operator must actually free.
fn free_bytes_for_artifacts(artifact_root: &Path) -> Result<u64> {
    // The root may not exist yet on a first run; df needs an existing path, so
    // walk up to the nearest ancestor that does.
    let mut probe = artifact_root;
    while !probe.exists() {
        match probe.parent() {
            Some(parent) => probe = parent,
            None => break,
        }
    }
    let output = Command::new("df")
        .args(["--output=avail", "-B1"])
        .arg(probe)
        .output()
        .with_context(|| format!("run df for {}", probe.display()))?;
    ensure!(output.status.success(), "df {} failed", probe.display());
    let stdout = String::from_utf8(output.stdout).context("df output is not UTF-8")?;
    stdout
        .lines()
        .filter_map(|line| line.trim().parse::<u64>().ok())
        .next_back()
        .ok_or_else(|| anyhow!("could not parse available bytes from df"))
}

/// Marker written into a reusable scratch root, so clearing one can never touch
/// a directory this harness did not create.
const SCRATCH_MARKER: &str = ".ffs-mounted-kernel-scratch";

/// Prepare the reusable scratch root that holds this run's arm images and
/// fixture tree.
///
/// Every invocation used to mint `run_<epoch>_<pid>/` and fill it with one
/// 1 GiB image PER ARM plus a base, and nothing ever removed them: 5-11 GiB per
/// invocation, unbounded (bd-v0igv found 133 GiB of them). The per-arm images
/// are deterministic intermediates — every run rebuilds them from `mke2fs` or
/// `mkfs.btrfs` before it measures anything, and no banked row cites one — so a
/// per-run directory buys nothing for them. The small `report.json` still gets
/// its own per-run directory; only the bulk is reused.
///
/// The pristine-image guarantee is preserved rather than traded away:
/// `create_sized_file` keeps its `create_new(true)`, so a stale image can still
/// never be measured. This clears the scratch root FIRST, which is what makes
/// the fresh creates succeed. It refuses to clear anything lacking
/// [`SCRATCH_MARKER`], so a mistyped `--scratch-root` cannot remove data this
/// harness did not write.
fn prepare_scratch_dir(root: &Path) -> Result<PathBuf> {
    ensure!(
        root.is_absolute() && root.starts_with("/data/tmp"),
        "scratch root must be an absolute path below /data/tmp"
    );
    let marker = root.join(SCRATCH_MARKER);
    if root.exists() {
        ensure!(
            marker.is_file(),
            "refusing to reuse {} as a scratch root: it has no {SCRATCH_MARKER} marker, so this \
             harness did not create it",
            root.display()
        );
        for entry in
            fs::read_dir(root).with_context(|| format!("read scratch root {}", root.display()))?
        {
            let entry = entry.with_context(|| format!("read entry in {}", root.display()))?;
            if entry.file_name() == SCRATCH_MARKER {
                continue;
            }
            let path = entry.path();
            let removed = if entry
                .file_type()
                .with_context(|| format!("stat {}", path.display()))?
                .is_dir()
            {
                fs::remove_dir_all(&path)
            } else {
                fs::remove_file(&path)
            };
            removed.with_context(|| format!("clear stale scratch entry {}", path.display()))?;
        }
    } else {
        fs::create_dir_all(root).with_context(|| format!("create {}", root.display()))?;
        fs::write(&marker, b"ffs-mounted-kernel-bench reusable scratch root\n")
            .with_context(|| format!("write {}", marker.display()))?;
    }
    Ok(root.to_path_buf())
}

/// Marker that tells the host's disk-pressure reclaimer (`sbh`) to skip a
/// subtree; `sbh protect <path>` writes exactly this file and nothing else, so
/// writing it directly costs nothing and adds no dependency on sbh being present.
const RECLAIM_PROTECT_MARKER: &str = ".sbh-protect";

/// Protect the directory holding this run's REPORT from disk-pressure
/// reclamation (bd-v0igv).
///
/// Measured, not precautionary. `/data/tmp` sat at 90% when bd-v0igv enumerated 46
/// comparator reports as KEEP (1.4 MiB total, against 133 GiB of regenerable arm
/// images). By 2026-08-08 the images were gone — good — and so were 45 of the 46
/// reports. Two banked rows now cite provenance that no longer exists: the
/// 2026-07-31 bulk-durable row's `mounted-kernel-report.json`, and the entire
/// `frankenfs-mounted-btrfs/run_*` tree the btrfs scorecard pointed at for all six
/// of its rows. A report is ~48 KiB and is the only artifact here that cannot be
/// rebuilt; the images are deterministic intermediates every run remakes from
/// scratch. Reclaiming the rebuildable thing while eating the unrebuildable one is
/// exactly backwards.
///
/// The marker protects a SUBTREE, so it goes on the report's own directory and
/// emphatically NOT on the artifact root: the scratch root defaults to
/// `<artifact_root>/scratch`, a sibling of the per-run report directories, and
/// protecting their common parent would make the 5–11 GiB of arm images
/// unreclaimable — the precise outcome bd-v0igv exists to prevent. Scratch must
/// stay reclaimable; it is cleared by the next run anyway.
///
/// Best-effort: a run must not fail because a marker could not be written.
fn protect_report_dir_from_reclaim(report_dir: &Path, scratch_root: &Path) {
    if report_dir.starts_with(scratch_root) {
        // An --output inside the scratch root would drag the arm images under the
        // protection marker. Say so rather than silently pinning 5-11 GiB.
        eprintln!(
            "warning: report directory {} is inside the scratch root {}; not writing a \
             {RECLAIM_PROTECT_MARKER} marker, because it would also protect the \
             regenerable arm images. Move --output outside the scratch root to keep \
             the report durable.",
            report_dir.display(),
            scratch_root.display()
        );
        return;
    }
    let marker = report_dir.join(RECLAIM_PROTECT_MARKER);
    if marker.exists() {
        return;
    }
    if let Err(error) = fs::write(
        &marker,
        b"frankenfs mounted-comparator report (bd-v0igv). The arm images are\n\
          regenerable and live in the scratch root, which is NOT protected; the\n\
          report here cannot be rebuilt and is cited as provenance by the perf\n\
          scorecards. Written by ffs-mounted-kernel-bench, equivalent to `sbh protect`.\n",
    ) {
        eprintln!(
            "warning: could not write {} ({error}); this run's report is reclaimable \
             under disk pressure",
            marker.display()
        );
    }
}

fn create_run_dir(root: &Path) -> Result<PathBuf> {
    ensure!(
        root.is_absolute() && root.starts_with("/data/tmp"),
        "artifact root must be an absolute path below /data/tmp"
    );
    fs::create_dir_all(root).with_context(|| format!("create {}", root.display()))?;
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system time predates Unix epoch")?;
    // Sub-second uniqueness matters when a measurement script retries a
    // rejected invocation in the same second: reports must never collide even
    // when the PID is reused by a wrapper (bd-v0igv).
    let run_dir = root.join(format!(
        "run_{}_{}_{}",
        epoch.as_secs(),
        epoch.subsec_nanos(),
        std::process::id()
    ));
    fs::create_dir(&run_dir).with_context(|| format!("create {}", run_dir.display()))?;
    Ok(run_dir)
}

fn create_mount_run_dir(artifact_run_dir: &Path) -> Result<PathBuf> {
    let run_name = artifact_run_dir
        .file_name()
        .ok_or_else(|| anyhow!("artifact run directory has no final component"))?;
    let mount_root = Path::new(MOUNT_ROOT);
    fs::create_dir_all(mount_root)
        .with_context(|| format!("create mount root {}", mount_root.display()))?;
    let mount_run_dir = mount_root.join(run_name);
    fs::create_dir(&mount_run_dir)
        .with_context(|| format!("create mount run directory {}", mount_run_dir.display()))?;
    Ok(mount_run_dir)
}

fn wait_for_child(child: &mut Child, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().context("poll child exit")? {
            ensure!(status.success(), "child exited unsuccessfully: {status}");
            return Ok(());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let status = child.wait().context("wait after killing child")?;
            bail!("child did not exit after unmount; killed with status {status}");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Build and validate the fixture for this configuration, then stop (bd-y0hzq).
///
/// This runs the same `create_base_image`, `seed_fixture_through_mount` and
/// `validate_image` sequence the measured path runs, without the placement
/// preflight, the arm mounts or any timing. Fixture construction is
/// load-independent, so a fixture defect is diagnosable on a busy host — which is
/// the only way a defect of this shape gets a cause instead of a guess.
fn fixture_only_run(
    config: &Config,
    run_dir: &Path,
    scratch_dir: &Path,
    fixture_root: &Path,
) -> Result<Option<PathBuf>> {
    let interrupted = AtomicBool::new(false);
    let requested = match config.filesystems {
        RequestedFilesystems::Ext4 => vec![FilesystemKind::Ext4],
        RequestedFilesystems::Btrfs => vec![FilesystemKind::Btrfs],
        RequestedFilesystems::Both => vec![FilesystemKind::Ext4, FilesystemKind::Btrfs],
    };
    let mut fixtures = Vec::with_capacity(requested.len());
    for kind in requested {
        // Mirror `fs_report`: the base image belongs under the scratch root, which
        // `prepare_scratch_dir` clears at the start of every invocation. Passing the
        // artifact run dir here instead put the image outside that clearing and a
        // second invocation in the same artifact root died on EEXIST creating it.
        let fs_dir = scratch_dir.join(kind.label());
        fs::create_dir(&fs_dir).with_context(|| format!("create {}", fs_dir.display()))?;
        let base = create_base_image(kind, fixture_root, &fs_dir, config)?;
        // A workload whose fixture directory is built through a kernel mount gets
        // the same seeding and the same post-seed validation the measured path
        // runs, against the same base image.
        let seeded_through_mount =
            if let Some(fixture) = SeededFixture::for_workload(config.workload) {
                seed_fixture_through_mount(kind, &base, fixture, config.operations, &interrupted)?;
                validate_image(kind, &base)?;
                true
            } else {
                false
            };
        fixtures.push(json!({
            "filesystem": kind.label(),
            "base_image": base.display().to_string(),
            "base_image_sha256": file_sha256(&base)?,
            "image_size_mib": config.image_size_mib,
            "operations": config.operations,
            "workload": config.workload.label(),
            "fixture_construction": config.fixture_construction.label(),
            "seeded_through_mount": seeded_through_mount,
            "validate": "pass",
        }));
    }
    let fixture_count = fixtures.len();
    let report = json!({
        "schema_version": 1,
        "mode": "fixture_only",
        "note": "fixture construction and validation only: no placement preflight, no arms, no timing",
        "fixtures": fixtures,
    });
    let output = config
        .output
        .clone()
        .unwrap_or_else(|| run_dir.join("fixture-only-report.json"));
    fs::write(
        &output,
        format!("{}\n", serde_json::to_string_pretty(&report)?),
    )
    .with_context(|| format!("write fixture-only report {}", output.display()))?;
    println!(
        "fixture_only,verdict=pass,fixtures={fixture_count},report={}",
        output.display()
    );
    Ok(Some(output))
}

// This is the auditable four-arm transaction boundary. Splitting its context
// across helper state would make mount ownership and teardown harder to verify.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn fs_report(
    kind: FilesystemKind,
    config: &Config,
    expected_identity: &FfsBinaryIdentity,
    host: &HostProvenance,
    scratch_dir: &Path,
    mount_run_dir: &Path,
    fixture_root: &Path,
    placement: &CpuPlacement,
    interrupted: &AtomicBool,
    // Load average sampled once, before ANY filesystem was measured, so the
    // report can show drift across the measured region rather than only its far
    // end (bd-loadavg-in-report). A `///` here is a hard error: doc comments
    // cannot be applied to function parameters.
    load_average_at_run_start: Option<(f64, f64, f64)>,
) -> Result<Value> {
    let fs_dir = scratch_dir.join(kind.label());
    fs::create_dir(&fs_dir).with_context(|| format!("create {}", fs_dir.display()))?;
    let mount_fs_dir = mount_run_dir.join(kind.label());
    fs::create_dir(&mount_fs_dir)
        .with_context(|| format!("create mount directory {}", mount_fs_dir.display()))?;
    let compares_candidates = config.compares_candidates();
    let arms = measured_arms(compares_candidates);
    let candidate_arms = fuse_arms(compares_candidates);
    let base = create_base_image(kind, fixture_root, &fs_dir, config)?;
    // bd-plkzd / bd-c5210: fixture directories large enough to be indexed are
    // seeded THROUGH a kernel mount of the base image, before cloning, so each
    // filesystem builds its own native directory index and all four arms still
    // clone from one byte-identical image. Baking the entries in with `mke2fs -d`
    // left ext4 with a linear, unindexed directory while btrfs got a normal one,
    // so the two arms were not the same filesystem shape. The ext4 index is then
    // ASSERTED, not assumed.
    if let Some(fixture) = SeededFixture::for_workload(config.workload) {
        if config.fixture_construction == FixtureConstruction::Baked {
            // bd-pb85e: the entries are already in the image, written by
            // `mke2fs -d` from the host tree. Seeding again would double them, and
            // the htree assertion is deliberately NOT run — a baked ext4 directory
            // is linear and unindexed BY CONSTRUCTION, which is the property being
            // measured. Asserting it here would just fail the run and destroy the
            // comparison. The fail-closed verdict, not this assertion, is what
            // stops a baked run being banked.
        } else {
            seed_fixture_through_mount(kind, &base, fixture, config.operations, interrupted)?;
            if kind == FilesystemKind::Ext4 {
                ensure_ext4_directory_is_htree_indexed(&base, fixture.dir_name())?;
            }
        }
        validate_image(kind, &base)?;
    }
    let images = clone_images(kind, &base, &fs_dir, arms)?;

    let mut mounts = Vec::with_capacity(arms.len());
    for arm in KERNEL_ARMS {
        mounts.push(mount_kernel(
            kind,
            arm,
            &images[&arm],
            &mount_fs_dir.join(arm.label()),
            config.workload.is_mutating(),
            interrupted,
        )?);
    }
    for &arm in candidate_arms {
        let mountpoint = mount_fs_dir.join(arm.label());
        mounts.push(mount_fuse(
            config,
            &FuseMountSpec {
                kind,
                expected_identity,
                arm,
                image: &images[&arm],
                mountpoint: &mountpoint,
                fuse_cpus: &placement.fuse_cpus,
            },
            interrupted,
        )?);
    }
    assert_independent_arms(&mounts, candidate_arms.len())?;
    let kernel_identity = kernel_engine_identity(kind)?;
    let client_affinity_mask = self_cpu_affinity_mask()?;
    let client_affinity_list = format_cpu_list(self_allowed_cpus()?);

    let fuse_shas: BTreeSet<String> = mounts
        .iter()
        .filter_map(|mount| match &mount.kind {
            MountedArmKind::Fuse {
                self_reported_sha256,
                ..
            } => Some(self_reported_sha256.clone()),
            MountedArmKind::Kernel => None,
        })
        .collect();
    ensure!(
        fuse_shas.len() == 1,
        "FUSE arms executed different ELFs: {fuse_shas:?}"
    );
    // With a second candidate configuration mounted, the single-ELF check above
    // is the load-bearing half of "one ELF, two configurations"; this is the
    // other half.
    let candidate_knobs = compares_candidates
        .then(|| candidate_knob_divergence(&mounts, config.candidate_configurations_differ()))
        .transpose()?;

    let identities: Vec<Value> = mounts.iter().map(MountedArm::identity_json).collect();
    let mut parity = BTreeMap::new();
    let mut initial_trees = BTreeMap::new();
    let mut initial_xattrs = BTreeMap::new();
    let mut initial_bulk_writes = BTreeMap::new();
    let mut roots = BTreeMap::new();
    for mount in &mounts {
        parity.insert(
            mount.arm,
            parity_witness(&mount.workload_root().join("payload.bin"))?,
        );
        initial_trees.insert(mount.arm, tree_witness(mount.workload_root())?);
        if config.workload == Workload::XattrGetListReport {
            initial_xattrs.insert(mount.arm, xattr_witness(mount.workload_root())?);
        }
        if matches!(
            config.workload,
            Workload::BulkDurableWrite | Workload::DirectDurableWrite
        ) {
            initial_bulk_writes.insert(
                mount.arm,
                durable_write_witness_for_workload(
                    config.workload,
                    mount.workload_root(),
                    bulk_durable_total_bytes(config.operations)?,
                    None,
                )?,
            );
        }
        roots.insert(mount.arm, mount.workload_root().to_path_buf());
    }
    let expected_parity = parity
        .get(&Arm::KernelA)
        .cloned()
        .ok_or_else(|| anyhow!("kernel A parity witness missing"))?;
    ensure!(
        parity.values().all(|witness| witness == &expected_parity),
        "mounted parity mismatch for {}: {parity:?}",
        kind.label()
    );
    let expected_initial_tree = initial_trees
        .get(&Arm::KernelA)
        .cloned()
        .ok_or_else(|| anyhow!("kernel A initial tree witness missing"))?;
    ensure!(
        initial_trees
            .values()
            .all(|witness| witness == &expected_initial_tree),
        "initial mounted tree parity mismatch for {}: {initial_trees:?}",
        kind.label()
    );
    let expected_initial_xattr = if config.workload == Workload::XattrGetListReport {
        let expected = initial_xattrs
            .get(&Arm::KernelA)
            .cloned()
            .ok_or_else(|| anyhow!("kernel A initial xattr witness missing"))?;
        ensure!(
            initial_xattrs.values().all(|witness| witness == &expected),
            "initial mounted xattr parity mismatch for {}: {initial_xattrs:?}",
            kind.label()
        );
        Some(expected)
    } else {
        None
    };
    let expected_initial_bulk_write = if matches!(
        config.workload,
        Workload::BulkDurableWrite | Workload::DirectDurableWrite
    ) {
        let expected = initial_bulk_writes
            .get(&Arm::KernelA)
            .cloned()
            .ok_or_else(|| anyhow!("kernel A initial bulk-write witness missing"))?;
        ensure!(
            initial_bulk_writes
                .values()
                .all(|witness| witness == &expected),
            "initial mounted bulk-write parity mismatch for {}: {initial_bulk_writes:?}",
            kind.label()
        );
        Some(expected)
    } else {
        None
    };

    thread::sleep(Duration::from_millis(config.pre_measurement_settle_ms));
    enter_phase(Phase::HostQuiet);
    let post_mount_host_quiet_window = if requires_host_wide_quiet_window(config.placement_scope) {
        Some(wait_for_host_quiet(
            &placement.allowed_cpus,
            config.host_quiet_samples,
            config.host_quiet_timeout_ms,
            "post-mount pre-measurement",
        )?)
    } else {
        None
    };
    let contention = if let Some(window) = &post_mount_host_quiet_window {
        window.busy_fractions.clone()
    } else {
        sample_cpu_busy()?
    };
    if let Some(window) = &post_mount_host_quiet_window {
        println!(
            "host_wide_quiescence,allowed_cpu_count={},sample_interval_ms={},required_consecutive_clear_samples={},samples_observed={},wait_ms={},timeout_ms={},maximum_busy_fraction={:.3},busy_cpu_count_above_limit=0,verdict=clear",
            placement.allowed_cpus.len(),
            CPU_SAMPLE_INTERVAL_MS,
            config.host_quiet_samples,
            window.samples_observed,
            window.elapsed_ms,
            config.host_quiet_timeout_ms,
            MAX_DRIVER_PREFLIGHT_BUSY,
        );
    }
    // bd-guard-resample: RE-SAMPLE before failing, rather than treating the first
    // sample as the only chance.
    //
    // This check runs AFTER all six arms are mounted, so a single transient blip
    // discards the entire setup and the run exits with no data at all. Observed
    // six times in one day -- cpu58, cpu60, cpu28, cpu61, cpu59, cpu26, a
    // DIFFERENT cpu each time, at host loadavg 10-32. A different core every time
    // is not a bad core; it is that any core can be scheduled onto during the
    // window between placement and measurement.
    //
    // This does NOT relax the guarantee. Measurement still begins only when every
    // guard CPU is under its limit ON A SINGLE SAMPLE -- the same condition as
    // before, since a clean sample is required, not an average of dirty ones. All
    // that changes is how many chances the host gets to present one.
    let mut contention = contention;
    let mut last_offender: Option<String> = None;
    let mut cleared = false;
    for attempt in 0..GUARD_RESAMPLE_ATTEMPTS {
        match guard_offender(
            &contention,
            &placement.driver_guard_cpus,
            &placement.fuse_guard_cpus,
            MAX_DRIVER_PREFLIGHT_BUSY,
            MAX_FUSE_PREFLIGHT_BUSY,
        ) {
            None => {
                cleared = true;
                break;
            }
            Some(offender) => {
                last_offender = Some(offender);
                if attempt + 1 < GUARD_RESAMPLE_ATTEMPTS {
                    std::thread::sleep(CPU_SAMPLE_INTERVAL);
                    contention = sample_cpu_busy()?;
                }
            }
        }
    }
    ensure!(
        cleared,
        "{} after {GUARD_RESAMPLE_ATTEMPTS} samples",
        last_offender.unwrap_or_else(|| "a guard cpu was busy".to_owned())
    );

    let pinning = WorkerPinning::new(placement.driver_cpus.clone())?;
    // bd-mhz-timing: sample the clocks HERE, immediately before the timed region.
    //
    // They used to be sampled only where the report is built, which is AFTER
    // collect_samples returns -- so the figure described the host once the arms
    // had stopped working and the `powersave` governor had parked their cores.
    // On this host that reads `1429 MHz` for an arm that may have run the whole
    // measurement boosted, and I built two ledger rows on that reading before
    // checking when it was taken. A provenance field whose timestamp is wrong is
    // worse than one that is absent, because it invites exactly that.
    //
    // Both samples are now kept. The BEFORE figure is what the run experienced;
    // the AFTER figure is retained because their difference is itself evidence --
    // an arm boosted at measurement and parked afterwards is the normal shape,
    // and one parked at BOTH is a genuinely cold arm.
    let mhz_before_measurement = cpu_mhz();
    let samples = collect_samples(&roots, config, &pinning, interrupted)?;
    let kernel_null = bootstrap_median_ci(
        &crossover_log_ratios(
            &samples.values[&Arm::KernelA],
            &samples.values[&Arm::KernelB],
        )?,
        0x4B45_524E_454C_4141,
    );
    let fuse_null = bootstrap_median_ci(
        &crossover_log_ratios(&samples.values[&Arm::FuseA], &samples.values[&Arm::FuseB])?,
        0x4655_5345_5F41_4141,
    );
    let fuse_over_kernel =
        bootstrap_median_ci(&competitive_log_ratios(&samples)?, 0x4B45_524E_454C_4142);
    // Second candidate configuration: its own A/A null, and the within-window
    // paired ratio against the first configuration.
    let candidate_b_null = compares_candidates
        .then(|| -> Result<BootstrapMedianCi> {
            Ok(bootstrap_median_ci(
                &crossover_log_ratios(
                    &samples.values[&Arm::CandidateBA],
                    &samples.values[&Arm::CandidateBB],
                )?,
                0x4341_4E44_425F_4141,
            ))
        })
        .transpose()?;
    let candidate_b_over_candidate_a = compares_candidates
        .then(|| -> Result<BootstrapMedianCi> {
            Ok(bootstrap_median_ci(
                &paired_group_log_ratios(&samples, CANDIDATE_B_ARMS, CANDIDATE_A_ARMS)?,
                0x4341_4E44_425F_4142,
            ))
        })
        .transpose()?;
    // bd-risyk: when CandidateB is a pure-transport FUSE reference arm
    // (`passthrough` or `null`), compute the paired three-way decomposition in
    // the exact same window:
    //   - `fuse_over_kernel`       = FrankenFS / Kernel
    //   - `reference_over_kernel`  = Reference / Kernel  (measured FUSE floor)
    //   - `ffs_over_reference`     = FrankenFS / Reference (engine overhead)
    let reference_over_kernel = config
        .reference_arm()
        .map(|_| -> Result<BootstrapMedianCi> {
            Ok(bootstrap_median_ci(
                &paired_group_log_ratios(&samples, CANDIDATE_B_ARMS, KERNEL_ARMS)?,
                0x5245_465F_4B45_524E,
            ))
        })
        .transpose()?;
    let ffs_over_reference = config
        .reference_arm()
        .map(|_| -> Result<BootstrapMedianCi> {
            Ok(bootstrap_median_ci(
                &paired_group_log_ratios(&samples, CANDIDATE_A_ARMS, CANDIDATE_B_ARMS)?,
                0x4646_535F_5245_4631,
            ))
        })
        .transpose()?;
    let kernel_ci_contains_one = kernel_null.contains_null();
    let fuse_ci_contains_one = fuse_null.contains_null();
    let kernel_median_within_null_bias_limit = kernel_null.median_within_null_bias_limit();
    let fuse_median_within_null_bias_limit = fuse_null.median_within_null_bias_limit();
    let kernel_clear = null_control_is_clear(kernel_null, config.maximum_null_ratio);
    let fuse_clear = null_control_is_clear(fuse_null, config.maximum_null_ratio);
    let candidate_b_clear =
        candidate_b_null.is_none_or(|ci| null_control_is_clear(ci, config.maximum_null_ratio));
    // When the two candidate configurations are deliberately identical, the
    // cross-pair ratio is itself a null and has to clear the same bar. That is
    // the gate for the new estimator: if a four-FUSE-arm A/A cannot come out at
    // 1.0, no candidate-vs-candidate number taken with this instrument means
    // anything.
    let candidate_cross_null_clear = candidate_cross_null_is_clear(
        config.candidate_configurations_differ(),
        candidate_b_over_candidate_a,
        config.maximum_null_ratio,
    );
    let worker_thread_observation_clear = worker_thread_observation_is_clear(
        &samples.observed_worker_threads,
        config.client_threads(),
        arms,
    );
    let expected_worker_cpus = pinning.expected_cpus(config.client_threads());
    let worker_cpu_pinning_clear =
        worker_cpu_pinning_is_clear(&samples.observed_worker_cpus, &expected_worker_cpus, arms);
    let actual_observed_worker_threads =
        worker_thread_observation_clear.then_some(config.client_threads());
    let job_statement = config
        .workload
        .job_statement(config.operations, config.client_threads());
    let chooser_statement = config.workload.chooser_statement(
        kind,
        config.operations,
        config.client_threads(),
        actual_observed_worker_threads,
    );
    let semantic_work_contract = config
        .workload
        .semantic_work_contract(config.operations, config.client_threads());
    let admitted = kernel_clear
        && fuse_clear
        && candidate_b_clear
        && candidate_cross_null_clear
        && worker_thread_observation_clear
        && worker_cpu_pinning_clear;
    let twice_null_log_margin = 2.0 * null_log_margin(kernel_null, fuse_null);
    let twice_null_ratio = twice_null_log_margin.exp();
    let directional_claim_clear =
        admitted && clears_twice_null_margin(fuse_over_kernel, kernel_null, fuse_null);
    // The candidate-vs-candidate claim is bounded by the two candidate nulls,
    // not the kernel one: those are the arms it is built from.
    let candidate_twice_null_log_margin = candidate_b_null
        .map(|candidate_b| 2.0 * null_log_margin(fuse_null, candidate_b))
        .unwrap_or_default();
    let candidate_claim_clear = admitted
        && config.candidate_configurations_differ()
        && match (candidate_b_over_candidate_a, candidate_b_null) {
            (Some(ratio), Some(candidate_b)) => {
                clears_twice_null_margin(ratio, fuse_null, candidate_b)
            }
            _ => false,
        };
    // bd-pb85e: a baked fixture is the known-unfair construction bd-plkzd removed
    // — an unindexed ext4 directory that forces every lookup into an O(N) scan.
    // It is restored ONLY so the fixture effect can be attributed in one window on
    // one ELF, so this is checked FIRST and unconditionally: no combination of
    // clear nulls, clear placement or a favourable ratio can produce a bankable
    // verdict from it. Fail closed, not by convention or by a reviewer noticing.
    let verdict = if !config.fixture_construction.is_bankable() {
        "BLOCKED_UNFAIR_FIXTURE"
    } else if !worker_thread_observation_clear {
        "BLOCKED_THREAD_OBSERVATION"
    } else if !worker_cpu_pinning_clear {
        "BLOCKED_WORKER_CPU_PINNING"
    } else if !kernel_clear || !fuse_clear || !candidate_b_clear || !candidate_cross_null_clear {
        "BLOCKED_NULL"
    } else if !directional_claim_clear {
        "HONEST_NEUTRAL"
    } else if fuse_over_kernel.median > 1.0 {
        "HONEST_LOSS"
    } else {
        "HONEST_WIN"
    };
    let candidate_verdict = if !compares_candidates {
        "NOT_APPLICABLE"
    } else if !admitted {
        verdict
    } else if !config.candidate_configurations_differ() {
        "CANDIDATE_AA_NULL_CLEAR"
    } else if !candidate_claim_clear {
        "CANDIDATE_NEUTRAL"
    } else if candidate_b_over_candidate_a.is_some_and(|ratio| ratio.median > 1.0) {
        "CANDIDATE_B_SLOWER"
    } else {
        "CANDIDATE_B_FASTER"
    };
    let kernel_median_wall_ns = median(
        [Arm::KernelA, Arm::KernelB]
            .into_iter()
            .flat_map(|arm| samples.values[&arm].iter().copied())
            .map(|value| value as f64)
            .collect(),
    );
    let fuse_median_wall_ns = median(
        [Arm::FuseA, Arm::FuseB]
            .into_iter()
            .flat_map(|arm| samples.values[&arm].iter().copied())
            .map(|value| value as f64)
            .collect(),
    );
    let kernel_operations_per_second =
        config.operations as f64 * 1_000_000_000.0 / kernel_median_wall_ns;
    let fuse_operations_per_second =
        config.operations as f64 * 1_000_000_000.0 / fuse_median_wall_ns;

    for &arm in arms {
        println!(
            "mounted_kernel_arm,filesystem={},workload={},assignment_arm={},median_wall_ns={:.0},samples={}",
            kind.label(),
            config.workload.label(),
            arm.label(),
            median(
                samples.values[&arm]
                    .iter()
                    .map(|&value| value as f64)
                    .collect()
            ),
            samples.values[&arm].len(),
        );
        println!(
            "mounted_kernel_physical_arm,filesystem={},workload={},physical_arm={},median_wall_ns={:.0},samples={}",
            kind.label(),
            config.workload.label(),
            arm.label(),
            median(
                samples.physical_values[&arm]
                    .iter()
                    .map(|&value| value as f64)
                    .collect()
            ),
            samples.physical_values[&arm].len(),
        );
    }
    println!(
        "mounted_kernel_identity,filesystem={},workload={},kernel_release={},kernel_module={},kernel_engine_artifact={},kernel_engine_sha256={},kernel_runtime_notes_sha256={},kernel_arms=2,fuse_arms={},fuse_binary_sha256={},mount_identity=pass,independent_arms=pass,options={}+noatime+nodev+nosuid,durability={}",
        kind.label(),
        config.workload.label(),
        kernel_identity.release,
        kind.kernel_module(),
        kernel_identity.artifact.display(),
        kernel_identity.artifact_sha256,
        kernel_identity.runtime_notes_sha256,
        candidate_arms.len(),
        fuse_shas
            .iter()
            .next()
            .map_or("unavailable", String::as_str),
        if config.workload.is_mutating() {
            "rw"
        } else {
            "ro"
        },
        config.workload.durability(),
    );
    println!(
        "mounted_kernel_job,filesystem={},workload={},operations={},requested_client_threads={},statement={job_statement:?}",
        kind.label(),
        config.workload.label(),
        config.operations,
        config.client_threads(),
    );
    println!(
        "mounted_kernel_incumbent_isolation,filesystem={},candidate=FrankenFS_FUSE,incumbent=Linux_kernel_{},same_invocation=true,independent_physical_arms=true,runtime_isa={},verdict=pass",
        kind.label(),
        kind.label(),
        runtime_isa_label(host),
    );
    println!(
        "mounted_kernel_chooser,filesystem={},workload={},statement={chooser_statement:?}",
        kind.label(),
        config.workload.label(),
    );
    println!(
        "mounted_kernel_parity,filesystem={},workload={},arms={},file_sha256={},len={},mode={:o},uid={},gid={},nlink={},tree_sha256={},tree_entries={},tree_files={},tree_dirs={},tree_bytes={},verdict=pass",
        kind.label(),
        config.workload.label(),
        arms.len(),
        expected_parity.file_sha256,
        expected_parity.len,
        expected_parity.mode,
        expected_parity.uid,
        expected_parity.gid,
        expected_parity.nlink,
        expected_initial_tree.sha256,
        expected_initial_tree.entries,
        expected_initial_tree.regular_files,
        expected_initial_tree.directories,
        expected_initial_tree.bytes,
    );
    if let Some(xattr) = &expected_initial_xattr {
        println!(
            "mounted_kernel_xattr_parity,filesystem={},workload={},arms={},xattr_sha256={},inline_value_bytes={},external_value_bytes={},single_list_names={},many_list_names={},absent_lookup_none={},external_storage_proof=debugfs_nonzero_file_acl_block,validation_timing=outside_measurement,verdict=pass",
            kind.label(),
            config.workload.label(),
            arms.len(),
            xattr.sha256,
            xattr.inline_value_bytes,
            xattr.external_value_bytes,
            xattr.single_list_names,
            xattr.many_list_names,
            xattr.absent_lookup_none,
        );
    }
    if let Some(bulk_write) = &expected_initial_bulk_write {
        println!(
            "mounted_kernel_bulk_durable_initial_parity,filesystem={},workload={},arms={},file_sha256={},bytes={},validation_timing=outside_measurement,verdict=pass",
            kind.label(),
            config.workload.label(),
            arms.len(),
            bulk_write.sha256,
            bulk_write.bytes,
        );
    }
    for &arm in arms {
        println!(
            "mounted_kernel_worker_threads,filesystem={},workload={},assignment_arm={},requested={},runtime_observed_values={},observation_method={},clear={}",
            kind.label(),
            config.workload.label(),
            arm.label(),
            config.client_threads(),
            samples.observed_worker_threads[&arm]
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(":"),
            config.workload.worker_thread_observation_method(),
            worker_thread_observation_clear,
        );
        println!(
            "mounted_kernel_worker_cpu_pinning,filesystem={},workload={},assignment_arm={},bound_cpus={},runtime_observed_cpus={},binding=one_fixed_cpu_per_timed_thread,method=sched_setaffinity_then_sched_getcpu,serial_arm_extra_check=proc_thread_self_stat_no_migration,clear={}",
            kind.label(),
            config.workload.label(),
            arm.label(),
            format_cpu_list(expected_worker_cpus.iter().copied()),
            format_cpu_list(samples.observed_worker_cpus[&arm].iter().copied()),
            worker_cpu_pinning_clear,
        );
    }
    if config.workload == Workload::ParallelMetadataWrite {
        let operations_per_worker_min = config.operations / config.client_threads();
        let workers_with_extra_operation = config.operations % config.client_threads();
        let operations_per_worker_max =
            operations_per_worker_min + usize::from(workers_with_extra_operation > 0);
        println!(
            "mounted_kernel_work_distribution,filesystem={},workload={},operations_per_observation={},requested_client_threads={},operations_per_worker_min={},operations_per_worker_max={},workers_with_extra_operation={},exact_total=true",
            kind.label(),
            config.workload.label(),
            config.operations,
            config.client_threads(),
            operations_per_worker_min,
            operations_per_worker_max,
            workers_with_extra_operation,
        );
        println!(
            "mounted_kernel_state_reset,filesystem={},workload={},timed_files_per_arm_observation={},reset_files_per_arm_observation={},warmup_observations_per_arm={},measured_observations_per_arm={},reset_timing=excluded,post_reset_sync=sync_f,verdict=pass",
            kind.label(),
            config.workload.label(),
            config.operations,
            config.operations,
            WARMUP_ROUNDS,
            config.pairs,
        );
    }
    println!(
        "mounted_kernel_null,filesystem={},workload={},arm=kernel,median={:.6},median_deviation_from_one={:.6},maximum_median_deviation={:.6},median_within_limit={},ci_low={:.6},ci_high={:.6},ci_contains_one={},ci_contains_one_gate_input=false,symmetric_spread={:.6},maximum={:.6},crossover_blocks={},estimator=four_round_balanced_crossover_bootstrap_median_ci,clear={}",
        kind.label(),
        config.workload.label(),
        kernel_null.median,
        (kernel_null.median - 1.0).abs(),
        MAXIMUM_NULL_MEDIAN_DEVIATION,
        kernel_median_within_null_bias_limit,
        kernel_null.low,
        kernel_null.high,
        kernel_ci_contains_one,
        kernel_null.symmetric_spread(),
        config.maximum_null_ratio,
        config.pairs / ESTIMATOR_BLOCK_ROUNDS,
        kernel_clear,
    );
    println!(
        "mounted_kernel_null,filesystem={},workload={},arm=fuse,median={:.6},median_deviation_from_one={:.6},maximum_median_deviation={:.6},median_within_limit={},ci_low={:.6},ci_high={:.6},ci_contains_one={},ci_contains_one_gate_input=false,symmetric_spread={:.6},maximum={:.6},crossover_blocks={},estimator=four_round_balanced_crossover_bootstrap_median_ci,clear={}",
        kind.label(),
        config.workload.label(),
        fuse_null.median,
        (fuse_null.median - 1.0).abs(),
        MAXIMUM_NULL_MEDIAN_DEVIATION,
        fuse_median_within_null_bias_limit,
        fuse_null.low,
        fuse_null.high,
        fuse_ci_contains_one,
        fuse_null.symmetric_spread(),
        config.maximum_null_ratio,
        config.pairs / ESTIMATOR_BLOCK_ROUNDS,
        fuse_clear,
    );
    println!(
        "mounted_kernel_ratio,filesystem={},metric=wall_ns,workload={},requested_client_threads={},actual_observed_worker_threads={},operations_per_observation={},pairs={},crossover_blocks={},observation_reducer={},observation_repeats={},fuse_over_kernel_median={:.6},ci_low={:.6},ci_high={:.6},twice_null_margin_ratio={:.6},directional_claim_clear={},admitted={},verdict={},gate_basis=four_round_balanced_crossover_null_median_within_2pct_and_ci_spread_with_twice_widest_null_log_margin,bootstrap_resamples={},cv_used=false,instructions_used=false",
        kind.label(),
        config.workload.label(),
        config.client_threads(),
        actual_observed_worker_threads
            .map_or_else(|| "not_observed".to_owned(), |value| value.to_string()),
        config.operations,
        config.pairs,
        config.pairs / ESTIMATOR_BLOCK_ROUNDS,
        config.workload.observation_reducer(),
        config.observation_repeats,
        fuse_over_kernel.median,
        fuse_over_kernel.low,
        fuse_over_kernel.high,
        twice_null_ratio,
        directional_claim_clear,
        admitted,
        verdict,
        BOOTSTRAP_RESAMPLES,
    );
    if let (Some(candidate_b), Some(candidate_ratio), Some((knobs_a, knobs_b))) = (
        candidate_b_null,
        candidate_b_over_candidate_a,
        candidate_knobs.as_ref(),
    ) {
        println!(
            "mounted_kernel_null,filesystem={},workload={},arm=fuse_candidate_b,median={:.6},median_deviation_from_one={:.6},maximum_median_deviation={:.6},median_within_limit={},ci_low={:.6},ci_high={:.6},ci_contains_one={},ci_contains_one_gate_input=false,symmetric_spread={:.6},maximum={:.6},crossover_blocks={},estimator=four_round_balanced_crossover_bootstrap_median_ci,clear={}",
            kind.label(),
            config.workload.label(),
            candidate_b.median,
            (candidate_b.median - 1.0).abs(),
            MAXIMUM_NULL_MEDIAN_DEVIATION,
            candidate_b.median_within_null_bias_limit(),
            candidate_b.low,
            candidate_b.high,
            candidate_b.contains_null(),
            candidate_b.symmetric_spread(),
            config.maximum_null_ratio,
            config.pairs / ESTIMATOR_BLOCK_ROUNDS,
            candidate_b_clear,
        );
        println!(
            "mounted_kernel_candidate_identity,filesystem={},workload={},workload_arms={},candidate_a_arms={},candidate_b_arms={},one_elf=true,elf_sha256={},candidate_a_runtime_knobs={:?},candidate_b_runtime_knobs={:?},candidate_b_env={:?},configurations_differ={},knob_divergence_proof=daemon_self_reported_effective_values,verdict=pass",
            kind.label(),
            config.workload.label(),
            arms.len(),
            CANDIDATE_A_ARMS.map(Arm::label).join(":"),
            CANDIDATE_B_ARMS.map(Arm::label).join(":"),
            expected_identity.binary_sha256,
            knobs_a,
            knobs_b,
            config
                .candidate_comparison
                .as_ref()
                .map(|comparison| comparison
                    .env
                    .iter()
                    .map(|(key, value)| format!("{key}={value}"))
                    .collect::<Vec<_>>()
                    .join(","))
                .unwrap_or_default(),
            config.candidate_configurations_differ(),
        );
        println!(
            "mounted_kernel_candidate_ratio,filesystem={},metric=wall_ns,workload={},pairs={},crossover_blocks={},schedule=six_arm_williams_square,same_window=true,candidate_b_over_candidate_a_median={:.6},ci_low={:.6},ci_high={:.6},twice_null_margin_ratio={:.6},minimum_decidable_effect_ratio={:.6},achieved_resolution_ratio={:.6},candidate_claim_clear={},admitted={},verdict={},gate_basis=within_window_paired_candidate_crossover_gated_on_both_candidate_aa_nulls,bootstrap_resamples={}",
            kind.label(),
            config.workload.label(),
            config.pairs,
            config.pairs / ESTIMATOR_BLOCK_ROUNDS,
            candidate_ratio.median,
            candidate_ratio.low,
            candidate_ratio.high,
            candidate_twice_null_log_margin.exp(),
            candidate_twice_null_log_margin.exp(),
            candidate_ratio.symmetric_spread(),
            candidate_claim_clear,
            admitted,
            candidate_verdict,
            BOOTSTRAP_RESAMPLES,
        );
        if let (Some(ref_arm), Some(ref_over_kern), Some(ffs_over_ref)) = (
            config.reference_arm(),
            reference_over_kernel,
            ffs_over_reference,
        ) {
            let reference_median_wall_ns = median(
                CANDIDATE_B_ARMS
                    .into_iter()
                    .flat_map(|arm| samples.values[&arm].iter().copied())
                    .map(|value| value as f64)
                    .collect(),
            );
            let ref_over_kern_clear =
                admitted && clears_twice_null_margin(ref_over_kern, kernel_null, candidate_b);
            let ffs_over_ref_clear =
                admitted && clears_twice_null_margin(ffs_over_ref, fuse_null, candidate_b);
            println!(
                "mounted_kernel_three_way,filesystem={},workload={},reference_arm={},pairs={},crossover_blocks={},schedule=six_arm_williams_square,same_window=true,one_elf=true,ffs_over_kernel_median={:.6},ffs_over_kernel_ci_low={:.6},ffs_over_kernel_ci_high={:.6},reference_over_kernel_median={:.6},reference_over_kernel_ci_low={:.6},reference_over_kernel_ci_high={:.6},ffs_over_reference_median={:.6},ffs_over_reference_ci_low={:.6},ffs_over_reference_ci_high={:.6},kernel_median_wall_ns={kernel_median_wall_ns:.0},reference_median_wall_ns={reference_median_wall_ns:.0},ffs_median_wall_ns={fuse_median_wall_ns:.0},reference_over_kernel_claim_clear={},ffs_over_reference_claim_clear={},admitted={},verdict={}",
                kind.label(),
                config.workload.label(),
                ref_arm.label(),
                config.pairs,
                config.pairs / ESTIMATOR_BLOCK_ROUNDS,
                fuse_over_kernel.median,
                fuse_over_kernel.low,
                fuse_over_kernel.high,
                ref_over_kern.median,
                ref_over_kern.low,
                ref_over_kern.high,
                ffs_over_ref.median,
                ffs_over_ref.low,
                ffs_over_ref.high,
                ref_over_kern_clear,
                ffs_over_ref_clear,
                admitted,
                verdict,
            );
        }
    }
    println!(
        "mounted_kernel_throughput,filesystem={},workload={},requested_client_threads={},actual_observed_worker_threads={},operations_per_observation={},kernel_median_wall_ns={kernel_median_wall_ns:.0},fuse_median_wall_ns={fuse_median_wall_ns:.0},kernel_operations_per_second={kernel_operations_per_second:.3},fuse_operations_per_second={fuse_operations_per_second:.3},diagnostic_only=true",
        kind.label(),
        config.workload.label(),
        config.client_threads(),
        actual_observed_worker_threads
            .map_or_else(|| "not_observed".to_owned(), |value| value.to_string()),
        config.operations,
    );

    // bd-fj2dg: state the ABBA drift-cancellation precondition on EVERY row.
    // Counterbalancing removes a linear host drift exactly only for equal-duration
    // arms, and these arms are routinely unequal — so a row that says nothing about
    // it is not neutral, it is silently assuming the precondition holds. Reported,
    // never gating: the mechanism is inferred from four runs and its one
    // duration-matched test was inconclusive.
    let abba = abba_symmetry(
        kernel_median_wall_ns,
        fuse_median_wall_ns,
        kernel_null.median,
        fuse_null.median,
    );
    println!(
        "mounted_kernel_abba_symmetry,filesystem={},workload={},arm_duration_ratio={:.6},\
maximum_matched_ratio={MAXIMUM_ABBA_DURATION_RATIO:.6},slower_arm={},exact_drift_cancellation={},\
fuse_null_median={:.6},inflation_suspected={},gate_input=false",
        kind.label(),
        config.workload.label(),
        abba.arm_duration_ratio,
        abba.slower_arm,
        abba.exact_cancellation,
        fuse_null.median,
        abba.inflation_suspected,
    );

    // bd-fj2dg: the ACHIEVED occupancy ratio, which is the quantity
    // `--kernel-occupancy-padding` actually moves.
    //
    // `arm_duration_ratio` above is computed from the REPORTED medians, and the
    // padding batches are untimed by design, so that ratio cannot respond to the
    // knob however it is set — measured: padding 4 left it at 4.850 against
    // 4.638 unpadded. Reporting only the requested batch count left an operator
    // with no way to tell whether the arms ended up matched, so tuning was
    // guesswork. This is the feedback signal that was missing.
    let kernel_occupancy_ns: u64 = samples
        .physical_occupancy_ns
        .iter()
        .filter(|(arm, _)| arm.is_kernel())
        .map(|(_, ns)| *ns)
        .sum();
    let fuse_occupancy_ns: u64 = samples
        .physical_occupancy_ns
        .iter()
        .filter(|(arm, _)| !arm.is_kernel())
        .map(|(_, ns)| *ns)
        .sum();
    let achieved_occupancy_ratio = if kernel_occupancy_ns == 0 || fuse_occupancy_ns == 0 {
        f64::NAN
    } else {
        let hi = kernel_occupancy_ns.max(fuse_occupancy_ns) as f64;
        let lo = kernel_occupancy_ns.min(fuse_occupancy_ns) as f64;
        hi / lo
    };
    println!(
        "mounted_kernel_occupancy,filesystem={},workload={},kernel_occupancy_ns={kernel_occupancy_ns},fuse_occupancy_ns={fuse_occupancy_ns},achieved_occupancy_ratio={achieved_occupancy_ratio:.6},kernel_occupancy_padding={},fuse_occupancy_padding={},gate_input=false",
        kind.label(),
        config.workload.label(),
        config.kernel_occupancy_padding,
        config.fuse_occupancy_padding,
    );

    let raw_samples = samples
        .values
        .iter()
        .map(|(arm, values)| (arm.label().to_owned(), json!(values)))
        .collect::<serde_json::Map<_, _>>();
    let raw_physical_samples = samples
        .physical_values
        .iter()
        .map(|(arm, values)| (arm.label().to_owned(), json!(values)))
        .collect::<serde_json::Map<_, _>>();
    let observed_worker_threads_by_arm = samples
        .observed_worker_threads
        .iter()
        .map(|(arm, values)| (arm.label().to_owned(), json!(values)))
        .collect::<serde_json::Map<_, _>>();
    let observed_worker_cpus_by_arm = samples
        .observed_worker_cpus
        .iter()
        .map(|(arm, values)| (arm.label().to_owned(), json!(values)))
        .collect::<serde_json::Map<_, _>>();
    let workload_digests = samples
        .digests
        .iter()
        .map(|(arm, digest)| (arm.label().to_owned(), json!(format!("{digest:016x}"))))
        .collect::<serde_json::Map<_, _>>();

    let mut final_trees = BTreeMap::new();
    for mount in &mounts {
        final_trees.insert(mount.arm, tree_witness(mount.workload_root())?);
    }
    let expected_final_tree = final_trees
        .get(&Arm::KernelA)
        .cloned()
        .ok_or_else(|| anyhow!("kernel A final tree witness missing"))?;
    ensure!(
        final_trees
            .values()
            .all(|witness| witness == &expected_final_tree),
        "post-workload mounted tree parity mismatch for {}: {final_trees:?}",
        kind.label()
    );
    let expected_final_xattr = if config.workload == Workload::XattrGetListReport {
        let final_xattrs = mounts
            .iter()
            .map(|mount| Ok((mount.arm, xattr_witness(mount.workload_root())?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let expected = final_xattrs
            .get(&Arm::KernelA)
            .cloned()
            .ok_or_else(|| anyhow!("kernel A final xattr witness missing"))?;
        ensure!(
            final_xattrs.values().all(|witness| witness == &expected),
            "post-workload mounted xattr parity mismatch for {}: {final_xattrs:?}",
            kind.label()
        );
        ensure!(
            Some(&expected) == expected_initial_xattr.as_ref(),
            "read-only xattr workload changed its returned names or values"
        );
        Some(expected)
    } else {
        None
    };
    let expected_final_bulk_write = if matches!(
        config.workload,
        Workload::BulkDurableWrite | Workload::DirectDurableWrite
    ) {
        let expected_byte = bulk_durable_sequence_byte(samples.last_sequence);
        let expected_bytes = bulk_durable_total_bytes(config.operations)?;
        let final_bulk_writes = mounts
            .iter()
            .map(|mount| {
                Ok((
                    mount.arm,
                    durable_write_witness_for_workload(
                        config.workload,
                        mount.workload_root(),
                        expected_bytes,
                        Some(expected_byte),
                    )?,
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let expected = final_bulk_writes
            .get(&Arm::KernelA)
            .cloned()
            .ok_or_else(|| anyhow!("kernel A final bulk-write witness missing"))?;
        ensure!(
            final_bulk_writes
                .values()
                .all(|witness| witness == &expected),
            "post-workload mounted bulk-write parity mismatch for {}: {final_bulk_writes:?}",
            kind.label()
        );
        Some(expected)
    } else {
        None
    };
    if !config.workload.is_mutating()
        || matches!(
            config.workload,
            Workload::ParallelMetadataWrite | Workload::CreateDeleteStorm
        )
    {
        ensure!(
            expected_final_tree == expected_initial_tree,
            "{} changed the mounted tree despite a nonpersistent workload",
            config.workload.label()
        );
    }
    println!(
        "mounted_kernel_post_parity,filesystem={},workload={},arms={},tree_sha256={},tree_entries={},tree_files={},tree_dirs={},tree_bytes={},verdict=pass",
        kind.label(),
        config.workload.label(),
        arms.len(),
        expected_final_tree.sha256,
        expected_final_tree.entries,
        expected_final_tree.regular_files,
        expected_final_tree.directories,
        expected_final_tree.bytes,
    );
    if let Some(xattr) = &expected_final_xattr {
        println!(
            "mounted_kernel_post_xattr_parity,filesystem={},workload={},arms={},xattr_sha256={},validation_timing=outside_measurement,verdict=pass",
            kind.label(),
            config.workload.label(),
            arms.len(),
            xattr.sha256,
        );
    }
    if let Some(bulk_write) = &expected_final_bulk_write {
        println!(
            "mounted_kernel_post_bulk_durable_parity,filesystem={},workload={},arms={},file_sha256={},bytes={},uniform_byte={},validation_timing=outside_measurement,verdict=pass",
            kind.label(),
            config.workload.label(),
            arms.len(),
            bulk_write.sha256,
            bulk_write.bytes,
            bulk_write
                .uniform_byte
                .expect("final bulk-write witness records its expected byte"),
        );
    }

    let fuse_daemon_memory: serde_json::Map<String, Value> = mounts
        .iter()
        .filter_map(|mount| match &mount.kind {
            MountedArmKind::Fuse { child, .. } => {
                let status_path = format!("/proc/{}/status", child.id());
                let (mut vm_rss_kib, mut vm_hwm_kib) = (None, None);
                if let Ok(text) = fs::read_to_string(&status_path) {
                    for line in text.lines() {
                        if let Some(rest) = line.strip_prefix("VmRSS:") {
                            vm_rss_kib = rest
                                .split_whitespace()
                                .next()
                                .and_then(|t| t.parse::<u64>().ok());
                        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                            vm_hwm_kib = rest
                                .split_whitespace()
                                .next()
                                .and_then(|t| t.parse::<u64>().ok());
                        }
                    }
                }
                Some((
                    mount.arm.label().to_owned(),
                    json!({
                        "pid": child.id(),
                        "vm_rss_kib": vm_rss_kib,
                        "vm_hwm_kib": vm_hwm_kib,
                    }),
                ))
            }
            MountedArmKind::Kernel => None,
        })
        .collect();

    for mount in mounts.iter_mut().rev() {
        mount.unmount()?;
    }
    let fuse_dispatch_metrics = mounts
        .iter()
        .filter_map(|mount| match &mount.kind {
            MountedArmKind::Fuse { stderr_log, .. } => Some(
                parse_mount_dispatch_metrics(stderr_log, kind).map(|metrics| {
                    (
                        mount.arm.label().to_owned(),
                        metrics.map_or_else(
                            || json!("unreported_by_this_elf"),
                            |metrics| {
                                json!({
                                    "getattr_dispatch_count": metrics.getattr_dispatch_count,
                                    "getattr_dispatch_nanos": metrics.getattr_dispatch_nanos,
                                    "getxattr_dispatch_count": metrics.getxattr_dispatch_count,
                                    "getxattr_request_count": metrics.getxattr_request_count,
                                    "getxattr_dispatch_nanos": metrics.getxattr_dispatch_nanos,
                                    "lookup_dispatch_count": metrics.lookup_dispatch_count,
                                    "lookup_dispatch_nanos": metrics.lookup_dispatch_nanos,
                                    "readdir_dispatch_count": metrics.readdir_dispatch_count,
                                    "readdir_dispatch_nanos": metrics.readdir_dispatch_nanos,
                                    // Newer-daemon counters. `null` when the ELF
                                    // under test does not emit them — absence is
                                    // NOT zero (bd-i353e).
                                    "mutation_dispatch_count": metrics.mutation_dispatch_count,
                                    "mutation_dispatch_nanos": metrics.mutation_dispatch_nanos,
                                    "other_dispatch_count": metrics.other_dispatch_count,
                                    "other_dispatch_nanos": metrics.other_dispatch_nanos,
                                    "handler_total_count": metrics.handler_total_count,
                                    "handler_total_nanos": metrics.handler_total_nanos,
                                })
                            },
                        ),
                    )
                }),
            ),
            MountedArmKind::Kernel => None,
        })
        .collect::<Result<serde_json::Map<_, _>>>()?;
    for image in images.values() {
        validate_image(kind, image)?;
    }

    let kernel_engine_identity_json = json!({
        "release": kernel_identity.release,
        "module": kind.kernel_module(),
        "artifact": kernel_identity.artifact,
        "artifact_sha256": kernel_identity.artifact_sha256,
        "runtime_notes_sha256": kernel_identity.runtime_notes_sha256,
    });
    let incumbent_isolation_proof_json = json!({
        "verdict": "pass",
        "candidate": {
            "name": "FrankenFS FUSE",
            "boundary": "Linux VFS through two independent FrankenFS FUSE mounts",
            "physical_arms": ["fuse_a", "fuse_b"],
            "executing_elf_sha256": expected_identity.binary_sha256,
        },
        "incumbent": {
            "name": format!("Linux kernel {}", kind.label()),
            "boundary": format!(
                "Linux VFS through two independent in-kernel {} mounts",
                kind.label()
            ),
            "physical_arms": ["kernel_a", "kernel_b"],
            "release": kernel_identity.release,
            "module": kind.kernel_module(),
            "artifact": kernel_identity.artifact,
            "artifact_sha256": kernel_identity.artifact_sha256,
            "runtime_notes_sha256": kernel_identity.runtime_notes_sha256,
        },
        "same_invocation": true,
        "same_harness_process": true,
        "same_host": host.hostname,
        "same_fixture_bytes": true,
        "matched_mount_options": if config.workload.is_mutating() {
            "rw+noatime+nodev+nosuid"
        } else {
            "ro+noatime+nodev+nosuid"
        },
        "runtime_detected_isa": runtime_isa_label(host),
        "runtime_features": {
            "sse2": host.runtime_features.contains("sse2"),
            "sse4_2": host.runtime_features.contains("sse4.2"),
            "avx": host.runtime_features.contains("avx"),
            "avx2": host.runtime_features.contains("avx2"),
            "f16c": host.runtime_features.contains("f16c"),
            "fma": host.runtime_features.contains("fma"),
            "avx512f": host.runtime_features.contains("avx512f"),
            "avx512bw": host.runtime_features.contains("avx512bw"),
        },
    });
    let xattr_parity_json = match (&expected_initial_xattr, &expected_final_xattr) {
        (Some(initial), Some(final_witness)) => json!({
            "verdict": "pass",
            "validation_timing": "outside_measurement",
            "storage_shape_proof": {
                "inline": "debugfs_file_acl_zero",
                "external": "debugfs_file_acl_nonzero",
                "many_name_list": "debugfs_file_acl_nonzero",
            },
            "initial_sha256": initial.sha256,
            "final_sha256": final_witness.sha256,
            "inline_value_bytes": initial.inline_value_bytes,
            "external_value_bytes": initial.external_value_bytes,
            "single_list_names": initial.single_list_names,
            "many_list_names": initial.many_list_names,
            "absent_lookup_none": initial.absent_lookup_none,
        }),
        (None, None) => json!("not_applicable"),
        _ => unreachable!("xattr witnesses must be present at both parity boundaries"),
    };
    let bulk_durable_write_parity_json = match (
        &expected_initial_bulk_write,
        &expected_final_bulk_write,
    ) {
        (Some(initial), Some(final_witness)) => json!({
                "verdict": "pass",
                "validation_timing": "outside_measurement",
                "initial_sha256": initial.sha256,
                "final_sha256": final_witness.sha256,
                "bytes": final_witness.bytes,
                "final_sequence": samples.last_sequence,
                "final_uniform_byte": final_witness.uniform_byte,
            "positioned_write_bytes": BULK_DURABLE_CHUNK_BYTES,
            "file_fsyncs_per_observation": 1,
            "entire_file_overwritten": true,
            "open_flag": if config.workload == Workload::DirectDurableWrite {
                "O_DIRECT"
            } else {
                "buffered"
            },
            "buffer_and_offsets_alignment_bytes": if config.workload == Workload::DirectDurableWrite {
                DIRECT_DURABLE_ALIGNMENT
            } else {
                1
            },
        }),
        (None, None) => json!("not_applicable"),
        _ => unreachable!("bulk durable witnesses must be present at both parity boundaries"),
    };
    let parity_json = json!({
        "verdict": "pass",
        "file_sha256": expected_parity.file_sha256,
        "len": expected_parity.len,
        "mode": expected_parity.mode,
        "uid": expected_parity.uid,
        "gid": expected_parity.gid,
        "nlink": expected_parity.nlink,
        "initial_tree": {
            "sha256": expected_initial_tree.sha256,
            "entries": expected_initial_tree.entries,
            "regular_files": expected_initial_tree.regular_files,
            "directories": expected_initial_tree.directories,
            "bytes": expected_initial_tree.bytes,
        },
        "final_tree": {
            "sha256": expected_final_tree.sha256,
            "entries": expected_final_tree.entries,
            "regular_files": expected_final_tree.regular_files,
            "directories": expected_final_tree.directories,
            "bytes": expected_final_tree.bytes,
        },
        "xattr": xattr_parity_json,
        "bulk_durable_write": bulk_durable_write_parity_json,
    });
    let host_wide_quiescence_json = post_mount_host_quiet_window.as_ref().map_or_else(
        || json!("not_applicable"),
        |window| {
            json!({
                "verdict": "clear",
                "allowed_cpu_count": placement.allowed_cpus.len(),
                "sample_interval_ms": CPU_SAMPLE_INTERVAL_MS,
                "required_consecutive_clear_samples": config.host_quiet_samples,
                "samples_observed": window.samples_observed,
                "wait_ms": window.elapsed_ms,
                "timeout_ms": config.host_quiet_timeout_ms,
                "maximum_busy_fraction": MAX_DRIVER_PREFLIGHT_BUSY,
                "busy_cpu_count_above_limit": 0,
            })
        },
    );
    let diagnostic_throughput_json = json!({
        "gate_input": false,
        "kernel_median_wall_ns": kernel_median_wall_ns,
        "fuse_median_wall_ns": fuse_median_wall_ns,
        "kernel_operations_per_second": kernel_operations_per_second,
        "fuse_operations_per_second": fuse_operations_per_second,
    });
    // bd-fj2dg. Serialised so a banked report can be re-scored for drift exposure
    // without re-running it — every report that already carries the two medians can
    // be scored retroactively by the same function.
    let abba_symmetry_json = json!({
        "gate_input": false,
        "arm_duration_ratio": abba.arm_duration_ratio,
        "maximum_matched_ratio": MAXIMUM_ABBA_DURATION_RATIO,
        "slower_arm": abba.slower_arm,
        "exact_drift_cancellation": abba.exact_cancellation,
        "inflation_suspected": abba.inflation_suspected,
    });
    let kernel_aa_json = json!({
        "median": kernel_null.median,
        "median_deviation_from_one": (kernel_null.median - 1.0).abs(),
        "maximum_median_deviation": MAXIMUM_NULL_MEDIAN_DEVIATION,
        "median_within_limit": kernel_median_within_null_bias_limit,
        "ci_low": kernel_null.low,
        "ci_high": kernel_null.high,
        "ci_contains_one": kernel_ci_contains_one,
        "ci_contains_one_gate_input": false,
        "symmetric_spread": kernel_null.symmetric_spread(),
        "clear": kernel_clear,
    });
    let fuse_aa_json = json!({
        "median": fuse_null.median,
        "median_deviation_from_one": (fuse_null.median - 1.0).abs(),
        "maximum_median_deviation": MAXIMUM_NULL_MEDIAN_DEVIATION,
        "median_within_limit": fuse_median_within_null_bias_limit,
        "ci_low": fuse_null.low,
        "ci_high": fuse_null.high,
        "ci_contains_one": fuse_ci_contains_one,
        "ci_contains_one_gate_input": false,
        "symmetric_spread": fuse_null.symmetric_spread(),
        "clear": fuse_clear,
    });
    let competitive_json = json!({
        "median": fuse_over_kernel.median,
        // Keep both absolute arms beside the quotient.  A cross-window drift
        // diagnosis is impossible from the ratio alone because incumbent
        // volatility is multiplied into it (bd-4sull).
        "fuse_median_wall_ns": fuse_median_wall_ns,
        "kernel_median_wall_ns": kernel_median_wall_ns,
        "ci_low": fuse_over_kernel.low,
        "ci_high": fuse_over_kernel.high,
        "twice_null_log_margin": twice_null_log_margin,
        "twice_null_margin_ratio": twice_null_ratio,
        "directional_claim_clear": directional_claim_clear,
    });
    ensure!(
        absolute_arm_medians_are_valid(fuse_median_wall_ns, kernel_median_wall_ns),
        "competitive ratio requires finite, non-zero absolute arm medians"
    );
    let candidate_b_aa_json = candidate_b_null.map_or_else(
        || json!("not_applicable"),
        |candidate_b| {
            json!({
                "median": candidate_b.median,
                "median_deviation_from_one": (candidate_b.median - 1.0).abs(),
                "maximum_median_deviation": MAXIMUM_NULL_MEDIAN_DEVIATION,
                "median_within_limit": candidate_b.median_within_null_bias_limit(),
                "ci_low": candidate_b.low,
                "ci_high": candidate_b.high,
                "ci_contains_one": candidate_b.contains_null(),
                "ci_contains_one_gate_input": false,
                "symmetric_spread": candidate_b.symmetric_spread(),
                "clear": candidate_b_clear,
            })
        },
    );
    let candidate_comparison_json = match (
        &config.candidate_comparison,
        candidate_b_over_candidate_a,
        candidate_knobs.as_ref(),
    ) {
        (Some(comparison), Some(ratio), Some((knobs_a, knobs_b))) => json!({
            "estimator": "within_window_paired_candidate_crossover",
            "why": "the candidate arms run inside the same balanced schedule, so the window \
                    effect cancels between them exactly as the kernel arm cancels host drift \
                    for fuse_over_kernel (bd-3tqgc)",
            "schedule": "six_arm_williams_square",
            "same_window": true,
            "one_elf": true,
            "elf_sha256": expected_identity.binary_sha256,
            "candidate_a_arms": CANDIDATE_A_ARMS.map(Arm::label),
            "candidate_b_arms": CANDIDATE_B_ARMS.map(Arm::label),
            "candidate_b_env": comparison.env_json(),
            "configurations_differ": comparison.configurations_differ(),
            "candidate_a_runtime_knobs": knobs_a,
            "candidate_b_runtime_knobs": knobs_b,
            "knob_divergence_proof": "daemon_self_reported_effective_values",
            "candidate_b_over_candidate_a": {
                "median": ratio.median,
                "ci_low": ratio.low,
                "ci_high": ratio.high,
                "symmetric_spread": ratio.symmetric_spread(),
            },
            // What this instrument can and cannot decide, so the next lever is
            // not spent finding out the hard way.
            "resolution": {
                "achieved_resolution_ratio": ratio.symmetric_spread(),
                "minimum_decidable_effect_ratio": candidate_twice_null_log_margin.exp(),
                "twice_candidate_null_log_margin": candidate_twice_null_log_margin,
            },
            "candidate_aa_null_clear": candidate_cross_null_clear,
            "candidate_claim_clear": candidate_claim_clear,
            "verdict": candidate_verdict.to_ascii_lowercase(),
        }),
        _ => json!("not_applicable"),
    };
    let three_way_decomposition_json = match (
        config.reference_arm(),
        reference_over_kernel,
        ffs_over_reference,
        candidate_b_null,
    ) {
        (Some(ref_arm), Some(ref_over_kern), Some(ffs_over_ref), Some(ref_null)) => {
            let reference_median_wall_ns = median(
                CANDIDATE_B_ARMS
                    .into_iter()
                    .flat_map(|arm| samples.values[&arm].iter().copied())
                    .map(|value| value as f64)
                    .collect(),
            );
            json!({
                "reference_arm": ref_arm.label(),
                "schedule": "six_arm_williams_square",
                "same_window": true,
                "one_elf": true,
                "kernel_median_wall_ns": kernel_median_wall_ns,
                "reference_median_wall_ns": reference_median_wall_ns,
                "ffs_median_wall_ns": fuse_median_wall_ns,
                "ffs_over_kernel": {
                    "median": fuse_over_kernel.median,
                    "ci_low": fuse_over_kernel.low,
                    "ci_high": fuse_over_kernel.high,
                },
                "reference_over_kernel": {
                    "median": ref_over_kern.median,
                    "ci_low": ref_over_kern.low,
                    "ci_high": ref_over_kern.high,
                    "claim_clear": admitted && clears_twice_null_margin(ref_over_kern, kernel_null, ref_null),
                },
                "ffs_over_reference": {
                    "median": ffs_over_ref.median,
                    "ci_low": ffs_over_ref.low,
                    "ci_high": ffs_over_ref.high,
                    "claim_clear": admitted && clears_twice_null_margin(ffs_over_ref, fuse_null, ref_null),
                },
                "admitted": admitted,
                "verdict": verdict.to_ascii_lowercase(),
            })
        }
        _ => json!("not_applicable"),
    };
    let cpu_frequency_policy_json = cpu_frequency_policy_json(&host.cpu_frequency_policy);

    // bd-cpu-mhz: observed clocks, not just the policy. On a powersave host a quiet
    // window is a DOWNCLOCKED window, so loadavg alone cannot separate contention noise
    // from frequency error. Evidence, not a gate.
    // bd-client-core-distinctness + bd-cpu-mhz: per-arm core identity and clock.
    let client_cpu_set: BTreeSet<usize> = placement.driver_cpus.iter().copied().collect();
    let client_core_occupancy = physical_core_occupancy(&client_cpu_set).ok();
    let client_mhz_json = cpu_mhz_summary(&mhz_before_measurement, &client_cpu_set).map(
        |(min, max, mean, spread)| json!({"min": min, "max": max, "mean": mean, "spread": spread}),
    );
    let cpu_mhz_observed_json = {
        // Sampled BEFORE the timed region (bd-mhz-timing). The post-run figure is
        // reported separately as `cpu_mhz_after_measurement`, so a reader can see
        // whether an arm parked afterwards rather than inferring it.
        let mhz = mhz_before_measurement;
        let after = cpu_mhz();
        let after_placement: BTreeSet<usize> = placement
            .driver_cpus
            .iter()
            .chain(placement.fuse_cpus.iter())
            .copied()
            .collect();
        let after_summary = cpu_mhz_summary(&after, &after_placement).map(
            |(min, max, mean, spread)| json!({"min": min, "max": max, "mean": mean, "spread": spread}),
        );
        // Summarise over ALL cores AND over the placement set separately.
        //
        // The all-core figure is nearly useless on its own, and measuring it taught me
        // why: at loadavg 63.8 every core sat at 3864.9-3868.0 MHz, a spread of
        // 1.001x, while at loadavg 26.9 the same host showed 1429.0-4287.7 MHz, a
        // spread of 3.001x. The 3x is not two working cores differing — it is IDLE
        // cores parked at the 1429 MHz floor while active ones boost. An all-core
        // spread therefore measures how much of the machine is asleep, not how
        // unequally the two arms were clocked.
        //
        // What can corrupt a ratio is the spread across the cores the ARMS actually
        // occupy while working, which is why cpu_mhz_summary takes a CPU set and why
        // the placement figure is reported beside the all-core one rather than
        // instead of it: the pair distinguishes "the machine was idle" from "our arms
        // were clocked unequally".
        let all: BTreeSet<usize> = mhz.keys().copied().collect();
        let driver_cpus: BTreeSet<usize> = placement.driver_cpus.iter().copied().collect();
        let fuse_cpus: BTreeSet<usize> = placement.fuse_cpus.iter().copied().collect();
        let placement: BTreeSet<usize> = driver_cpus.union(&fuse_cpus).copied().collect();
        let summarise = |cpus: &BTreeSet<usize>| {
            cpu_mhz_summary(&mhz, cpus).map(|(min, max, mean, spread)| {
                json!({"min": min, "max": max, "mean": mean, "spread": spread})
            })
        };
        let placement_summary = summarise(&placement);
        // bd-cpu-mhz: PER ARM, not merged. The union figure says the two arms
        // together spanned some range; it cannot say WHICH arm was slow, and that
        // is the question actually open. Measured on btrfs readdir+stat: union
        // spread 3.0049 (1429.008-4294.087 MHz) with only the FUSE arm's A/A null
        // failing while the kernel arm's was tight at 1.006896. One arm failing
        // while its twin is clean is not ambient contention, so the hypothesis is
        // that the fuse arm landed on a core parked at the 1429 MHz floor -- and
        // the union summary is exactly the shape that cannot confirm or refute it.
        let driver_summary = summarise(&driver_cpus);
        let fuse_summary = summarise(&fuse_cpus);
        cpu_mhz_summary(&mhz, &all).map(|(min, max, mean, spread)| {
            json!({
                "min": min,
                "max": max,
                "mean": mean,
                // max/min across cores at one instant: the ratio error two arms on
                // different cores could see from frequency alone.
                "spread": spread,
                // The figure that can actually corrupt a ratio: the arms' own cores.
                "placement": placement_summary,
                // ...and the same figure split by ARM, so a spread can be
                // attributed instead of merely noted.
                "driver": driver_summary,
                "fuse": fuse_summary,
                // The same placement set sampled AFTER the run. Kept because the
                // difference is evidence: parked-after is normal, parked-before
                // is a cold arm.
                "after_measurement": after_summary,
            })
        })
    };
    let Value::Object(mut report) = json!({
        "filesystem": kind.label(),
        "workload": config.workload.label(),
        "job_statement": job_statement,
        "semantic_work_contract": semantic_work_contract,
        "chooser_statement": chooser_statement,
        "incumbent_isolation_proof": incumbent_isolation_proof_json,
        "host_identity": host.hostname,
        // bd-cpu-mhz: observed clocks, not just the policy. On a powersave host a
        // quiet window is a DOWNCLOCKED window, so loadavg alone cannot separate
        // contention noise from frequency error. Evidence, not a gate.
        "cpu_mhz_observed": cpu_mhz_observed_json,
        // Sampled when THIS filesystem's report is built, i.e. after its arms
        // ran. Kept under the original key so existing readers are unaffected.
        "load_average": load_average().map(|(one, five, fifteen)| {
            serde_json::json!({
                "one_minute": one,
                "five_minute": five,
                "fifteen_minute": fifteen,
                // Advisory, not a gate: see load_is_settled.
                "settled": load_is_settled(one, five, 25.0, 0.7),
            })
        }),
        // The other end of the bracket, and the drift between them.
        //
        // A single sample cannot distinguish "quiet throughout" from "quiet by
        // the time we looked": a run that begins under a build storm and ends
        // after it drains reports the calm end and looks clean. The admitted ext4
        // readdir+stat row is the standard here — it recorded 9.94/7.61/6.34 at
        // launch and 8.91/7.86/6.54 after, and its claim to being "the quietest
        // window of the campaign" rests on BOTH readings being close, not on
        // either one alone.
        //
        // Evidence, not a gate. Nothing here refuses a run; the existing
        // `external_load_during_run` verdict is unchanged.
        "load_average_at_run_start": load_average_at_run_start.map(|(one, five, fifteen)| {
            serde_json::json!({
                "one_minute": one,
                "five_minute": five,
                "fifteen_minute": fifteen,
                "settled": load_is_settled(one, five, 25.0, 0.7),
            })
        }),
        "load_average_one_minute_drift": load_average_at_run_start
            .zip(load_average())
            .map(|((start_one, _, _), (end_one, _, _))| end_one - start_one),
        "physical_cores": host.physical_cores,
        "logical_threads": host.online_cpus.len(),
        "memory_bytes": host.memory_bytes,
        "numa_nodes": host.numa_nodes,
        "runtime_detected_isa": runtime_isa_label(host),
        "cpu_frequency_policy": cpu_frequency_policy_json,
    }) else {
        unreachable!("JSON object literal must construct an object");
    };
    let Value::Object(execution_shape) = json!({
        "requested_client_threads": config.client_threads(),
        "actual_observed_worker_threads": actual_observed_worker_threads,
        "observed_worker_threads_by_arm": observed_worker_threads_by_arm,
        "timed_worker_cpu_binding": "one_fixed_cpu_per_timed_thread",
        "timed_worker_bound_cpus": expected_worker_cpus,
        "observed_worker_cpus_by_arm": observed_worker_cpus_by_arm,
        "worker_cpu_pinning_clear": worker_cpu_pinning_clear,
        "worker_thread_observation_method": config.workload.worker_thread_observation_method(),
        "worker_thread_observation_clear": worker_thread_observation_clear,
        "engine_sha256": {
            "incumbent_kernel": kernel_identity.artifact_sha256,
            "candidate_ffs": expected_identity.binary_sha256,
        },
        "client_affinity_mask": client_affinity_mask,
        "client_affinity_list": client_affinity_list,
        "client_affinity_cpu_count": placement.driver_cpus.len(),
        "client_affinity_cpus": placement.driver_cpus,
        // bd-client-core-distinctness: how many DISTINCT physical cores those threads
        // actually got, and how many of them share a core with another client thread.
        // Placement backfills from the sibling set when it cannot find enough quiet
        // distinct cores; that trade is correct but was silent. Audited over 13
        // clean-null runs, ZERO put 8 threads on 8 cores (ten got 7, two got 6, one
        // got 4), and the degradation varied run to run without being recorded.
        "client_physical_cores": client_core_occupancy.map(|(cores, _)| cores),
        "client_smt_shared_cpus": client_core_occupancy.map(|(_, shared)| shared),
        // MHz on the client cores specifically — the set whose clock can skew a ratio,
        // as distinct from the all-core figure which mostly reports how much of the
        // machine is asleep.
        "client_cpu_mhz": client_mhz_json,
        "requested_client_threads_per_affinity_cpu": config.client_threads() as f64 / placement.driver_cpus.len() as f64,
        "placement_scope": config.placement_scope.label(),
        "btrfs_verify_data_on_read": config.btrfs_verify_data_on_read,
        "placement_evidence_mode": placement_evidence_mode(config.placement_scope),
        // bd-pb85e: which construction built the fixture, and whether a row from
        // this run may be banked at all. Recorded unconditionally, including on
        // the default seeded path, so a reader never has to infer it from the
        // absence of a field — a banked row's provenance should not depend on
        // remembering which flag was in force the day it was taken.
        "fixture_construction": config.fixture_construction.label(),
        "fixture_construction_bankable": config.fixture_construction.is_bankable(),
        "fixture_construction_reason": config.fixture_construction.bankability_reason(),
        "mechanism_attribution": workload_mechanism_attribution(config.workload),
        "mechanism_attribution_owner": workload_mechanism_owner(config.workload),
        "cpu_busy_sample_interval_ms": CPU_SAMPLE_INTERVAL_MS,
        "host_quiet_required_consecutive_samples": config.host_quiet_samples,
        "host_quiet_timeout_ms": config.host_quiet_timeout_ms,
    }) else {
        unreachable!("JSON object literal must construct an object");
    };
    report.extend(execution_shape);
    let Value::Object(methodology) = json!({
        "operations_per_observation": config.operations,
        "pairs": config.pairs,
        "crossover_blocks": config.pairs / ESTIMATOR_BLOCK_ROUNDS,
        "estimator_block_rounds": ESTIMATOR_BLOCK_ROUNDS,
        "physical_role_crossover_rounds": PHYSICAL_ROLE_CROSSOVER_ROUNDS,
        "measured_arms": arms.iter().map(|arm| arm.label()).collect::<Vec<_>>(),
        "balanced_schedule": if compares_candidates {
            "six_arm_williams_square"
        } else {
            "four_arm_latin_square"
        },
        "balanced_schedule_orders": balanced_order_count(compares_candidates),
        "balanced_schedule_period_rounds": schedule_period(compares_candidates),
        "warmup_rounds": config.workload.warmup_rounds(),
        "arm_settle_ms": config.arm_settle_ms,
        "pre_measurement_settle_ms": config.pre_measurement_settle_ms,
        "pre_measurement_quiescence": format!(
            "base and {} cloned image files sync_all before mount, then untimed settle after mount identity and initial parity",
            arms.len()
        ),
        "between_arm_quiescence": if config.workload.is_mutating() {
            if config.workload == Workload::ParallelMetadataWrite {
                "remove exact timed create batch, verify empty worker directories, sync -f physical mount, then settle; all outside timed interval"
            } else {
                "sync -f physical mount outside timed interval, then settle"
            }
        } else {
            "read-only; settle only"
        },
        "observation_start_state": match config.workload {
            Workload::ParallelMetadataWrite => "empty per-thread worker directories",
            Workload::BulkDurableWrite | Workload::DirectDurableWrite => {
                "preallocated fixed-length file; every observation overwrites every prior byte"
            }
            _ => "fixture-defined stable state",
        },
        "cache_regime": config.workload.cache_regime_provenance(),
        "observation_repeats": config.observation_repeats,
        "kernel_occupancy_padding": config.kernel_occupancy_padding,
        "fuse_occupancy_padding": config.fuse_occupancy_padding,
        "observation_reducer": config.workload.observation_reducer(),
        "identities": identities,
    }) else {
        unreachable!("JSON object literal must construct an object");
    };
    report.extend(methodology);
    let Value::Object(measurement_evidence) = json!({
        "kernel_engine_identity": kernel_engine_identity_json,
        "parity": parity_json,
        "pre_measurement_cpu_busy": contention,
        "host_wide_quiescence": host_wide_quiescence_json,
        "raw_wall_ns": raw_samples,
        "raw_physical_wall_ns": raw_physical_samples,
        "diagnostic_side_throughput": diagnostic_throughput_json,
        "abba_symmetry": abba_symmetry_json,
        "fuse_dispatch_metrics": fuse_dispatch_metrics,
        "daemon_memory_kib_by_arm": fuse_daemon_memory,
        "workload_digests": workload_digests,
        "kernel_aa": kernel_aa_json,
        "fuse_aa": fuse_aa_json,
        "fuse_candidate_b_aa": candidate_b_aa_json,
        "candidate_comparison": candidate_comparison_json,
        "three_way_decomposition": three_way_decomposition_json,
        "fuse_over_kernel": competitive_json,
        "maximum_null_ratio": config.maximum_null_ratio,
        "balanced_square_null_bound": if config.placement_scope == PlacementScope::BalancedSquare {
            Some(1.02)
        } else {
            None
        },
        "maximum_null_median_deviation": MAXIMUM_NULL_MEDIAN_DEVIATION,
        "gate_metric": "wall_ns",
        "gate_basis": "four_round_balanced_crossover_null_median_within_2pct_and_ci_spread_with_twice_widest_null_log_margin",
        "bootstrap_resamples": BOOTSTRAP_RESAMPLES,
        "cv_used": false,
        "instructions_used": false,
        "admitted": admitted,
        "verdict": verdict.to_ascii_lowercase(),
        "post_unmount_validation": "clean",
    }) else {
        unreachable!("JSON object literal must construct an object");
    };
    report.extend(measurement_evidence);
    let operations_per_worker_min = config.operations / config.client_threads();
    let workers_with_extra_operation = config.operations % config.client_threads();
    report.insert(
        "operations_per_requested_client_thread_min".to_owned(),
        json!(operations_per_worker_min),
    );
    report.insert(
        "operations_per_requested_client_thread_max".to_owned(),
        json!(operations_per_worker_min + usize::from(workers_with_extra_operation > 0)),
    );
    report.insert(
        "requested_client_threads_with_extra_operation".to_owned(),
        json!(workers_with_extra_operation),
    );
    report.insert("operation_distribution_exact_total".to_owned(), json!(true));
    Ok(Value::Object(report))
}

/// Whether a scope must WAIT for host-wide quiescence before measuring.
///
/// Only `host-wide` does. `balanced-square` deliberately does not (bd-owajb):
/// its whole point is that the comparison survives a busy host by interleaving
/// the arms, with contention caught after the fact by the per-arm A/A nulls
/// instead of excluded up front. Extracted from an inline scope comparison so
/// the rule can be asserted; a gate rule written as an inline `==` cannot be
/// pinned, and an unpinned rule can be widened silently.
const fn requires_host_wide_quiet_window(scope: PlacementScope) -> bool {
    matches!(scope, PlacementScope::HostWide)
}

const fn placement_evidence_mode(scope: PlacementScope) -> &'static str {
    match scope {
        PlacementScope::BalancedSquare => "busy_host_balanced_square_with_posthoc_aa_nulls",
        PlacementScope::SameLlc => "same_llc_contention_preflight",
        PlacementScope::HostWide => "host_wide_quiescence_preflight",
    }
}

fn workload_mechanism_attribution(workload: Workload) -> &'static str {
    match workload {
        Workload::ReaddirStat8 => "enumerate_then_stat_inode_resolution",
        _ => "workload_specific_unattributed",
    }
}

fn workload_mechanism_owner(workload: Workload) -> &'static str {
    match workload {
        Workload::ReaddirStat8 => "btrfs_inode_resolution_or_shared_fuse_floor",
        _ => "unattributed",
    }
}

fn absolute_arm_medians_are_valid(fuse_median_ns: f64, kernel_median_ns: f64) -> bool {
    fuse_median_ns.is_finite()
        && kernel_median_ns.is_finite()
        && fuse_median_ns > 0.0
        && kernel_median_ns > 0.0
}

// Top-level preflight and evidence emission intentionally remain in one
// straight-line routine so no benchmark can bypass a gate.
#[allow(clippy::too_many_lines)]
fn run() -> Result<Option<PathBuf>> {
    let Some(config) = parse_args()? else {
        return Ok(None);
    };
    // bd-xtnk1: the epoch anchors every phase progress line and the watchdog.
    let _ = INVOCATION_EPOCH.set(Instant::now());
    enter_phase(Phase::Identity);
    let _watchdog = spawn_invocation_watchdog(config.invocation_deadline_secs);
    let host = host_provenance()?;
    // Sampled before any fixture is built or any arm runs. Paired with the
    // per-filesystem sample taken when each report is built, this brackets the
    // measured region — the two numbers every ledger row has been pasting in by
    // hand as "loadavg X at launch and Y after".
    let load_average_at_run_start = load_average();
    ensure!(
        config.client_threads() <= host.allowed_cpus_before_pin.len(),
        "{} requested client threads exceed the pre-pin process allowance of {} logical CPUs",
        config.client_threads(),
        host.allowed_cpus_before_pin.len()
    );
    let ffs_binary_identity = if config.fixture_only {
        None
    } else {
        Some(inspect_ffs_binary(
            &config.ffs_cli,
            config.allow_non_pgo_candidate,
        )?)
    };
    let harness_sha = current_elf_sha256()?;
    println!("bench_evidence,binary_sha256={harness_sha}");
    // Where each ELF was built is recorded, and whether it had to be copied
    // here is derived from that rather than assumed: see `RetrievalProvenance`.
    let retrieval = RetrievalProvenance::classify(
        &config.harness_builder,
        &config.candidate_builder,
        &host.hostname,
    );
    if let Some(ffs_binary_identity) = &ffs_binary_identity {
        println!(
            "candidate_identity,binary_sha256={},pgo_profile_sha256={},isa=x86-64-v3,build_mode={},verdict=pass",
            ffs_binary_identity.binary_sha256,
            ffs_binary_identity.pgo_profile_sha256,
            if config.allow_non_pgo_candidate {
                "authorized_non_pgo"
            } else {
                "production_pgo"
            },
        );
        println!(
            "binary_provenance,driver_elf_sha256={harness_sha},driver_built_on={},candidate_elf_sha256={},candidate_built_on={},executed_on={},retrieval={}",
            config.harness_builder,
            ffs_binary_identity.binary_sha256,
            config.candidate_builder,
            host.hostname,
            retrieval.label(),
        );
    }
    println!(
        "codegen_isa,target_arch={},compile_sse2={},compile_sse4_2={},compile_avx={},compile_avx2={},compile_f16c={},compile_fma={},compile_avx512f={},compile_avx512bw={},runtime_sse2={},runtime_sse4_2={},runtime_avx={},runtime_avx2={},runtime_f16c={},runtime_fma={},runtime_avx512f={},runtime_avx512bw={}",
        env::consts::ARCH,
        cfg!(target_feature = "sse2"),
        cfg!(target_feature = "sse4.2"),
        cfg!(target_feature = "avx"),
        cfg!(target_feature = "avx2"),
        cfg!(target_feature = "f16c"),
        cfg!(target_feature = "fma"),
        cfg!(target_feature = "avx512f"),
        cfg!(target_feature = "avx512bw"),
        host.runtime_features.contains("sse2"),
        host.runtime_features.contains("sse4.2"),
        host.runtime_features.contains("avx"),
        host.runtime_features.contains("avx2"),
        host.runtime_features.contains("f16c"),
        host.runtime_features.contains("fma"),
        host.runtime_features.contains("avx512f"),
        host.runtime_features.contains("avx512bw"),
    );
    println!(
        "baseline_host,hostname={},cpu_model={},physical_cores={},logical_threads={},memory_bytes={},numa_nodes={},requested_client_threads={},runtime_isa={},cpu_frequency_drivers={},scaling_governors={},energy_performance_preferences={},non_performance_or_mixed_governor_warning={},placement_scope={},placement_evidence_mode={},cpu_busy_sample_interval_ms={},host_quiet_required_consecutive_samples={},host_quiet_timeout_ms={},pre_pin_allowed_cpus={},pre_pin_allowed_cpu_count={},cgroup_cpuset_effective={}",
        host.hostname,
        host.cpu_model,
        host.physical_cores,
        host.online_cpus.len(),
        host.memory_bytes,
        host.numa_nodes,
        config.client_threads(),
        runtime_isa_label(&host),
        distinct_frequency_values(&host.cpu_frequency_policy.drivers),
        distinct_frequency_values(&host.cpu_frequency_policy.governors),
        distinct_frequency_values(&host.cpu_frequency_policy.energy_performance_preferences),
        host.cpu_frequency_policy.governor_warning(),
        config.placement_scope.label(),
        placement_evidence_mode(config.placement_scope),
        CPU_SAMPLE_INTERVAL_MS,
        config.host_quiet_samples,
        config.host_quiet_timeout_ms,
        format_cpu_list(host.allowed_cpus_before_pin.iter().copied()),
        host.allowed_cpus_before_pin.len(),
        host.cgroup_cpuset_effective
            .as_deref()
            .unwrap_or("unavailable"),
    );

    let free_before = free_bytes_for_artifacts(&config.artifact_root)?;
    let images_per_filesystem = if config.fixture_only {
        1
    } else {
        IMAGES_PER_FILESYSTEM
    };
    let free_floor = required_free_bytes_with_images(&config, images_per_filesystem)?;
    ensure!(
        free_before >= free_floor,
        "{} has {:.1} GiB free, below the {:.1} GiB abort floor this configuration \
         requires ({} filesystem(s) x {images_per_filesystem} images of \
         {} MiB, plus a {:.1} GiB fixture tree, x{SCRATCH_SAFETY_FACTOR} safety, \
         plus a {:.0} GiB absolute reserve)",
        config.artifact_root.display(),
        free_before as f64 / 1024.0_f64.powi(3),
        free_floor as f64 / 1024.0_f64.powi(3),
        requested_filesystem_count(config.filesystems),
        config.image_size_mib,
        fixture_tree_bytes(&config) as f64 / 1024.0_f64.powi(3),
        ABSOLUTE_FREE_RESERVE_BYTES as f64 / 1024.0_f64.powi(3),
    );
    let run_dir = create_run_dir(&config.artifact_root)?;
    let mount_run_dir = create_mount_run_dir(&run_dir)?;
    let output = config
        .output
        .clone()
        .unwrap_or_else(|| run_dir.join("mounted-kernel-report.json"));
    // The report keeps its per-run directory; the arm images and fixture tree —
    // the 5-11 GiB of it — go in a scratch root that every run reuses and
    // clears (bd-v0igv).
    let scratch_dir = prepare_scratch_dir(&config.scratch_root())?;
    // Mark the report's directory (not the artifact root, not scratch) so the
    // host's disk-pressure reclaimer keeps the one artifact that cannot be
    // rebuilt. 45 of 46 banked comparator reports were already lost this way.
    if let Some(report_dir) = output.parent() {
        protect_report_dir_from_reclaim(report_dir, &scratch_dir);
    }
    enter_phase(Phase::FixtureBuild);
    let fixture_root = create_fixture_tree(&scratch_dir, &config)?;
    if config.fixture_only {
        return fixture_only_run(&config, &run_dir, &scratch_dir, &fixture_root);
    }
    // Everything below measures, so a candidate was inspected above.
    let ffs_binary_identity =
        ffs_binary_identity.expect("a measuring run inspects its candidate ELF first");
    let placement = select_cpu_placement(
        config.client_threads(),
        config.fuse_cpu_count,
        config.placement_scope,
        &host.allowed_cpus_before_pin,
        config.host_quiet_samples,
        config.host_quiet_timeout_ms,
    )?;
    enter_phase(Phase::Placement);
    pin_current_process(&placement.driver_cpus)?;
    let driver_pinning = WorkerPinning::new(placement.driver_cpus.clone())?;
    let driver_thread_cpu = driver_pinning.bind_driver_thread()?;
    // bd-client-core-distinctness: the DISTINCT-CORE count belongs on the line an
    // operator actually reads, not only in the report JSON. Placement backfills from
    // the SMT-sibling set when it cannot find enough quiet distinct cores, and audited
    // over 13 clean-null runs of the worst row, ZERO got 8 threads onto 8 cores — ten
    // got 7, two got 6, one got 4. Measured impact for this harness is +3.49% on the
    // ratio against an 18.43% spread at fixed core count, so this is a small effect
    // that must still be VISIBLE: a row whose degradation is invisible cannot be
    // compared to one with a different mix.
    let (client_cores, client_shared) = physical_core_occupancy(
        &placement
            .driver_cpus
            .iter()
            .copied()
            .collect::<BTreeSet<_>>(),
    )
    .unwrap_or((0, 0));
    println!(
        "mounted_kernel_driver_thread_binding,requested_client_threads={},placement_cpus={},driver_thread_cpu={driver_thread_cpu},client_physical_cores={client_cores},client_smt_shared_cpus={client_shared},binding=one_fixed_cpu,reason=the_timed_region_includes_driver_thread_directory_fsyncs,verdict=bound",
        config.client_threads(),
        format_cpu_list(placement.driver_cpus.iter().copied()),
    );
    println!(
        "core_contention_preflight,workload={},requested_client_threads={},client_affinity_cpu_count={},requested_client_threads_per_affinity_cpu={:.6},driver_cpus={},driver_guard_cpus={},driver_busy_fraction={:.6},fuse_cpus={},requested_fuse_cpus={},fuse_cpu_isolation={},fuse_guard_cpus={},fuse_busy_fractions={},placement_scope={},placement_evidence_mode={},same_llc={},llc_cpus={},host_quiet_required_consecutive_samples={},initial_host_quiet_samples_observed={},initial_host_quiet_wait_ms={},host_quiet_timeout_ms={},driver_limit={:.3},fuse_limit={:.3},verdict=clear",
        config.workload.label(),
        config.client_threads(),
        placement.driver_cpus.len(),
        config.client_threads() as f64 / placement.driver_cpus.len() as f64,
        format_cpu_list(placement.driver_cpus.iter().copied()),
        format_cpu_list(placement.driver_guard_cpus.iter().copied()),
        placement.busy_fractions[&placement.driver_cpu],
        format_cpu_list(placement.fuse_cpus.iter().copied()),
        config.fuse_cpu_count,
        placement.fuse_cpu_isolation,
        format_cpu_list(placement.fuse_guard_cpus.iter().copied()),
        placement
            .fuse_cpus
            .iter()
            .map(|cpu| format!("{:.6}", placement.busy_fractions[cpu]))
            .collect::<Vec<_>>()
            .join(":"),
        config.placement_scope.label(),
        placement_evidence_mode(config.placement_scope),
        matches!(
            config.placement_scope,
            PlacementScope::SameLlc | PlacementScope::BalancedSquare
        ),
        format_cpu_list(placement.last_level_cache_cpus.iter().copied()),
        config.host_quiet_samples,
        placement
            .initial_host_quiet_window
            .as_ref()
            .map_or(0, |window| window.samples_observed),
        placement
            .initial_host_quiet_window
            .as_ref()
            .map_or(0, |window| window.elapsed_ms),
        config.host_quiet_timeout_ms,
        MAX_DRIVER_PREFLIGHT_BUSY,
        MAX_FUSE_PREFLIGHT_BUSY,
    );

    let interrupted = Arc::new(AtomicBool::new(false));
    let signal_flag = Arc::clone(&interrupted);
    ctrlc::set_handler(move || signal_flag.store(true, Ordering::Relaxed))
        .context("install SIGINT/SIGTERM handler")?;

    let requested = match config.filesystems {
        RequestedFilesystems::Ext4 => vec![FilesystemKind::Ext4],
        RequestedFilesystems::Btrfs => vec![FilesystemKind::Btrfs],
        RequestedFilesystems::Both => vec![FilesystemKind::Ext4, FilesystemKind::Btrfs],
    };
    // bd-bt2dy: sample EXTERNAL load for the whole measured region, not just once
    // before it. The pre-run gate gets the placement CPUs right and is blind to
    // everything else on the socket; a peer's build on other cores flipped a
    // published verdict (bd-ws9dg) while `core_contention_preflight` correctly
    // reported `verdict=clear`. Bandwidth, LLC and boost budget are shared even
    // when the placement cores are idle.
    let external_load_stop = Arc::new(AtomicBool::new(false));
    let external_load_witness = Arc::new(Mutex::new(ExternalLoadWitness::default()));
    let sampler_placement: BTreeSet<usize> = placement
        .driver_cpus
        .iter()
        .chain(placement.driver_guard_cpus.iter())
        .chain(placement.fuse_cpus.iter())
        .chain(placement.fuse_guard_cpus.iter())
        .copied()
        .collect();
    let sampler = {
        let stop = Arc::clone(&external_load_stop);
        let witness = Arc::clone(&external_load_witness);
        let placement_cpus = sampler_placement.clone();
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                // Errors here must never fail a run: this is evidence, not a gate
                // input, until the verdict below reads it.
                //
                // bd-xhl2g: the diskstats snapshots bracket the CPU sample rather
                // than sharing its sleep, so the device window is the CPU window
                // plus the cost of the /proc reads. `device_io_fractions` divides
                // by the MEASURED elapsed time for exactly that reason.
                let disk_before = read_disk_io_ms().ok();
                let sample_started = Instant::now();
                if let Ok((busy, iowait)) = sample_cpu_load() {
                    let clocks = cpu_mhz();
                    let device_io = disk_before
                        .as_ref()
                        .and_then(|before| {
                            let after = read_disk_io_ms().ok()?;
                            Some(device_io_fractions(
                                before,
                                &after,
                                sample_started.elapsed().as_secs_f64() * 1000.0,
                            ))
                        })
                        .unwrap_or_default();
                    if let Ok(mut w) = witness.lock() {
                        w.observe(&busy, &iowait, &placement_cpus, MAX_EXTERNAL_BUSY_CPUS);
                        w.observe_clock(&clocks, &placement_cpus);
                        w.observe_device_io(&device_io);
                    }
                }
            }
        })
    };

    enter_phase(Phase::Collection);
    let mut filesystem_reports = Vec::with_capacity(requested.len());
    let mut blocked_filesystems = Vec::new();
    for kind in requested {
        eprintln!(
            "[bench] phase=collection,kind={},elapsed_s={}",
            kind.label(),
            invocation_epoch()
                .map(|s| s.elapsed().as_secs())
                .unwrap_or_default()
        );
        filesystem_reports.push(fs_report(
            kind,
            &config,
            &ffs_binary_identity,
            &host,
            &scratch_dir,
            &mount_run_dir,
            &fixture_root,
            &placement,
            &interrupted,
            load_average_at_run_start,
        )?);
        let report = filesystem_reports
            .last()
            .expect("just pushed filesystem report");
        if report["admitted"].as_bool() != Some(true) {
            blocked_filesystems.push(kind.label());
        }
    }

    external_load_stop.store(true, Ordering::Relaxed);
    let _ = sampler.join();
    let external_load = external_load_witness
        .lock()
        .map(|w| w.clone())
        .unwrap_or_default();
    let external_load_clean = external_load.clean();
    let (mean_device_io_fraction, mean_device_io_device) = external_load.mean_device_io();
    println!(
        "external_load_during_run,samples={},max_external_busy_cpus={},over_limit_samples={},\
         contended_fraction={:.4},max_consecutive_over_limit={},\
         peak_off_placement_mean_busy={:.6},peak_placement_mean_busy={:.6},\
         peak_off_placement_mean_iowait={:.6},peak_placement_mean_iowait={:.6},\
         busy_cpu_fraction_limit={:.2},max_external_busy_cpus_limit={},\
         io_storm_samples={},max_external_busy_cpus_limit_under_io_storm={},\
         io_storm_mean_iowait_threshold={:.2},\
         peak_device_io_fraction={:.4},busiest_device={},device_samples={},\
         mean_device_io_fraction={:.4},busiest_device_by_mean={},\
         max_contended_fraction_limit={:.2},max_consecutive_limit={},\
         placement_cpus_excluded={},verdict={}",
        external_load.samples,
        external_load.max_busy_cpus,
        external_load.over_limit_samples,
        external_load.contended_fraction(),
        external_load.max_consecutive_over_limit,
        external_load.peak_mean_busy,
        external_load.peak_placement_mean_busy,
        external_load.peak_mean_iowait,
        external_load.peak_placement_mean_iowait,
        EXTERNAL_BUSY_CPU_FRACTION,
        MAX_EXTERNAL_BUSY_CPUS,
        external_load.io_storm_samples,
        MAX_EXTERNAL_BUSY_CPUS_UNDER_IO_STORM,
        IO_STORM_OFF_PLACEMENT_MEAN_IOWAIT,
        external_load.peak_device_io_fraction,
        external_load.busiest_device.as_deref().unwrap_or("none"),
        external_load.device_samples,
        mean_device_io_fraction,
        mean_device_io_device.as_deref().unwrap_or("none"),
        MAX_CONTENDED_SAMPLE_FRACTION,
        MAX_CONSECUTIVE_CONTENDED_SAMPLES,
        sampler_placement.len(),
        if external_load_clean {
            "clear"
        } else {
            "CONTENDED"
        }
    );

    let free_after = free_bytes_for_artifacts(&config.artifact_root)?;
    // Built as two objects and merged: one `json!` literal carrying every
    // top-level key exceeds the macro's recursion limit.
    let timed_thread_binding_json = json!({
        "driver_thread_cpu": driver_thread_cpu,
        "driver_thread_binding": "one_fixed_cpu_for_the_whole_run",
        "reason": "the timed region includes driver-thread directory fsyncs, so the driver thread is bound like every worker",
    });
    // bd-xhl2g / bd-cljvq: the device queue during the timed region. Evidence,
    // never a gate input — `device_io_is_recorded_and_does_not_gate_bd_xhl2g`
    // pins that.
    //
    // BOTH statistics are reported because measurement said one is not enough.
    // The PEAK is a burst detector and separates badly: a quiet box at loadavg
    // 4.3-8.2 peaked to 0.061-0.529, which against a saturated ~1.0 is under 2x
    // with overlap. The MEAN separates ~7.8x with none, because a single stalled
    // second cannot move it. `device_samples` of 0 means diskstats could not be
    // read at all, so the fractions are ABSENCE rather than a measured quiet.
    let device_io_json = json!({
        "peak_device_io_fraction": external_load.peak_device_io_fraction,
        "busiest_device": external_load.busiest_device,
        "mean_device_io_fraction": mean_device_io_fraction,
        "busiest_device_by_mean": mean_device_io_device,
        "device_samples": external_load.device_samples,
    });
    let binary_provenance_json = json!({
        "driver_elf_sha256": harness_sha,
        "driver_built_on": config.harness_builder,
        "candidate_elf_sha256": ffs_binary_identity.binary_sha256,
        "candidate_built_on": config.candidate_builder,
        "executed_on": host.hostname,
        "retrieval": retrieval.label(),
        "note": retrieval.note(),
    });
    let Value::Object(identity_section) = json!({
        "schema_version": 6,
        "harness": "ffs-mounted-kernel-bench",
        "harness_binary_sha256": harness_sha,
        "ffs_cli": fs::canonicalize(&config.ffs_cli)?,
        "ffs_binary_sha256": ffs_binary_identity.binary_sha256,
        "ffs_pgo_profile_sha256": ffs_binary_identity.pgo_profile_sha256,
        "timed_thread_binding": timed_thread_binding_json,
        "binary_provenance": binary_provenance_json,
    }) else {
        unreachable!("JSON object literal must construct an object");
    };
    let external_load_json = json!({
        "samples": external_load.samples,
        "max_external_busy_cpus": external_load.max_busy_cpus,
        "over_limit_samples": external_load.over_limit_samples,
        "contended_fraction": external_load.contended_fraction(),
        "max_consecutive_over_limit": external_load.max_consecutive_over_limit,
        "peak_off_placement_mean_busy": external_load.peak_mean_busy,
        // bd-arm-contention: OUR OWN arms. Evidence, not a gate input.
        "peak_placement_mean_busy": external_load.peak_placement_mean_busy,
        // iowait is invisible to every busy figure above (it counts as idle),
        // so these are the only fields in the report that can show an I/O
        // storm.
        //
        // ⚠ These no longer say "not a gate input" without qualification
        // (bd-d5pdz). Per-sample off-placement iowait now selects WHICH
        // busy-CPU limit a sample is held to — see
        // `MAX_EXTERNAL_BUSY_CPUS_UNDER_IO_STORM`. It still cannot refuse a
        // sample the pre-2026-09-01 gate admitted; it can only withhold the
        // relaxation landed that day. `io_storm_samples` below says how often
        // that actually bound.
        "peak_off_placement_mean_iowait": external_load.peak_mean_iowait,
        "peak_placement_mean_iowait": external_load.peak_placement_mean_iowait,
        "io_storm_samples": external_load.io_storm_samples,
        "max_external_busy_cpus_limit_under_io_storm": MAX_EXTERNAL_BUSY_CPUS_UNDER_IO_STORM,
        "io_storm_mean_iowait_threshold": IO_STORM_OFF_PLACEMENT_MEAN_IOWAIT,
        // bd-xhl2g: the DEVICE QUEUE, which is the thing an I/O storm actually
        // contends for and which no field above could see. Built as its own
        // object rather than five more keys here, for the reason the comment
        // on `timed_thread_binding_json` gives: one `json!` literal carrying
        // every top-level key exceeds the macro's recursion limit, and adding
        // these inline is what tipped it over.
        "device_io_during_run": device_io_json,
        // The arms' own clocks sampled ACROSS the timed region, beside the
        // two endpoint figures in `cpu_mhz_observed`. A core that parks
        // between those two snapshots is invisible to both, and "did the FUSE
        // arm run at the 1429 MHz floor while being measured" is the open
        // question on the worst row in the bank. Evidence, not a gate.
        "placement_mhz_during_run": json!({
            "min": external_load.min_placement_mhz,
            "max": external_load.max_placement_mhz,
            "spread": external_load.placement_mhz_spread(),
            "samples": external_load.clock_samples,
        }),
        "busy_cpu_fraction_limit": EXTERNAL_BUSY_CPU_FRACTION,
        "max_external_busy_cpus_limit": MAX_EXTERNAL_BUSY_CPUS,
        "max_contended_fraction_limit": MAX_CONTENDED_SAMPLE_FRACTION,
        "max_consecutive_limit": MAX_CONSECUTIVE_CONTENDED_SAMPLES,
        "placement_cpus_excluded": sampler_placement.len(),
        "sample_interval_ms": CPU_SAMPLE_INTERVAL_MS,
        "verdict": if external_load_clean { "clear" } else { "contended" },
    });

    enter_phase(Phase::Report);
    let report = json!({
        "kernel_release": fs::read_to_string("/proc/sys/kernel/osrelease")?.trim(),
        "artifact_root": run_dir,
        // Recorded distinctly from artifact_root: the scratch root is REUSED and
        // cleared by the next run, so a later reader must not expect this run's
        // images to still be there (bd-v0igv).
        "scratch_root": scratch_dir,
        "scratch_root_lifetime": "reused_and_cleared_by_the_next_run",
        "mount_root": mount_run_dir,
        "disk_free_before_bytes": free_before,
        "disk_free_after_bytes": free_after,
        "host": {
            "hostname": host.hostname,
            "cpu_model": host.cpu_model,
            "physical_cores": host.physical_cores,
            "logical_threads": host.online_cpus.len(),
            "memory_bytes": host.memory_bytes,
            "numa_nodes": host.numa_nodes,
            "online_cpus": host.online_cpus,
            "pre_pin_allowed_cpus": host.allowed_cpus_before_pin,
            "pre_pin_allowed_cpu_count": host.allowed_cpus_before_pin.len(),
            "cgroup_cpuset_effective": host.cgroup_cpuset_effective,
            "runtime_isa": runtime_isa_label(&host),
            "runtime_features": {
                "sse2": host.runtime_features.contains("sse2"),
                "sse4_2": host.runtime_features.contains("sse4.2"),
                "avx": host.runtime_features.contains("avx"),
                "avx2": host.runtime_features.contains("avx2"),
                "f16c": host.runtime_features.contains("f16c"),
                "fma": host.runtime_features.contains("fma"),
                "avx512f": host.runtime_features.contains("avx512f"),
                "avx512bw": host.runtime_features.contains("avx512bw"),
            },
            "cpu_frequency_policy": cpu_frequency_policy_json(&host.cpu_frequency_policy),
            "cpu_busy_sample_interval_ms": CPU_SAMPLE_INTERVAL_MS,
            "host_quiet_required_consecutive_samples": config.host_quiet_samples,
            "host_quiet_timeout_ms": config.host_quiet_timeout_ms,
        },
        "driver_cpu": placement.driver_cpu,
        "driver_cpus": placement.driver_cpus,
        "client_affinity_cpu_count": placement.driver_cpus.len(),
        "requested_client_threads_per_affinity_cpu": config.client_threads() as f64 / placement.driver_cpus.len() as f64,
        "fuse_cpus": placement.fuse_cpus,
        "requested_fuse_cpus": config.fuse_cpu_count,
        "fuse_cpu_isolation": placement.fuse_cpu_isolation,
        "driver_guard_cpus": placement.driver_guard_cpus,
        "fuse_guard_cpus": placement.fuse_guard_cpus,
        "last_level_cache_cpus": placement.last_level_cache_cpus,
        "initial_cpu_busy_fractions": placement.busy_fractions,
        // bd-bt2dy: the DURING-run external-load witness, recorded whether or not
        // it is clean so a later reader can disqualify a banked row without
        // re-running it. The pre-run fields above describe the placement CPUs at
        // one instant; these describe everything else for the whole measured region.
        "external_load_during_run": external_load_json,
        "initial_host_wide_quiescence": placement.initial_host_quiet_window.as_ref().map_or_else(
            || json!("not_applicable"),
            |window| json!({
                "verdict": "clear",
                "allowed_cpu_count": placement.allowed_cpus.len(),
                "sample_interval_ms": CPU_SAMPLE_INTERVAL_MS,
                "required_consecutive_clear_samples": config.host_quiet_samples,
                "samples_observed": window.samples_observed,
                "wait_ms": window.elapsed_ms,
                "timeout_ms": config.host_quiet_timeout_ms,
                "maximum_busy_fraction": MAX_DRIVER_PREFLIGHT_BUSY,
                "busy_cpu_count_above_limit": 0,
            }),
        ),
        "mount_contract": {
            "kernel": if config.workload.is_mutating() {
                "real kernel filesystem on read-write loop device"
            } else {
                "real kernel filesystem on read-only loop device"
            },
            "candidate": "FrankenFS FUSE",
            "common": [
                if config.workload.is_mutating() { "rw" } else { "ro" },
                "noatime",
                "nodev",
                "nosuid"
            ],
            "ext4_kernel_only": if config.workload.is_mutating() {
                json!(["data=ordered"])
            } else {
                json!(["noload"])
            },
            "fuse_only": ["no_background_scrub", "writeback_cache_disabled"],
            "durability": config.workload.durability(),
        },
        "workload": config.workload.label(),
        "requested_client_threads": config.client_threads(),
        "actual_observed_worker_threads": "recorded per filesystem row",
        "placement_scope": config.placement_scope.label(),
        "placement_evidence_mode": placement_evidence_mode(config.placement_scope),
        "schedule": {
            "kind": "balanced four-arm interleave with independent kernel and FUSE A/A",
            "physical_role_assignment": "A/B physical mounts exchange logical roles every round",
            "estimator_block_rounds": ESTIMATOR_BLOCK_ROUNDS,
            "physical_role_crossover_rounds": PHYSICAL_ROLE_CROSSOVER_ROUNDS,
            "warmup_rounds": config.workload.warmup_rounds(),
            "arm_settle_ms": config.arm_settle_ms,
            "pre_measurement_settle_ms": config.pre_measurement_settle_ms,
            "host_quiet_required_consecutive_samples": config.host_quiet_samples,
            "host_quiet_timeout_ms": config.host_quiet_timeout_ms,
            "pre_measurement_quiescence": "base and four cloned image files sync_all before mount, then untimed settle after mount identity and initial parity",
            "mutating_quiescence": if config.workload.is_mutating() {
                if config.workload == Workload::ParallelMetadataWrite {
                    "remove exact timed create batch, verify empty worker directories, then sync -f; all outside timed interval"
                } else {
                    "sync -f physical mount outside timed interval"
                }
            } else {
                "not applicable"
            },
            "cache_regime": config.workload.cache_regime_provenance(),
        },
        "filesystems": filesystem_reports,
    });
    // Merge the identity section in; one `json!` literal carrying every
    // top-level key exceeds the macro's recursion limit.
    let Value::Object(report_map) = report else {
        unreachable!("JSON object literal must construct an object");
    };
    let mut merged = identity_section;
    merged.extend(report_map);
    let report = Value::Object(merged);
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create report parent {}", parent.display()))?;
    }
    fs::write(&output, serde_json::to_vec_pretty(&report)?)
        .with_context(|| format!("write report {}", output.display()))?;
    println!(
        "mounted_kernel_report,path={},disk_free_before_bytes={},disk_free_after_bytes={}",
        output.display(),
        free_before,
        free_after
    );
    ensure!(
        blocked_filesystems.is_empty(),
        "A/A null gate blocked filesystem(s) {}; report preserved at {}",
        blocked_filesystems.join(","),
        output.display()
    );
    // bd-bt2dy: refuse the run if EXTERNAL load contended the socket during the
    // measured region. Ordered after the A/A gate deliberately — a row that fails
    // its nulls should say so first — and fails closed like every other gate here,
    // because the alternative is what happened on 2026-08-08: two admitted runs
    // under a peer's build returned opposite verdicts and one was published.
    // The report is written before this check, so a refused run is still
    // diagnosable from its own external_load_during_run block.
    ensure!(
        external_load_clean,
        "external load contended the socket during the measured region: \
         {} of {} samples ({:.1}%, limit {:.0}%) had more than {} off-placement CPUs above \
         {:.0}% busy, longest consecutive run {} (limit {}), peak {} busy CPUs, peak \
         off-placement mean busy {:.1}%. The placement CPUs may well have been idle — that is \
         what the pre-run gate checks — but memory bandwidth, LLC and boost budget are \
         socket-wide. Re-run in a quiet window. Report preserved at {}",
        external_load.over_limit_samples,
        external_load.samples,
        external_load.contended_fraction() * 100.0,
        MAX_CONTENDED_SAMPLE_FRACTION * 100.0,
        MAX_EXTERNAL_BUSY_CPUS,
        EXTERNAL_BUSY_CPU_FRACTION * 100.0,
        external_load.max_consecutive_over_limit,
        MAX_CONSECUTIVE_CONTENDED_SAMPLES,
        external_load.max_busy_cpus,
        external_load.peak_mean_busy * 100.0,
        output.display()
    );
    Ok(Some(output))
}

fn main() -> ExitCode {
    let args = env::args().collect::<Vec<_>>();
    if args
        .get(1)
        .is_some_and(|arg| arg == "--mutating-batch-child")
    {
        return match run_mutating_batch_child(&args[1..]) {
            Ok(code) => code,
            Err(error) => {
                eprintln!("mounted_kernel_mutating_child,error={error:#}");
                ExitCode::from(2)
            }
        };
    }
    match run() {
        Ok(_) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("mounted_kernel_gate,error={error:#}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn phase_names_cover_the_enum_bd_xtnk1() {
        let phases = [
            Phase::Identity,
            Phase::FixtureBuild,
            Phase::Placement,
            Phase::ArmMount,
            Phase::HostQuiet,
            Phase::WorkloadRounds,
            Phase::Collection,
            Phase::Report,
        ];
        for (index, phase) in phases.iter().enumerate() {
            CURRENT_PHASE.store(index as u64, Ordering::Relaxed);
            assert_eq!(current_phase(), phase.name());
        }
        CURRENT_PHASE.store(u64::MAX, Ordering::Relaxed);
        assert_eq!(current_phase(), "unknown");
        CURRENT_PHASE.store(0, Ordering::Relaxed);
    }

    /// The arm registry is process-global and the test harness runs tests in
    /// parallel: the empty-registry test counted the other test's record on a
    /// CI runner (left 1, right 0). Tests that touch the registry hold this.
    static LIVE_ARMS_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn watchdog_reap_kills_registered_daemons_and_best_effort_unmounts_bd_xtnk1() {
        let _registry = LIVE_ARMS_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id();
        let mountpoint =
            std::env::temp_dir().join(format!("bd-xtnk1-reap-{}-{}", std::process::id(), pid));
        register_live_arm("fuse_test", &mountpoint, Some(pid));
        assert_eq!(reap_live_arm_records(), 1);
        // SIGKILL delivery is asynchronous; poll briefly for the death.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            if !matches!(child.try_wait(), Ok(None)) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the registered daemon must be dead after the reap"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&mountpoint);
        unregister_live_arm(&mountpoint);
    }

    #[test]
    fn watchdog_reap_of_empty_registry_is_a_no_op_bd_xtnk1() {
        let _registry = LIVE_ARMS_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        unregister_live_arm(Path::new("/nonexistent/bd-xtnk1-mountpoint"));
        assert_eq!(reap_live_arm_records(), 0);
    }

    #[test]
    fn mutating_batch_child_result_rejects_partial_or_zero_records_bd_xtnk1() {
        assert_eq!(
            super::parse_mutating_batch_result("17,23", None).expect("complete child record"),
            (17, 23)
        );
        for malformed in ["", "17", "0,23", "17,", "17,23,29,31", "no,23"] {
            assert!(
                super::parse_mutating_batch_result(malformed, None).is_err(),
                "a killed or malformed child record must fail closed: {malformed:?}"
            );
        }
    }

    /// bd-xtnk1: the sequence echo must be VERIFIED, not merely carried.
    ///
    /// `FsyncJournalCommit` and `BulkDurableWrite` now run in the bounded
    /// subprocess and take a `sequence`. A child that dropped or mangled that
    /// value would mis-time the workload IDENTICALLY ON EVERY ARM, because the
    /// subprocess routing is per-workload rather than per-arm — and none of the
    /// harness's three existing gates would notice: arm-parity compares arms
    /// against each other (a uniform bug passes), the cross-round gate demands
    /// digest STABILITY (a dropped sequence makes that easier), and the
    /// sequence-advance gate checks the PARENT's counters, not the child's use of
    /// the value.
    ///
    /// So the echo is the only thing standing between a protocol slip and
    /// plausible-looking wrong numbers. The negative cases are the point.
    #[test]
    fn mutating_batch_child_sequence_echo_is_verified_bd_xtnk1() {
        // Matching echo is accepted.
        assert_eq!(
            super::parse_mutating_batch_result("17,23,5", Some(5)).expect("matching sequence"),
            (17, 23)
        );

        // A MISMATCHED echo must fail closed — this is the silent-mis-timing case.
        let err = super::parse_mutating_batch_result("17,23,4", Some(5))
            .expect_err("a child running a different sequence must be refused");
        assert!(
            err.to_string().contains("echoed sequence 4"),
            "unexpected mismatch error: {err}"
        );

        // A MISSING echo must also fail closed: the parent passed a sequence and
        // cannot otherwise confirm the child used it.
        let err = super::parse_mutating_batch_result("17,23", Some(5))
            .expect_err("a child that omits the echo must be refused");
        assert!(
            err.to_string().contains("did not echo its sequence"),
            "unexpected missing-echo error: {err}"
        );

        // A non-numeric echo is malformed, not silently ignored.
        assert!(
            super::parse_mutating_batch_result("17,23,no", Some(5)).is_err(),
            "a non-numeric sequence echo must fail closed"
        );

        // And a workload with NO sequence still accepts the two-field form, so
        // create-delete-storm is unchanged by this widening.
        assert_eq!(
            super::parse_mutating_batch_result("17,23", None).expect("sequenceless workload"),
            (17, 23)
        );
    }

    #[test]
    fn mutating_batch_child_rejects_a_different_workload_bd_xtnk1() {
        let wrong = vec![
            "--mutating-batch-child".to_owned(),
            "warm-stat".to_owned(),
            "/data/tmp/ignored".to_owned(),
            "1".to_owned(),
        ];
        assert!(
            super::run_mutating_batch_child(&wrong).is_err(),
            "the bounded child protocol must not silently execute a different workload"
        );
    }

    /// bd-fj2dg: occupancy padding is selected per SIDE and defaults to inert.
    ///
    /// Per side, not per replica: A and B are the same configuration visited in a
    /// different order, and giving them different padding would unbalance the
    /// crossover the whole design rests on.
    #[test]
    fn occupancy_padding_is_per_side_and_defaults_off_bd_fj2dg() {
        assert!(super::Arm::KernelA.is_kernel());
        assert!(super::Arm::KernelB.is_kernel());
        for fuse_side in [
            super::Arm::FuseA,
            super::Arm::FuseB,
            super::Arm::CandidateBA,
            super::Arm::CandidateBB,
        ] {
            assert!(
                !fuse_side.is_kernel(),
                "{} is a FrankenFS-side arm",
                fuse_side.label()
            );
        }

        let mut config = super::Config::default();
        // Inert unless asked for: an unconfigured run must be byte-identical to
        // one built before this existed.
        for arm in [
            super::Arm::KernelA,
            super::Arm::FuseA,
            super::Arm::CandidateBA,
        ] {
            assert_eq!(super::occupancy_padding_for(&config, arm), 0);
        }

        config.kernel_occupancy_padding = 3;
        config.fuse_occupancy_padding = 1;
        assert_eq!(
            super::occupancy_padding_for(&config, super::Arm::KernelA),
            3
        );
        assert_eq!(
            super::occupancy_padding_for(&config, super::Arm::KernelB),
            3
        );
        assert_eq!(super::occupancy_padding_for(&config, super::Arm::FuseA), 1);
        assert_eq!(super::occupancy_padding_for(&config, super::Arm::FuseB), 1);
        // Replicas of one side must never diverge — that is what keeps the
        // crossover balanced.
        assert_eq!(
            super::occupancy_padding_for(&config, super::Arm::FuseA),
            super::occupancy_padding_for(&config, super::Arm::FuseB)
        );
        assert_eq!(
            super::occupancy_padding_for(&config, super::Arm::KernelA),
            super::occupancy_padding_for(&config, super::Arm::KernelB)
        );
    }

    /// bd-fj2dg: skepticism must follow the DURATION, not the side — otherwise the
    /// flag is structurally blind to every win in the bank.
    ///
    /// Re-scoring the 87 banked reports showed all four admitted `honest_win` rows
    /// have the KERNEL arm slower (fsync and parallel-metadata), so an
    /// unconditional look at the FUSE null could never flag them. Drift on the
    /// slower arm inflates the MAGNITUDE of the effect whichever way it points: a
    /// slower FUSE arm makes a loss look worse, a slower KERNEL arm makes our win
    /// look better. The second is the one worth being suspicious of.
    #[test]
    fn abba_symmetry_follows_the_slower_arm_not_the_fuse_arm_bd_fj2dg() {
        // WIN shape: kernel arm ~2.2x longer (the banked btrfs fsync row), kernel
        // null POSITIVE. Our own win is the thing being inflated.
        let win = super::abba_symmetry(2.2, 1.0, 1.0041, 0.9952);
        assert_eq!(win.slower_arm, "kernel");
        assert!(!win.exact_cancellation);
        assert!(
            win.inflation_suspected,
            "a positive null on the slower KERNEL arm inflates OUR win and must be flagged"
        );

        // Same shape, kernel null NEGATIVE: drift shrinks the win, which is the
        // conservative direction and not grounds for suspicion.
        let conservative = super::abba_symmetry(2.2, 1.0, 0.9961, 0.9952);
        assert!(!conservative.inflation_suspected);

        // The FUSE null must be IGNORED when the kernel arm is the slower one —
        // this is the case the first version got wrong.
        let fuse_null_irrelevant = super::abba_symmetry(2.2, 1.0, 0.9961, 1.9);
        assert!(
            !fuse_null_irrelevant.inflation_suspected,
            "drift on the FASTER arm is what ABBA does cancel; it must not raise the flag"
        );
        let kernel_null_decides = super::abba_symmetry(2.2, 1.0, 1.0041, 0.5);
        assert!(
            kernel_null_decides.inflation_suspected,
            "the slower arm's null decides, whatever the faster arm's null says"
        );
    }

    /// bd-fj2dg: the drift-cancellation precondition, stated as a computation.
    ///
    /// ABBA removes a linear host drift exactly only for EQUAL-duration arms. The
    /// readdir+stat cells that motivated this ran a control arm ~3.5x the lever
    /// arm's wall time per visit, and in both cells the run whose FrankenFS null
    /// failed POSITIVE — the arm slower on its second visit, i.e. a warming host —
    /// produced the HIGHER ratio. This pins the conjunction, so a row can no longer
    /// stay silent about whether its own precondition held.
    #[test]
    fn abba_symmetry_flags_unequal_arms_with_a_positive_null_bd_fj2dg() {
        // Matched arms: cancellation is exact, and a positive null then means
        // noise rather than a directional inflation.
        let matched = super::abba_symmetry(1_000.0, 1_050.0, 1.0, 1.0553);
        assert!(matched.arm_duration_ratio < super::MAXIMUM_ABBA_DURATION_RATIO);
        assert!(matched.exact_cancellation);
        assert!(
            !matched.inflation_suspected,
            "equal-duration arms cancel drift regardless of the null's sign"
        );

        // The observed shape. ORIENTATION IS NOT COSMETIC: on readdir+stat the
        // FUSE arm is the slow one (13.8 us/op vs 3.6), which every banked row
        // confirms by scoring slower_arm=fuse. An earlier version of this test had
        // the two the other way round and still passed, because the code then
        // consulted the fuse null unconditionally and orientation could not matter.
        let observed = super::abba_symmetry(3.6, 13.8, 1.0, 1.0553);
        assert!((observed.arm_duration_ratio - 13.8 / 3.6).abs() < 1e-9);
        assert_eq!(observed.slower_arm, "fuse");
        assert!(!observed.exact_cancellation);
        assert!(
            observed.inflation_suspected,
            "unequal arms plus a null that failed POSITIVE is the exact conjunction observed"
        );

        // Same unequal arms, the slower arm's null NEGATIVE: drift the other way
        // would SHRINK the measured effect, so suspecting inflation would be wrong.
        let deflating = super::abba_symmetry(3.6, 13.8, 1.0, 0.8762);
        assert!(!deflating.exact_cancellation);
        assert!(
            !deflating.inflation_suspected,
            "a negative null is drift the other way — not grounds to suspect inflation"
        );

        // Ratio is orientation-free: whichever arm is slower, the number is >= 1.
        let kernel_slower = super::abba_symmetry(13.8, 3.6, 1.0, 1.05);
        assert_eq!(kernel_slower.slower_arm, "kernel");
        assert!((kernel_slower.arm_duration_ratio - observed.arm_duration_ratio).abs() < 1e-9);

        // Unusable inputs must not produce an infinity or a NaN that silently
        // compares false everywhere — they report "unknown" and claim nothing.
        for (k, f) in [
            (0.0, 3.6),
            (13.8, 0.0),
            (f64::NAN, 3.6),
            (13.8, f64::INFINITY),
        ] {
            let bad = super::abba_symmetry(k, f, 1.05, 1.05);
            assert_eq!(bad.slower_arm, "unknown");
            assert!(!bad.exact_cancellation);
            assert!(!bad.inflation_suspected);
        }
    }

    use super::*;

    #[test]
    fn balanced_orders_put_every_arm_in_every_position() {
        for arm in FOUR_ARM_SET {
            let positions: BTreeSet<usize> = BALANCED_ORDERS
                .iter()
                .flat_map(|order| {
                    order
                        .iter()
                        .enumerate()
                        .filter_map(move |(index, candidate)| (*candidate == arm).then_some(index))
                })
                .collect();
            assert_eq!(positions, BTreeSet::from([0, 1, 2, 3]));
        }
    }

    #[test]
    fn candidate_schedule_visits_every_arm_once_in_every_position() {
        for order in CANDIDATE_BALANCED_ORDERS {
            assert_eq!(
                order.iter().copied().collect::<BTreeSet<_>>(),
                SIX_ARM_SET.into_iter().collect::<BTreeSet<_>>(),
                "every round must run every arm exactly once"
            );
        }
        for arm in SIX_ARM_SET {
            let positions: BTreeSet<usize> = CANDIDATE_BALANCED_ORDERS
                .iter()
                .flat_map(|order| {
                    order
                        .iter()
                        .enumerate()
                        .filter_map(move |(index, candidate)| (*candidate == arm).then_some(index))
                })
                .collect();
            assert_eq!(positions, BTreeSet::from([0, 1, 2, 3, 4, 5]));
        }
    }

    /// The six-arm schedule must also balance first-order carryover: with six
    /// arms per round an unbalanced order would leave one candidate arm always
    /// executing right after the same neighbour, which is a bias the paired
    /// estimator cannot cancel. A plain cyclic rotation would pass the
    /// position test above and fail this one.
    #[test]
    fn candidate_schedule_is_a_williams_square() {
        let mut adjacent = BTreeMap::new();
        for order in CANDIDATE_BALANCED_ORDERS {
            for pair in order.windows(2) {
                *adjacent.entry((pair[0], pair[1])).or_insert(0_usize) += 1;
            }
        }
        assert_eq!(
            adjacent.len(),
            SIX_ARM_SET.len() * (SIX_ARM_SET.len() - 1),
            "every ordered pair of distinct arms must be adjacent somewhere"
        );
        assert!(
            adjacent.values().all(|&count| count == 1),
            "every ordered pair must be adjacent exactly once: {adjacent:?}"
        );
    }

    #[test]
    fn schedule_period_covers_both_the_square_and_the_estimator_blocks() {
        assert_eq!(schedule_period(false), 4);
        assert_eq!(schedule_period(true), 12);
        assert_eq!(balanced_order_count(true), 12);
        assert_eq!(measured_arms(true).len(), 6);
        assert_eq!(fuse_arms(true).len(), 4);
        assert_eq!(fuse_arms(false).len(), 2);
        // The four-arm schedule must stay byte-identical to the banked one.
        assert_eq!(balanced_order(false, 5), BALANCED_ORDERS[1]);
        assert_eq!(balanced_order(true, 7), CANDIDATE_BALANCED_ORDERS[2]);
        // Every Williams row is visited twice per period, once on each parity.
        let mut parities: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        for (round, &row) in CANDIDATE_ROW_SEQUENCE.iter().enumerate() {
            parities.entry(row).or_default().insert(round % 2);
        }
        assert_eq!(parities.len(), CANDIDATE_BALANCED_ORDERS.len());
        assert!(
            parities
                .values()
                .all(|seen| *seen == BTreeSet::from([0, 1])),
            "each row must run on both round parities: {parities:?}"
        );
    }

    #[test]
    fn crossover_exchanges_physical_roles_and_preserves_side() {
        assert_eq!(physical_arm_for(Arm::KernelA, 0), Arm::KernelA);
        assert_eq!(physical_arm_for(Arm::KernelA, 1), Arm::KernelB);
        assert_eq!(physical_arm_for(Arm::KernelB, 1), Arm::KernelA);
        assert_eq!(physical_arm_for(Arm::FuseA, 0), Arm::FuseA);
        assert_eq!(physical_arm_for(Arm::FuseA, 1), Arm::FuseB);
        assert_eq!(physical_arm_for(Arm::FuseB, 1), Arm::FuseA);
    }

    #[test]
    fn crossover_schedule_puts_every_physical_arm_in_every_position() {
        for physical_arm in FOUR_ARM_SET {
            let positions: BTreeSet<usize> = BALANCED_ORDERS
                .iter()
                .enumerate()
                .flat_map(|(round, order)| {
                    order
                        .iter()
                        .enumerate()
                        .filter_map(move |(position, logical_arm)| {
                            (physical_arm_for(*logical_arm, round) == physical_arm)
                                .then_some(position)
                        })
                })
                .collect();
            assert_eq!(positions, BTreeSet::from([0, 1, 2, 3]));
        }
    }

    #[test]
    fn candidate_crossover_schedule_puts_every_physical_arm_in_every_position() {
        for physical_arm in SIX_ARM_SET {
            let positions: BTreeSet<usize> = (0..schedule_period(true))
                .flat_map(|round| {
                    balanced_order(true, round).iter().enumerate().filter_map(
                        move |(position, logical_arm)| {
                            (physical_arm_for(*logical_arm, round) == physical_arm)
                                .then_some(position)
                        },
                    )
                })
                .collect();
            assert_eq!(positions, BTreeSet::from([0, 1, 2, 3, 4, 5]));
        }
        // Every physical arm must also execute the same number of times per
        // period, or the "balanced" schedule silently favours one image.
        let mut executions = BTreeMap::new();
        for round in 0..schedule_period(true) {
            for &logical_arm in balanced_order(true, round) {
                *executions
                    .entry(physical_arm_for(logical_arm, round))
                    .or_insert(0_usize) += 1;
            }
        }
        assert_eq!(executions.len(), SIX_ARM_SET.len());
        assert!(
            executions
                .values()
                .all(|&count| count == schedule_period(true))
        );
    }

    #[test]
    fn mountinfo_parser_preserves_runtime_identity() {
        let row = "42 31 7:3 / /data/tmp/run/mnt ro,nosuid,nodev,noatime shared:1 - ext4 /dev/loop3 ro,noload";
        let parsed = parse_mountinfo_line(row).expect("parse mountinfo");
        assert_eq!(parsed.major_minor, "7:3");
        assert_eq!(parsed.mountpoint, Path::new("/data/tmp/run/mnt"));
        assert_eq!(parsed.filesystem_type, "ext4");
        assert_eq!(parsed.source, "/dev/loop3");
        assert!(parsed.mount_options.contains("ro"));
        assert!(parsed.mount_options.contains("noatime"));
        assert!(parsed.super_options.contains("noload"));
    }

    #[test]
    fn fuse_mountinfo_type_accepts_only_generic_or_ffs_subtype() {
        assert!(is_fuse_mountinfo_type("fuse"));
        assert!(is_fuse_mountinfo_type("fuse.ffs"));
        assert!(!is_fuse_mountinfo_type("fuseblk"));
        assert!(!is_fuse_mountinfo_type("fuse.other"));
        assert!(!is_fuse_mountinfo_type("ext4"));
    }

    #[test]
    fn mountinfo_unescapes_paths() {
        assert_eq!(
            mountinfo_unescape("/data/tmp/with\\040space"),
            "/data/tmp/with space"
        );
    }

    #[test]
    fn cpu_list_parser_handles_ranges() {
        assert_eq!(
            parse_cpu_list("0-2,8,10-11").expect("parse CPU list"),
            BTreeSet::from([0, 1, 2, 8, 10, 11])
        );
    }

    #[test]
    fn host_quiet_classifier_is_strict_and_requires_every_allowed_cpu() {
        let allowed = BTreeSet::from([0, 1]);
        let busy = BTreeMap::from([(0, MAX_DRIVER_PREFLIGHT_BUSY), (1, 0.201)]);
        assert_eq!(
            busy_cpus_above_limit(&busy, &allowed, MAX_DRIVER_PREFLIGHT_BUSY)
                .expect("classify busy CPUs"),
            vec![(1, 0.201)]
        );
        assert!(
            busy_cpus_above_limit(
                &BTreeMap::from([(0, 0.0)]),
                &allowed,
                MAX_DRIVER_PREFLIGHT_BUSY
            )
            .is_err()
        );
    }

    #[test]
    fn both_builder_identities_are_mandatory() {
        let temp = tempfile::tempdir().expect("tempdir");
        let cli = temp.path().join("ffs-cli");
        fs::write(&cli, b"placeholder").expect("write placeholder candidate");
        let base = Config {
            ffs_cli: cli,
            harness_builder: "hz1".to_owned(),
            candidate_builder: "hz2".to_owned(),
            ..Config::default()
        };
        validate_config(&base).expect("both builders recorded");

        let mut missing_driver = base.clone();
        missing_driver.harness_builder = String::new();
        assert!(validate_config(&missing_driver).is_err());

        // Whitespace is not a recorded origin either.
        let mut blank_candidate = base;
        blank_candidate.candidate_builder = "   ".to_owned();
        assert!(validate_config(&blank_candidate).is_err());
    }

    /// Eight physical cores, two SMT threads each: cpu N pairs with cpu N + 8.
    fn smt_pairs(cores: usize) -> BTreeMap<usize, BTreeSet<usize>> {
        (0..cores * 2)
            .map(|cpu| {
                let core = cpu % cores;
                (cpu, BTreeSet::from([core, core + cores]))
            })
            .collect()
    }

    #[test]
    fn private_core_selection_never_puts_two_daemon_cpus_on_one_physical_core() {
        let siblings = smt_pairs(8);
        let domain: BTreeSet<usize> = (0..16).collect();
        let ranked: Vec<(usize, f64)> = (0..16).map(|cpu| (cpu, 0.0)).collect();

        let (chosen, guards) =
            select_private_core_cpus(4, &ranked, &domain, &BTreeSet::new(), &siblings)
                .expect("8 free cores can seat 4 private daemon CPUs");
        assert_eq!(chosen.len(), 4);
        let cores: BTreeSet<usize> = chosen.iter().map(|cpu| cpu % 8).collect();
        assert_eq!(
            cores.len(),
            4,
            "each daemon CPU needs its own physical core"
        );
        for &cpu in &chosen {
            assert!(
                guards.contains(&(cpu % 8)) && guards.contains(&(cpu % 8 + 8)),
                "both SMT threads of a claimed core must be guarded"
            );
        }
    }

    #[test]
    fn private_core_selection_declines_rather_than_sharing_a_core_with_the_driver() {
        let siblings = smt_pairs(8);
        let domain: BTreeSet<usize> = (0..16).collect();
        let ranked: Vec<(usize, f64)> = (0..16).map(|cpu| (cpu, 0.0)).collect();

        // The driver guards one whole core; its sibling must not be handed out
        // even though that sibling is itself unreserved.
        let reserved = BTreeSet::from([0, 8]);
        let (chosen, _) = select_private_core_cpus(7, &ranked, &domain, &reserved, &siblings)
            .expect("the other 7 cores are still free");
        assert!(
            !chosen.contains(&0) && !chosen.contains(&8),
            "the driver's core is off limits on both threads"
        );

        // Asking for more private cores than exist declines instead of doubling
        // up — the caller falls back to the clients-first placement.
        assert!(
            select_private_core_cpus(8, &ranked, &domain, &reserved, &siblings).is_none(),
            "7 free cores cannot seat 8 private daemon CPUs"
        );
    }

    #[test]
    fn private_core_selection_skips_busy_cpus_and_cpus_outside_the_domain() {
        let siblings = smt_pairs(8);
        // Only half the machine is in the placement domain.
        let domain: BTreeSet<usize> = (0..4).chain(8..12).collect();
        let mut ranked: Vec<(usize, f64)> = (0..16).map(|cpu| (cpu, 0.0)).collect();
        ranked[1].1 = MAX_FUSE_PREFLIGHT_BUSY + 0.1;
        ranked[9].1 = MAX_FUSE_PREFLIGHT_BUSY + 0.1;

        let (chosen, _) =
            select_private_core_cpus(3, &ranked, &domain, &BTreeSet::new(), &siblings)
                .expect("cores 0, 2 and 3 remain");
        assert!(
            chosen.iter().all(|cpu| domain.contains(cpu)),
            "no CPU outside the domain may be chosen"
        );
        assert!(
            !chosen.contains(&1),
            "a CPU over the daemon contention limit is not quiet enough to choose"
        );
        // Core 1 is busy on cpu1 but its sibling cpu9 is also busy, so only
        // three private cores are actually available in this domain.
        assert!(
            select_private_core_cpus(4, &ranked, &domain, &BTreeSet::new(), &siblings).is_none()
        );
    }

    #[test]
    fn scratch_root_is_reused_but_only_ever_clears_a_directory_it_marked() {
        // The scratch root is required to live under /data/tmp, so this test
        // works there rather than in a tempdir, under a unique name.
        let root = PathBuf::from(format!(
            "/data/tmp/ffs-scratch-guard-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);

        // First use creates the root and its marker.
        let prepared = prepare_scratch_dir(&root).expect("create a fresh scratch root");
        assert_eq!(prepared, root);
        assert!(root.join(SCRATCH_MARKER).is_file());

        // A second run clears the previous run's bulk but keeps the marker, so
        // create_sized_file's create_new(true) still succeeds on a fresh image
        // and can never be handed a stale one.
        fs::write(root.join("ext4.base.img"), b"stale").expect("write stale image");
        fs::create_dir(root.join("fixture-root")).expect("stale fixture tree");
        prepare_scratch_dir(&root).expect("reuse the scratch root");
        assert!(!root.join("ext4.base.img").exists());
        assert!(!root.join("fixture-root").exists());
        assert!(root.join(SCRATCH_MARKER).is_file());

        // A directory this harness did not create is refused, not cleared.
        let foreign = root.join("foreign");
        fs::create_dir(&foreign).expect("create foreign dir");
        let precious = foreign.join("someone-elses-data");
        fs::write(&precious, b"do not delete").expect("write foreign data");
        let error = prepare_scratch_dir(&foreign).expect_err("no marker means refuse");
        assert!(
            error.to_string().contains(SCRATCH_MARKER),
            "the refusal must name the missing marker, got: {error}"
        );
        assert!(precious.is_file(), "foreign data must survive the refusal");

        // A path outside /data/tmp is refused before anything is inspected.
        assert!(prepare_scratch_dir(Path::new("/tmp/ffs-scratch-guard")).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    /// bd-v0igv: the reclaim-protection marker must land on the REPORT's
    /// directory and never anywhere that contains the arm images. The marker
    /// protects a subtree, so getting this wrong does not lose a report — it
    /// pins 5-11 GiB of regenerable images per run, which is the exact problem
    /// bd-v0igv was filed about.
    #[test]
    fn reclaim_protection_marks_the_report_dir_and_refuses_to_pin_the_scratch_root() {
        let root = PathBuf::from(format!(
            "/data/tmp/ffs-protect-guard-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let scratch = root.join("scratch");
        let run_dir = root.join("run_1_1");
        fs::create_dir_all(&scratch).expect("scratch");
        fs::create_dir_all(&run_dir).expect("run dir");

        // The normal shape: report dir is a SIBLING of scratch, so it is marked
        // and scratch is left reclaimable.
        protect_report_dir_from_reclaim(&run_dir, &scratch);
        assert!(
            run_dir.join(RECLAIM_PROTECT_MARKER).is_file(),
            "the report's own directory must be protected"
        );
        assert!(
            !scratch.join(RECLAIM_PROTECT_MARKER).exists(),
            "the scratch root holds the regenerable images and must stay reclaimable"
        );
        assert!(
            !root.join(RECLAIM_PROTECT_MARKER).exists(),
            "protecting the artifact root would protect scratch too, since the marker \
             covers a subtree — that is the failure this test exists to catch"
        );

        // Idempotent: a second call does not rewrite or duplicate the marker.
        let first = fs::read(run_dir.join(RECLAIM_PROTECT_MARKER)).expect("marker body");
        protect_report_dir_from_reclaim(&run_dir, &scratch);
        assert_eq!(
            fs::read(run_dir.join(RECLAIM_PROTECT_MARKER)).expect("marker body"),
            first
        );

        // An --output aimed inside the scratch root is REFUSED, not honoured:
        // marking there would drag the arm images under the protection.
        let inside = scratch.join("nested");
        fs::create_dir_all(&inside).expect("nested scratch dir");
        protect_report_dir_from_reclaim(&inside, &scratch);
        assert!(
            !inside.join(RECLAIM_PROTECT_MARKER).exists(),
            "a report directory inside the scratch root must not be marked"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scratch_images_live_beside_per_run_reports_bd_v0igv() {
        let run = Path::new("/data/tmp/comparator/run_1_1");
        assert_eq!(
            scratch_image_dir(run).unwrap(),
            Path::new("/data/tmp/comparator/images")
        );
    }

    /// bd-placement-retry: the retry rule must be bounded and must not spin a
    /// settled window.
    ///
    /// This pins WHEN placement gives up. It deliberately does not touch WHAT
    /// placement accepts — MAX_DRIVER_PREFLIGHT_BUSY and the SMT-sibling
    /// requirement are unchanged, and a run that could not be placed before this
    /// change still cannot be placed by it. The only difference is that a
    /// transiently busy host is re-sampled instead of aborting the run on one
    /// unlucky sample.
    /// bd-placement-stability: a placement must survive CONSECUTIVE samples.
    ///
    /// Mermaid's cross-project finding is that host VOLATILITY, not absolute load,
    /// is the blocker — a stable moderate window beats a brief quiet spike. The
    /// direct evidence here: runs that STARTED at loadavg 9.81 and 10.28 were still
    /// refused with 48-50 CPUs busy during the measured region. One qualifying
    /// sample said nothing about the next thirty seconds.
    ///
    /// This is strictly MORE conservative than the previous behaviour: it can only
    /// reject placements the old code would have accepted, never admit one it would
    /// have refused. That direction matters — a stability check that could admit
    /// more would be a gate weakening wearing a robustness costume.
    /// bd-loadavg-in-report: the settled-window rule, as the fleet stated it.
    ///
    /// Certify when the 1-minute and 5-minute averages are CLOSE and BOTH low. The
    /// case that matters is the one mermaid identified: a brief quiet spike, where
    /// the 1-minute has collapsed but the 5-minute has not, looks inviting and is a
    /// trap. Real examples from this session, all of which produced refusals or
    /// mid-run contention:
    ///
    ///   1-min 11.15 / 5-min 30.25  ratio 0.37   falling, volatile
    ///   1-min 11.07 / 5-min 20.50  ratio 0.54   still not converged
    ///   1-min 10.28 / 5-min 25.26  ratio 0.41   certified, then refused post-hoc
    ///
    /// This is ADVISORY and gates nothing — the pre-placement and post-hoc contention
    /// checks remain the gates. It exists so a refusal can be attributed to host
    /// state after the fact, which is impossible when loadavg is pasted in by hand.
    #[test]
    fn load_is_settled_rejects_a_brief_quiet_spike_bd_loadavg_in_report() {
        // Settled: close together and both low.
        assert!(load_is_settled(8.0, 9.0, 25.0, 0.7));
        assert!(load_is_settled(10.0, 10.0, 25.0, 0.7));

        // The trap: 1-minute collapsed, 5-minute still high. Both real readings.
        assert!(
            !load_is_settled(11.15, 30.25, 25.0, 0.7),
            "ratio 0.37 is a spike, not a window"
        );
        assert!(
            !load_is_settled(11.07, 20.50, 25.0, 0.7),
            "ratio 0.54 has not converged"
        );
        assert!(
            !load_is_settled(10.28, 25.26, 25.0, 0.7),
            "this one certified and was then refused"
        );

        // Converged but NOT low: a stable busy host is not a window either.
        assert!(
            !load_is_settled(40.0, 41.0, 25.0, 0.7),
            "stable does not mean quiet"
        );

        // Rising spike: 1-minute far ABOVE the 5-minute is equally unsettled.
        assert!(
            !load_is_settled(30.0, 12.0, 25.0, 0.7),
            "load climbing is not a window"
        );

        // Idle host.
        assert!(
            load_is_settled(0.0, 0.0, 25.0, 0.7),
            "an idle host must not divide by zero"
        );
    }

    #[test]
    fn placement_requires_consecutive_stability_not_a_single_spike() {
        // A single qualifying sample is NOT enough when several are required.
        assert!(
            !placement_is_stable(1, 5),
            "one sample is a spike, not a window"
        );
        assert!(!placement_is_stable(4, 5), "still short of the requirement");
        assert!(placement_is_stable(5, 5), "the requirement is met exactly");
        assert!(placement_is_stable(6, 5), "and exceeded");

        // With a requirement of 1 the behaviour collapses to the previous
        // accept-the-first-qualifying-sample rule, which is what makes this change
        // provably non-weakening: the old behaviour is the required=1 case.
        assert!(placement_is_stable(1, 1));

        // Zero consecutive successes is never stable, whatever is required.
        assert!(!placement_is_stable(0, 1));
        assert!(!placement_is_stable(0, 5));
    }

    #[test]
    fn placement_retry_is_bounded_and_never_spins_a_settled_window() {
        // Inside the budget on a same-LLC scope: retry.
        assert!(placement_retry_permitted(false, 0, 300_000));
        assert!(placement_retry_permitted(false, 299_999, 300_000));

        // At or past the budget: stop. Without this the loop is unbounded, and an
        // unbounded placement retry would hold a measurement slot forever on a
        // permanently busy host.
        assert!(!placement_retry_permitted(false, 300_000, 300_000));
        assert!(!placement_retry_permitted(false, 300_001, 300_000));

        // A settled HostWide window NEVER retries, however much budget remains:
        // it came from wait_for_host_quiet, so re-sampling cannot change the input
        // and would spin against an unchanging observation.
        assert!(!placement_retry_permitted(true, 0, 300_000));
        assert!(!placement_retry_permitted(true, 1, u64::MAX));

        // A zero budget disables retry entirely, which is what restores the old
        // fail-fast behaviour if anyone needs it back.
        assert!(!placement_retry_permitted(false, 0, 0));
    }

    #[test]
    fn run_directory_rejects_non_artifact_roots_bd_v0igv() {
        let error = create_run_dir(Path::new("relative-artifacts"))
            .expect_err("measurement artifacts must not escape /data/tmp");
        assert!(error.to_string().contains("absolute path below /data/tmp"));
    }

    #[test]
    fn retrieval_provenance_is_derived_from_the_builders_not_assumed() {
        // The remote case, which used to be the only string the report could
        // emit.
        assert_eq!(
            RetrievalProvenance::classify("hz1", "hz2", "thinkstation1"),
            RetrievalProvenance::ScpFromBuilder
        );
        // A build that ran on the executing host was previously reported as
        // copied in from an rch worker, which is a provenance that did not
        // happen.
        assert_eq!(
            RetrievalProvenance::classify("thinkstation1", "thinkstation1", "thinkstation1"),
            RetrievalProvenance::BuiltInPlace
        );
        assert_eq!(
            RetrievalProvenance::classify("ThinkStation1", " thinkstation1 ", "thinkstation1"),
            RetrievalProvenance::BuiltInPlace,
            "hostname comparison is case- and whitespace-insensitive"
        );
        // One of each is recorded as such rather than rounded to whichever is
        // more convenient.
        assert_eq!(
            RetrievalProvenance::classify("hz1", "thinkstation1", "thinkstation1"),
            RetrievalProvenance::Mixed
        );
        assert_eq!(
            RetrievalProvenance::classify("thinkstation1", "hz2", "thinkstation1"),
            RetrievalProvenance::Mixed
        );

        // Every classification says something different, in both fields: a
        // shared label or note would defeat the point of deriving it.
        let labels = [
            RetrievalProvenance::ScpFromBuilder,
            RetrievalProvenance::BuiltInPlace,
            RetrievalProvenance::Mixed,
        ]
        .map(RetrievalProvenance::label);
        let notes = [
            RetrievalProvenance::ScpFromBuilder,
            RetrievalProvenance::BuiltInPlace,
            RetrievalProvenance::Mixed,
        ]
        .map(RetrievalProvenance::note);
        assert_eq!(
            labels.iter().collect::<BTreeSet<_>>().len(),
            labels.len(),
            "each retrieval mode needs its own label"
        );
        assert_eq!(
            notes.iter().collect::<BTreeSet<_>>().len(),
            notes.len(),
            "each retrieval mode needs its own note"
        );
        assert!(
            !RetrievalProvenance::BuiltInPlace
                .note()
                .contains("copied to"),
            "an in-place build must not describe itself as copied in"
        );
    }

    #[test]
    fn readdir_stat_report_names_inode_resolution_mechanism_bd_fhb53() {
        assert_eq!(
            workload_mechanism_attribution(Workload::ReaddirStat8),
            "enumerate_then_stat_inode_resolution"
        );
        assert_eq!(
            workload_mechanism_attribution(Workload::WarmStat),
            "workload_specific_unattributed"
        );
        assert_eq!(
            workload_mechanism_owner(Workload::ReaddirStat8),
            "btrfs_inode_resolution_or_shared_fuse_floor"
        );
    }

    #[test]
    fn competitive_ratio_requires_absolute_arm_medians_bd_4sull() {
        assert!(absolute_arm_medians_are_valid(1.0, 1.0));
        assert!(!absolute_arm_medians_are_valid(0.0, 1.0));
        assert!(!absolute_arm_medians_are_valid(f64::NAN, 1.0));
    }

    /// bd-owajb: the busy-host scope must NOT wait for host-wide quiescence —
    /// that precondition is the thing it exists to avoid. Pinned as a predicate
    /// because it used to be an inline `==` at the call site, which nothing
    /// could assert.
    #[test]
    fn only_host_wide_waits_for_quiescence_bd_owajb() {
        assert!(requires_host_wide_quiet_window(PlacementScope::HostWide));
        assert!(
            !requires_host_wide_quiet_window(PlacementScope::BalancedSquare),
            "balanced-square must not wait for host-wide quiescence; avoiding \
             that precondition is the entire point of the design"
        );
        assert!(!requires_host_wide_quiet_window(PlacementScope::SameLlc));
    }

    /// bd-5mwos: a reader must be able to tell from the report ALONE that a
    /// balanced-square row skipped host-wide quiescence on purpose and still
    /// carried A/A gating. That is carried by one machine-readable string, so
    /// pin its exact value — a row's self-description is evidence, and evidence
    /// that can be reworded without a test failing is not evidence.
    #[test]
    fn balanced_square_declares_its_busy_host_evidence_mode_bd_5mwos() {
        assert_eq!(
            placement_evidence_mode(PlacementScope::BalancedSquare),
            "busy_host_balanced_square_with_posthoc_aa_nulls"
        );
        assert_eq!(
            placement_evidence_mode(PlacementScope::HostWide),
            "host_wide_quiescence_preflight"
        );
        assert_eq!(
            placement_evidence_mode(PlacementScope::SameLlc),
            "same_llc_contention_preflight"
        );
        // The three modes must stay distinguishable, or the field cannot say
        // which regime produced a row.
        let modes = [
            placement_evidence_mode(PlacementScope::BalancedSquare),
            placement_evidence_mode(PlacementScope::HostWide),
            placement_evidence_mode(PlacementScope::SameLlc),
        ];
        let unique: std::collections::BTreeSet<_> = modes.iter().collect();
        assert_eq!(unique.len(), modes.len(), "evidence modes must be distinct");
        // Only the busy-host mode advertises the post-hoc null regime.
        assert!(
            placement_evidence_mode(PlacementScope::BalancedSquare).contains("posthoc_aa_nulls")
        );
        assert!(!placement_evidence_mode(PlacementScope::HostWide).contains("posthoc_aa_nulls"));
    }

    #[test]
    fn balanced_square_scope_skips_host_wide_precondition_bd_fleet() {
        assert_ne!(
            PlacementScope::SameLlc.label(),
            placement_evidence_mode(PlacementScope::SameLlc)
        );
        assert_ne!(
            PlacementScope::HostWide.label(),
            placement_evidence_mode(PlacementScope::HostWide)
        );
        assert_eq!(
            parse_placement_scope("same-llc").unwrap(),
            PlacementScope::SameLlc
        );
        assert_eq!(
            parse_placement_scope("host-wide").unwrap(),
            PlacementScope::HostWide
        );
        assert_eq!(
            parse_placement_scope("balanced-square").unwrap(),
            PlacementScope::BalancedSquare
        );
        assert!(parse_placement_scope("host").is_err());
        assert!(parse_placement_scope("").is_err());
        assert!(parse_placement_scope("  ").is_err());
        assert!(parse_placement_scope("balanced_square").is_err());
        assert!(parse_placement_scope("same_llc").is_err());
        assert!(parse_placement_scope("Balanced-Square").is_err());
        assert!(parse_placement_scope("HOST-WIDE").is_err());
        assert!(parse_placement_scope("same-llc!").is_err());
        assert!(parse_placement_scope("balanced-square/").is_err());
        assert!(parse_placement_scope("same-llc ").is_err());
        assert!(parse_placement_scope("host-wide\n").is_err());
        assert_eq!(PlacementScope::BalancedSquare.label(), "balanced_square");
        assert!(balanced_square_margin_is_valid(
            PlacementScope::BalancedSquare,
            1.02
        ));
        assert!(!balanced_square_margin_is_valid(
            PlacementScope::BalancedSquare,
            1.025
        ));
        assert!(balanced_square_margin_is_valid(
            PlacementScope::SameLlc,
            1.025
        ));
        assert_eq!(
            balanced_scope_schedule_period(PlacementScope::BalancedSquare, true),
            4
        );
        assert!(!balanced_scope_allows_candidates(
            PlacementScope::BalancedSquare,
            true
        ));
        assert!(balanced_scope_allows_candidates(
            PlacementScope::BalancedSquare,
            false
        ));
        // `label()` and `placement_evidence_mode()` are deliberately DIFFERENT
        // strings: the first names the scope, the second names how that scope
        // establishes the run was clean. Asserting the label's value here is what
        // made this test red on arrival — the function has never returned bare
        // "same_llc"/"host_wide" for these two arms.
        assert_eq!(
            placement_evidence_mode(PlacementScope::BalancedSquare),
            "busy_host_balanced_square_with_posthoc_aa_nulls"
        );
        assert_eq!(
            placement_evidence_mode(PlacementScope::SameLlc),
            "same_llc_contention_preflight"
        );
        assert_eq!(
            placement_evidence_mode(PlacementScope::HostWide),
            "host_wide_quiescence_preflight"
        );
    }

    /// bd-pb85e: the baked fixture is restored for attribution, so the thing that
    /// keeps it from becoming a scorecard row must be mechanical rather than a
    /// convention someone remembers.
    #[test]
    fn baked_fixture_construction_is_parsed_and_can_never_be_banked() {
        let temp = tempfile::tempdir().expect("tempdir");
        let cli = temp.path().join("ffs-cli");
        fs::write(&cli, b"placeholder").expect("write placeholder candidate");
        let base_args = |mode: &str| {
            vec![
                "--ffs-cli".to_owned(),
                cli.display().to_string(),
                "--harness-builder".to_owned(),
                "hz1".to_owned(),
                "--candidate-builder".to_owned(),
                "hz2".to_owned(),
                "--fixture-construction".to_owned(),
                mode.to_owned(),
            ]
        };

        let baked = parse_config_args(&base_args("baked"))
            .expect("parse baked fixture construction")
            .expect("normal invocation");
        assert_eq!(baked.fixture_construction, FixtureConstruction::Baked);
        assert!(
            !baked.fixture_construction.is_bankable(),
            "a baked fixture is the known-unfair pre-bd-plkzd construction and must \
             never be bankable, whatever the numbers come out at"
        );
        assert_eq!(
            baked.fixture_construction.bankability_reason(),
            "baked_with_mke2fs_d_known_unfair"
        );

        let seeded = parse_config_args(&base_args("seeded"))
            .expect("parse seeded fixture construction")
            .expect("normal invocation");
        assert_eq!(seeded.fixture_construction, FixtureConstruction::Seeded);
        assert!(seeded.fixture_construction.is_bankable());
        assert_eq!(
            seeded.fixture_construction.bankability_reason(),
            "seeded_through_mount"
        );

        // The DEFAULT is the bankable one. If this ever inverts, every row taken
        // without the flag silently becomes unfair, which is the exact defect
        // bd-plkzd fixed.
        let defaulted = parse_config_args(&[
            "--ffs-cli".to_owned(),
            cli.display().to_string(),
            "--harness-builder".to_owned(),
            "hz1".to_owned(),
            "--candidate-builder".to_owned(),
            "hz2".to_owned(),
        ])
        .expect("parse without the flag")
        .expect("normal invocation");
        assert_eq!(defaulted.fixture_construction, FixtureConstruction::Seeded);

        // An unknown mode is refused rather than silently defaulted — a typo must
        // not quietly produce a run of the wrong construction.
        assert!(parse_fixture_construction("indexed").is_err());
        assert!(parse_fixture_construction("").is_err());
    }

    #[test]
    fn fuse_dispatch_worker_option_reaches_both_fuse_arms_only_when_requested() {
        let temp = tempfile::tempdir().expect("tempdir");
        let cli = temp.path().join("ffs-cli");
        fs::write(&cli, b"placeholder").expect("write placeholder candidate");
        let args = vec![
            "--ffs-cli".to_owned(),
            cli.display().to_string(),
            "--harness-builder".to_owned(),
            "hz1".to_owned(),
            "--candidate-builder".to_owned(),
            "hz2".to_owned(),
            "--fuse-workers".to_owned(),
            "8".to_owned(),
        ];
        let config = parse_config_args(&args)
            .expect("parse fuse worker option")
            .expect("normal invocation");
        assert_eq!(config.fuse_workers, Some(8));

        let mut enabled = Command::new("true");
        apply_fuse_dispatch_workers(&mut enabled, config.fuse_workers);
        let enabled_worker = enabled
            .get_envs()
            .find(|(key, _)| key.to_str() == Some("FFS_FUSE_WORKERS"))
            .and_then(|(_, value)| value)
            .expect("worker setting reaches FUSE launcher");
        assert_eq!(enabled_worker, "8");

        let mut banked = Command::new("true");
        apply_fuse_dispatch_workers(&mut banked, Config::default().fuse_workers);
        assert!(
            banked
                .get_envs()
                .all(|(key, _)| key.to_str() != Some("FFS_FUSE_WORKERS")),
            "omitting the option must preserve the serial banked dispatcher"
        );
    }

    /// The busy-host balanced square is a FOUR-arm design. Its schedule period
    /// must stay four-arm even when a candidate comparison is requested, or the
    /// interleaving silently becomes a different experiment than the one the
    /// design was ported from (bd-ep37o).
    #[test]
    fn balanced_square_schedule_period_stays_four_arm_bd_ep37o() {
        assert_eq!(
            balanced_scope_schedule_period(PlacementScope::BalancedSquare, true),
            schedule_period(false),
            "balanced-square must keep the four-arm period even with candidates requested"
        );
        assert_eq!(
            balanced_scope_schedule_period(PlacementScope::BalancedSquare, false),
            schedule_period(false)
        );
        // Other scopes still honour the six-arm period when comparing candidates.
        assert_eq!(
            balanced_scope_schedule_period(PlacementScope::SameLlc, true),
            schedule_period(true)
        );
    }

    /// Six-arm candidate comparison must be REFUSED under balanced-square rather
    /// than silently reshaped into the four-arm schedule (bd-ykfpp).
    #[test]
    fn balanced_square_refuses_six_arm_candidate_comparison_bd_ykfpp() {
        assert!(
            !balanced_scope_allows_candidates(PlacementScope::BalancedSquare, true),
            "balanced-square must reject a six-arm candidate comparison"
        );
        assert!(balanced_scope_allows_candidates(
            PlacementScope::BalancedSquare,
            false
        ));
        assert!(balanced_scope_allows_candidates(
            PlacementScope::SameLlc,
            true
        ));
    }

    /// The ported busy-host design admits a 2% A/A null bound, not the 2.5%
    /// the other scopes allow. This is a GATE, so pin both sides of it: an
    /// unpinned bound can be widened without anything failing (bd-2fbs3).
    #[test]
    fn balanced_square_enforces_the_two_percent_null_bound_bd_2fbs3() {
        assert!(balanced_square_margin_is_valid(
            PlacementScope::BalancedSquare,
            1.02
        ));
        assert!(
            !balanced_square_margin_is_valid(PlacementScope::BalancedSquare, 1.025),
            "the 2.5% default must be refused under balanced-square"
        );
        assert!(
            !balanced_square_margin_is_valid(PlacementScope::BalancedSquare, 1.021),
            "anything above 2% must be refused, not rounded"
        );
        // Other scopes keep the wider default.
        assert!(balanced_square_margin_is_valid(
            PlacementScope::SameLlc,
            1.025
        ));
    }

    /// A row must be self-describing about the bound it was held to, so the
    /// configured A/A null bound has to survive parsing into the Config the
    /// report publishes as `maximum_null_ratio` (bd-loqti).
    #[test]
    fn balanced_square_null_bound_is_carried_into_the_report_config_bd_loqti() {
        let temp = tempfile::tempdir().expect("tempdir");
        let cli = temp.path().join("ffs-cli");
        fs::write(&cli, b"placeholder").expect("write placeholder candidate");
        let mut args = vec![
            "--ffs-cli".to_owned(),
            cli.display().to_string(),
            "--harness-builder".to_owned(),
            "hz1".to_owned(),
            "--candidate-builder".to_owned(),
            "hz2".to_owned(),
            "--placement-scope".to_owned(),
            "balanced-square".to_owned(),
            // Explicit, so this test does not depend on the default --pairs
            // happening to be a multiple of the balanced-square period.
            "--pairs".to_owned(),
            "24".to_owned(),
            "--maximum-null-ratio".to_owned(),
            "1.02".to_owned(),
        ];
        let config = parse_config_args(&args)
            .expect("parse balanced-square config")
            .expect("normal invocation");
        assert_eq!(config.placement_scope, PlacementScope::BalancedSquare);
        assert!(
            (config.maximum_null_ratio - 1.02).abs() < f64::EPSILON,
            "the exact bound the run was held to must reach the report"
        );

        // And the gate refuses the wider default under this scope.
        let last = args.len() - 1;
        args[last] = "1.025".to_owned();
        assert!(
            parse_config_args(&args).is_err(),
            "balanced-square must refuse a 2.5% null bound at parse time"
        );
    }

    #[test]
    fn btrfs_read_checksum_verification_is_explicit_and_defaults_on() {
        let temp = tempfile::tempdir().expect("tempdir");
        let cli = temp.path().join("ffs-cli");
        fs::write(&cli, b"placeholder").expect("write placeholder candidate");
        let base = vec![
            "--ffs-cli".to_owned(),
            cli.display().to_string(),
            "--harness-builder".to_owned(),
            "hz1".to_owned(),
            "--candidate-builder".to_owned(),
            "hz2".to_owned(),
        ];
        let defaulted = parse_config_args(&base)
            .expect("parse default")
            .expect("normal invocation");
        assert!(defaulted.btrfs_verify_data_on_read);

        let mut disabled = base;
        disabled.extend(["--btrfs-verify-data-on-read".to_owned(), "false".to_owned()]);
        let disabled = parse_config_args(&disabled)
            .expect("parse explicit opt-out")
            .expect("normal invocation");
        assert!(!disabled.btrfs_verify_data_on_read);
    }

    #[test]
    fn fuse_dispatch_worker_option_rejects_more_than_supported_workers() {
        let temp = tempfile::tempdir().expect("tempdir");
        let cli = temp.path().join("ffs-cli");
        fs::write(&cli, b"placeholder").expect("write placeholder candidate");
        let args = vec![
            "--ffs-cli".to_owned(),
            cli.display().to_string(),
            "--harness-builder".to_owned(),
            "hz1".to_owned(),
            "--candidate-builder".to_owned(),
            "hz2".to_owned(),
            "--fuse-workers".to_owned(),
            (MAX_CLIENT_THREADS + 1).to_string(),
        ];
        let error = parse_config_args(&args).expect_err("oversized worker count must fail");
        assert!(error.to_string().contains("--fuse-workers"));
    }

    #[test]
    fn worker_pinning_assigns_one_distinct_cpu_per_worker() {
        let pinning = WorkerPinning::new(vec![4, 5, 6, 7]).expect("non-empty placement");
        assert_eq!(pinning.cpu_for(0), 4);
        assert_eq!(pinning.cpu_for(3), 7);
        // Every worker of an eight-thread workload on four CPUs still resolves
        // to a fixed CPU, so no worker is left free to migrate.
        assert_eq!(pinning.cpu_for(4), 4);
        assert_eq!(
            pinning.expected_cpus(4),
            BTreeSet::from([4, 5, 6, 7]),
            "one worker per placement CPU"
        );
        assert_eq!(pinning.expected_cpus(2), BTreeSet::from([4, 5]));
        assert!(WorkerPinning::new(Vec::new()).is_err());
    }

    #[test]
    fn worker_cpu_pinning_gate_requires_every_arm_on_the_bound_cpus() {
        let expected = BTreeSet::from([4, 5, 6, 7]);
        let clear: BTreeMap<Arm, BTreeSet<usize>> = FOUR_ARM_SET
            .into_iter()
            .map(|arm| (arm, expected.clone()))
            .collect();
        assert!(worker_cpu_pinning_is_clear(
            &clear,
            &expected,
            &FOUR_ARM_SET
        ));

        // A thread that escaped its binding onto an unbound CPU blocks the run.
        let mut escaped = clear.clone();
        escaped.insert(Arm::FuseB, BTreeSet::from([4, 5, 6, 7, 12]));
        assert!(!worker_cpu_pinning_is_clear(
            &escaped,
            &expected,
            &FOUR_ARM_SET
        ));

        // So does an arm that never covered the full bound set.
        let mut partial = clear.clone();
        partial.insert(Arm::KernelA, BTreeSet::from([4, 5]));
        assert!(!worker_cpu_pinning_is_clear(
            &partial,
            &expected,
            &FOUR_ARM_SET
        ));

        let mut missing = clear.clone();
        missing.remove(&Arm::KernelB);
        assert!(!worker_cpu_pinning_is_clear(
            &missing,
            &expected,
            &FOUR_ARM_SET
        ));

        // The extra candidate arms are gated too: a four-arm-clear map is not
        // clear for a six-arm run, so the added arms cannot skip the check.
        assert!(!worker_cpu_pinning_is_clear(
            &clear,
            &expected,
            &SIX_ARM_SET
        ));
        let six: BTreeMap<Arm, BTreeSet<usize>> = SIX_ARM_SET
            .into_iter()
            .map(|arm| (arm, expected.clone()))
            .collect();
        assert!(worker_cpu_pinning_is_clear(&six, &expected, &SIX_ARM_SET));
        let mut candidate_escaped = six;
        candidate_escaped.insert(Arm::CandidateBB, BTreeSet::from([4, 5, 6, 7, 12]));
        assert!(!worker_cpu_pinning_is_clear(
            &candidate_escaped,
            &expected,
            &SIX_ARM_SET
        ));
        assert!(!worker_thread_observation_is_clear(
            &BTreeMap::from([
                (Arm::KernelA, BTreeSet::from([8])),
                (Arm::KernelB, BTreeSet::from([8])),
                (Arm::FuseA, BTreeSet::from([8])),
                (Arm::FuseB, BTreeSet::from([8])),
            ]),
            8,
            &SIX_ARM_SET
        ));
    }

    /// bd-btrfs-warm-stat-5x-9pxn1: the free-space floor must TRACK the run.
    ///
    /// The flat 120 GiB constant this replaces was not derived from anything, and
    /// the test that matters is not "the default now fits" — it is that the floor
    /// moves with the configuration in both directions, because a floor that only
    /// ever got looser would be a weakened guard rather than a corrected one.
    /// bd-zth9k: `--client-threads` must be REFUSED where it cannot take effect,
    /// and accepted where it can. Both branches are pinned so they cannot drift
    /// apart — a refusal that silently stops applying is the same defect again.
    #[test]
    fn client_threads_is_refused_on_workloads_that_discard_it() {
        let temp = tempfile::tempdir().expect("tempdir");
        let cli = temp.path().join("ffs-cli");
        fs::write(&cli, b"placeholder").expect("write placeholder candidate");
        let base = Config {
            ffs_cli: cli,
            harness_builder: "test-host".to_string(),
            candidate_builder: "test-host".to_string(),
            observation_repeats: 1,
            kernel_occupancy_padding: 0,
            fuse_occupancy_padding: 0,
            ..Config::default()
        };

        // The one workload the flag reaches.
        let honoured = Config {
            workload: Workload::ParallelMetadataWrite,
            client_threads: 4,
            client_threads_explicit: true,
            ..base.clone()
        };
        assert!(
            Workload::ParallelMetadataWrite.honours_client_threads(),
            "parallel-metadata-write is the workload --client-threads exists for"
        );
        assert_eq!(
            Workload::ParallelMetadataWrite.client_threads(4),
            4,
            "an honoured flag must actually reach the workload"
        );
        validate_config(&honoured).expect("parallel-metadata-write must accept --client-threads");

        // Every other workload discards it, so passing it must FAIL rather than
        // run a different experiment than the one requested.
        for workload in [
            Workload::ReaddirStat8,
            Workload::ParallelRead8,
            Workload::ParallelRead8ColdCache,
            Workload::WarmStat,
            Workload::RandRead4k,
            Workload::RandRead4kColdCache,
            Workload::CreateDeleteStorm,
            Workload::FsyncJournalCommit,
            Workload::BulkDurableWrite,
            Workload::DirectDurableWrite,
            Workload::XattrGetListReport,
        ] {
            assert!(
                !workload.honours_client_threads(),
                "{} does not consume --client-threads",
                workload.label()
            );
            let rejected = Config {
                workload,
                client_threads: 4,
                client_threads_explicit: true,
                ..base.clone()
            };
            let err = validate_config(&rejected)
                .expect_err("a discarded --client-threads must fail closed")
                .to_string();
            assert!(
                err.contains("--client-threads does not apply"),
                "refusal must name the flag, got: {err}"
            );
            assert!(
                err.contains(workload.label()),
                "refusal must name the workload, got: {err}"
            );
            assert!(
                err.contains("parallel-metadata-write"),
                "refusal must name where the flag DOES apply, got: {err}"
            );

            // The same workload WITHOUT the flag must not hit THIS refusal. It may
            // still fail validation for its own unrelated reasons — several
            // workloads have capacity and durability requirements — so the
            // assertion is specifically that the client-threads message is absent,
            // not that the config validates. Asserting the latter is what made the
            // first version of this test fail for a reason it was not about.
            let untouched = Config {
                workload,
                ..base.clone()
            };
            if let Err(e) = validate_config(&untouched) {
                assert!(
                    !e.to_string().contains("--client-threads does not apply"),
                    "{} without the flag must not trip the client-threads refusal, got: {e}",
                    workload.label()
                );
            }
            // This bead refuses a misleading invocation; it does NOT change any
            // workload's effective thread count.
            assert_eq!(
                workload.client_threads(4),
                workload.client_threads(DEFAULT_PARALLEL_THREADS),
                "effective thread count must not depend on the discarded value"
            );
        }
    }

    #[test]
    fn free_space_floor_is_derived_from_what_the_run_stages() {
        const OLD_FLAT_FLOOR: u64 = 120 * 1024 * 1024 * 1024;
        let gib = |bytes: u64| bytes as f64 / 1024.0_f64.powi(3);

        let default = Config {
            workload: Workload::WarmStat,
            filesystems: RequestedFilesystems::Both,
            image_size_mib: 256,
            operations: 2_000,
            ..Config::default()
        };
        let default_floor = required_free_bytes(&default).expect("default floor");

        // Warm stat seeds no fixture tree, so the whole working set is images:
        // two filesystems x seven images x 256 MiB = 3.5 GiB.
        let staged = 2 * IMAGES_PER_FILESYSTEM * 256 * 1024 * 1024;
        assert_eq!(fixture_tree_bytes(&default), 0);
        assert_eq!(
            default_floor,
            staged * SCRATCH_SAFETY_FACTOR + ABSOLUTE_FREE_RESERVE_BYTES
        );
        assert!(
            default_floor < OLD_FLAT_FLOOR,
            "the default configuration stages {:.1} GiB and the old floor demanded \
             {:.1} GiB of headroom for it; the derived floor is {:.1} GiB",
            gib(staged),
            gib(OLD_FLAT_FLOOR),
            gib(default_floor)
        );

        // STRICTER where the old constant was too permissive: the largest legal
        // image stages ~28 GiB, which the flat floor would have started with
        // 121 GiB free and only ~93 GiB of margin behind it.
        let large = Config {
            image_size_mib: MAX_IMAGE_MIB,
            ..default.clone()
        };
        let large_floor = required_free_bytes(&large).expect("large floor");
        assert!(
            large_floor > OLD_FLAT_FLOOR,
            "a {MAX_IMAGE_MIB} MiB image on both filesystems must demand MORE than the \
             old flat {:.0} GiB, got {:.1} GiB",
            gib(OLD_FLAT_FLOOR),
            gib(large_floor)
        );

        // Monotone in every input that costs disk.
        assert!(required_free_bytes(&large).unwrap() > default_floor);
        let one_fs = Config {
            filesystems: RequestedFilesystems::Ext4,
            ..default.clone()
        };
        assert!(required_free_bytes(&one_fs).unwrap() < default_floor);

        // A seeded fixture is charged for. readdir-stat stages `operations` empty
        // entries; parallel-read stages `operations` x 256 KiB files, so the same
        // entry count must cost strictly more there.
        let readdir = Config {
            workload: Workload::ReaddirStat8,
            operations: 32_768,
            ..default.clone()
        };
        let parallel = Config {
            workload: Workload::ParallelRead8,
            ..readdir.clone()
        };
        assert!(fixture_tree_bytes(&readdir) > 0);
        assert!(fixture_tree_bytes(&parallel) > fixture_tree_bytes(&readdir));
        assert!(required_free_bytes(&readdir).unwrap() > default_floor);

        // Never below the absolute reserve, however small the run.
        let tiny = Config {
            filesystems: RequestedFilesystems::Ext4,
            image_size_mib: 1,
            operations: 1,
            ..default.clone()
        };
        assert!(required_free_bytes(&tiny).unwrap() > ABSOLUTE_FREE_RESERVE_BYTES);

        // Fails CLOSED on overflow rather than wrapping to a small floor.
        let overflowing = Config {
            workload: Workload::ParallelRead8,
            operations: usize::MAX,
            ..default
        };
        assert!(required_free_bytes(&overflowing).unwrap() >= OLD_FLAT_FLOOR);
    }

    #[test]
    fn durable_overwrite_workloads_accept_each_filesystem_and_bound_image_capacity() {
        let temp = tempfile::tempdir().expect("tempdir");
        let cli = temp.path().join("ffs-cli");
        fs::write(&cli, b"placeholder").expect("write placeholder candidate");
        let base = Config {
            ffs_cli: cli,
            filesystems: RequestedFilesystems::Ext4,
            workload: Workload::BulkDurableWrite,
            operations: 64,
            observation_repeats: 1,
            kernel_occupancy_padding: 0,
            fuse_occupancy_padding: 0,
            image_size_mib: 256,
            harness_builder: "hz1".to_owned(),
            candidate_builder: "hz2".to_owned(),
            ..Config::default()
        };
        validate_config(&base).expect("bounded ext4 bulk workload");

        let direct = Config {
            workload: Workload::DirectDurableWrite,
            ..base.clone()
        };
        validate_config(&direct).expect("bounded ext4 direct durable workload");

        let mut btrfs = base.clone();
        btrfs.filesystems = RequestedFilesystems::Btrfs;
        validate_config(&btrfs).expect("bounded btrfs bulk workload");

        let mut both = base.clone();
        both.filesystems = RequestedFilesystems::Both;
        validate_config(&both).expect("bounded dual-filesystem bulk workload");

        let mut undersized = base;
        undersized.image_size_mib = 128;
        assert!(validate_config(&undersized).is_err());
    }

    #[test]
    fn only_metadata_scaling_uses_configured_client_threads() {
        assert_eq!(Workload::ParallelMetadataWrite.client_threads(96), 96);
        assert_eq!(
            Workload::ParallelRead8.client_threads(96),
            DEFAULT_PARALLEL_THREADS
        );
        assert_eq!(
            Workload::ParallelRead8ColdCache.client_threads(96),
            DEFAULT_PARALLEL_THREADS
        );
        assert_eq!(Workload::CreateDeleteStorm.client_threads(96), 1);
        assert_eq!(Workload::BulkDurableWrite.client_threads(96), 1);
        assert_eq!(Workload::DirectDurableWrite.client_threads(96), 1);
        assert_eq!(Workload::XattrGetListReport.client_threads(96), 1);
    }

    #[test]
    fn cold_parallel_read_is_a_separate_no_warmup_cache_clearing_workload() {
        let cold = parse_workload("parallel-read-8t-cold-cache")
            .expect("cold parallel read workload must parse");
        assert_eq!(cold, Workload::ParallelRead8ColdCache);
        assert_eq!(cold.label(), "parallel_read_multifile_8t_cold_cache");
        assert!(cold.uses_cold_cache());
        assert_eq!(cold.warmup_rounds(), 0);
        assert!(
            cold.cache_regime_provenance()
                .contains("write 3 to /proc/sys/vm/drop_caches")
        );

        let warm = Workload::ParallelRead8;
        assert!(!warm.uses_cold_cache());
        assert_eq!(warm.warmup_rounds(), WARMUP_ROUNDS);
        assert_ne!(cold.label(), warm.label());
        assert_eq!(
            cold.semantic_work_contract(1024, DEFAULT_PARALLEL_THREADS)["workload_specific"]["warmup_batches"],
            0
        );
    }

    #[test]
    fn realistic_job_and_chooser_statements_bound_claim_shape() {
        let read = Workload::ParallelRead8.job_statement(1024, 8);
        assert!(read.contains("1024 separate 262144-byte files"));
        assert!(read.contains("268435456 total bytes"));
        assert!(read.contains("8 workers"));

        let storm = Workload::CreateDeleteStorm.job_statement(2000, 1);
        assert!(storm.contains("create 2000 empty files"));
        assert!(storm.contains("delete all 2000 files"));
        assert!(storm.contains("fsync the parent directory again"));

        let readdir = Workload::ReaddirStat8.job_statement(65_536, 8);
        assert!(readdir.contains("enumerate 65536 zero-byte entries"));
        assert!(readdir.contains("8 workers"));
        assert!(readdir.contains("every entry exactly once"));

        let bulk_write = Workload::BulkDurableWrite.job_statement(64, 1);
        assert!(bulk_write.contains("64 sequential 1048576-byte positioned writes"));
        assert!(bulk_write.contains("67108864 total bytes"));
        assert!(bulk_write.contains("fsync the file once"));

        let direct_write = Workload::DirectDurableWrite.job_statement(64, 1);
        assert!(direct_write.contains("O_DIRECT"));
        assert!(direct_write.contains("4096-byte-aligned"));

        let xattr = Workload::XattrGetListReport.job_statement(2_000, 1);
        assert!(xattr.contains("2000 complete five-call reports"));
        assert!(xattr.contains("external-block value"));
        assert!(xattr.contains("listing 24 names"));

        let chooser =
            Workload::ParallelRead8.chooser_statement(FilesystemKind::Ext4, 1024, 8, Some(8));
        assert!(
            chooser
                .starts_with("For operators choosing between FrankenFS FUSE and Linux kernel ext4")
        );
        assert!(chooser.contains("operations=1024"));
        assert!(chooser.contains("requested_worker_threads=8"));
        assert!(chooser.contains("observed_worker_threads=8"));
        assert!(chooser.contains("do not generalize"));

        let work = Workload::ParallelRead8.semantic_work_contract(1024, 8);
        assert_eq!(work["workload_specific"]["positioned_reads"], 1024);
        assert_eq!(work["workload_specific"]["total_bytes_read"], 268_435_456);
        assert_eq!(
            work["common"]["same_driver_implementation_for_all_four_arms"],
            true
        );

        let bulk_work = Workload::BulkDurableWrite.semantic_work_contract(64, 1);
        assert_eq!(bulk_work["workload_specific"]["positioned_writes"], 64);
        assert_eq!(
            bulk_work["workload_specific"]["total_bytes_written"],
            67_108_864
        );
        assert_eq!(bulk_work["workload_specific"]["file_fsyncs"], 1);

        let direct_work = Workload::DirectDurableWrite.semantic_work_contract(64, 1);
        assert_eq!(direct_work["workload_specific"]["open_flag"], "O_DIRECT");
        assert_eq!(
            direct_work["workload_specific"]["buffer_and_offsets_alignment_bytes"],
            DIRECT_DURABLE_ALIGNMENT
        );
    }

    #[test]
    fn bulk_durable_batch_overwrites_every_byte_and_matches_untimed_witness() {
        let temp = tempfile::tempdir().expect("tempdir");
        let operations = 3;
        write_fixture_file(
            &temp.path().join(BULK_DURABLE_FILE),
            bulk_durable_total_bytes(operations).expect("bulk byte count"),
            0xB7,
        )
        .expect("bulk durable fixture");

        let sequence = 7;
        let (elapsed_ns, digest) =
            bulk_durable_write_batch(temp.path(), operations, sequence).expect("bulk batch");
        assert!(elapsed_ns > 0);
        assert_eq!(digest, 3 * 1024 * 1024);

        let witness = bulk_durable_write_witness(
            temp.path(),
            bulk_durable_total_bytes(operations).expect("bulk byte count"),
            Some(bulk_durable_sequence_byte(sequence)),
        )
        .expect("exact final bulk witness");
        assert_eq!(witness.bytes, 3 * 1024 * 1024);
        assert_eq!(
            witness.uniform_byte,
            Some(bulk_durable_sequence_byte(sequence))
        );
        assert_eq!(witness.sha256.len(), 64);
    }

    #[test]
    fn direct_durable_batch_requires_aligned_payload_and_matches_untimed_witness() {
        let (backing, offset) =
            direct_durable_aligned_payload(0xD4).expect("safe direct-I/O payload alignment");
        let payload = &backing[offset..offset + BULK_DURABLE_CHUNK_BYTES];
        assert!(
            (payload.as_ptr() as usize).is_multiple_of(DIRECT_DURABLE_ALIGNMENT),
            "direct payload must satisfy O_DIRECT buffer alignment"
        );
        assert!(payload.iter().all(|byte| *byte == 0xD4));

        let temp = tempfile::tempdir().expect("tempdir");
        let operations = 2;
        write_fixture_file(
            &temp.path().join(DIRECT_DURABLE_FILE),
            bulk_durable_total_bytes(operations).expect("direct byte count"),
            0xB7,
        )
        .expect("direct durable fixture");

        let sequence = 11;
        let (elapsed_ns, digest) = direct_durable_write_batch(temp.path(), operations, sequence)
            .expect("O_DIRECT durable batch");
        assert!(elapsed_ns > 0);
        assert_eq!(digest, 2 * 1024 * 1024);

        let witness = direct_durable_write_witness(
            temp.path(),
            bulk_durable_total_bytes(operations).expect("direct byte count"),
            Some(bulk_durable_sequence_byte(sequence)),
        )
        .expect("exact final direct witness");
        assert_eq!(witness.bytes, 2 * 1024 * 1024);
        assert_eq!(
            witness.uniform_byte,
            Some(bulk_durable_sequence_byte(sequence))
        );
    }

    #[test]
    fn xattr_report_batch_matches_untimed_exact_witness() {
        let temp = tempfile::tempdir().expect("tempdir");
        for name in [XATTR_INLINE_FILE, XATTR_EXTERNAL_FILE, XATTR_MANY_FILE] {
            File::create(temp.path().join(name)).expect("create xattr fixture file");
        }
        xattr::set(
            temp.path().join(XATTR_INLINE_FILE),
            XATTR_INLINE_NAME,
            XATTR_INLINE_VALUE,
        )
        .expect("set inline xattr");
        xattr::set(
            temp.path().join(XATTR_EXTERNAL_FILE),
            XATTR_EXTERNAL_NAME,
            &xattr_external_value(),
        )
        .expect("set external xattr");
        for index in 0..XATTR_MANY_NAMES {
            xattr::set(
                temp.path().join(XATTR_MANY_FILE),
                xattr_many_name(index),
                format!("{index:02}").as_bytes(),
            )
            .expect("set many-list xattr");
        }

        let witness = xattr_witness(temp.path()).expect("exact xattr witness");
        assert_eq!(witness.inline_value_bytes, XATTR_INLINE_VALUE.len());
        assert_eq!(witness.external_value_bytes, XATTR_EXTERNAL_VALUE_BYTES);
        assert_eq!(witness.single_list_names, 1);
        assert_eq!(witness.many_list_names, XATTR_MANY_NAMES);
        assert!(witness.absent_lookup_none);

        // bd-4sull: the phase split must CLOSE and must not change the result.
        {
            let (plain_ns, plain_digest, plain_split) =
                xattr_get_list_report_batch_split(temp.path(), 4, false)
                    .expect("unsplit xattr report");
            assert!(plain_ns > 0);
            assert_eq!(
                plain_split, None,
                "the split must be OFF by default: the banked row was measured without it"
            );

            let (split_ns, split_digest, split) =
                xattr_get_list_report_batch_split(temp.path(), 4, true)
                    .expect("split xattr report");

            let split = split.expect("the split is enabled");
            assert_eq!(
                split_digest, plain_digest,
                "an instrument that changes the result it measures is not an instrument"
            );
            assert_eq!(split.records, 4, "every job must be recorded");

            // Each phase RAN. A bucket that is silently zero would attribute the
            // row's cost to the wrong call while every other assertion passed.
            for (label, ns) in [
                ("get_inline", split.get_inline_ns),
                ("get_external", split.get_external_ns),
                ("get_absent", split.get_absent_ns),
                ("list_single", split.list_single_ns),
                ("list_many", split.list_many_ns),
                ("fold", split.fold_ns),
            ] {
                assert!(ns > 0, "phase {label} recorded no time, so it did not run");
            }

            // CLOSURE: the six buckets tile the timed region, so they must account
            // for essentially all of it. They can never exceed it.
            assert!(
                split.attributed_ns() <= split_ns,
                "attributed {} ns exceeds the measured {split_ns} ns",
                split.attributed_ns()
            );
            let unattributed = split_ns - split.attributed_ns();
            assert!(
                unattributed * 4 <= split_ns,
                "phase split does not close: {unattributed} ns of {split_ns} ns unattributed"
            );
        }

        let (elapsed_ns, first_digest) =
            xattr_get_list_report_batch(temp.path(), 2).expect("first xattr report");
        let (_, second_digest) =
            xattr_get_list_report_batch(temp.path(), 2).expect("second xattr report");
        assert!(elapsed_ns > 0);
        assert_eq!(first_digest, second_digest);
    }

    #[test]
    fn thread_observation_requires_requested_count_in_every_arm() {
        let mut observed = BTreeMap::from([
            (Arm::KernelA, BTreeSet::from([8])),
            (Arm::KernelB, BTreeSet::from([8])),
            (Arm::FuseA, BTreeSet::from([8])),
            (Arm::FuseB, BTreeSet::from([8])),
        ]);
        assert!(worker_thread_observation_is_clear(
            &observed,
            8,
            &FOUR_ARM_SET
        ));
        observed.get_mut(&Arm::KernelB).expect("kernel B").insert(7);
        assert!(!worker_thread_observation_is_clear(
            &observed,
            8,
            &FOUR_ARM_SET
        ));
        observed.insert(Arm::KernelB, BTreeSet::from([8]));
        assert!(!worker_thread_observation_is_clear(
            &observed,
            1,
            &FOUR_ARM_SET
        ));
        observed.remove(&Arm::FuseB);
        assert!(!worker_thread_observation_is_clear(
            &observed,
            8,
            &FOUR_ARM_SET
        ));
    }

    /// A pinning drawn from the CPUs this test process may actually use, so the
    /// batch helpers exercise the real `sched_setaffinity` path anywhere.
    fn test_pinning(threads: usize) -> WorkerPinning {
        let cpus = self_allowed_cpus()
            .expect("read this process's allowed CPUs")
            .into_iter()
            .take(threads)
            .collect::<Vec<_>>();
        WorkerPinning::new(cpus).expect("at least one allowed CPU")
    }

    #[test]
    fn fixed_parallel_workloads_report_eight_worker_tids_on_their_bound_cpus() {
        let pinning = test_pinning(DEFAULT_PARALLEL_THREADS);
        let expected_cpus = pinning.expected_cpus(DEFAULT_PARALLEL_THREADS);
        let temp = tempfile::tempdir().expect("tempdir");
        let parallel_read = temp.path().join("parallel-read");
        fs::create_dir(&parallel_read).expect("parallel read directory");
        for index in 0..DEFAULT_PARALLEL_THREADS {
            write_fixture_file(
                &parallel_read.join(format!("read-{index:06}.bin")),
                PARALLEL_READ_FILE_BYTES,
                index,
            )
            .expect("parallel read fixture");
        }
        let read = parallel_read_batch(temp.path(), DEFAULT_PARALLEL_THREADS, &pinning)
            .expect("parallel read batch");
        assert_eq!(read.observed_worker_threads, Some(DEFAULT_PARALLEL_THREADS));
        assert_eq!(read.observed_worker_cpus, expected_cpus);

        let large_directory = temp.path().join("large-directory");
        fs::create_dir(&large_directory).expect("large directory");
        for index in 0..DEFAULT_PARALLEL_THREADS {
            File::create(large_directory.join(format!("entry-{index:08}")))
                .expect("large-directory fixture entry");
        }
        let readdir = readdir_stat_batch(temp.path(), DEFAULT_PARALLEL_THREADS, &pinning)
            .expect("readdir+stat batch");
        assert_eq!(
            readdir.observed_worker_threads,
            Some(DEFAULT_PARALLEL_THREADS)
        );
        assert_eq!(readdir.observed_worker_cpus, expected_cpus);
    }

    #[test]
    fn parallel_metadata_reset_restores_empty_worker_directories() {
        let temp = tempfile::tempdir().expect("tempdir");
        let parent = temp.path().join("parallel-metadata");
        fs::create_dir(&parent).expect("parallel metadata parent");
        for worker in 0..2 {
            fs::create_dir(parent.join(format!("worker-{worker}"))).expect("worker directory");
        }
        let pinning = test_pinning(2);
        let batch = parallel_metadata_write_batch(temp.path(), 9, 7, 2, &pinning)
            .expect("create metadata batch");
        assert_eq!(batch.observed_worker_threads, Some(2));
        assert_eq!(batch.observed_worker_cpus, pinning.expected_cpus(2));
        assert_eq!(
            fs::read_dir(parent.join("worker-0"))
                .expect("read first worker directory")
                .count(),
            5
        );
        assert_eq!(
            fs::read_dir(parent.join("worker-1"))
                .expect("read second worker directory")
                .count(),
            4
        );
        reset_parallel_metadata_write_batch(temp.path(), 9, 7, 2).expect("reset metadata batch");
        for worker in 0..2 {
            assert_eq!(
                fs::read_dir(parent.join(format!("worker-{worker}")))
                    .expect("read worker directory")
                    .count(),
                0
            );
        }
    }

    #[test]
    fn metadata_work_distribution_preserves_exact_non_divisible_total() {
        let counts = (0..96)
            .map(|worker| worker_operation_count(8192, 96, worker))
            .collect::<Vec<_>>();
        assert_eq!(counts.iter().sum::<usize>(), 8192);
        assert_eq!(counts.iter().filter(|&&count| count == 86).count(), 32);
        assert_eq!(counts.iter().filter(|&&count| count == 85).count(), 64);
    }

    #[test]
    fn bootstrap_null_is_exact_for_identical_pairs() {
        let ratios = vec![0.0; 31];
        let ci = bootstrap_median_ci(&ratios, 7);
        assert_eq!(ci.median.to_bits(), 1.0f64.to_bits());
        assert_eq!(ci.low.to_bits(), 1.0f64.to_bits());
        assert_eq!(ci.high.to_bits(), 1.0f64.to_bits());
        assert!(ci.median_within_null_bias_limit());
        assert!(ci.contains_null());
        assert_eq!(ci.symmetric_spread().to_bits(), 1.0f64.to_bits());
        assert!(null_control_is_clear(ci, 1.025));
    }
    #[test]
    fn ci_straddle_is_telemetry_not_a_null_veto() {
        let ci = BootstrapMedianCi {
            median: 1.009_041,
            low: 1.001_744,
            high: 1.013_361,
        };
        assert!(!ci.contains_null());
        assert!(ci.median_within_null_bias_limit());
        assert!(null_control_is_clear(ci, 1.025));
    }

    #[test]
    fn null_median_two_percent_boundary_is_inclusive() {
        let ci = |median| BootstrapMedianCi {
            median,
            low: 0.99,
            high: 1.01,
        };
        assert!(ci(0.98).median_within_null_bias_limit());
        assert!(ci(1.02).median_within_null_bias_limit());
        assert!(!ci(0.979_999).median_within_null_bias_limit());
        assert!(!ci(1.020_001).median_within_null_bias_limit());
    }

    #[test]
    fn historical_three_row_gate_audit_yields_one_loss_and_no_wins() {
        let rows = [
            (
                BootstrapMedianCi {
                    median: 0.966_904,
                    low: 0.933_998,
                    high: 1.008_743,
                },
                BootstrapMedianCi {
                    median: 0.991_734,
                    low: 0.969_409,
                    high: 1.036_149,
                },
                BootstrapMedianCi {
                    median: 1.203_230,
                    low: 1.162_802,
                    high: 1.239_236,
                },
            ),
            (
                BootstrapMedianCi {
                    median: 1.009_041,
                    low: 1.001_744,
                    high: 1.013_361,
                },
                BootstrapMedianCi {
                    median: 1.000_952,
                    low: 0.995_548,
                    high: 1.008_376,
                },
                BootstrapMedianCi {
                    median: 2.957_531,
                    low: 2.939_013,
                    high: 2.971_326,
                },
            ),
            (
                BootstrapMedianCi {
                    median: 0.990_140,
                    low: 0.975_169,
                    high: 1.009_721,
                },
                BootstrapMedianCi {
                    median: 1.000_955,
                    low: 0.996_572,
                    high: 1.007_587,
                },
                BootstrapMedianCi {
                    median: 4.212_274,
                    low: 4.068_120,
                    high: 4.290_202,
                },
            ),
        ];
        let mut decidable = 0;
        let mut wins = 0;
        let mut losses = 0;
        for (kernel_null, fuse_null, competitive) in rows {
            let admitted = null_control_is_clear(kernel_null, 1.025)
                && null_control_is_clear(fuse_null, 1.025);
            if admitted && clears_twice_null_margin(competitive, kernel_null, fuse_null) {
                decidable += 1;
                if competitive.median < 1.0 {
                    wins += 1;
                } else {
                    losses += 1;
                }
            }
        }
        assert_eq!((decidable, wins, losses), (1, 0, 1));
    }

    #[test]
    fn competitive_ci_must_clear_twice_the_worst_null_log_margin() {
        let kernel_null = BootstrapMedianCi {
            median: 1.0,
            low: 0.99,
            high: 1.01,
        };
        let fuse_null = BootstrapMedianCi {
            median: 1.0,
            low: 0.98,
            high: 1.02,
        };
        let too_close = BootstrapMedianCi {
            median: 1.03,
            low: 1.025,
            high: 1.035,
        };
        let clear = BootstrapMedianCi {
            median: 1.08,
            low: 1.06,
            high: 1.10,
        };
        assert!(!clears_twice_null_margin(too_close, kernel_null, fuse_null));
        assert!(clears_twice_null_margin(clear, kernel_null, fuse_null));
    }

    #[test]
    fn governor_warning_distinguishes_performance_from_dynamic_policy() {
        let mut policy = CpuFrequencyPolicy {
            drivers: BTreeMap::from([(0, "amd-pstate-epp".to_owned())]),
            governors: BTreeMap::from([(0, "performance".to_owned())]),
            energy_performance_preferences: BTreeMap::new(),
        };
        assert!(!policy.governor_warning());
        policy.governors.insert(1, "powersave".to_owned());
        assert!(policy.governor_warning());
    }

    /// A host with no cpufreq interface at all (virtualized) must be able to run
    /// and must SAY so; partial coverage stays a hard error.
    #[test]
    fn frequency_provenance_accepts_an_absent_interface_but_not_partial_coverage() {
        use FrequencyProvenance::{AnySubset, EveryCpu, EveryCpuOrNone};
        assert!(frequency_coverage_allowed("scaling_driver", 4, 4, EveryCpu).is_ok());
        assert!(frequency_coverage_allowed("scaling_driver", 0, 4, EveryCpu).is_err());
        assert!(frequency_coverage_allowed("scaling_driver", 3, 4, EveryCpu).is_err());
        assert!(frequency_coverage_allowed("scaling_driver", 0, 4, EveryCpuOrNone).is_ok());
        assert!(frequency_coverage_allowed("scaling_driver", 4, 4, EveryCpuOrNone).is_ok());
        assert!(frequency_coverage_allowed("scaling_driver", 3, 4, EveryCpuOrNone).is_err());
        assert!(frequency_coverage_allowed("scaling_driver", 1, 4, EveryCpuOrNone).is_err());
        assert!(frequency_coverage_allowed("scaling_driver", 2, 4, AnySubset).is_ok());
        assert!(frequency_coverage_allowed("scaling_driver", 0, 4, AnySubset).is_ok());
        assert!(frequency_coverage_allowed("scaling_driver", 5, 4, AnySubset).is_err());
    }

    #[test]
    fn absent_cpufreq_is_reported_as_unavailable_not_as_a_policy() {
        let policy = CpuFrequencyPolicy {
            drivers: BTreeMap::new(),
            governors: BTreeMap::new(),
            energy_performance_preferences: BTreeMap::new(),
        };
        let json = cpu_frequency_policy_json(&policy);
        assert_eq!(json["distinct_drivers"], "unavailable");
        assert_eq!(json["distinct_governors"], "unavailable");
        assert_eq!(
            json["distinct_energy_performance_preferences"],
            "unavailable"
        );
        // Absence is not a governor claim in either direction: nothing is
        // asserted to be `performance`, and no governor is called wrong.
        assert_eq!(json["governors_by_cpu"], json!({}));
        assert_eq!(json["non_performance_or_mixed_governor_warning"], false);
        assert!(!policy.governor_warning());
    }

    #[test]
    fn crossover_null_cancels_fixed_physical_arm_bias() {
        let logical_a = [100, 120, 100, 120];
        let logical_b = [120, 100, 120, 100];
        let ratios = crossover_log_ratios(&logical_a, &logical_b).expect("crossover ratios");
        assert_eq!(ratios.len(), 1);
        assert!(ratios.iter().all(|ratio| ratio.abs() < 1e-12));
    }

    #[test]
    fn competitive_ratio_uses_both_aa_arms() {
        let samples = TimedSamples {
            values: BTreeMap::from([
                (Arm::KernelA, vec![10, 10, 10, 10]),
                (Arm::KernelB, vec![10, 10, 10, 10]),
                (Arm::FuseA, vec![40, 40, 40, 40]),
                (Arm::FuseB, vec![40, 40, 40, 40]),
            ]),
            physical_values: BTreeMap::new(),
            physical_occupancy_ns: BTreeMap::new(),
            digests: BTreeMap::new(),
            observed_worker_threads: BTreeMap::new(),
            observed_worker_cpus: BTreeMap::new(),
            last_sequence: 0,
        };
        let ratios = competitive_log_ratios(&samples).expect("competitive ratios");
        assert!(ratios.iter().all(|ratio| (ratio.exp() - 4.0).abs() < 1e-12));
    }

    fn candidate_samples(candidate_a: [[u64; 4]; 2], candidate_b: [[u64; 4]; 2]) -> TimedSamples {
        TimedSamples {
            values: BTreeMap::from([
                (Arm::KernelA, vec![10, 10, 10, 10]),
                (Arm::KernelB, vec![10, 10, 10, 10]),
                (Arm::FuseA, candidate_a[0].to_vec()),
                (Arm::FuseB, candidate_a[1].to_vec()),
                (Arm::CandidateBA, candidate_b[0].to_vec()),
                (Arm::CandidateBB, candidate_b[1].to_vec()),
            ]),
            physical_values: BTreeMap::new(),
            physical_occupancy_ns: BTreeMap::new(),
            digests: BTreeMap::new(),
            observed_worker_threads: BTreeMap::new(),
            observed_worker_cpus: BTreeMap::new(),
            last_sequence: 0,
        }
    }

    /// This is the whole reason bd-3tqgc exists: a window effect that scales
    /// every arm of a round must leave the candidate-vs-candidate ratio
    /// untouched, because both candidate configurations ran inside that window.
    /// A cross-window estimator (comparing candidate A's rounds against
    /// candidate B's rounds taken later) would report the window instead.
    #[test]
    fn candidate_ratio_cancels_a_window_effect_that_a_cross_window_estimator_reports() {
        // Rounds 2 and 3 are 20% slower for everything on the host.
        let window = [1.0_f64, 1.0, 1.2, 1.2];
        let scale = |base: u64| -> [u64; 4] {
            let mut scaled = [0_u64; 4];
            for (slot, factor) in scaled.iter_mut().zip(window) {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                {
                    *slot = (base as f64 * factor).round() as u64;
                }
            }
            scaled
        };
        let samples = candidate_samples([scale(1000), scale(1000)], [scale(1100), scale(1100)]);
        let ratios = paired_group_log_ratios(&samples, CANDIDATE_B_ARMS, CANDIDATE_A_ARMS)
            .expect("candidate ratios");
        assert_eq!(ratios.len(), 1);
        assert!(
            (ratios[0].exp() - 1.1).abs() < 1e-9,
            "the 10% candidate effect must survive the window, got {}",
            ratios[0].exp()
        );

        // The same numbers read across windows: candidate A measured in the
        // quiet rounds, candidate B in the slow ones. That is what the current
        // sequential-window practice does, and it reports 1.32 instead of 1.10.
        let candidate_a_quiet = f64::from(1000_u16).ln();
        let candidate_b_slow = f64::from(1320_u16).ln();
        assert!(((candidate_b_slow - candidate_a_quiet).exp() - 1.32).abs() < 1e-9);
    }

    #[test]
    fn candidate_ratio_is_exactly_one_when_both_configurations_are_identical() {
        let arm = [900, 1100, 950, 1050];
        let samples = candidate_samples([arm, arm], [arm, arm]);
        let ratios = paired_group_log_ratios(&samples, CANDIDATE_B_ARMS, CANDIDATE_A_ARMS)
            .expect("candidate ratios");
        assert!(ratios.iter().all(|ratio| ratio.abs() < 1e-12));
        let ci = bootstrap_median_ci(&ratios, 11);
        assert!(candidate_cross_null_is_clear(false, Some(ci), 1.025));
    }

    #[test]
    fn candidate_aa_null_must_land_at_one_but_only_gates_the_identical_case() {
        let drifted = BootstrapMedianCi {
            median: 1.06,
            low: 1.05,
            high: 1.07,
        };
        // Two configurations that are supposed to be identical but measure 6%
        // apart mean the instrument is not measuring the knob.
        assert!(!candidate_cross_null_is_clear(false, Some(drifted), 1.025));
        // The same interval is a legitimate estimate when they do differ.
        assert!(candidate_cross_null_is_clear(true, Some(drifted), 1.025));
        assert!(candidate_cross_null_is_clear(false, None, 1.025));

        // A candidate claim is only decidable once it clears twice the worse of
        // the two CANDIDATE nulls: the kernel null is irrelevant here.
        let tight_null_ci = BootstrapMedianCi {
            median: 1.0,
            low: 0.995,
            high: 1.005,
        };
        let wide_null_ci = BootstrapMedianCi {
            median: 1.0,
            low: 0.99,
            high: 1.01,
        };
        let inside_floor = BootstrapMedianCi {
            median: 1.015,
            low: 1.012,
            high: 1.018,
        };
        let outside_floor = BootstrapMedianCi {
            median: 1.05,
            low: 1.04,
            high: 1.06,
        };
        assert!(!clears_twice_null_margin(
            inside_floor,
            tight_null_ci,
            wide_null_ci
        ));
        assert!(clears_twice_null_margin(
            outside_floor,
            tight_null_ci,
            wide_null_ci
        ));
    }

    #[test]
    fn fsync_defaults_to_192_pairs_and_only_fsync_does_bd_ynqwx() {
        let temp = tempfile::tempdir().expect("tempdir");
        let cli = temp.path().join("ffs-cli");
        fs::write(&cli, b"placeholder").expect("write placeholder candidate");
        let base = || {
            vec![
                "--ffs-cli".to_owned(),
                cli.display().to_string(),
                "--harness-builder".to_owned(),
                "hz1".to_owned(),
                "--candidate-builder".to_owned(),
                "hz2".to_owned(),
                // Mutating workloads require this, so every timed row has exactly
                // one durability boundary; harmless for the read-only rows below.
                "--observation-repeats".to_owned(),
                "1".to_owned(),
            ]
        };

        // The floor applies to the row that measured it.
        let mut fsync = base();
        fsync.extend(["--workload".to_owned(), "fsync-journal-commit".to_owned()]);
        let config = parse_config_args(&fsync)
            .expect("parse fsync invocation")
            .expect("normal invocation");
        assert_eq!(config.workload, Workload::FsyncJournalCommit);
        assert_eq!(config.pairs, 192);

        // 192 must be legal in BOTH schedules, or the floor would be silently
        // rewritten by the six-arm normaliser below.
        assert_eq!(192 % 4, 0);
        assert_eq!(192 % 12, 0);

        // An explicit --pairs always wins: this raises a floor for an unflagged
        // run, it does not overrule an operator who asked for a count.
        let mut explicit = fsync.clone();
        explicit.extend(["--pairs".to_owned(), "96".to_owned()]);
        let config = parse_config_args(&explicit)
            .expect("parse explicit pairs")
            .expect("normal invocation");
        assert_eq!(config.pairs, 96);

        // The six-arm normaliser must leave the floor alone rather than pulling it
        // back down to 36, which would undo the precision it was chosen to buy.
        let mut six_arm = fsync.clone();
        six_arm.extend(["--candidate-b-env".to_owned(), "FFS_ANY_KNOB=0".to_owned()]);
        let config = parse_config_args(&six_arm)
            .expect("parse six-arm fsync")
            .expect("normal invocation");
        assert!(config.compares_candidates());
        assert_eq!(config.pairs, 192);

        // SCOPE, and the reason this test exists as much as the floor does: a peer
        // measured that doubling the pairs made btrfs readdir+stat's FUSE A/A null
        // WORSE and flipped its sign (CreamTrout, 06f76c71a). Pairs do not buy every
        // row, so every other workload must keep the generic default until it has
        // its own measurement saying otherwise.
        for workload in ["readdir-stat-8t", "warm-stat", "create-delete-storm"] {
            let mut other = base();
            other.extend(["--workload".to_owned(), workload.to_owned()]);
            let parsed = parse_config_args(&other);
            assert!(parsed.is_ok(), "parse {workload}: {:?}", parsed.err());
            let config = parsed
                .expect("parse checked just above")
                .expect("normal invocation");
            assert_eq!(config.pairs, 32, "{workload} must keep the generic default");

            let mut other_six = other.clone();
            other_six.extend(["--candidate-b-env".to_owned(), "FFS_ANY_KNOB=0".to_owned()]);
            let parsed = parse_config_args(&other_six);
            assert!(
                parsed.is_ok(),
                "parse six-arm {workload}: {:?}",
                parsed.err()
            );
            let config = parsed
                .expect("parse checked just above")
                .expect("normal invocation");
            assert_eq!(config.pairs, 36, "{workload} must keep the six-arm default");
        }
    }

    #[test]
    fn candidate_comparison_selects_the_six_arm_schedule_and_a_legal_round_count() {
        let temp = tempfile::tempdir().expect("tempdir");
        let cli = temp.path().join("ffs-cli");
        fs::write(&cli, b"placeholder").expect("write placeholder candidate");
        let base = vec![
            "--ffs-cli".to_owned(),
            cli.display().to_string(),
            "--harness-builder".to_owned(),
            "hz1".to_owned(),
            "--candidate-builder".to_owned(),
            "hz2".to_owned(),
        ];

        let banked = parse_config_args(&base)
            .expect("parse banked invocation")
            .expect("normal invocation");
        assert!(!banked.compares_candidates());
        assert_eq!(banked.pairs, 32);
        assert_eq!(measured_arms(banked.compares_candidates()).len(), 4);

        let mut compared = base.clone();
        compared.extend([
            "--candidate-b-env".to_owned(),
            "FFS_D9378_COUNT_MEMOIZED=0".to_owned(),
        ]);
        let config = parse_config_args(&compared)
            .expect("parse candidate comparison")
            .expect("normal invocation");
        assert!(config.compares_candidates());
        assert!(config.candidate_configurations_differ());
        assert_eq!(
            config.arm_env(Arm::CandidateBA),
            [("FFS_D9378_COUNT_MEMOIZED".to_owned(), "0".to_owned())]
        );
        // The first candidate configuration must stay the untouched baseline.
        assert_eq!(config.arm_env(Arm::FuseA), []);
        assert_eq!(config.arm_env(Arm::KernelA), []);
        // The banked default of 32 does not complete the six-arm square.
        assert_eq!(config.pairs, 36);

        let mut null_control = base.clone();
        null_control.push("--candidate-aa".to_owned());
        let control = parse_config_args(&null_control)
            .expect("parse candidate A/A control")
            .expect("normal invocation");
        assert!(control.compares_candidates());
        assert!(!control.candidate_configurations_differ());
        assert_eq!(control.arm_env(Arm::CandidateBA), []);

        // An explicit round count that does not complete the square is refused
        // rather than silently truncated.
        let mut unbalanced = compared.clone();
        unbalanced.extend(["--pairs".to_owned(), "32".to_owned()]);
        let error = parse_config_args(&unbalanced).expect_err("32 rounds cannot balance six arms");
        assert!(error.to_string().contains("multiple of 12"));

        let mut balanced = compared.clone();
        balanced.extend(["--pairs".to_owned(), "24".to_owned()]);
        assert_eq!(
            parse_config_args(&balanced)
                .expect("24 rounds balance six arms")
                .expect("normal invocation")
                .pairs,
            24
        );

        // Only FrankenFS runtime knobs may differ between the arms.
        let mut foreign = base.clone();
        foreign.extend([
            "--candidate-b-env".to_owned(),
            "LD_PRELOAD=/tmp/evil.so".to_owned(),
        ]);
        assert!(parse_config_args(&foreign).is_err());

        let mut malformed = base;
        malformed.extend(["--candidate-b-env".to_owned(), "FFS_NO_VALUE".to_owned()]);
        assert!(parse_config_args(&malformed).is_err());
    }

    fn fuse_mount_for_test(arm: Arm, runtime_knobs: &str) -> MountedArm {
        let child = Command::new("true")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn placeholder daemon");
        MountedArm {
            arm,
            mountpoint: PathBuf::from(format!("/nonexistent/mount/{}", arm.label())),
            image: PathBuf::from(format!("/nonexistent/image/{}", arm.label())),
            mount_info: MountInfo {
                major_minor: "0:0".to_owned(),
                mountpoint: PathBuf::from("/nonexistent"),
                root: "/".to_owned(),
                mount_options: BTreeSet::new(),
                filesystem_type: "fuse".to_owned(),
                source: "frankenfs".to_owned(),
                super_options: BTreeSet::new(),
            },
            loop_device: None,
            backing_mount: None,
            kind: MountedArmKind::Fuse {
                child,
                stdout_log: PathBuf::from("/nonexistent/stdout.log"),
                stderr_log: PathBuf::from("/nonexistent/stderr.log"),
                self_reported_sha256: String::new(),
                proc_exe_sha256: String::new(),
                pgo_profile_sha256: String::new(),
                runtime_knobs: runtime_knobs.to_owned(),
                candidate_env: Vec::new(),
            },
        }
    }

    /// The bd-d9378 failure, reproduced as a test: the env var was set, the ELF
    /// ignored it, and both "arms" ran the identical configuration. A naive
    /// implementation that trusts the harness's intent passes such a run and
    /// publishes a 1.0 as if it had measured something.
    #[test]
    fn candidate_knob_divergence_rejects_arms_that_resolved_the_same_configuration() {
        let counted = "count_memoized_requests=true,fuse_dispatch_workers=0";
        let uncounted = "count_memoized_requests=false,fuse_dispatch_workers=0";
        let diverged = vec![
            fuse_mount_for_test(Arm::FuseA, counted),
            fuse_mount_for_test(Arm::FuseB, counted),
            fuse_mount_for_test(Arm::CandidateBA, uncounted),
            fuse_mount_for_test(Arm::CandidateBB, uncounted),
        ];
        assert_eq!(
            candidate_knob_divergence(&diverged, true).expect("configurations diverged"),
            (counted.to_owned(), uncounted.to_owned())
        );

        let ignored_override = vec![
            fuse_mount_for_test(Arm::FuseA, counted),
            fuse_mount_for_test(Arm::FuseB, counted),
            fuse_mount_for_test(Arm::CandidateBA, counted),
            fuse_mount_for_test(Arm::CandidateBB, counted),
        ];
        let error = candidate_knob_divergence(&ignored_override, true)
            .expect_err("an ELF that ignored the knob must fail the run closed");
        assert!(error.to_string().contains("IDENTICAL runtime knobs"));

        // The A/A control has the opposite requirement.
        candidate_knob_divergence(&ignored_override, false).expect("A/A control agrees");
        assert!(candidate_knob_divergence(&diverged, false).is_err());

        // Replicas of one configuration disagreeing is never acceptable.
        let split_replicas = vec![
            fuse_mount_for_test(Arm::FuseA, counted),
            fuse_mount_for_test(Arm::FuseB, uncounted),
            fuse_mount_for_test(Arm::CandidateBA, uncounted),
            fuse_mount_for_test(Arm::CandidateBB, uncounted),
        ];
        assert!(candidate_knob_divergence(&split_replicas, true).is_err());
    }

    /// bd-087wt: an A/B differing ONLY in the adaptive-spin flag must be
    /// ADMITTED, and the same pair with that field absent must still be REFUSED.
    ///
    /// WHY THIS TEST IS THE POINT OF THE CHANGE. `receive_spin_adaptive` was
    /// added to the mount knob line so the adaptive lever is attestable
    /// in-process. Emitting a field proves nothing on its own — what matters is
    /// that it makes an adaptive-only A/B DIVERGE, because
    /// `candidate_knob_divergence` fails a run closed when the two arms
    /// self-report identical knobs. Before the field existed, both arms of an
    /// adaptive A/B reported the same `receive_spin=<n>` and the run was refused
    /// as a configuration compared against itself.
    ///
    /// This is not pedantry for this particular lever. Adaptive and fixed spin
    /// are EXPECTED to behave identically under a dense request stream — the
    /// bead measured 4.252876x adaptive against 4.281783x fixed — so the wall
    /// numbers cannot discriminate them. A run whose adaptive flag silently
    /// failed to apply would produce exactly those numbers. The knob line is the
    /// only in-process evidence that the daemon actually TOOK the setting, as
    /// opposed to the harness having merely SET it in `candidate_b_env`.
    ///
    /// The second half is the load-bearing one: it reconstructs the pre-fix line
    /// by dropping the field, and asserts the run is refused. Without it, this
    /// test would pass just as well if `receive_spin_adaptive` were a constant.
    #[test]
    fn candidate_knob_divergence_admits_an_adaptive_only_ab_bd_087wt() {
        // Post-fix lines: identical but for the adaptive flag, which is exactly
        // what `--candidate-b-env FFS_FUSE_RECEIVE_SPIN_ADAPTIVE=1` produces.
        let fixed = "receive_spin=2000,receive_spin_adaptive=false,spin_pause=0";
        let adaptive = "receive_spin=2000,receive_spin_adaptive=true,spin_pause=0";
        let diverged = vec![
            fuse_mount_for_test(Arm::FuseA, fixed),
            fuse_mount_for_test(Arm::FuseB, fixed),
            fuse_mount_for_test(Arm::CandidateBA, adaptive),
            fuse_mount_for_test(Arm::CandidateBB, adaptive),
        ];
        assert_eq!(
            candidate_knob_divergence(&diverged, true)
                .expect("an adaptive-only A/B must be admitted once the flag is on the knob line"),
            (fixed.to_owned(), adaptive.to_owned())
        );

        // NEGATIVE HALF: the same A/B as the line looked BEFORE the field was
        // added — spin value only. The two arms are indistinguishable, so the
        // run must fail closed. This is what made the adaptive lever
        // unmeasurable, and it is what the new field fixes.
        let pre_fix = "receive_spin=2000,spin_pause=0";
        let indistinguishable = vec![
            fuse_mount_for_test(Arm::FuseA, pre_fix),
            fuse_mount_for_test(Arm::FuseB, pre_fix),
            fuse_mount_for_test(Arm::CandidateBA, pre_fix),
            fuse_mount_for_test(Arm::CandidateBB, pre_fix),
        ];
        let error = candidate_knob_divergence(&indistinguishable, true).expect_err(
            "without the adaptive field the two arms are identical and the run must be refused",
        );
        assert!(
            error.to_string().contains("IDENTICAL runtime knobs"),
            "unexpected refusal reason: {error}"
        );

        // And the A/A null keeps its opposite requirement for this lever too:
        // identical adaptive settings must AGREE, differing ones must not.
        candidate_knob_divergence(&indistinguishable, false)
            .expect("an A/A null with identical knobs agrees");
        assert!(
            candidate_knob_divergence(&diverged, false).is_err(),
            "an A/A null whose arms differ in the adaptive flag is not a null"
        );
    }

    /// bd-ha71t: an `FFS_FUSE_XATTR_NO_SUPPORT` A/B diverges only because the
    /// RESOLVED suppression state is part of the knob string.
    ///
    /// The negative case is the one that matters and it is specific to this
    /// lever: `auto` is refused whenever the scan cannot prove the image has no
    /// xattrs, so a B arm can carry the env var, mount cleanly, suppress
    /// nothing, and be measured as a lever. Every other knob is identical
    /// between those two arms, so nothing else in this harness can tell them
    /// apart.
    ///
    /// bd-seed-mnt: only the SECOND field of a /proc/self/mounts line is a mount
    /// point.
    ///
    /// The seeding path now reuses its own leftover directory instead of dying on
    /// EEXIST, but refuses when that directory is still MOUNTED -- seeding into a
    /// stale mount would build the fixture in the old filesystem rather than the
    /// image under test. So this predicate decides whether a real run proceeds,
    /// and BOTH of its failure directions are expensive: a false negative seeds
    /// into the wrong filesystem, a false positive refuses every run forever.
    ///
    /// bd-cpu-mhz: /proc/cpuinfo separates key from value with TABS, and the
    /// parser must survive that.
    ///
    /// This is the regression test for a silent provenance failure. The old
    /// parser stripped `[':', ' ']` before trimming whitespace, so the leading
    /// tabs blocked the colon, every parse failed, the map came back EMPTY, and
    /// the per-arm clock fields serialised as `null`. Five banked rows then
    /// recorded "this harness emits no MHz field" — a parse bug reported as a
    /// missing feature, because a null field is indistinguishable from an absent
    /// one when you are reading the output rather than the code.
    ///
    /// The fixture below is the REAL layout, tabs included, taken from this
    /// host: `cpu MHz\t\t: 3423.725`.
    ///
    /// bd-cpu-mhz: the parser must work on THIS host's real /proc/cpuinfo, not
    /// only on a fixture.
    ///
    /// The fixture test proves the parser handles tabs. It does NOT prove the
    /// reader is wired to a file whose format it can actually read, and that is
    /// precisely the gap the original bug lived in: `cpu_mhz()` compiled, ran,
    /// returned an empty map on every real invocation for the life of the
    /// feature, and nothing failed. A fixture written by the same person who
    /// wrote the parser tends to encode the same assumption; the kernel does not.
    ///
    /// So this reads the real file. It is skipped rather than failed where
    /// /proc/cpuinfo does not exist or carries no `cpu MHz` line, because both
    /// are legitimate elsewhere (containers, non-x86, some VMs) and a test that
    /// failed there would be reporting the platform rather than the code.
    ///
    /// bd-cpu-mhz: a per-ARM clock summary attributes a spread that the merged
    /// figure can only report.
    ///
    /// This is the shape of the real observation it exists to resolve. On btrfs
    /// readdir+stat the placement spread was 3.0049x (1429.008-4294.087 MHz),
    /// and only the FUSE arm's A/A null failed while the kernel arm's was tight
    /// at 1.006896. The union summary is identical whether the parked core
    /// belonged to the fuse arm or the driver arm, so it cannot distinguish the
    /// hypothesis from its opposite. Splitting by arm can.
    #[test]
    fn cpu_mhz_summary_attributes_a_spread_to_one_arm_bd_cpu_mhz() {
        // One arm on boosted cores, the other holding a core parked at the floor.
        let mhz: BTreeMap<usize, f64> = [
            (8, 4294.087),
            (9, 4290.0),
            (24, 1429.008), // the parked core
            (25, 4294.087),
        ]
        .into_iter()
        .collect();

        let driver: BTreeSet<usize> = [8, 9].into_iter().collect();
        let fuse: BTreeSet<usize> = [24, 25].into_iter().collect();
        let union: BTreeSet<usize> = driver.union(&fuse).copied().collect();

        let (_, _, _, driver_spread) = cpu_mhz_summary(&mhz, &driver).expect("driver summary");
        let (_, _, _, fuse_spread) = cpu_mhz_summary(&mhz, &fuse).expect("fuse summary");
        let (_, _, _, union_spread) = cpu_mhz_summary(&mhz, &union).expect("union summary");

        assert!(
            driver_spread < 1.01,
            "driver arm is evenly clocked: {driver_spread}"
        );
        assert!(
            fuse_spread > 2.9,
            "fuse arm holds the parked core: {fuse_spread}"
        );

        // THE POINT: the union cannot tell these apart. It reports the same
        // ~3x whichever arm owns the parked core, so a run that only records the
        // union can note a spread but never attribute it.
        assert!(
            (union_spread - fuse_spread).abs() < 1e-6,
            "the union is dominated by the worst arm and so is indistinguishable \
             from it: union {union_spread}, fuse {fuse_spread}"
        );
        let swapped_driver: BTreeSet<usize> = [24, 25].into_iter().collect();
        let (_, _, _, swapped_spread) =
            cpu_mhz_summary(&mhz, &swapped_driver).expect("swapped summary");
        assert!(
            (swapped_spread - fuse_spread).abs() < 1e-6,
            "swapping which ARM owns the parked core leaves the union unchanged, \
             which is precisely why the union cannot answer the question"
        );

        // An empty arm set yields None rather than a degenerate 1.0 spread: a
        // missing arm must not read as a perfectly-clocked one.
        assert!(cpu_mhz_summary(&mhz, &BTreeSet::new()).is_none());
    }
    #[test]
    fn cpu_mhz_reads_this_host_bd_cpu_mhz() {
        let Ok(raw) = std::fs::read_to_string("/proc/cpuinfo") else {
            return; // no procfs here; nothing to assert about this host
        };
        if !raw.to_ascii_lowercase().contains("cpu mhz") {
            return; // this CPU does not report a clock; not a parser failure
        }

        let mhz = cpu_mhz();
        assert!(
            !mhz.is_empty(),
            "/proc/cpuinfo advertises `cpu MHz` but cpu_mhz() parsed nothing. That \
             empty map is the exact signature of the tab-parsing bug: it makes \
             cpu_mhz_summary return None and every per-arm clock field serialise \
             as null, which reads as a missing feature rather than a defect."
        );
        assert!(
            mhz.values().all(|v| *v > 0.0),
            "a 0 MHz core would make the max/min spread infinite: {mhz:?}"
        );
    }
    #[test]
    fn parse_cpu_mhz_handles_tab_separated_cpuinfo_bd_cpu_mhz() {
        let raw = "processor\t: 0\n\
                   model name\t: AMD Ryzen Threadripper PRO 5975WX 32-Cores\n\
                   cpu MHz\t\t: 3423.725\n\
                   \n\
                   processor\t: 1\n\
                   cpu MHz\t\t: 1429.000\n";

        let mhz = parse_cpu_mhz(raw);
        assert_eq!(mhz.len(), 2, "both processors parsed: {mhz:?}");
        assert!((mhz[&0] - 3423.725).abs() < 1e-6, "{mhz:?}");
        assert!((mhz[&1] - 1429.0).abs() < 1e-6, "{mhz:?}");

        // The failure mode itself: a non-empty cpuinfo that yields NOTHING is the
        // signature of this bug, so pin that a well-formed input never does.
        assert!(
            !parse_cpu_mhz(raw).is_empty(),
            "a populated cpuinfo must never parse to an empty map"
        );

        // Space-separated input must keep working too — the fix must not trade
        // one separator for the other.
        let spaced = "processor : 3\ncpu MHz : 4292.0\n";
        let mhz = parse_cpu_mhz(spaced);
        assert!((mhz[&3] - 4292.0).abs() < 1e-6, "{mhz:?}");

        // A `cpu MHz` line before any `processor` line has no CPU to attach to
        // and must be dropped rather than mis-attributed to CPU 0.
        assert!(parse_cpu_mhz("cpu MHz\t\t: 3000.0\n").is_empty());

        // Garbage values are skipped, not defaulted to zero: a 0 MHz core would
        // make the max/min spread infinite and poison the summary.
        assert!(parse_cpu_mhz("processor\t: 0\ncpu MHz\t\t: n/a\n").is_empty());
    }

    /// bd-guard-resample: each arm keeps its OWN busy ceiling, and a clean sample
    /// is still required.
    ///
    /// The resample loop only changes how many chances the host gets to present a
    /// clean sample; it must not change what "clean" means. The driver ceiling is
    /// 0.20 and the FUSE ceiling is 0.35, and collapsing them either way is a real
    /// failure: one direction refuses runs that should proceed, the other admits a
    /// busy DRIVER core, which is the arm the timing is most sensitive to because
    /// the timed region includes its directory fsyncs.
    ///
    /// bd-parked-core: eligibility still wins, and among eligible cores the
    /// FASTEST is preferred rather than the least busy.
    ///
    /// The fixture is the situation actually measured: a core parked at the
    /// 1429 MHz floor is perfectly idle, and the old key -- ascending busy --
    /// ranked it FIRST. A run that placed the btrfs FUSE arm there reported
    /// fuse_over_kernel_median=1.181157 against 1.095278-1.106491 on normally
    /// clocked arms, 7.8% of pure frequency error.
    #[test]
    fn rank_placement_candidate_prefers_clocked_over_parked_bd_parked_core() {
        let clock: BTreeMap<usize, f64> = [
            (4, 1429.0),  // parked, perfectly idle
            (8, 4290.0),  // boosted, slightly busier but still eligible
            (12, 4295.0), // boosted and busy: OVER the limit
        ]
        .into_iter()
        .collect();
        let limit = 0.20;

        let parked = rank_placement_candidate(4, 0.00, &clock, limit);
        let clocked = rank_placement_candidate(8, 0.10, &clock, limit);
        let busy = rank_placement_candidate(12, 0.90, &clock, limit);

        assert!(
            clocked < parked,
            "a 4290 MHz core at 10% busy must outrank a 1429 MHz core at 0% busy: \
             {clocked:?} vs {parked:?}"
        );

        // ELIGIBILITY IS UNCHANGED AND STILL DOMINATES. The fastest core in the
        // set is also the busiest, and it must still lose to both eligible ones —
        // otherwise this change would have traded a slow arm for a contended one.
        assert!(
            parked < busy,
            "an over-limit core loses to every eligible core"
        );
        assert!(clocked < busy);

        // A missing clock reading sorts as if parked, never as if fast: an
        // unknown must not win a tie-break it might not deserve.
        let unknown = rank_placement_candidate(99, 0.00, &clock, limit);
        assert!(
            clocked < unknown,
            "unknown clock must not outrank a known-fast core"
        );

        // Ties in clock fall back to CPU index, so the choice stays deterministic
        // run to run — the property the incumbent-preference fix depends on.
        let same_a = rank_placement_candidate(8, 0.05, &clock, limit);
        let same_b = rank_placement_candidate(8, 0.05, &clock, limit);
        assert_eq!(same_a, same_b);
    }
    #[test]
    fn guard_offender_applies_each_arms_own_limit_bd_guard_resample() {
        let driver_guard: BTreeSet<usize> = [4, 36].into_iter().collect();
        let fuse_guard: BTreeSet<usize> = [8, 40].into_iter().collect();

        let clear: BTreeMap<usize, f64> = [(4, 0.01), (36, 0.02), (8, 0.30), (40, 0.10)]
            .into_iter()
            .collect();
        assert!(
            guard_offender(&clear, &driver_guard, &fuse_guard, 0.20, 0.35).is_none(),
            "cpu8 at 0.30 is under the FUSE ceiling of 0.35 and must pass"
        );

        // The same 0.30 on a DRIVER guard cpu must FAIL: it is over 0.20.
        let busy_driver: BTreeMap<usize, f64> = [(4, 0.30), (36, 0.02), (8, 0.30), (40, 0.10)]
            .into_iter()
            .collect();
        let offender = guard_offender(&busy_driver, &driver_guard, &fuse_guard, 0.20, 0.35)
            .expect("a driver guard over its limit must be reported");
        assert!(offender.contains("driver guard cpu4"), "{offender}");
        assert!(offender.contains("30.0%"), "{offender}");

        // A FUSE guard over its own, higher ceiling.
        let busy_fuse: BTreeMap<usize, f64> = [(4, 0.01), (36, 0.02), (8, 0.40), (40, 0.10)]
            .into_iter()
            .collect();
        let offender = guard_offender(&busy_fuse, &driver_guard, &fuse_guard, 0.20, 0.35)
            .expect("a FUSE guard over its limit must be reported");
        assert!(offender.contains("FUSE cpu8"), "{offender}");

        // A guard CPU missing from the sample is a failure, not a pass: an absent
        // reading must never be treated as a quiet one.
        let missing: BTreeMap<usize, f64> =
            [(4, 0.01), (8, 0.30), (40, 0.10)].into_iter().collect();
        let offender = guard_offender(&missing, &driver_guard, &fuse_guard, 0.20, 0.35)
            .expect("a missing guard cpu must be reported");
        assert!(offender.contains("cpu36"), "{offender}");
        assert!(offender.contains("disappeared"), "{offender}");

        // Exactly at the limit passes: the check is `>`, and a core sitting
        // precisely at the ceiling was always admitted before the resample loop.
        let at_limit: BTreeMap<usize, f64> = [(4, 0.20), (36, 0.20), (8, 0.35), (40, 0.35)]
            .into_iter()
            .collect();
        assert!(guard_offender(&at_limit, &driver_guard, &fuse_guard, 0.20, 0.35).is_none());
    }
    #[test]
    fn path_is_mounted_matches_only_the_mount_point_field_bd_seed_mnt() {
        let mounts = concat!(
            "/dev/loop7 /data/tmp/frankenfs-mounted-kernel/scratch/images/seed-mnt ext4 rw 0 0\n",
            "proc /proc proc rw,nosuid 0 0\n",
        );
        let mounted =
            std::path::Path::new("/data/tmp/frankenfs-mounted-kernel/scratch/images/seed-mnt");
        assert!(path_is_mounted(mounts, mounted));

        // Not mounted: the same tree, a different directory.
        assert!(!path_is_mounted(
            mounts,
            std::path::Path::new("/data/tmp/frankenfs-mounted-kernel/scratch/images"),
        ));

        // FALSE POSITIVES, the direction that would refuse every run. The path
        // appears in the line, but never as the mount-point field.
        let as_device = "/data/tmp/frankenfs-mounted-kernel/scratch/images/seed-mnt /mnt/elsewhere ext4 rw 0 0\n";
        assert!(
            !path_is_mounted(as_device, mounted),
            "appearing as the SOURCE device is not being mounted"
        );
        let in_options = "/dev/loop7 /mnt/other ext4 rw,subvol=/data/tmp/frankenfs-mounted-kernel/scratch/images/seed-mnt 0 0\n";
        assert!(
            !path_is_mounted(in_options, mounted),
            "appearing inside an option string is not being mounted"
        );

        // A prefix must not match: seed-mnt2 is a different directory.
        let sibling =
            "/dev/loop7 /data/tmp/frankenfs-mounted-kernel/scratch/images/seed-mnt2 ext4 rw 0 0\n";
        assert!(!path_is_mounted(sibling, mounted));

        // Empty input is not a mount, and must not panic: /proc/self/mounts is
        // read with unwrap_or_default, so this is the read-failure path.
        assert!(!path_is_mounted("", mounted));
    }
    #[test]
    fn xattr_suppression_divergence_needs_the_resolved_state_bd_ha71t() {
        let base = "count_memoized_requests=true,fuse_dispatch_workers=0";
        let off = format!("{base},xattr_suppression=refused,xattr_setting=off");
        let active = format!("{base},xattr_suppression=active,xattr_setting=auto");
        let refused = format!("{base},xattr_suppression=refused,xattr_setting=auto");

        let fired = vec![
            fuse_mount_for_test(Arm::FuseA, &off),
            fuse_mount_for_test(Arm::FuseB, &off),
            fuse_mount_for_test(Arm::CandidateBA, &active),
            fuse_mount_for_test(Arm::CandidateBB, &active),
        ];
        assert_eq!(
            candidate_knob_divergence(&fired, true).expect("an ACTIVE suppression diverges"),
            (off.clone(), active)
        );
        // The costume case: the knob was requested and REFUSED. It still
        // diverges from the off arm -- the two really are different states, and
        // the harness must not pretend otherwise -- so the protection is that
        // the string says `refused` and lands in the banked row for a human and
        // for `perf_ledger_preflight.py` to read.
        let costume = vec![
            fuse_mount_for_test(Arm::FuseA, &off),
            fuse_mount_for_test(Arm::FuseB, &off),
            fuse_mount_for_test(Arm::CandidateBA, &refused),
            fuse_mount_for_test(Arm::CandidateBB, &refused),
        ];
        let (_, reported) =
            candidate_knob_divergence(&costume, true).expect("refused still differs from off");
        assert!(
            reported.contains("xattr_suppression=refused"),
            "a refused arm must be banked as refused, not as a lever: {reported}"
        );

        // Without the resolved state folded in, both arms are byte-identical and
        // the run fails closed blaming the ELF. This is the regression the fold
        // exists to prevent.
        let unfolded = vec![
            fuse_mount_for_test(Arm::FuseA, base),
            fuse_mount_for_test(Arm::FuseB, base),
            fuse_mount_for_test(Arm::CandidateBA, base),
            fuse_mount_for_test(Arm::CandidateBB, base),
        ];
        assert!(candidate_knob_divergence(&unfolded, true).is_err());
    }

    /// bd-plkzd: the htree control must accept a real indexed dump and reject
    /// the exact string `mke2fs -d` fixtures produce.
    ///
    /// Both samples are verbatim debugfs 1.47.2 output captured while
    /// reproducing `create_base_image`'s ext4 path at 32,768 entries — the
    /// linear one is what the comparator was silently measuring.
    #[test]
    fn htree_dump_discriminates_indexed_from_linear_directories_bd_plkzd() {
        let linear = "debugfs 1.47.2 (1-Jan-2025)\nhtree_dump: Not a hash-indexed directory\n";
        assert!(
            !htree_dump_reports_indexed(linear),
            "an unindexed directory must FAIL the control — this exact output is what \
             `mke2fs -d` produces and what went unnoticed"
        );

        let indexed = "debugfs 1.47.2 (1-Jan-2025)\nRoot node dump:\n\t Reserved zero: 0\n\t \
                       Hash Version: 1\n\t Info length: 8\n\t Indirect levels: 1\n";
        assert!(
            htree_dump_reports_indexed(indexed),
            "a genuinely hash-indexed directory must PASS"
        );

        // Empty / missing output is a failure, not a pass: a control that treats
        // "debugfs said nothing" as success is not a control at all.
        assert!(!htree_dump_reports_indexed(""));
        assert!(!htree_dump_reports_indexed("debugfs: command not found\n"));
    }

    /// bd-bt2dy: the during-run external-load policy, calibrated on the two REAL
    /// windows that motivated it rather than on invented numbers. Both figure sets
    /// are the harness's own `pre_measurement_cpu_busy` from the reports of
    /// 2026-08-08: the contended window (a peer's build) and the quiet one whose
    /// re-run confirmed the btrfs parallel-read win.
    /// bd-arm-contention: OUR OWN arms are measured too, separately, and do NOT gate.
    ///
    /// franken_numpy confirmed its own arm slows the incumbent it is measured against,
    /// and that an A/A null cannot catch it — an A/A compares an arm against ITSELF,
    /// so a bias hitting both halves cancels exactly. This harness had the same blind
    /// spot: the witness measures busy-ness OFF the placement set, and the placement
    /// set is every CPU our own arms run on.
    ///
    /// Two properties are pinned. The on-placement mean is RECORDED, so
    /// "the run was quiet" can be told apart from "quiet apart from ourselves". And it
    /// does NOT affect the verdict — the external check stays the gate. Gating on it
    /// would be a new refusal criterion smuggled in as a diagnostic.
    /// bd-cpu-mhz: a QUIET window is a DOWNCLOCKED window on this host.
    ///
    /// The report recorded the frequency POLICY and never the observed frequency, so
    /// no banked row can be re-examined for frequency effects after the fact.
    ///
    /// The number that makes it material is the CROSS-CORE spread, measured here:
    /// 3111.7-3917.5 MHz at loadavg 68 and 3363.1-4242.4 MHz at loadavg 17, a ~1.26x
    /// spread across cores at a single instant in both. Two arms on different cores can
    /// therefore differ by more than the worst row's entire unexplained dispersion
    /// (13.14% over eight clean-null runs), which is why `spread` is reported and not
    /// just the mean.
    ///
    /// The DIRECTION of any load-to-frequency effect is deliberately not asserted: the
    /// two readings above disagree with a third-party observation, and single
    /// instantaneous samples cannot settle it.
    /// bd-cpu-mhz: an ALL-CORE spread measures how much of the machine is asleep, not
    /// how unequally the two arms were clocked.
    ///
    /// Measured on this host, and it inverted my own framing:
    ///   loadavg 63.8  ->  every core 3864.9-3868.0 MHz, spread 1.001x
    ///   loadavg 26.9  ->  cores 1429.0-4287.7 MHz,       spread 3.001x
    /// The 3x at LOW load is idle cores parked at the 1429 MHz floor while active ones
    /// boost — not two working cores differing. Under sustained load the whole machine
    /// converges to a uniform clock, which is the opposite of the intuition that a busy
    /// host is a thermally messy one.
    ///
    /// So the all-core figure must not be read as ratio error. What can corrupt a ratio
    /// is the spread over the cores the ARMS occupy, which is why the summary takes a
    /// CPU set and why both figures are reported.
    /// bd-client-core-distinctness: 8 threads on 8 cores must be distinguishable from
    /// 8 threads on 4 cores, because both were measured and neither was recorded.
    ///
    /// Client placement backfills from the SIBLING set when it cannot find enough quiet
    /// distinct cores. That trade is correct — refusing rather than degrading would mean
    /// never measuring on a busy host — but it was silent. Audited over 13 clean-null
    /// runs of the worst row: ZERO achieved 8-on-8; ten got 7 cores, two got 6, one got
    /// 4. On this box cpu N and cpu N+32 are SMT siblings.
    ///
    /// The pair (cores, shared) is what a later analysis needs: `cores` says how much
    /// parallelism the client really had, `shared` says how many threads were paying for
    /// it, and a row carrying neither cannot be compared to one that had a different mix.
    /// The host's physical cores, as distinct thread-sibling sets, ascending.
    ///
    /// Reads the sysfs CPU list rather than counting from zero: CPU ids are not
    /// required to be contiguous, and a host with offline CPUs has gaps.
    fn host_physical_cores() -> Vec<BTreeSet<usize>> {
        let mut cores: BTreeSet<BTreeSet<usize>> = BTreeSet::new();
        let Ok(entries) = fs::read_dir("/sys/devices/system/cpu") else {
            return Vec::new();
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(index) = name.strip_prefix("cpu") else {
                continue;
            };
            if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(cpu) = index.parse::<usize>() else {
                continue;
            };
            // Not every cpuN directory has topology (offline CPUs do not), and a
            // host without it simply contributes no cores.
            if let Ok(siblings) = thread_siblings(cpu) {
                cores.insert(siblings);
            }
        }
        cores.into_iter().collect()
    }

    /// bd-client-core-distinctness: 8-on-8 and 8-on-4 must be distinguishable.
    ///
    /// bd-rzbjk: the cases are DERIVED from this host's topology rather than
    /// naming CPU indices. The previous form hard-coded
    /// `[10, 11, 12, 14, 42, 43, 44, 46]` and resolved them through real sysfs, so
    /// it could only pass on thinkstation1 and died with a bare
    /// `No such file or directory` on every rch worker — which made `-p
    /// ffs-harness` permanently red on the offload path and trained readers to
    /// treat a FAILED line as normal.
    ///
    /// Two halves, and they are treated differently on purpose.
    ///
    /// The distinct-core half is PORTABLE and always asserted: any host with 8
    /// cores can express it, so there is no excuse for skipping it anywhere.
    ///
    /// The 8-on-4 half needs SMT. A host without it — rch worker `vmi1152480`
    /// reports 0 SMT cores — cannot express the case at all, so the test says so
    /// on stderr and declines that half rather than failing. Failing would keep
    /// `-p ffs-harness` red on the offload path forever, which teaches readers to
    /// scroll past a FAILED line, and that is how a real regression gets waved
    /// through. Declining a half whose precondition is absent, while still
    /// asserting the half that is not, is not "passing by doing nothing".
    ///
    /// A host that HAS 4 SMT cores exercises everything; thinkstation1 does.
    #[test]
    fn physical_core_occupancy_separates_8_on_8_from_8_on_4_bd_client_core_distinctness() {
        let cores = host_physical_cores();
        assert!(!cores.is_empty(), "sysfs must expose at least one core");

        // N threads on N distinct cores: nothing shared. N is eight where the
        // host has eight cores; smaller hosts (a GitHub runner exposes two)
        // assert the same property at their own width instead of failing on a
        // precondition the code under test has nothing to do with.
        let width = cores.len().min(8);
        if width < 8 {
            eprintln!(
                "bd-client-core-distinctness: host exposes {} physical cores; the \
                 distinct-core half runs {width}-on-{width} instead of 8-on-8",
                cores.len()
            );
        }
        let ideal: BTreeSet<usize> = cores
            .iter()
            .take(width)
            .filter_map(|core| core.iter().next().copied())
            .collect();
        assert_eq!(
            ideal.len(),
            width,
            "one CPU from each of {width} distinct cores"
        );
        let (seen, shared) = physical_core_occupancy(&ideal).expect("occupancy");
        assert_eq!(seen, width, "{width} distinct cores");
        assert_eq!(shared, 0, "no thread shares a core with another");

        // The worst case actually observed: 8 threads on 4 cores, every one paired.
        //
        // This half needs SMT and a host without it cannot express the case at
        // all — rch worker `vmi1152480` reports 0 SMT cores. Refusing to run it
        // there is correct; FAILING there is not, because it would leave
        // `-p ffs-harness` permanently red on the offload path, which is the
        // condition bd-rzbjk exists to remove. The portable half above has
        // already run and asserted by this point, so this is not a test that
        // passes by doing nothing.
        let smt: Vec<&BTreeSet<usize>> = cores.iter().filter(|core| core.len() >= 2).collect();
        if smt.len() < 4 {
            eprintln!(
                "bd-rzbjk: NOT EXERCISED — host exposes {} SMT cores and the 8-on-4 \
                 case needs 4. The distinct-core half above did run. A machine with \
                 SMT disabled cannot express this by construction.",
                smt.len()
            );
            return;
        }
        let worst: BTreeSet<usize> = smt
            .iter()
            .take(4)
            .flat_map(|core| core.iter().take(2).copied())
            .collect();
        assert_eq!(worst.len(), 8, "four sibling pairs are eight CPUs");
        let (seen, shared) = physical_core_occupancy(&worst).expect("occupancy");
        assert_eq!(seen, 4, "four sibling pairs occupy four cores");
        assert_eq!(
            shared, 8,
            "all eight threads share a core with another thread"
        );

        // The common case: one sibling pair, so 7 cores and 2 shared threads.
        let pair = smt[0];
        let mut typical: BTreeSet<usize> = pair.iter().take(2).copied().collect();
        for core in &cores {
            if typical.len() == 8 {
                break;
            }
            if core == pair {
                continue;
            }
            if let Some(cpu) = core.iter().next() {
                typical.insert(*cpu);
            }
        }
        assert_eq!(
            typical.len(),
            8,
            "one pair plus six singletons is eight CPUs"
        );
        let (seen, shared) = physical_core_occupancy(&typical).expect("occupancy");
        assert_eq!(
            seen, 7,
            "one sibling pair means eight cpus occupy seven cores"
        );
        assert_eq!(shared, 2, "exactly the two members of that pair are shared");
    }

    #[test]
    fn placement_subset_spread_differs_from_all_core_spread_bd_cpu_mhz() {
        // Two busy arm cores clocked alike, plus parked idle cores.
        let mhz: BTreeMap<usize, f64> = [
            (0, 3900.0),
            (1, 3905.0), // arm cores, working
            (2, 1429.0),
            (3, 1429.0),
            (4, 1429.0), // idle, parked at the floor
        ]
        .into_iter()
        .collect();

        let all: BTreeSet<usize> = mhz.keys().copied().collect();
        let (_, _, _, all_spread) = cpu_mhz_summary(&mhz, &all).expect("all-core");
        assert!(
            all_spread > 2.7,
            "the all-core spread is dominated by parked idle cores; it was {all_spread}"
        );

        let arms: BTreeSet<usize> = [0, 1].into_iter().collect();
        let (_, _, _, arm_spread) = cpu_mhz_summary(&mhz, &arms).expect("placement");
        assert!(
            arm_spread < 1.01,
            "the ARMS were clocked within 0.2% of each other; reporting the all-core \
             {all_spread}x as this run's frequency error would be wrong by a factor of \
             nearly three"
        );
    }

    #[test]
    fn cpu_mhz_summary_reports_the_cross_core_spread_bd_cpu_mhz() {
        let mhz: BTreeMap<usize, f64> = [(0, 3111.0), (1, 3917.0), (2, 3500.0), (9, 1429.0)]
            .into_iter()
            .collect();

        // Only the requested CPUs are summarised — an arm is placed on a subset.
        let two: BTreeSet<usize> = [0, 1].into_iter().collect();
        let (min, max, mean, spread) = cpu_mhz_summary(&mhz, &two).expect("summary");
        assert!((min - 3111.0).abs() < 1e-6);
        assert!((max - 3917.0).abs() < 1e-6);
        assert!((mean - 3514.0).abs() < 1e-6);
        assert!(
            (spread - 3917.0 / 3111.0).abs() < 1e-6,
            "spread is max/min — the ratio error two arms on different cores would see"
        );

        // A downclocked core drags the spread far past the row's whole dispersion.
        let with_slow: BTreeSet<usize> = [1, 9].into_iter().collect();
        let (_, _, _, wide) = cpu_mhz_summary(&mhz, &with_slow).expect("summary");
        assert!(
            wide > 2.7,
            "a heavily downclocked core against a boosted one is a large spread; a row \
             that does not record this cannot rule frequency out as the cause of its \
             dispersion. The fixture values here are illustrative, NOT measured limits \
             for this host — the observed range measured here is 3111-4242 MHz"
        );

        // CPUs with no reading must not fabricate one.
        let missing: BTreeSet<usize> = std::iter::once(42).collect();
        assert!(
            cpu_mhz_summary(&mhz, &missing).is_none(),
            "absent readings yield None, never a defaulted zero"
        );
    }

    /// Iowait is not what the busy-gate cases exercise. An empty map leaves both
    /// iowait peaks at zero and every busy-derived assertion unchanged, which is
    /// what makes the call-site update above a no-op for those tests.
    fn no_iowait() -> BTreeMap<usize, f64> {
        BTreeMap::new()
    }

    /// iowait is RECORDED on both sides of the placement split, and does NOT gate.
    ///
    /// Both halves matter and the second is the load-bearing one. `CpuTicks::idle`
    /// counts iowait as idle, so a host pinned on its disk queue produces busy
    /// fractions near zero and sails through the external-load gate. This test
    /// pins that as the DELIBERATE current behaviour rather than an oversight: if
    /// someone later makes iowait gate, `clean()` here flips and they are forced
    /// to notice they changed admission semantics under every banked row.
    #[test]
    fn iowait_is_recorded_on_both_sides_and_does_not_gate() {
        let placement: BTreeSet<usize> = [0, 1].into_iter().collect();

        // A host doing nothing but waiting on I/O: CPUs are not busy, which is
        // precisely why the busy map cannot see this.
        let idle_busy: BTreeMap<usize, f64> = (0..64).map(|c| (c, 0.02)).collect();

        // Our own arms blocked on I/O.
        let mut on_placement_io: BTreeMap<usize, f64> = (0..64).map(|c| (c, 0.0)).collect();
        on_placement_io.insert(0, 0.90);
        on_placement_io.insert(1, 0.80);

        let mut ours = ExternalLoadWitness::default();
        ours.observe(
            &idle_busy,
            &on_placement_io,
            &placement,
            MAX_EXTERNAL_BUSY_CPUS,
        );
        assert!(
            (ours.peak_placement_mean_iowait - 0.85).abs() < 1e-9,
            "our arms' iowait must be recorded; got {}",
            ours.peak_placement_mean_iowait
        );
        assert!(
            ours.peak_mean_iowait < 1e-9,
            "off-placement CPUs were not waiting; got {}",
            ours.peak_mean_iowait
        );

        // An off-placement I/O storm — four CPUs deep in iowait, none of them busy.
        let mut off_placement_io: BTreeMap<usize, f64> = (0..64).map(|c| (c, 0.0)).collect();
        for cpu in [20, 21, 22, 23] {
            off_placement_io.insert(cpu, 0.90);
        }
        let mut storm = ExternalLoadWitness::default();
        for _ in 0..10 {
            storm.observe(
                &idle_busy,
                &off_placement_io,
                &placement,
                MAX_EXTERNAL_BUSY_CPUS,
            );
        }
        assert!(
            storm.peak_mean_iowait > 0.0,
            "an off-placement I/O storm must be recorded"
        );
        assert_eq!(
            storm.max_busy_cpus, 0,
            "the storm is invisible to the BUSY fractions — that is the gap these \
             fields exist to close"
        );
        assert!(
            storm.clean(),
            "iowait must NOT gate: this run is refused only if someone changed \
             admission semantics, which is exactly what this assertion is here to catch"
        );
    }

    #[test]
    fn placement_busy_is_recorded_separately_and_does_not_gate_bd_arm_contention() {
        let placement: BTreeSet<usize> = [0, 1].into_iter().collect();
        let mut witness = ExternalLoadWitness::default();

        // Our own arms saturated; everything else idle.
        let busy: BTreeMap<usize, f64> = [(0, 0.99), (1, 0.97), (2, 0.01), (3, 0.00)]
            .into_iter()
            .collect();
        witness.observe(&busy, &no_iowait(), &placement, MAX_EXTERNAL_BUSY_CPUS);

        assert!(
            witness.peak_placement_mean_busy > 0.9,
            "our own arms' load must be RECORDED; it was {}",
            witness.peak_placement_mean_busy
        );
        assert!(
            witness.peak_mean_busy < 0.1,
            "off-placement stays low — the external witness is unaffected by our arms"
        );
        assert!(
            witness.clean(),
            "our own saturation must NOT flip the verdict; the external check is the \
             gate and this is evidence. A diagnostic that refuses runs is a gate."
        );
    }

    /// bd-d5pdz: the relaxed busy-CPU limit must NOT extend into an I/O storm.
    ///
    /// Measured 2026-09-01. A real fleet window at loadavg **731** produced
    /// busy-CPU counts indistinguishable from a quiet one — p50 `2`, max `8`
    /// against quiet's p50 `2`, max `5` — because the load was D-state and iowait
    /// counts as IDLE in every busy fraction here. Relaxing the limit from `2` to
    /// `4` admitted those windows (contended fraction 0.325 -> 0.050). The scoping
    /// holds such samples to the old limit.
    ///
    /// The third assertion is the one that makes this safe to land without
    /// re-running a banked row: the scoping can only WITHHOLD the new tolerance,
    /// never refuse a sample the pre-relaxation code admitted.
    #[test]
    fn io_storm_samples_keep_the_pre_relaxation_limit_bd_d5pdz() {
        let placement: BTreeSet<usize> = (0..8).collect();
        let quiet_io: BTreeMap<usize, f64> = (0..64).map(|c| (c, 0.004)).collect();
        let storm_io: BTreeMap<usize, f64> = (0..64).map(|c| (c, 0.90)).collect();

        // Exactly at the relaxed limit, and so over the storm limit.
        let mut busy: BTreeMap<usize, f64> = (0..64).map(|c| (c, 0.02)).collect();
        for cpu in 20..20 + MAX_EXTERNAL_BUSY_CPUS {
            busy.insert(cpu, 0.8);
        }

        let mut calm = ExternalLoadWitness::default();
        for _ in 0..20 {
            calm.observe(&busy, &quiet_io, &placement, MAX_EXTERNAL_BUSY_CPUS);
        }
        assert!(
            calm.clean(),
            "at the relaxed limit with no storm, the run must be admitted — this is \
             the whole point of the recalibration"
        );
        assert_eq!(calm.io_storm_samples, 0, "no sample here is a storm");
        assert_eq!(calm.max_busy_cpus, MAX_EXTERNAL_BUSY_CPUS);
        assert!(
            calm.max_busy_cpus > MAX_EXTERNAL_BUSY_CPUS_UNDER_IO_STORM,
            "the observed quiet sample must exceed the stricter storm limit"
        );

        let mut storm = ExternalLoadWitness::default();
        for _ in 0..20 {
            storm.observe(&busy, &storm_io, &placement, MAX_EXTERNAL_BUSY_CPUS);
        }
        assert_eq!(storm.io_storm_samples, 20, "every sample here is a storm");
        assert!(
            !storm.clean(),
            "the SAME busy shape during an I/O storm must keep the pre-relaxation \
             limit and refuse"
        );

        // The safety property: a sample the OLD limit admitted is still admitted,
        // storm or not. Nothing that used to pass can start failing.
        let mut at_old_limit: BTreeMap<usize, f64> = (0..64).map(|c| (c, 0.02)).collect();
        for cpu in 20..20 + MAX_EXTERNAL_BUSY_CPUS_UNDER_IO_STORM {
            at_old_limit.insert(cpu, 0.8);
        }
        let mut never_stricter = ExternalLoadWitness::default();
        for _ in 0..20 {
            never_stricter.observe(&at_old_limit, &storm_io, &placement, MAX_EXTERNAL_BUSY_CPUS);
        }
        assert!(
            never_stricter.clean(),
            "the storm scoping must never refuse what the pre-relaxation gate admitted"
        );
    }

    /// Device utilisation is RECORDED on the witness and cannot change a verdict.
    ///
    /// The companion to `iowait_is_recorded_on_both_sides_and_does_not_gate`, and
    /// it exists for the same reason: bd-xhl2g decided that device utilisation is
    /// the field that actually tracks I/O contention, and simultaneously decided
    /// NOT to gate on it, because no measurement yet shows a saturated queue moving
    /// a ratio. Flipping it to a gate makes this test fail and forces whoever does
    /// it to produce that measurement first.
    ///
    /// The second half pins the finding that motivated the field at all: a witness
    /// fed a PINNED device and quiet CPUs must still come back clean, because
    /// nothing about the device reaches `clean()`.
    #[test]
    fn device_io_is_recorded_and_does_not_gate_bd_xhl2g() {
        let placement: BTreeSet<usize> = (0..8).collect();
        let quiet_busy: BTreeMap<usize, f64> = (0..64).map(|c| (c, 0.02)).collect();
        // The measured blind spot: dm-0 pinned, iowait inside the quiet range.
        let quiet_iowait: BTreeMap<usize, f64> = (0..64).map(|c| (c, 0.020_425)).collect();
        let pinned: BTreeMap<String, f64> =
            [("dm-0".to_string(), 0.99), ("nvme0n1".to_string(), 0.80)]
                .into_iter()
                .collect();

        let mut w = ExternalLoadWitness::default();
        for _ in 0..20 {
            w.observe(
                &quiet_busy,
                &quiet_iowait,
                &placement,
                MAX_EXTERNAL_BUSY_CPUS,
            );
            w.observe_device_io(&pinned);
        }

        assert_eq!(w.device_samples, 20, "every sample must be recorded");
        assert_eq!(
            w.busiest_device.as_deref(),
            Some("dm-0"),
            "the peak must name the device that carried it, not just the number"
        );
        assert!(
            (w.peak_device_io_fraction - 0.99).abs() < 1e-9,
            "peak device utilisation must survive to the report, got {}",
            w.peak_device_io_fraction
        );
        assert_eq!(
            w.io_storm_samples, 0,
            "0.020425 is BELOW the storm threshold — this is the bd-xhl2g finding, \
             a device at 0.99 utilisation that the iowait scoping cannot see"
        );
        assert!(
            w.clean(),
            "device utilisation must not refuse a run: it is evidence. Turning it \
             into a gate is a NEW refusal criterion that would retroactively split \
             the bank — see bd-xhl2g before changing this"
        );

        // The SUSTAINED figure, which is a different statistic from the peak and
        // the one that actually separates (bd-cljvq). Every sample here is 0.99,
        // so peak and mean coincide; the case that matters is the next block.
        let (mean, by_mean) = w.mean_device_io();
        assert!(
            (mean - 0.99).abs() < 1e-9,
            "sustained utilisation of a constantly-pinned device must equal the \
             per-sample value, got {mean}"
        );
        assert_eq!(by_mean.as_deref(), Some("dm-0"));

        // ONE stalled second in a 40-sample window: the peak reads 1.0 and the
        // mean stays low. This is the organic window bd-cljvq recorded (peak
        // 1.0000, window average 0.0707) and it is the whole reason both figures
        // are kept — a gate on the peak alone would refuse this, and a quiet box
        // was measured to peak as high as 0.529 on its own.
        let mut bursty = ExternalLoadWitness::default();
        let idle: BTreeMap<String, f64> = std::iter::once(("dm-0".to_string(), 0.02)).collect();
        let pinned_second: BTreeMap<String, f64> =
            std::iter::once(("dm-0".to_string(), 1.0)).collect();
        for i in 0..40 {
            bursty.observe_device_io(if i == 17 { &pinned_second } else { &idle });
        }
        assert!(
            (bursty.peak_device_io_fraction - 1.0).abs() < 1e-9,
            "the burst must be visible in the peak"
        );
        let (bursty_mean, _) = bursty.mean_device_io();
        assert!(
            bursty_mean < 0.05,
            "one pinned second in 40 must NOT look like sustained pressure, got \
             {bursty_mean}"
        );

        // Absence must be distinguishable from a measured quiet.
        let mut blind = ExternalLoadWitness::default();
        for _ in 0..20 {
            blind.observe(
                &quiet_busy,
                &quiet_iowait,
                &placement,
                MAX_EXTERNAL_BUSY_CPUS,
            );
            blind.observe_device_io(&BTreeMap::new());
        }
        assert_eq!(
            blind.device_samples, 0,
            "a host whose diskstats never read must report 0 samples, so a reader \
             cannot mistake an unmeasured device for an idle one"
        );
        assert_eq!(blind.peak_device_io_fraction, 0.0);
        assert!(blind.busiest_device.is_none());
        assert_eq!(
            blind.mean_device_io(),
            (0.0, None),
            "with no device samples the sustained figure must be absence, not zero \
             pressure"
        );
    }

    #[test]
    fn external_load_policy_separates_the_two_real_windows_bd_bt2dy() {
        let placement: BTreeSet<usize> = [0, 1, 2, 3, 4, 5, 6, 7, 32, 33, 34, 35, 36, 37, 38, 39]
            .into_iter()
            .collect();

        // Contended: five off-placement CPUs above 0.2, one pinned at 1.000.
        let mut contended: BTreeMap<usize, f64> = BTreeMap::new();
        for cpu in 0..64 {
            contended.insert(cpu, 0.01);
        }
        for (cpu, load) in [(16, 1.000), (19, 0.61), (48, 0.44), (51, 0.33), (54, 0.26)] {
            contended.insert(cpu, load);
        }

        // Quiet: nothing off-placement above 0.170.
        let mut quiet: BTreeMap<usize, f64> = BTreeMap::new();
        for cpu in 0..64 {
            quiet.insert(cpu, 0.02);
        }
        quiet.insert(16, 0.170);
        quiet.insert(19, 0.09);

        assert_eq!(
            external_busy_cpu_count(&contended, &placement, EXTERNAL_BUSY_CPU_FRACTION),
            5,
            "the contended window's five loaded off-placement CPUs must all be seen"
        );
        assert_eq!(
            external_busy_cpu_count(&quiet, &placement, EXTERNAL_BUSY_CPU_FRACTION),
            0,
            "the quiet window's worst off-placement CPU (0.170) sits below the 0.25 limit, \
             so a quiet run must not be refused"
        );

        // Load ON the placement CPUs is the pre-run gate's business, not this one:
        // the bench itself saturates them, so counting them would refuse every run.
        let mut bench_running: BTreeMap<usize, f64> = BTreeMap::new();
        for cpu in 0..64 {
            bench_running.insert(cpu, 0.01);
        }
        for cpu in &placement {
            bench_running.insert(*cpu, 1.0);
        }
        assert_eq!(
            external_busy_cpu_count(&bench_running, &placement, EXTERNAL_BUSY_CPU_FRACTION),
            0,
            "a fully busy placement set is the bench doing its job and must never count \
             as external load"
        );
    }

    /// bd-bt2dy: the witness accepts a clean run and refuses a SUSTAINED-contended
    /// one. (An earlier version refused on a single sample; see the
    /// transient-versus-sustained test below for why that was wrong.)
    #[test]
    fn external_load_witness_fails_closed_on_sustained_contention_bd_bt2dy() {
        let placement: BTreeSet<usize> = (0..8).collect();
        let mut busy_quiet: BTreeMap<usize, f64> = (0..64).map(|c| (c, 0.02)).collect();
        busy_quiet.insert(3, 0.99); // placement CPU: the bench, ignored
        // Contended means "over the limit", so build the fixture RELATIVE to the
        // limit. Hard-coding a count here silently stops testing anything the day
        // the threshold is recalibrated (bd-d5pdz moved it from 2 to 8).
        let loaded_cpus = MAX_EXTERNAL_BUSY_CPUS + 4;
        let mut busy_loaded: BTreeMap<usize, f64> = (0..64).map(|c| (c, 0.02)).collect();
        for cpu in 20..20 + loaded_cpus {
            busy_loaded.insert(cpu, 0.8);
        }

        let mut clean = ExternalLoadWitness::default();
        for _ in 0..10 {
            clean.observe(
                &busy_quiet,
                &no_iowait(),
                &placement,
                MAX_EXTERNAL_BUSY_CPUS,
            );
        }
        assert!(clean.clean());
        assert_eq!(clean.samples, 10);
        assert_eq!(clean.max_busy_cpus, 0);

        // Sustained contention refuses: the synthetic negative test's shape.
        let mut sustained = ExternalLoadWitness::default();
        for _ in 0..23 {
            sustained.observe(
                &busy_loaded,
                &no_iowait(),
                &placement,
                MAX_EXTERNAL_BUSY_CPUS,
            );
        }
        assert!(
            !sustained.clean(),
            "100% contended samples must refuse the run"
        );
        assert_eq!(sustained.over_limit_samples, 23);
        assert_eq!(sustained.max_consecutive_over_limit, 23);
        assert_eq!(sustained.max_busy_cpus, loaded_cpus);
        assert!(sustained.peak_mean_busy > 0.0);

        // Exactly at the limit is permitted: two busy off-placement CPUs is the
        // documented tolerance for ordinary background daemons.
        let mut at_limit: BTreeMap<usize, f64> = (0..64).map(|c| (c, 0.02)).collect();
        for cpu in 30..30 + MAX_EXTERNAL_BUSY_CPUS {
            at_limit.insert(cpu, 0.9);
        }
        let mut edge = ExternalLoadWitness::default();
        edge.observe(&at_limit, &no_iowait(), &placement, MAX_EXTERNAL_BUSY_CPUS);
        assert!(
            edge.clean(),
            "exactly MAX_EXTERNAL_BUSY_CPUS busy CPUs is AT the limit, not over it"
        );
    }

    /// bd-bt2dy: the SUSTAINED-versus-TRANSIENT correction, pinned against the
    /// three real datasets that produced it.
    ///
    /// The first version of this gate refused on a single contended sample, and it
    /// was measured wrong within the hour: it rejected two consecutive warm-stat
    /// runs on an idle box, on 2 of 71 and 1 of 70 samples respectively, with no
    /// co-tenant present — just ordinary background churn across 60 watched CPUs.
    /// A median-of-32-pairs crossover absorbs a perturbation touching a couple of
    /// pairs; sustained load biases every pair. This test holds that line.
    #[test]
    fn external_load_tolerates_transient_blips_but_not_sustained_load_bd_bt2dy() {
        let placement: BTreeSet<usize> = (0..4).collect();
        let quiet: BTreeMap<usize, f64> = (0..64).map(|c| (c, 0.02)).collect();
        let mut loaded: BTreeMap<usize, f64> = (0..64).map(|c| (c, 0.02)).collect();
        for cpu in 16..16 + MAX_EXTERNAL_BUSY_CPUS + 4 {
            loaded.insert(cpu, 1.0);
        }

        // Replay a run's contended/total counts with the contended samples spread
        // out, which is what the quiet box actually produced — background churn,
        // not a burst.
        let replay = |over: usize, total: usize| -> ExternalLoadWitness {
            let mut w = ExternalLoadWitness::default();
            let stride = total.checked_div(over).unwrap_or(total + 1);
            for i in 0..total {
                if over > 0 && i % stride == 0 && w.over_limit_samples < over {
                    w.observe(&loaded, &no_iowait(), &placement, MAX_EXTERNAL_BUSY_CPUS);
                } else {
                    w.observe(&quiet, &no_iowait(), &placement, MAX_EXTERNAL_BUSY_CPUS);
                }
            }
            w
        };

        // warm-stat run 1: 2 of 71 = 2.8%. It was REFUSED by the first version;
        // it must pass now. This assertion is the whole point of the correction.
        let r1 = replay(2, 71);
        assert_eq!(r1.over_limit_samples, 2);
        assert!(
            r1.clean(),
            "2 of 71 scattered contended samples on an idle box must not refuse a run"
        );

        // warm-stat run 2: 1 of 70 = 1.4%.
        assert!(replay(1, 70).clean(), "1 of 70 must not refuse a run");

        // The synthetic negative test: 23 of 23 = 100%, must still refuse.
        assert!(
            !replay(23, 23).clean(),
            "sustained contention must still refuse"
        );

        // The fraction boundary, both sides.
        assert!(replay(10, 100).clean(), "10% is the limit, not over it");
        assert!(!replay(11, 100).clean(), "11% exceeds the fraction limit");

        // A dense burst refuses even when the fraction is small: three consecutive
        // contended samples is 3% of a 100-sample run — under the fraction limit —
        // but is a real event rather than sampling noise.
        let mut burst = ExternalLoadWitness::default();
        for i in 0..100 {
            if (40..43).contains(&i) {
                burst.observe(&loaded, &no_iowait(), &placement, MAX_EXTERNAL_BUSY_CPUS);
            } else {
                burst.observe(&quiet, &no_iowait(), &placement, MAX_EXTERNAL_BUSY_CPUS);
            }
        }
        assert_eq!(burst.max_consecutive_over_limit, 3);
        assert!(burst.contended_fraction() < MAX_CONTENDED_SAMPLE_FRACTION);
        assert!(
            !burst.clean(),
            "3 consecutive contended samples must refuse even at 3% of the run"
        );
    }

    /// bd-c5210: every workload whose fixture directory `mke2fs -d` would bake in
    /// must be seeded through the mount instead, and no other workload may be.
    /// The list is the whole finding — it came from measuring each fixture shape
    /// (scripts/cmp_fixture_audit.sh), not from reading the code.
    #[test]
    fn only_the_indexable_fixture_directories_are_seeded_through_the_mount_bd_c5210() {
        assert_eq!(
            SeededFixture::for_workload(Workload::ReaddirStat8),
            Some(SeededFixture::LargeDirectory)
        );
        // Both parallel-read variants share one fixture, so both must be covered;
        // the cold-cache arm is the one where an unindexed lookup becomes real I/O.
        assert_eq!(
            SeededFixture::for_workload(Workload::ParallelRead8),
            Some(SeededFixture::ParallelRead)
        );
        assert_eq!(
            SeededFixture::for_workload(Workload::ParallelRead8ColdCache),
            Some(SeededFixture::ParallelRead)
        );

        // The rest are clean for a reason, not by luck: parallel-metadata-write and
        // create-delete-storm bake EMPTY directories and create through the mount at
        // measure time; warm-stat adds no directory; fsync plus both durable rows
        // are one file each at the fixture root; xattr is three files at the root,
        // measured unindexed on BOTH construction paths (the audit's negative control).
        for workload in [
            Workload::WarmStat,
            Workload::RandRead4k,
            Workload::RandRead4kColdCache,
            Workload::ParallelMetadataWrite,
            Workload::CreateDeleteStorm,
            Workload::FsyncJournalCommit,
            Workload::BulkDurableWrite,
            Workload::DirectDurableWrite,
            Workload::XattrGetListReport,
        ] {
            assert_eq!(
                SeededFixture::for_workload(workload),
                None,
                "{workload:?} has no directory that mke2fs -d could leave unindexed; \
                 seeding it through a mount would add a mount for nothing"
            );
        }

        assert_eq!(SeededFixture::LargeDirectory.dir_name(), "large-directory");
        assert_eq!(SeededFixture::ParallelRead.dir_name(), "parallel-read");
    }

    /// bd-c5210: moving the parallel-read files from `mke2fs -d` to the mount must
    /// not change a single byte of their contents. `parallel_read_batch` folds them
    /// into a digest that four-arm parity compares, so a payload drift here would
    /// surface as a parity failure rather than as anything legible.
    #[test]
    fn seeding_parallel_read_through_the_mount_writes_the_same_bytes_as_before_bd_c5210() {
        let temp = tempfile::tempdir().expect("tempdir");
        let seeded = temp.path().join("seeded");
        let baked = temp.path().join("baked");
        fs::create_dir(&seeded).expect("seeded dir");
        fs::create_dir(&baked).expect("baked dir");

        for index in [0_usize, 1, 7, 255] {
            SeededFixture::ParallelRead
                .create_entry(&seeded, index)
                .expect("seed one parallel-read file through the fixture factory");
            // The pre-bd-c5210 call, verbatim from the old create_fixture_tree arm.
            write_fixture_file(
                &baked.join(format!("read-{index:06}.bin")),
                PARALLEL_READ_FILE_BYTES,
                index,
            )
            .expect("bake one parallel-read file the old way");

            let name = format!("read-{index:06}.bin");
            let from_seed = fs::read(seeded.join(&name)).expect("read seeded file");
            let from_bake = fs::read(baked.join(&name)).expect("read baked file");
            assert_eq!(
                from_seed.len(),
                PARALLEL_READ_FILE_BYTES,
                "the seeded file must keep its size"
            );
            assert_eq!(
                from_seed, from_bake,
                "seeded and baked payloads must be byte-identical for file {index}"
            );
        }

        // And the names must still be what the workload's readdir + sort expects.
        let mut names: Vec<String> = fs::read_dir(&seeded)
            .expect("list seeded dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "read-000000.bin".to_owned(),
                "read-000001.bin".to_owned(),
                "read-000007.bin".to_owned(),
                "read-000255.bin".to_owned(),
            ]
        );
    }

    #[test]
    fn mount_self_report_requires_the_effective_runtime_knob_line() {
        let temp = tempfile::tempdir().expect("tempdir");
        let sha = "a".repeat(64);
        let pgo = "b".repeat(64);
        let complete = temp.path().join("complete.log");
        fs::write(
            &complete,
            format!(
                "mount_bench_evidence,binary_sha256={sha}\n\
                 mount_build_profile,pgo_profile_sha256={pgo}\n\
                 mount_candidate_knobs,count_memoized_requests=true,fuse_dispatch_workers=0\n\
                 mount_candidate_xattr,xattr_suppression=refused,xattr_setting=off\n"
            ),
        )
        .expect("write mount log");
        let report = parse_mount_self_report(&complete, true, false).expect("parse self report");
        assert_eq!(report.identity.binary_sha256, sha);
        // bd-ha71t: the RESOLVED xattr state is folded into the knob string, so a
        // candidate-vs-candidate run can tell an ACTIVE suppression from a
        // REFUSED one. This fixture gained that line when the fold landed; a
        // complete log without it is now the "ELF too old" case, covered below.
        assert_eq!(
            report.runtime_knobs,
            "count_memoized_requests=true,fuse_dispatch_workers=0,\
             xattr_suppression=refused,xattr_setting=off"
        );

        // An ELF too old to report its effective knobs cannot be an arm of a
        // candidate comparison, so the run fails at mount rather than at
        // publication.
        let legacy = temp.path().join("legacy.log");
        fs::write(
            &legacy,
            format!(
                "mount_bench_evidence,binary_sha256={sha}\n\
                 mount_build_profile,pgo_profile_sha256={pgo}\n"
            ),
        )
        .expect("write legacy mount log");
        assert!(parse_mount_self_report(&legacy, true, false).is_err());

        // A single-configuration run has no knob divergence to prove, so it may
        // re-measure a historical ELF — and records the absence verbatim rather
        // than a knob list it never observed.
        let tolerated =
            parse_mount_self_report(&legacy, false, false).expect("parse legacy self report");
        assert_eq!(tolerated.runtime_knobs, UNREPORTED_RUNTIME_KNOBS);
        assert_ne!(UNREPORTED_RUNTIME_KNOBS, "");
        assert!(!UNREPORTED_RUNTIME_KNOBS.contains('='));

        let non_pgo = temp.path().join("non-pgo.log");
        fs::write(
            &non_pgo,
            format!(
                "mount_bench_evidence,binary_sha256={sha}\nmount_build_profile,pgo_profile_sha256={NON_PGO_PROFILE_SENTINEL}\nmount_candidate_knobs,count_memoized_requests=true\n"
            ),
        )
        .expect("write non-PGO mount log");
        assert!(parse_mount_self_report(&non_pgo, false, false).is_err());
        let non_pgo_report =
            parse_mount_self_report(&non_pgo, false, true).expect("allow explicit non-PGO mode");
        assert_eq!(
            non_pgo_report.identity.pgo_profile_sha256,
            NON_PGO_PROFILE_SENTINEL
        );

        // Tolerating absence must not tolerate ambiguity: two disagreeing knob
        // lines is a broken log under either requirement.
        let ambiguous = temp.path().join("ambiguous.log");
        fs::write(
            &ambiguous,
            format!(
                "mount_bench_evidence,binary_sha256={sha}\n\
                 mount_build_profile,pgo_profile_sha256={pgo}\n\
                 mount_candidate_knobs,count_memoized_requests=true\n\
                 mount_candidate_knobs,count_memoized_requests=false\n"
            ),
        )
        .expect("write ambiguous mount log");
        assert!(parse_mount_self_report(&ambiguous, false, false).is_err());
        assert!(parse_mount_self_report(&ambiguous, true, false).is_err());
    }

    /// bd-fhb53: a counter an older daemon does not emit must read NULL, not zero.
    ///
    /// The report is what a later analysis joins across runs, so what it omits is
    /// invisible and what it defaults is worse than invisible. `handler_total`
    /// bounds the work the `*_dispatch_nanos` counters CANNOT see — measured at
    /// 59.2%-98.8% of daemon CPU — so a report carrying dispatch while silently
    /// zeroing handler_total lets a reader compute a daemon share that is a lower
    /// bound while looking complete. That is the bd-i353e defect one layer up.
    ///
    /// Both directions are pinned: an OLD daemon line yields None for every newer
    /// counter, and a NEW line yields the real values. Backward compatibility must
    /// not be bought by inventing measurements.
    #[test]
    fn older_daemon_counters_parse_as_none_not_zero_bd_fhb53() {
        let temp = tempfile::tempdir().expect("tempdir");

        // An ELF predating the mutation/other/handler counters.
        let old_log = temp.path().join("old.log");
        fs::write(
            &old_log,
            "mount_dispatch_metrics,filesystem=btrfs,getattr_dispatch_count=20,getattr_dispatch_nanos=200,getxattr_dispatch_count=4,getxattr_request_count=9,getxattr_dispatch_nanos=40,lookup_dispatch_count=8,lookup_dispatch_nanos=800,readdir_dispatch_count=2,readdir_dispatch_nanos=20\n",
        )
        .expect("write old log");
        let old = parse_mount_dispatch_metrics(&old_log, FilesystemKind::Btrfs)
            .expect("parse old metrics")
            .expect("old metrics reported");
        assert_eq!(old.getattr_dispatch_count, 20, "the old fields still parse");
        assert_eq!(
            old.handler_total_nanos, None,
            "a counter the ELF never emitted must be None; zero here would be a \
             measurement this daemon never made"
        );
        assert_eq!(old.mutation_dispatch_count, None);
        assert_eq!(old.other_dispatch_count, None);

        // A current ELF emitting all of them.
        let new_log = temp.path().join("new.log");
        fs::write(
            &new_log,
            "mount_dispatch_metrics,filesystem=btrfs,getattr_dispatch_count=20,getattr_dispatch_nanos=200,getxattr_dispatch_count=4,getxattr_request_count=9,getxattr_dispatch_nanos=40,lookup_dispatch_count=8,lookup_dispatch_nanos=800,readdir_dispatch_count=2,readdir_dispatch_nanos=20,mutation_dispatch_count=15,mutation_dispatch_nanos=105,other_dispatch_count=11,other_dispatch_nanos=77,handler_total_count=7,handler_total_nanos=4242\n",
        )
        .expect("write new log");
        let new = parse_mount_dispatch_metrics(&new_log, FilesystemKind::Btrfs)
            .expect("parse new metrics")
            .expect("new metrics reported");
        assert_eq!(new.handler_total_nanos, Some(4242));
        assert_eq!(new.handler_total_count, Some(7));
        assert_eq!(new.mutation_dispatch_count, Some(15));
        assert_eq!(new.other_dispatch_count, Some(11));

        // And a genuine zero is distinguishable from absence.
        let zero_log = temp.path().join("zero.log");
        fs::write(
            &zero_log,
            "mount_dispatch_metrics,filesystem=btrfs,getattr_dispatch_count=20,getattr_dispatch_nanos=200,getxattr_dispatch_count=4,getxattr_request_count=9,getxattr_dispatch_nanos=40,lookup_dispatch_count=8,lookup_dispatch_nanos=800,readdir_dispatch_count=2,readdir_dispatch_nanos=20,handler_total_count=0,handler_total_nanos=0\n",
        )
        .expect("write zero log");
        let zero = parse_mount_dispatch_metrics(&zero_log, FilesystemKind::Btrfs)
            .expect("parse zero metrics")
            .expect("zero metrics reported");
        assert_eq!(
            zero.handler_total_nanos,
            Some(0),
            "a REPORTED zero is Some(0) — distinguishable from the None above, which \
             is the whole point of the Option"
        );
    }

    #[test]
    fn mount_dispatch_metrics_are_parsed_per_filesystem_arm_bd_fhb53() {
        let temp = tempfile::tempdir().expect("tempdir");
        let log = temp.path().join("mount.log");
        fs::write(
            &log,
            "mount_dispatch_metrics,filesystem=btrfs,getattr_dispatch_count=20,getattr_dispatch_nanos=200,getxattr_dispatch_count=4,getxattr_request_count=9,getxattr_dispatch_nanos=40,lookup_dispatch_count=8,lookup_dispatch_nanos=800,readdir_dispatch_count=2,readdir_dispatch_nanos=20\n",
        )
        .expect("write mount log");

        let metrics = parse_mount_dispatch_metrics(&log, FilesystemKind::Btrfs)
            .expect("parse dispatch metrics")
            .expect("metrics reported");
        assert_eq!(metrics.getattr_dispatch_count, 20);
        assert_eq!(metrics.getxattr_request_count, 9);
        assert_eq!(metrics.getxattr_dispatch_nanos, 40);
        assert_eq!(metrics.lookup_dispatch_count, 8);
        assert_eq!(metrics.lookup_dispatch_nanos, 800);
        assert_eq!(metrics.readdir_dispatch_count, 2);
        assert!(parse_mount_dispatch_metrics(&log, FilesystemKind::Ext4).is_err());

        fs::write(
            &log,
            "mount_dispatch_metrics,filesystem=btrfs,getattr_dispatch_count=20\n",
        )
        .expect("overwrite incomplete mount log");
        assert!(parse_mount_dispatch_metrics(&log, FilesystemKind::Btrfs).is_err());
    }

    /// An ELF that predates lookup timing must not be silently accepted with a
    /// zero for name resolution: the btrfs readdir+stat attribution would then
    /// read as "no inode-resolution cost" when the truth is "not measured"
    /// (bd-zpc3q).
    #[test]
    fn mount_dispatch_metrics_reject_a_line_without_lookup_timing_bd_zpc3q() {
        let temp = tempfile::tempdir().expect("tempdir");
        let log = temp.path().join("mount.log");
        fs::write(
            &log,
            "mount_dispatch_metrics,filesystem=btrfs,getattr_dispatch_count=20,getattr_dispatch_nanos=200,getxattr_dispatch_count=4,getxattr_request_count=9,getxattr_dispatch_nanos=40,readdir_dispatch_count=2,readdir_dispatch_nanos=20\n",
        )
        .expect("write pre-lookup mount log");
        assert!(parse_mount_dispatch_metrics(&log, FilesystemKind::Btrfs).is_err());
    }

    /// The sentinel must fail an A/B on its own, independently of the mount-time
    /// gate — two historical daemons both reporting "unreported" are identical,
    /// not different, so they can never masquerade as a divergent A/B.
    #[test]
    fn unreported_knobs_cannot_pass_a_candidate_comparison() {
        let mounts = vec![
            fuse_mount_for_test(Arm::FuseA, UNREPORTED_RUNTIME_KNOBS),
            fuse_mount_for_test(Arm::FuseB, UNREPORTED_RUNTIME_KNOBS),
            fuse_mount_for_test(Arm::CandidateBA, UNREPORTED_RUNTIME_KNOBS),
            fuse_mount_for_test(Arm::CandidateBB, UNREPORTED_RUNTIME_KNOBS),
        ];
        assert!(candidate_knob_divergence(&mounts, true).is_err());
    }

    #[test]
    fn parse_reference_arm_flag_enables_six_arm_three_way_comparison_bd_risyk() {
        let temp = tempfile::tempdir().expect("tempdir");
        let fake_cli = temp.path().join("ffs-cli");
        fs::write(&fake_cli, b"stub").expect("write stub ffs-cli");
        let base = vec![
            "--ffs-cli".to_owned(),
            fake_cli.display().to_string(),
            "--harness-builder".to_owned(),
            "test-worker".to_owned(),
            "--candidate-builder".to_owned(),
            "test-worker".to_owned(),
        ];

        for (flag_val, expected) in [
            ("passthrough", ReferenceArm::Passthrough),
            ("null", ReferenceArm::Null),
        ] {
            let mut args = base.clone();
            args.extend(["--reference-arm".to_owned(), flag_val.to_owned()]);
            let config = parse_config_args(&args)
                .expect("parse --reference-arm")
                .expect("normal invocation");
            assert!(config.compares_candidates());
            assert!(config.candidate_configurations_differ());
            assert_eq!(config.reference_arm(), Some(expected));
            assert_eq!(config.pairs, 36);
            assert_eq!(measured_arms(config.compares_candidates()).len(), 6);
        }

        let mut conflict = base.clone();
        conflict.extend([
            "--candidate-aa".to_owned(),
            "--reference-arm".to_owned(),
            "passthrough".to_owned(),
        ]);
        let err = parse_config_args(&conflict)
            .expect_err("--candidate-aa must conflict with --reference-arm");
        assert!(err.to_string().contains("conflicts with --candidate-aa"));

        let mut invalid = base;
        invalid.extend(["--reference-arm".to_owned(), "bogus".to_owned()]);
        assert!(parse_config_args(&invalid).is_err());
    }

    #[test]
    fn auto_unmount_for_candidate_env_respects_last_io_uring_override_bd_jlkk8() {
        assert_eq!(auto_unmount_for_candidate_env(&[]), "0");
        assert_eq!(
            auto_unmount_for_candidate_env(&[("FFS_FUSE_IO_URING".to_owned(), "1".to_owned())]),
            "1"
        );
        assert_eq!(
            auto_unmount_for_candidate_env(&[("FFS_FUSE_IO_URING".to_owned(), "0".to_owned())]),
            "0"
        );
        // Last assignment wins (matching POSIX/Rust Command::env semantics).
        assert_eq!(
            auto_unmount_for_candidate_env(&[
                ("FFS_FUSE_IO_URING".to_owned(), "1".to_owned()),
                ("FFS_FUSE_IO_URING".to_owned(), "0".to_owned()),
            ]),
            "0"
        );
        assert_eq!(
            auto_unmount_for_candidate_env(&[
                ("FFS_FUSE_IO_URING".to_owned(), "0".to_owned()),
                ("FFS_FUSE_IO_URING".to_owned(), "true".to_owned()),
            ]),
            "1"
        );
    }

    #[test]
    fn three_way_paired_log_ratios_decompose_ffs_over_kernel_identically_bd_risyk() {
        // Kernel = 10, Reference (passthrough/null) = 30 (3x over kernel),
        // FrankenFS = 60 (6x over kernel, 2x over reference).
        let samples = candidate_samples([[60, 60, 60, 60]; 2], [[30, 30, 30, 30]; 2]);
        let ffs_over_kernel =
            bootstrap_median_ci(&competitive_log_ratios(&samples).expect("ffs/kernel"), 1);
        let ref_over_kernel = bootstrap_median_ci(
            &paired_group_log_ratios(&samples, CANDIDATE_B_ARMS, KERNEL_ARMS).expect("ref/kernel"),
            2,
        );
        let ffs_over_ref = bootstrap_median_ci(
            &paired_group_log_ratios(&samples, CANDIDATE_A_ARMS, CANDIDATE_B_ARMS)
                .expect("ffs/ref"),
            3,
        );
        assert!((ffs_over_kernel.median - 6.0).abs() < 1e-9);
        assert!((ref_over_kernel.median - 3.0).abs() < 1e-9);
        assert!((ffs_over_ref.median - 2.0).abs() < 1e-9);
        assert!(
            ref_over_kernel
                .median
                .mul_add(-ffs_over_ref.median, ffs_over_kernel.median)
                .abs()
                < 1e-9
        );
    }
}
