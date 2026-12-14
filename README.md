<div align="center">
  <img src="docs/assets/frankenfs_illustration.webp" alt="FrankenFS — Rust userspace filesystems: ext4, btrfs, FAT16, FAT32, NTFS and ZFS">
</div>

<h1 align="center">FrankenFS</h1>

<p align="center">
  <strong>Rust userspace filesystems: ext4 and btrfs, expanding to FAT16, FAT32, NTFS and ZFS</strong><br>
  <em>Block-level MVCC · RaptorQ repair · Explicit durability boundaries · Unsafe forbidden in first-party crates</em>
</p>

<p align="center">
  <a href="LICENSE">License</a> ·
  <a href="README_EXT4_BTRFS.md">Detailed ext4/btrfs guide</a> ·
  <a href="COMPREHENSIVE_PLAN_FOR_NTFS_FAT16_FAT32_AND_ZFS.md">Multi-format plan</a> ·
  <a href="FEATURE_PARITY.md">Feature and evidence accounting</a>
</p>

## What it is

FrankenFS reimplements native filesystem behavior in Rust and runs in userspace
through FUSE and offline-image tools. Its established development base is ext4
and btrfs, with experimental block-level multi-version concurrency control
(MVCC), RaptorQ repair symbols and explicit writeback/durability gates.

The expansion now includes **FAT16, FAT32, NTFS and ZFS companion tools**. These
are real native-image paths, not just format-signature recognizers, but their
capabilities differ substantially. A read profile is not a native writer, a
parser is not a mounted filesystem, and source code is not executed proof.

**All profiles remain experimental. Keep original images untouched and use
separate copies for mutation experiments.** The first-party unsafe-code ban
does not cover every dependency or the vendored FUSE transport, and it does not
prevent logical filesystem corruption.

The previous long-form README was preserved in full as the
[detailed ext4/btrfs guide](README_EXT4_BTRFS.md), which continues to receive
native implementation updates. It retains architecture, operational examples,
benchmark qualifications, recovery/writeback discussion and historical evidence.
The format matrix below is the front-page overview of the broader project;
per-format profiles define the actual admission rules.

## Live ext4/btrfs dashboard

Run a read-only mount and watch its cache, MVCC and transport counters in one
process. The mountpoint must already exist:

```bash
ffs-cli tui image.ext4 --mountpoint /mnt/ffs
ffs-cli tui image.btrfs --mountpoint /mnt/ffs --refresh-ms 250 --scrub
ffs-cli tui image.ext4 --snapshot-json
```

Live mode needs the same FUSE permissions as `mount`. Non-root users need
`user_allow_other` enabled in `/etc/fuse.conf` for the default auto-unmount
helper, or can explicitly set `FFS_AUTO_UNMOUNT=0` to use orderly unmount only.

The live view refreshes every second by default (100–1000 ms is supported).
It shows the source image, mountpoint and monotonic sample time. Filesystem
activity through that mount feeds its counters; unavailable pressure sources
are labeled explicitly. The memory gauge represents cache occupancy.
`--scrub` enables the existing background scrub worker.
Ctrl+C or an external unmount ends the view and shuts down the owned mount.
A closed output pipe also triggers shutdown. Sampling and rendering run on
the owner thread, so slow device reads or a blocked output stream can delay
refreshes; the interval is not a hard I/O deadline.

Terminal output redraws in place; redirected output contains complete frames.
`--snapshot-json` retains the offline, single-snapshot mode and does not mount.
For an explicitly configured managed or per-core mount, add
`--console-live[=MILLISECONDS]` to `ffs-cli mount`. Shutdown report artifacts
remain separately controlled by `--console`.

## Current format surface

| Format | Entry point | Implemented surface | Important boundary |
|---|---|---|---|
| **ext4** | Main `ffs-cli` / `OpenFs` path | Native reads, experimental mounted writes, journal integration, MVCC and repair work | Writeback, recovery and release readiness remain evidence-gated; see the detailed guide and current parity ledger. |
| **btrfs** | Main `ffs-cli` / `OpenFs` path | Native reads and guarded experimental writes, transaction-commit and repair work | Native feature/topology admission and durability evidence still matter; not blanket kernel parity. |
| **FAT16** | `ffs-cli` / `ffs-fat` | Native reads/catalog/extraction, experimental ordinary/protected writable FUSE, allocation checks, formatting/population, and ordered offline file/directory/range mutation | New long names use bounded UTF-16 with ASCII aliases. Subdirectories can grow; [offline resize can expand the fixed root](docs/FAT_ROOT_EXPANSION.md) into a new image. Deterministic offline write-cut recovery is tested; full mounted/power-cut qualification remains open, and ordered mutation is not a crash-atomic transaction. |
| **FAT32** | `ffs-cli` / `ffs-fat` | The FAT16 companion surface plus root chains, selected-FAT handling, free-space hints and offline resize/relocation | Namespace and range operations retain ordered native publication and explicit dirty failure states. Complete mounted/power-cut qualification remains open. |
| **NTFS** | `ffs-cli` / `ffs-ntfs` | Native namespace and file/stream reads, sparse and admitted compressed/transformed data, metadata/allocation/security checks, admitted native logged mutations and experimental ordinary writable FUSE | `mount` remains read-only; `mount-write` requires `--offline-image --allow-write` and native writer admission. Host ownership/modes are synthetic, native ACLs are not enforced, and broader Windows consistency and mounted interoperability remain unqualified. |
| **ZFS** | `ffs-cli` / `ffs-zfs` | Native dataset/snapshot reads, automatic read-only root selection, admitted compression/checksums, selected mirror/RAIDZ, explicit missing-member extraction, volatile ZIL recovery, admitted offline native TXG mutations and experimental synchronous writable FUSE with regular-file open-unlink retention | Native writes require an explicitly selected clean pool and complete supported single-leaf/mirror membership. `mount-write` adds explicit offline/write authorization and keeps snapshots read-only. Native ACLs, broader pool lifecycle and mounted/native writer interoperability qualification remain unfinished. Missing-member extraction remains committed-view-only. |

On Linux kernels supporting FUSE_SYNCFS (protocol 7.34+), `--fuseblk-device PATH`
enables filesystem-wide `sync -f` through the
existing ext4 checkpoint, btrfs transaction commit or FAT backing-volume sync.
The caller must supply an already attached loop device mapping the entire
image at offset zero with no size limit, and keep that association and both
paths stable. FrankenFS validates the binding, retains the device during the
mount and uses privileged `fuseblk`; it never attaches devices or falls back to
ordinary FUSE. Use privileged `umount` to unmount it. FAT's separate `ffs-fat`
frontend also requires `--offline-image`.

Six Linux daemon-crash cases pass: synced ext4/btrfs/FAT16/FAT32 retain their
payload through native checks and native/FUSE readback; omitted-sync ext4 and
btrfs controls lose it. Read-only remounts preserve image hashes. Ordinary
`fuse` mounts still do not receive Linux SYNCFS requests: an actual ext4 probe
returned success from `sync -f` and lost the payload. Use the qualified per-file
durability boundaries there. This is daemon-crash evidence, not hardware
power-loss qualification; FAT retains ordered publication rather than atomic
multi-operation transactions. See [current qualification](FEATURE_PARITY.md).

For block-group space accounting on an experimental writable btrfs mount:

```bash
python3 scripts/ffs_space_info.py /mnt/ffs
# For comparison with a native kernel btrfs mount:
python3 scripts/ffs_space_info.py --kernel-btrfs /mnt/native-btrfs
```

The consumer uses Python's standard library on Linux x86_64 and returns the complete array of
profile flags, allocated bytes and used bytes as JSON. FrankenFS uses an
explicit Linux/FUSE sized-command extension; the standard 16-byte SPACE_INFO
command supports only the zero-slot count query through this transport.
Nonzero legacy requests return EOVERFLOW. This does not make native
`btrfs filesystem df` support FUSE. Both read-only and writable btrfs mounts
support `SPACE_INFO` accounting (read-only mounts aggregate on-disk
`BLOCK_GROUP_ITEM` and `CHUNK_TREE` profile records); the queries themselves do
not request filesystem mutation.
The native kernel also reports a transient global-reserve row, which the
FrankenFS allocator does not currently expose. Native ioctl output is therefore
not identical to the block-group array.

The companion engines are reusable libraries: `ffs-fat`, `ffs-ntfs` and
`ffs-zfs`. Their binaries and the protected mount import the same implementation.
The `ffs` facade provides `open_read_only(cx, path, options)` for all six formats,
returning the detected format and a `Box<dyn FsOps>`. It uses bounded read-only
image handles, refuses ambiguous signatures and keeps native admission rules.
Options preserve volume bounds, FAT OEM selection, btrfs roots/devices and ZFS
pool/candidate/dataset/snapshot/device selection. ext4 recovery stays in memory.
Callers supply their own context and keep backing images offline and immutable.
Auxiliary ext4 journals, btrfs devices and ZFS members use `ImageSource` with
their own offset and length. Each receives the same regular-file, OS-read-only
and shared-lock admission as the primary image. The facade passes these handles
into the engines; ext4 replay and journal pairing share one descriptor, and
nested btrfs views retain the admitted member handles. Direct core consumers can
use `OpenFs::from_devices` for already-open auxiliary devices, with an explicit
`VolumeAccess` selection; it refuses mixed path/handle auxiliary options.
`ReadOnly` confines recovery to memory, rejects mutation-oriented WAL/repair
options and permanently denies enabling writes, including nested btrfs views.
`ReadWrite` keeps the caller-owned devices' own access checks authoritative.
The auxiliary-handle change passed 46 facade/example tests (one existing native
producer test remained ignored), nine selected btrfs seed/journal regressions,
workspace checking, strict Clippy and formatting on a single source cut. Those
regressions use constructed images. A later public-consumer run on retained
kernel-produced btrfs seed/sprout images passed six mounts, 192 byte comparisons,
native inventory checks and bounded-member/lock refusals with unchanged inputs.
Named/root-ID selection then passed ten mounts and 82 byte comparisons, including
root isolation and bounded-member views, on the final standalone consumer.
Broader topology and native external-journal crash qualification remain open;
exact source cuts and results are recorded in `FEATURE_PARITY.md`.
For NTFS, `ReadOnlyFs::ntfs_volume()` borrows the same admitted volume for exact
UTF-16 named-stream selection, including streams stored in extension records.
Native stream access has executed through the standalone public consumer on
ntfs-3g-produced images, including streams held in extension records.

### Unified writable image API

The `ffs` library also exposes `open_read_write`, `open_read_write_device`
and `open_read_write_devices`. They return a `ReadWriteFs` with the detected
format, selected partition and a common `Box<dyn FsOps>`. The path entry point
retains an exclusive lock on each admitted regular image, including when the
filesystem is moved into a mount owner. Both `offline_image` and `allow_write`
must be explicit; rejected authority is checked before opening paths or reading
devices. Manual byte bounds and MBR/GPT partition selection remain enforced
through the native engines.

```rust
fn edit_image(cx: &asupersync::Cx) -> Result<(), Box<dyn std::error::Error>> {
    use ffs::{InodeNumber, ReadWriteOpenOptions, RequestScope, open_read_write};
    use std::ffi::OsStr;

    let options = ReadWriteOpenOptions {
        offline_image: true,
        allow_write: true,
        ..ReadWriteOpenOptions::default()
    };
    let image = open_read_write(cx, "offline.img", &options)?;
    let mut scope = RequestScope::empty();
    let file = image.filesystem.create(
        cx, &mut scope, InodeNumber(1), OsStr::new("hello.txt"), 0o644, 1000, 1000,
    )?;
    image.filesystem.write(cx, &mut scope, file.ino, 0, b"hello\n")?;
    image.sync(cx)?;
    Ok(())
}
```

Automatic admission covers supported ext4, single-device btrfs, FAT16/FAT32
and clean NTFS images. `ReadWriteBackend` selects btrfs roots, FAT OEM naming,
or explicit NTFS dirty-log recovery and SID/ACL policy. ZFS additionally
requires `ZfsWriteSelection` with the native pool GUID, label, current root
slot, dataset and complete mirror members; it does not guess a writable root.
External ext4 journals, unsupported btrfs topologies and native engine feature
refusals remain outside this writable profile.

For encrypted ZFS datasets, set `ZfsReadOptions::key_material` or
`ZfsWriteSelection::key_material` to explicit raw, hex, or passphrase material.
The facade unlocks the selected dataset's encryption root before opening the
head, snapshot, replay view, or writer. Applications can instead supply an
already loaded `keyring`; clones share key loading and revocation. Keep each
ring scoped to one pool because its entries use pool-local DSL object IDs.
On-disk `keylocation` properties never authorize reading a host file or URL.

The main CLI accepts `--zfs-key-file` (32 raw bytes), `--zfs-key-hex-file`
(64 ASCII hex digits), or `--zfs-passphrase-file` (8–512 bytes, with one trailing
LF or CRLF removed). The options are mutually exclusive and require a regular
host file; key bytes do not appear in command arguments or debug output:

```bash
cargo run -p ffs-cli --bin ffs-cli -- --offline-image --zfs-dataset vault --zfs-key-file /secure/vault.raw mount pool.img /mnt/vault
cargo run -p ffs-cli --bin ffs-cli -- --offline-image --zfs-key-hex-file /secure/vault.hex dataset scrub pool.img vault
```

Dataset subcommands unlock their positional dataset; other ZFS consumers use
`--zfs-dataset`. Writable mounts retain the explicit pool GUID, label, current
slot and `--rw` requirements above. Newly formatted native pools enable the
inactive encryption prerequisites, so explicit encrypted dataset creation can
activate them; pool creation itself does not encrypt a dataset.

Writable Btrfs implements `BTRFS_IOC_SNAP_DESTROY` and
`BTRFS_IOC_SNAP_DESTROY_V2` for administrator deletion of child subvolumes and
snapshots. V1 selects a name; V2 also supports a root ID with its parent in the
mounted writable tree. Existing readers retain access until the final
reference leaves, and native orphan markers support cleanup on writable
reopen. Read-only snapshots can be deleted, but immutable or append-only root
inodes are protected. Current/default roots, subvolumes containing child
subvolumes, quota trees and imported partial-drop cursors remain outside this
deletion profile.

Native NTFS primary boot recovery is available through
`ffs_ntfs::reader::check::repair::plan_primary_boot_repair` and
`apply_primary_boot_repair`, or `ffs-ntfs check IMAGE --offline-image
--backup-boot-offset OFFSET --repair-plan`. The offset is in bytes relative
to the selected volume (`--offset`/`--length` retain partition bounds).
Apply with `--apply-repair --allow-write` after selecting the backup explicitly.
The candidate must pass the complete structural checker; a differing valid
primary, conflicting backup, dirty/hibernated state or incomplete check refuses
repair. Application revalidates the plan under an exclusive descriptor and
requires a flushed primary-sector write, exact readback and clean post-check.

Admission may apply authorized native recovery. Caller-owned devices must
already have exclusive offline ownership and writable capability. Call
`ReadWriteFs::sync` or the applicable filesystem `fsync` operation to reach
the engine's durability boundary: dropping a handle or flushing only its raw
device does not commit staged ext4/btrfs state. The API does not create an
application runtime or mount worker. Native crash, mounted-operation and
cross-platform qualification remain separate from this API surface.

The standalone [`native_reader` example](crates/ffs/examples/native_reader.rs)
uses that public API for `stat`, NUL-delimited `list`, bounded `read` and an
explicit `refuse-write` scratch-image check. Its foreground `mount` subcommand
passes the same admitted filesystem to the shared FUSE transport with kernel
read-only enforcement. It owns its application runtime:

```bash
cargo run -p ffs --example native_reader -- image.img stat /
cargo run -p ffs --example native_reader -- image.img read /hello.txt --start 0 --bytes 4096
cargo run -p ffs --example native_reader -- ntfs.img read /hello.txt --stream note
cargo run -p ffs --example native_reader -- image.img mount /mnt/ffs
cargo run -p ffs --example native_reader -- ntfs.img --ntfs-indexed-lookup mount /mnt/ffs
cargo run -p ffs --example native_reader -- ext4.img --ext4-journal journal.img 8192 32768 stat /
cargo run -p ffs --example native_reader -- sprout.img --btrfs-device seed.img 0 rest mount /mnt/ffs
cargo run -p ffs --example native_reader -- sprout.img --btrfs-device seed.img 0 rest --btrfs-subvolume seed-nested read /payload
cargo run -p ffs --example native_reader -- first.img --zfs-device second.img 0 rest --zfs-dataset data read /payload
```

`--ext4-journal PATH OFFSET LENGTH` selects one external journal;
`--btrfs-device PATH OFFSET LENGTH` repeats for additional members. Each offset
and length is in bytes; a positive length bounds that member, while `rest`
selects the remainder of its file. These format selections conflict with each
other and with NTFS/ZFS selectors. They use the same admitted read-only handles
as the library API, including independent regular-file, lock and bounds checks.
An external journal can be a bare JBD2 region or a native `JOURNAL_DEV` image.
For a native image, the selected bounds include its device header: keep the
original device-relative ring addresses instead of slicing past that header.
`--btrfs-subvolume NAME` or `--btrfs-subvolume-id ID` selects the root for all
offline commands and foreground mounts, with or without additional members.
The selectors are mutually exclusive and retain every primary/member bound
and lock. Root IDs must be positive; native root existence and format admission
are still checked by the library. Selecting a subvolume does not grant writes.

`--zfs-device PATH OFFSET LENGTH` repeats for additional ZFS images with their
own bounds and retained locks. `--zfs-pool-guid GUID` binds automatic read-only
selection to one positive pool GUID. Adding `--zfs-candidate LABEL SLOT` selects
an exact committed candidate and requires that GUID; obtain these values from
`ffs-zfs inspect`. Dataset and snapshot selectors apply to every mode, including
foreground mounts. All supplied members still undergo native topology, identity
and root admission. These flags do not enable missing-member extraction, ZIL
replay or native pool ownership. Other-format selectors conflict with them.
The final consumer passed 117 commands and 12 read-only FUSE mounts on a fresh
OpenZFS two-file mirror, including divergent native head/snapshot bytes across
automatic, pool-bound and exact-candidate views. All monitored hashes stayed
unchanged. This measured profile and the remaining topology/crash limits are
recorded in `FEATURE_PARITY.md`.

Mounting requires working FUSE support and an existing empty directory which
does not hide any primary or auxiliary backing image. Keep all backing files offline and unchanged
until unmount; use `fusermount3 -u /mnt/ffs` on Linux to end the foreground
session. Volume bounds and explicit NTFS/ZFS view selections apply to mounts
as they do to offline reads. This consumer has no writable, `allow_other`,
device-node or set-ID mount switches. Kernel-mount qualification for this new
public-consumer path passed on retained native fixtures across all six formats:
20 mounts, 56 files, 236 full/range/EOF/sparse byte comparisons, 20 read-only
write-open refusals and 20 missing-path refusals. Every mount unmounted and its
daemon exited successfully; all 47 image/payload/tool/executable controls stayed
unchanged. This includes strict/indexed and compressed NTFS views and divergent
ZFS head/snapshot views. The mount-qualified source passed 45 facade/example tests
(one existing native-producer test remained ignored), workspace/all-target
checking, strict Clippy and formatting. Exact source
cuts, failed attempts and readback receipts are in `.beads/pending_tasks.md`.
These are kernel reads of retained native inputs and captured native payloads,
with kernel-clamped EOF checks; no writable, crash, performance or field claim.

At merged revision `ff3dca7ec`, workspace/all-target checking and strict Clippy
passed through RCH. Earlier executed engine suites passed FAT 452, NTFS 344,
ZFS 305 and facade 40 tests, plus both external FAT consumer tests. The merged
ZFS suite then passed all 315 unit tests and one compiled doctest. The explicit
native-producer facade test passed FAT16/FAT32/NTFS plain and bounded images.
On OpenZFS 2.4.1, the corrected ZFS companion and public consumer at `bd2fac9c4`
passed native ZPL 4/5 file and divergent head/snapshot profiles, including exact
bytes, metadata, names and unchanged backing hashes. These are offline reads
of natively produced images. The NTFS companion at `ff3dca7ec` also passed its
native ntfs-3g profile: all 203 commands, 32 named streams spanning extension
records and actual LZNT1 compression with 512-byte and 4 KiB clusters, including
bounded reads and unchanged image hashes. The public consumer at `c555bb45e`
then passed 120 commands over the retained NTFS inputs, including all 32
extension streams, both exact selectors and write refusal; a separate verifier
executed 58 public calls and fresh native comparisons. The same consumer also
passed FAT16/FAT32 plain/bounded reads and selected ZPL 4/5 file/snapshot reads.
At `c6c93513b`, the explicit native Rust selection passed through RCH with
freshly produced FAT16/FAT32/NTFS images, same-volume named-stream reads and
both unchanged FAT/NTFS companion profile wrappers. Its captured output and
source receipt are recorded in `.beads/pending_tasks.md`; this run predates the
indexed-lookup repair and the indexed FsOps constructor below.
A current RCH-built NTFS CLI subsequently passed four strict read-only kernel
FUSE mounts on retained native plain, bounded and compressed images: 24 mounted
byte comparisons and eight EROFS/ENOENT refusals, with successful unmounts and
unchanged backing hashes. An independent rerun passed. Those companion mounts
covered the strict NTFS adapter; the public-consumer qualification above adds
the named indexed and six-format mounted slice. The standalone public consumer
built from `990539073` plus
explicit overlays also passed 228 calls on retained native FAT16/FAT32, NTFS
and ZFS images, including nine expected semantic failures and unchanged backing
hashes. The full harness subsequently passed 2,652 tests, zero failures and 11
ignored, including one compiled doctest, with a valid source receipt. The same
public consumer then passed another 52 calls on freshly natively produced ext4
and btrfs images: plain/bounded windows, eight native payload readbacks, 28
payload comparisons, Unicode and empty files, ranged reads and four typed
missing-path failures. All source, image, tool and executable hashes remained
unchanged during verification. Together these refreshes executed 280 public
calls across ext4, btrfs, FAT16, FAT32, NTFS and ZFS.

The default harness benchmarks completed with 60 timing intervals. A later
frozen `08226b8cb` plus recorded overlays passed workspace/all-target checking,
strict Clippy and full formatting through RCH. Its full FAT/facade run passed
515 tests; all nine parent-repair tests passed again after equivalent test
iterator corrections. Exact source cuts and logs are in `FEATURE_PARITY.md`
and `.beads/pending_tasks.md`. The later FAT root-expansion feature is outside
those cuts. The merged-source library qualification closed under
`bd-native-image-library-s4tde`; three test-only UBS panic tripwires remain
tracked separately from release readiness.
These bounded results do not constitute release acceptance.
Explicit native checks require their real producer tools:

```bash
cargo test -p ffs native_producer_interchange_reads_and_refuses_mutation_through_public_facade -- --ignored --nocapture
cargo test -p ffs-cli --test cli_e2e native_companion_read_profile -- --ignored --nocapture --test-threads=1
```

`OpenFs` itself still
dispatches ext4/btrfs, and their MVCC/RaptorQ integration must not be inferred to
apply automatically to new-format native writes.

The historical `97/97` parity figure describes rows in the original feature
table. It is not a six-format completeness percentage, a passing test count,
or a release-readiness score.

## FAT: held files and directories after removal

Experimental writable FAT16/FAT32 mounts retain files and empty directories
while open handles or transport inode references still need them. Unlink,
`rmdir` and rename-overwrite remove the public name while preserving the held
inode and its allocation. A held directory keeps `.` and its original `..`,
including across replacement from another parent; its original parent remains
pinned until that reference is released. Removed directories cannot acquire new
children. Final release/FORGET reclaims the native entry and allocation, including
parents held only by a removed child's `..` reference.

Retention uses ordinary native `Fxxxxxxx.DEL` recovery entries hidden only from
the mount that owns them. Each entry still occupies its physical parent, which
cannot be removed until reclamation. After an interrupted mount, these are
ordinary recoverable files or directories; a new mount never deletes an entry
merely because its name resembles a recovery record. This bounded profile does
not make FAT namespace changes crash-atomic. Directory-lifetime regressions are
authored in `crates/ffs-fat/src/filesystem/lifetime/tests.rs`; execution and native
mounted qualification for this increment remain pending.

Completed FAT mutations finish their final clean-state barriers, protection
acknowledgment and mounted cache/reply publication with cancellation masked.
A cancellation arriving during that finalization cannot turn a successful
mutation into an interruption that invites an unsafe retry. Cancellation remains
observable before finalization and between separately durable phases of compound
requests; actual I/O, verification and cache-publication failures still fence
the mount. Explicit sync barriers follow the same completion rule. FUSE also
finishes the required `O_SYNC` / `O_DSYNC` flush after a successful write while
retaining real flush errors and leaving cancellation pending afterward.

Regressions cover both FAT dialects, native and mounted operations, real sidecar
acknowledgments, subsequent access and cold reopen, plus synchronous FUSE write
continuations. These tests are authored and source-reviewed; runtime execution
and compiler/strict-Clippy qualification remain pending for this increment.

## FAT: create a file in an existing image

The offline writer can create a new file with a native short or long name,
including mixed case, spaces and non-ASCII characters. It reserves the complete
long-name/short-entry set, growing a cluster-backed parent when needed.

```sh
# Preflight only: no image mutation. The parent directory must already exist.
ffs-fat replace volume.img '/Release notes 🦀.txt' \
  --source payload.bin --create --offline-image --dry-run

# Explicit create-only publication. An existing name or alias is an error.
ffs-fat replace volume.img '/Release notes 🦀.txt' \
  --source payload.bin --create --offline-image

# Read back and check allocation through the native FAT reader.
ffs-fat cat volume.img '/Release notes 🦀.txt' > readback.bin
ffs-fat check volume.img

# Create an empty native directory under an existing parent.
ffs-fat mkdir volume.img '/Release Assets' --offline-image --dry-run
ffs-fat mkdir volume.img '/Release Assets' --offline-image
```

Without `--create`, `replace` retains its existing-file-only behavior. Source
files must remain immutable; the image must not be mounted or modified by
another program. Advisory locks do not enforce that against unrelated writers.
`--offset`, `--length` and `--oem-code-page` retain explicit volume/name selection.

Names must fit both 255 UTF-8 bytes and 255 UTF-16 units. Native forbidden
characters, trailing dots/spaces and DOS device names are refused. Long names
receive collision-checked ASCII short aliases; this conservative creation policy
is not a claim of Windows-version-exact Unicode collation or alias generation.
The native records preserve UTF-16 units, reverse ordinals, checksum binding,
terminators and padding. Existing files and aliases are not renamed.

Creation initializes disjoint payload allocation and preserves existing entries.
The successor directory terminator is synchronized before any old end marker
is consumed, including a marker inside a reusable run. Hidden slots become
durably harmless before long-name records are written, and the file's short
entry is published last. A parent can grow by up to two separately reserved,
zeroed and synchronized clusters to fit a complete maximum-length name. All new
FAT links are durable before the old tail points to them. Final native-reader
name/alias checks, SHA-256 readback and complete allocation checks precede clean
state publication. FAT32 inactive-copy and reserved-high-bit rules are retained.

This is **ordered offline mutation, not an atomic transaction**. Interruption
may leave a dirty image requiring native checking/recovery on another copy.
Explicit `mkdir` initializes one empty native directory under an existing parent,
including `.` and `..`, using the same parent-growth and publication protocol.
Offline unlink/rmdir/rename and experimental writable mounts are implemented.
Deterministic 12-row offline write-cut recovery across `create`, `write`,
`truncate`, `unlink`, `rename` and `resize` is verified in
`crates/ffs-fat/tests/crash_cut_matrix.rs`, while live mounted/hardware
power-cut crash qualification remains open; bounded offline recovery does not
establish general native crash replay.
See the [creation and directory-growth contract](docs/FAT_CREATE_PROFILE.md).

### Evidence for this increment

Seventeen regressions have been authored for creation, directory growth and
long names: the nine earlier controls plus eight additions covering native name
records, Unicode and maximum-length readback, alias collisions, two-cluster
growth, contiguous-slot requirements, stale plans and publication ordering.
The fault cases retain separate pending/durable bytes and cover write/flush
failures, lost or retained pending data and torn prefixes. An interior-marker
control specifically requires durable hidden-slot initialization before the
old end marker is consumed.

**All 133 FAT Rust tests passed**, including the 17 creation/growth/name
regressions and three mkdir controls, in RCH job `j-30063538684821517`.
No tests failed, were ignored or were filtered out. Workspace/all-target check
and strict Clippy passed in `j-30063538684821519` and `j-30063538684821516`;
formatting also passed. The source is
base `eeef44fe3` plus overlay
`c58623d3232fa8c06bc8bdb3ca6de7d6da6b23952d887639b50a2e3280f36a81`.
The old FAT32 mkdir writer failed the unchanged checker's root-parent invariant
in `j-30063538684821514`; the fixed writer encodes `..` as cluster zero for root
children in both dialects. Nested children retain their actual parent cluster.
Earlier compiler-gate failures required equivalent verification-guard and
visibility fixes; no condition or case was removed. These are executed
native-image and storage-model unit controls. A separately built public
`ffs-fat` also passed root/nested mkdir, exact dot-entry readback, hash-preserving
dry-run/collision refusal and independent `fsck.fat -n` on fresh 64 MiB FAT16
and FAT32 images. Windows, writable-mount, crash-replay and hardware power-cut
qualification remain outstanding.

## NTFS: cross-check physical allocation

`ffs-ntfs check-allocation` scans each allocated MFT record once and reconciles
its nonresident mappings with the volume's `$Bitmap`. It reports cross-linked
claims with record/attribute witnesses, mapped-but-free clusters and allocated
space without an observed reference. Fragmented MFTs, extension records, sparse
holes, metadata streams and preallocation use the existing native parsers.

```sh
ffs-ntfs check-allocation volume.img --offline-image
ffs-ntfs check-allocation disk.img --offline-image \
  --offset 1048576 --length 67108864 --max-clusters 33554432
```

This is read-only accounting, not full `chkdsk`, journal validation or repair.
Incomplete record/mapping coverage suppresses unreferenced-allocation conclusions;
unexplained space is never declared reclaimable. Bitmap failures and cancellation
fail the operation. Discrepancies or limits print JSON and return nonzero.
The command refuses sidecars and recovery overlays before opening images.
The shared library exposes the same check without a serialization dependency.
Library and CLI/report regression suites execute in `crates/ffs-ntfs` via RCH;
broader Windows `chkdsk` corpus interchange remains separate from unit/constructed-image checks. See the
[NTFS allocation-check profile](docs/NTFS_ALLOCATION_CHECK.md) for exact scope,
resource limits and qualification requirements.

Add `--verify-record-ownership` to cross-check allocated MFT extensions against
validated base ATTRIBUTE_LIST catalogs. The separate metadata budget is set with
`--max-metadata-bytes`; free or stale catalog references fail, while incomplete
coverage leaves owner-absence conclusions unknown. This does not grant repair
or native write authority. Library and CLI/report regressions execute in
`crates/ffs-ntfs`; see the [record ownership profile](docs/NTFS_RECORD_OWNERSHIP.md).

Add `--verify-namespace` to reconcile native directory indexes and FILE_NAME
catalogs in both directions, validate record/parent sequences and allocation,
and check root reachability. It detects missing names even when physical
allocation balances. `--max-namespace-entries` bounds the retained name graph;
`--max-metadata-bytes` independently bounds each selected structural pass.
Incomplete inspection produces an unknown result and a nonzero exit. See the
[namespace-check contract](docs/NTFS_ALLOCATION_CHECK.md#namespace-and-directory-index-verification)
for the exact scope and JSON fields.

### Resolve a path through its native index branches

`read`, `readlink` and `ls` accept `--indexed-lookup` to locate a path without
opening every unrelated sibling's FILE record. The shared library exposes
`resolve_indexed` and `resolve_indexed_no_follow`. The existing strict resolver
remains the default; `ls` still validates all entries in the requested directory.

```sh
ffs-ntfs read volume.img /large-directory/report.bin --offline-image \
  --indexed-lookup --start 513 --bytes 1025
```

The search retains native UpCase matching, exact-spelling priority, ambiguity
rejection, child allocation/fixup checks and complete selected-target identity
validation. It examines every relevant equal-name branch before returning.
Every matching identity for a selected file reference must occur in that file's
catalog, including same-reference aliases in either index order.
`NtfsFs::new_indexed` also selects this behavior for inode-relative `FsOps::lookup`;
its `readdir` still validates and caches only complete directory enumerations.
Unvisited branches and sibling records are not certified: this is an explicit
lookup scope, not repair, whole-directory checking or a measured speedup.
The current remote run passed all 360 NTFS and 24 NTFS CLI tests, including the
nine constructed-image reader, seven FsOps and three CLI regressions. Current
native CLI checks also passed named/compressed reads and a separately produced
256-file index with 13 reachable nodes, 12 leaves and two child levels. These
functional results make no speed claim or indexed FsOps mount claim. See the
[indexed lookup profile](docs/NTFS_INDEXED_LOOKUP.md).

## NTFS: explicit experimental writable mounts

```bash
ffs-ntfs mount-write disk.img /mnt/ntfs --offline-image --allow-write \
  --uid 1000 --gid 1000
```

The mountpoint must already exist and be empty. This entry point uses the
admitted native NTFS 3.1 logged writer for ordinary create/mkdir, unnamed and
named DATA write/truncate, named DATA creation/removal, hard links, rename with
ordinary file replacement, unlink and rmdir. `--recover-dirty` explicitly enables native log recovery during admission;
recovery-required or uncertain storage states fence further mutations.
The existing `mount` command remains read-only.

Ordinary hard links retain one native FILE identity across names and parents.
Writes and truncation through any link preserve the others, update every
FILE_NAME and directory-index size copy, and reclaim file storage only after
the final link is removed. These operations require complete ordinary
base-record metadata; coupled DOS aliases, extension-record catalogs and
transformed streams retain their existing refusal boundaries.

Mounted creates and mutations use the current operation time. DATA writes and
truncation update mtime and ctime, including changes through a named stream;
namespace changes update the affected directory times. Explicit `setattr`
atime/mtime values are preserved while ctime records when the change happened,
even when the requested values equal the previous values. Empty writes to
ordinary DATA streams preserve timestamps. File timestamp copies and enabled
USN events publish through the same native log transaction as the mutation.
Full-volume deletion updates the
parent times without allocating another directory-index cluster.

Named streams on an existing ordinary file use `file:stream` or
`file:stream:$DATA`. Creation refuses an existing stream alias according to the
volume's native `$UpCase` table. Removal reclaims that stream's allocation and
retires its mounted identity; the unnamed DATA stream and other named streams
remain intact. Removing a stream with open handles returns `EBUSY`; a handle on
the unnamed DATA stream does not prevent removal of an independently closed ADS.
Directory streams, stream rename, transformed data and extension-record catalogs
remain outside this writer profile.

Writable mounts use either synthetic ownership/mode projection or the configured
native SID/DACL policy. An open file survives its final unlink or replacement
through a retained native name hidden from the live mounted namespace and
reclaimed after its final handle and lookup reference are released. Empty
directories held by transport references also survive removal or replacement.
Their FsOps attributes report zero links, and their original parent identity
remains available even if that parent moves or is subsequently removed. Removed
directories cannot acquire new namespace entries. Final reference cleanup
reclaims the removed directory and any former ancestors retained only by it.

The retained `.ffs-unlinked-*` name and its identity-bound `$FrankenFS.Orphan`
named DATA stream commit together through native `$LogFile` transactions.
Writable FrankenFS reopen validates the complete candidate set before reclaiming
owned survivors; recovery admits at most 4,096 retained objects. Malformed or
foreign ownership markers, and retained directories that acquired children,
refuse admission before any cleanup writes. Read-only opens and native tools
preserve the ordinary surviving objects; files and directories carrying only the
prefix remain untouched. This is FrankenFS cleanup of ordinary native objects.
Windows `$Deleted` recovery, native Windows interchange and mounted directory
lifetime qualification remain separate work. The new directory regressions are
authored; local compiler execution remains blocked in `asupersync`.

## NTFS: positioned writes into large streams

`tx-write-range` and writable FsOps can update ordinary DATA streams larger than
16 MiB without copying the whole stream. The native writer replaces the touched
clusters, preserves the existing suffix, and publishes the new mappings through
the same logged transaction used for smaller writes:

```bash
ffs-ntfs tx-write-range volume.img /large.bin \
  --start 33554432 --data-file patch.bin --offline-image --allow-write
ffs-ntfs tx-write-range volume.img /large.bin --stream audit \
  --start 33554432 --data updated --offline-image --allow-write
```

Each write accepts at most 16 MiB of payload. On a non-sparse stream, the newly
initialized span, including any gap before the payload, must also fit 16 MiB.
Sparse gaps remain holes; partial initialized clusters are zeroed before their
new bytes become visible. Both the logical end and cluster-rounded allocation
must fit the native signed 64-bit size limit. These bounds apply independently
of the existing stream's logical size, so small overwrites and incremental growth
of large files are supported.

`tx-truncate` and writable `setattr(size)` also support streams larger than
16 MiB. Shrinking trims extent mappings and reclaims discarded allocation;
ordinary growth initializes only the newly exposed tail, with a 16 MiB bound
on that initialization span. Sparse growth extends holes without allocating or
staging their contents. Named streams, extension records and native hard-link
size copies retain the same logged publication contract, and regrowth cannot
expose previously discarded or uninitialized bytes:

```bash
ffs-ntfs tx-truncate volume.img /large.bin --size 33554432 \
  --offline-image --allow-write
ffs-ntfs tx-truncate volume.img /large.bin --stream audit --size 33554432 \
  --offline-image --allow-write
```

## NTFS: reserve space for later stream growth

`tx-allocate-range` reserves native DATA clusters while preserving existing
contents and the valid-data length. Use `--keep-size` to reserve beyond EOF
without changing the visible size; otherwise the logical size grows to cover
the range and the uninitialized suffix reads as zero:

```bash
ffs-ntfs tx-allocate-range volume.img /large.bin --start 0 --bytes 8388608 \
  --keep-size --offline-image --allow-write
ffs-ntfs tx-allocate-range volume.img /large.bin --stream audit \
  --start 4096 --bytes 8388608 --offline-image --allow-write
```

Only missing clusters are allocated, and new storage is zeroed before its
mappings are published through the native transaction log. Existing allocations,
sparse holes outside the range, and exact named-stream selectors are preserved.
Each operation has a 16 MiB staging budget plus boundary-cluster rounding,
independently of the existing stream's size; larger reservations can be made in
successive ranges.

Later `tx-write-range` and writable FsOps writes can initialize the reserved
tail without allocating replacement clusters, including on a full volume.
Payload and gap zeros become durable before the transaction publishes the new
valid-data length. Overwriting already initialized bytes still uses copy-on-write
and needs scratch space. This command therefore exposes native reservation;
general `fallocate` mode 0 and `KEEP_SIZE` remain unsupported. Compressed,
encrypted and provider-transformed streams are refused before mutation.

## NTFS: reclaim file ranges without changing their size

`tx-punch-hole` and writable FsOps `PUNCH_HOLE | KEEP_SIZE` zero a selected
DATA range while retaining the stream's logical size and initialized length:

```bash
ffs-ntfs tx-punch-hole volume.img /large.bin --start 4096 --bytes 33554432 \
  --offline-image --allow-write
ffs-ntfs tx-punch-hole volume.img /large.bin --stream audit \
  --start 4096 --bytes 8192 --offline-image --allow-write
```

Fully covered nonresident clusters become native sparse holes and their old
allocation is reclaimed through the logged transaction. At most two partial
boundary clusters need replacement; surrounding bytes are preserved. The
range may exceed 16 MiB because untouched data and logical holes are not staged.
Resident DATA remains resident and the affected bytes become zero.

An empty selector addresses unnamed DATA; `--stream` or `--stream-utf16` selects
one exact named stream. Unnamed DATA changes update the native sparse flag and
every hard-link size/allocation copy. A named-stream edit preserves the unnamed
stream's flags and allocation. Mounted publication refreshes cached data maps,
attributes and free-space information after the durable commit. Zero-length
requests, signed-size overflow, unsupported fallocate modes, read-only targets
and transformed streams are refused through the existing admission rules.
`--start` and `--bytes` describe the stream range; volume `--offset` and `--length`
retain their partition-selection meaning.

## NTFS: native extended-attribute updates

`tx-set-ea` and `tx-remove-ea` update the native `$EA` / `$EA_INFORMATION`
catalog through the logged writer. Select an exact UTF-8 name with `--name`,
or preserve arbitrary native name bytes with `--name-hex`:

```bash
ffs-ntfs tx-set-ea volume.img /report.bin --name user.note --data 'reviewed' \
  --create --offline-image --allow-write
ffs-ntfs tx-set-ea volume.img /report.bin --name user.note --data-file note.bin \
  --replace --offline-image --allow-write
ffs-ntfs tx-remove-ea volume.img /report.bin --name user.note \
  --offline-image --allow-write
```

The default set operation creates or replaces an entry; `--create` and
`--replace` enforce existence checks. Values require `--data`, `--data-file`,
or explicit `--empty`. `--need-ea` sets the native required-EA flag and
`--need-ea=false` clears it; omission preserves an existing entry's flag.
The complete encoded catalog, including names and headers, is bounded to
64 KiB. Large catalogs use initialized nonresident storage, with obsolete
allocation reclaimed on replacement or final removal. Catalog bytes,
allocation changes and every hard-link packed-size copy publish together.

Writable FsOps exposes `user.*` set/remove operations on admitted ordinary
files, directories and the root, with the same transaction and recovery
contract. Exact native CLI names preserve EAs outside that host namespace.
Native Windows ACL enforcement and transformed-file mutation retain their
existing admission boundaries.

## NTFS: create and remove named DATA streams

`tx-create-stream` creates a named stream on an existing ordinary file without
replacing another stream. Supply its initial bytes explicitly with `--data`,
`--data-file`, or `--empty`; the initial payload is limited to 16 MiB:

```bash
ffs-ntfs tx-create-stream volume.img /report.bin --stream audit \
  --data 'initial audit record' --offline-image --allow-write
ffs-ntfs tx-write-range volume.img /report.bin --stream audit \
  --start 0 --data updated --offline-image --allow-write
ffs-ntfs tx-remove-stream volume.img /report.bin --stream audit \
  --offline-image --allow-write

# Exact native UTF-16 code units, including names that are not valid Unicode.
ffs-ntfs tx-create-stream volume.img /report.bin --stream-utf16 d800,0061 \
  --empty --offline-image --allow-write
ffs-ntfs tx-remove-stream volume.img /report.bin --stream-utf16 d800,0061 \
  --offline-image --allow-write
```

Both commands require a nonempty stream name; they cannot remove unnamed DATA.
Creation checks native case-folded collisions, while CLI removal selects the
exact existing name. Resident and ordinary nonresident DATA use native
`CreateAttribute`/`DeleteAttribute` journal records and matching allocation-bitmap
updates. Initial nonresident payloads are initialized before journal publication;
removal reclaims only the selected stream's clusters. The FILE identity, hard
link count, unnamed DATA and FILE_NAME/directory-index sizes are preserved.

These mutations require complete ordinary base-record metadata. Creation also
requires enough FILE record space for the attribute; it does not spill attributes
into extension records. `--offset` and `--length` bound every payload, journal and allocation
write to the selected volume; the JSON result includes the native FILE reference,
exact stream-name units and a storage-bound native commit token.

## NTFS: native hard links from the companion CLI

`tx-link` adds a name for an existing ordinary file in a selected offline volume.
The destination parent must already exist, and the new name must be absent:

```bash
ffs-ntfs tx-link volume.img /report.bin /archive report-copy.bin \
  --offline-image --allow-write

# Both names identify the same FILE and DATA streams.
ffs-ntfs tx-write-range volume.img /archive/report-copy.bin \
  --start 0 --data updated --offline-image --allow-write
ffs-ntfs read volume.img /report.bin --offline-image

# Removing one name preserves the file through its remaining links.
ffs-ntfs tx-unlink volume.img /archive/report-copy.bin \
  --offline-image --allow-write
```

The command preserves the source record and sequence, native stream contents and
security descriptor. Name validation runs before writable image admission.
`--offset` and `--length` constrain all native journal, directory and allocation
writes to the selected volume. Its JSON result includes the new name, source
identity and storage-bound native commit token. The same ordinary base-record
limits apply as for the writable mount above; creating links does not enable
coupled DOS aliases, extension catalogs or transformed-file mutation.

## NTFS: atomic replacement rename

`tx-rename` can replace an existing distinct ordinary file in the same native
journal transaction as moving the source name:

```bash
ffs-ntfs tx-rename volume.img /report.tmp /report.bin \
  --offline-image --allow-write

# Require the destination to be absent instead.
ffs-ntfs tx-rename volume.img /report.bin /archive/report.bin \
  --no-replace --offline-image --allow-write
```

Replacement preserves the source FILE identity and its other hard links. If the
destination has other links, those links retain the old destination's contents
and streams. Removing its final link reclaims the old FILE and every admitted
DATA allocation. The planner replaces the existing directory entry in place,
without allocating an index block from storage being retired by that operation.

Both ordinary base-record catalogs and their native index bindings must be
valid. Directory replacement, coupled DOS aliases, extension catalogs and other
unsupported metadata remain refused. `--no-replace` refuses any existing
destination, including another hard link to the source. The existing
`--expected-record` and `--expected-sequence` pair can bind the requested source
identity; volume `--offset` and `--length` bounds apply to replacement as well.

## ZFS: restore a dataset's latest snapshot

`ffs-zfs tx-rollback` restores a ZPL filesystem or ZVOL head to its latest named
snapshot in one native TXG. On a filesystem it restores directory entries,
attributes and file contents. The dataset keeps its identity and properties. The
target snapshot, its holds and clones, and child datasets remain available.

```bash
ffs-zfs tx-rollback pool.img checkpoint --dataset data \
  --pool-guid "$POOL_GUID" --label 0 --slot "$SLOT" \
  --offline-image --allow-write
```

Supply the current committed uberblock slot and every required pool member, using
`--member` for additional images. The existing `--offset` and `--length` options
bound partition access. The committed JSON response includes the new TXG, its
published slot and a native commit token; use that new slot for subsequent edits.

The named snapshot must be the most recent snapshot of the selected dataset.
Older targets and bookmarks newer than the target are refused without destroying
them. Current quotas and reservations remain in force. The transaction validates
saved and current block ownership before reclaiming head-exclusive allocations,
restores snapshot-sharing accounting, and preserves checkpoint-protected blocks.
For a ZVOL, rollback restores the saved capacity, sector data and holes while
preserving the volume GUID. The saved and current volume block sizes must match.
Encrypted datasets require their loaded keys to validate both object sets.

This command uses the explicitly admitted offline writer. Pending unlinked
objects, asynchronous destruction or pool-free queues, nonempty ZIL headers,
extended bookmark/deadlist ownership forms and
embedded-data rollback remain outside its admitted profile. Unsupported or
inconsistent state is rejected before backing writes.

## ZFS: offline hard links

`ffs-zfs tx-link` adds a name for an existing regular file within one selected
case-sensitive ZPL v4/v5 head dataset. Supply the inspected pool GUID and current
committed uberblock slot, along with every member of an admitted single-leaf or
mirror pool:

```bash
ffs-zfs tx-link pool.img /existing.bin /another-name.bin --dataset data \
  --pool-guid "$POOL_GUID" --label 0 --slot "$SLOT" \
  --offline-image --allow-write
```

The new path must not exist. Directory links, symlink sources and cross-dataset
links are outside this operation. Source link count, ctime and the destination
directory entry publish in one native TXG; existing data and snapshots retain
their object identity. A committed result and its durable token remain committed
if cancellation arrives after all required member/label syncs. Interrupted
publication still reports uncertainty requiring native ring reconciliation.
The existing `mount` command remains read-only. The separate `mount-write`
command below enables the admitted native writer; native OpenZFS writer
interoperability remains unqualified.

## ZFS: writable head dataset mount

`mount-write` exposes an admitted ZPL v4/v5 head dataset through FUSE. Every
successful mutation publishes a synchronous native TXG. Supply the inspected
pool GUID and current uberblock candidate, and include every member of a mirror:

```bash
ffs-zfs mount-write pool.img /mnt/zfs --dataset data \
  --pool-guid "$POOL_GUID" --label 0 --slot "$SLOT" \
  --offline-image --allow-write

# Complete mirrors use additional explicit member images.
ffs-zfs mount-write member-0.img /mnt/zfs --member member-1.img --dataset data \
  --pool-guid "$POOL_GUID" --label 0 --slot "$SLOT" \
  --offline-image --allow-write
```

The mountpoint must already exist and be empty. Images must be offline regular
files; the engine retains exclusive ownership for the mount lifetime. Optional
`--offset` and `--length` select the same bounded partition on each member.
Active pools, active MMP, pending ZIL, incomplete mirrors, unsupported write
features and readonly datasets are refused. Torn native ring copies require
explicit `--reconcile-torn-uberblocks` after full writer admission.

The writable profile supports ordinary create/mkdir and symlink creation, reads
and range writes, size and explicit access/modification-time changes, hard links, rename with
ordinary replacement, unlink and rmdir. A combined size/timestamp request
publishes all fields in one native TXG, including sparse extension and truncation.
Timestamp-only updates retain file data, native ACL/xattr metadata, ownership,
generation and creation time. Signed seconds and nanosecond precision are preserved.
Symlink creation publishes the target and directory entry together, supports
non-UTF-8 targets up to 4095 bytes, and retains parent SGID group inheritance.
Short targets use native inline storage and longer targets use native data blocks;
both representations survive rename, reopen and final removal.
Reads observe the latest committed head, while existing snapshots remain
read-only. Native object generations keep stale mount inodes from reaching
reused objects. Native mode bits and numeric ownership, including parent SGID
inheritance, are exposed with kernel permission checks, `noatime`, `nodev`, and
`nosuid`; `allow_other` is disabled. Native ACL evaluation is not implemented.

Legacy znodes in ZPL v4/v5 datasets support creating, replacing and removing
`user.*` extended attributes through native private xattr directories, including
empty values and values up to 64 KiB. Values, directory entries, owner pointers
and quota accounting publish in one TXG; snapshots retain their previous values.
Replacement preserves existing private ownership and ACLs and removes stale
compatibility aliases. New private objects use the owning object's UID/GID;
caller-specific private-value ownership is outside the current API. Creating a
private directory that requires native ACL inheritance remains refused.

SA-formatted ZPL v5 owners also accept values through 64 KiB. Values up to the
native 32 KiB entry limit use SA storage while the packed attribute list fits its
native length field; larger values and aggregate overflow use private directory
storage. Replacement can migrate in either direction, removing obsolete aliases
and publishing the owner pointer, spill changes, allocation and quota deltas in
one TXG. Existing private objects retain their actual owners and protected flags.
New private objects inherit the immediate parent's native project policy and are
charged to that project, including its object quota. Unsupported complete SA
layouts still refuse; malformed metadata is never treated as a capacity fallback.
The legacy and SA fallback regression suites are authored; runtime and native
interchange qualification remain pending.

Open and create requests retain backend handles. Final unlink or replacement of
an admitted open regular file removes its name while preserving reads, writes
and truncation through existing handles. The same native TXG records its
zero-link object in the dataset's `DELETE_QUEUE` unlinked set. The final release
reclaims the object; a cancelled or failed release leaves durable cleanup
retryable at filesystem sync or reopen. Writer admission validates the whole pending queue
and reclaims admitted orphans before exposing a new mount. Native generations
prevent stale cleanup from reaching a reused object, and snapshots retain their
original contents. Final reclamation and retention refuse external ACL objects
and external xattr directories whose allocations cannot yet be reclaimed.
Removing an extra hard link and moving the owner remain supported, as does
final removal of inline-only metadata.
Cached lookups alone do not prevent a closed file from being removed. Directory
continuation cookies become stale after a committed mutation, and
removed-directory references cannot alias a reused object.
Authorized writable mounts support native mode and ownership updates;
creating/deleting datasets or snapshots remain outside this mount profile.
Existing native project IDs are retained and charged
to their own usage records through mutation and final reclamation. Regular files
and directories created under an admitted project-inheriting directory inherit
its project ID and inheritance flag; other new children and symlinks use project
0. This profile requires ZPL v5 SA metadata, an already-active project_quota pool
feature and complete native user/group/project accounting. Creating regular
files or directories under a parent with inheritable native ACL entries remains
refused until ACL inheritance is implemented.

Hard links and moves into a project-inheriting directory require a matching
project ID and return EXDEV on a mismatch. Links preserve the existing object's
inheritance flag; moves acquire the destination's flag without changing the
project owner. Exchange checks both destination boundaries. Project ownership
reassignment remains unsupported. The native writer enforces user, group and
project byte and object quotas before publishing a mutation. An admitted quota
profile requires complete native accounting and canonical limit tables in the
writer's byte order. Empty files consume one object and the native 512-byte
dnode charge; allocated data adds its native usage. Net growth past a limit
returns EDQUOT, while exact-boundary changes and reclamation remain possible.
Malformed limits and missing or understated accounting for touched objects
refuse mutation; ordinary reads remain available.

Native ZPL/ZVOL writes require matching byte order for retained ObjectSet
metadata and for each existing dnode-table leaf being rewritten. The leaf check
uses its own block pointer, including in trees with mixed byte orders, and
covers both ordinary COW and final MOS replay before backing writes. Untouched
subtrees retain their original pointers and remain readable. ObjectSet byte-order
conversion remains outside the writable profile; the ZVOL restriction is
conservative even when its retained tail happens to contain only zeroes.
The writable FsOps adapter handles nonempty writes, file-range copies, truncation
and supported sparse range edits by clearing native S_ISUID and executable
S_ISGID bits in the same TXG as the data change. Non-executable S_ISGID is retained,
empty writes leave metadata unchanged, and snapshots retain their original data
and permissions. Native SA `security.capability` attributes are removed in that
same TXG, including attributes stored in SA spill blocks. Unrelated xattrs are
preserved. Regular-file ownership requests also clear privileges atomically,
including requests that specify the current owner IDs. Exact capability removal
is available to the kernel's killpriv path; other security xattrs remain opaque.
Directory-backed capability values, including values shadowed by an SA copy,
still refuse the complete mutation before publication. Explicit native editor
APIs retain their separate set-ID-only and full privilege-clearing policies.
Capability regressions cover cold reopen, snapshots, native flag admission,
compound requests and modeled persistence cuts; their runtime execution and
native mounted qualification remain pending for this increment.

Write and truncate growth initialize newly visible bytes even when an existing
checksummed, compressed record contains nonzero bytes beyond the old logical
EOF. Sparse gaps stay sparse: traversal skips holes, full exposed blocks can
become holes, and only partial boundary blocks need data reads. Data, EOF,
timestamps and owner usage changes publish together; snapshots retain the
original data.
`fsync`, directory sync and unmount issue real device barriers and report errors.
An uncertain publication fences the mount until explicit recovery and reopen.

This entry point is experimental. Storage-model and FUSE transport regressions
do not establish native OpenZFS interchange or real mounted-syscall qualification.

## ZFS: punch holes and zero sparse ranges

The admitted native writer supports `tx-punch-hole` and `tx-zero-range` on
regular files in a selected writable head dataset. Supply the same explicit
pool, root candidate, offline-image and write authority used by other native
mutations:

```bash
ffs-zfs tx-punch-hole pool.img /large.bin --dataset data \
  --pool-guid "$POOL_GUID" --label 0 --slot "$SLOT" \
  --range-offset 4096 --range-length 33554432 --offline-image --allow-write
ffs-zfs tx-zero-range pool.img /large.bin --dataset data \
  --pool-guid "$POOL_GUID" --label 0 --slot "$SLOT" \
  --range-offset 4096 --range-length 8192 --keep-size \
  --offline-image --allow-write
```

Writable FsOps exposes `PUNCH_HOLE | KEEP_SIZE` and native ZFS `ZERO_RANGE`,
optionally with `KEEP_SIZE`. Full blocks become holes; partial edges preserve
neighboring bytes. Hole punching retains EOF. Zeroing without `--keep-size`
may extend EOF and also clears any allocated bytes in the newly visible gap.
Both operations follow native OpenZFS sparse semantics and provide **no space
reservation or preallocation guarantee**.

Traversal skips hole subtrees instead of walking the logical file size. Each
edit is bounded to 65,536 allocated leaves, 16 MiB of indirect metadata and
16 MiB of edge data. The native TXG publishes data, size, timestamps and
user/group/project accounting together. Snapshots retain their original blocks
through existing deadlist handling. Read-only/snapshot views and unsupported
protected-file profiles remain refused. `--range-offset` and `--range-length`
select file bytes; `--offset` and `--length` still select the image partition.

## ZFS: extract from surviving mirror disks

`--missing-mirror-member GUID` explicitly identifies every absent child of one
exported mirror. The surviving images must agree on the complete native
configuration and selected root; present and missing GUIDs must account for
all children exactly. The existing checked block pipeline serves committed
head and snapshot reads without inventing devices or weakening checksums.

```sh
# GUIDs and candidate numbers are placeholders, not automatic root selection.
ffs-zfs read survivor.img /important.bin --dataset data --offline-image \
  --pool-guid 123 --label 0 --slot 2 --missing-mirror-member 1002 > recovered.bin
```

This profile does not infer missing disks or choose the newest surviving TXG.
It refuses active pools, incomplete RAIDZ/striped topology, automatic import and
log recovery. It performs no backing writes or healing. One survivor remains a
mirror-owned view rather than being reinterpreted as a standalone leaf.
Constructed-image and CLI controls execute in `crates/ffs-zfs` via RCH; live
multi-disk OpenZFS pool-fault field qualification remains separate. See the [missing-mirror extraction profile](docs/ZFS_MISSING_MIRROR_PROFILE.md)
for exact limits, examples, proof scope and required validation.

### RAIDZ1/2/3 with explicitly absent children

`--missing-raidz-member GUID` provides a separate committed-view extraction
profile for an exported ordinary RAIDZ group. It retains native stripe width,
child order, parity count and the full GUID sum, even when only one image
survives. Missing columns have no supplied handle. Existing reconstruction
accepts bytes only after the original checksum and transform validate; corrupt
parity and additional read failures share the native parity budget.

```sh
# Three-child RAIDZ1: two actual images plus one declared absent native GUID.
ffs-zfs read first.img /important.bin --member second.img --offline-image \
  --pool-guid 123 --label 0 --slot 2 --missing-raidz-member 1003 > recovered.bin
```

All absent GUIDs must be declared, and their count must fit native parity.
Automatic import, replay and mixed mirror/RAIDZ declarations are refused before
image opens; no pool healing or latest-state authority is implied. Constructed-image,
CLI and head/snapshot controls execute in `crates/ffs-zfs` via RCH. See the
[missing-RAIDZ extraction profile](docs/ZFS_MISSING_RAIDZ_PROFILE.md) for limits
and validation still required before relying on the feature.

### Multiple top-level mirrors and mixed leaf/mirror pools

Explicit candidate reads now retain complete replica groups for multiple
top-level mirrors, including mixtures with standalone file/disk vdevs. Supply
every physical image with `--member`; native labels, not image argument order,
define vdev IDs and mirror child order. The selected pool GUID, label and slot
must agree across the complete exported topology. Per-vdev capacities and sector
sizes are preserved, and usable capacity is counted once per top-level vdev.

```sh
ffs-zfs read first.img /important.bin --member second.img \
  --member third.img --member fourth.img --offline-image \
  --pool-guid 123 --label 0 --slot 2 --dataset data > recovered.bin
```

Ordinary blocks, gang headers/fragments, redundancy scrub and existing ZIL
storage planning share the retained replica routing. A different vdev is not
a fallback unless another declared DVA selects it. Explicit `--missing-mirror-member`
is supported when every top-level mirror vdev retains at least one surviving
child; multiple RAIDZ groups and native write/import
authority remain outside this increment. Constructed-image Rust tests execute
in `crates/ffs-zfs`; see the [striped-mirror profile](docs/ZFS_STRIPED_MIRRORS.md).

Complete mirror/leaf stripes also support `--auto-import`. Selection checks all
surviving valid configurations, scans independently located rings using each
member's sector geometry, and retains the complete replica routing for root,
dataset and redundancy-scrub reads. Bad-checksum labels may be bypassed; valid
configuration conflicts, missing children and equal-TXG root forks may not.
Explicit candidate selection remains strict. The inherited highest-readable-TXG
policy can return an older committed view when newer roots are unreadable; it
does not establish newest-state or writable-pool authority.

```sh
ffs-zfs read first.img /important.bin --member second.img \
  --member third.img --member fourth.img --offline-image \
  --auto-import --pool-guid 123 --dataset data > recovered.bin
```

Explicit/automatic equivalence and multi-vdev controls execute in
`crates/ffs-zfs` via RCH. See
the profile above for the retained limits and required validation.

### Check redundancy, not only readability

`ffs-zfs scrub --verify-redundancy` rereads physical copies in the selected
dataset's DMU graph, including bounded gang-header and fragment trees, and checks
RAIDZ P/Q/R parity against the actual checksum-valid data columns. A good
alternate copy or successful reconstruction
no longer conceals a damaged replica or parity sector in this explicit mode.
Normal `scrub` retains its existing readability-only contract.

```sh
ffs-zfs scrub first.img --member second.img --offline-image \
  --pool-guid 123 --label 0 --slot 2 --dataset data --snapshot before \
  --verify-redundancy --max-copy-bytes 1073741824
```

The independent work budget is reserved before extra audit I/O. Missing members,
unverified parity, divergent gang headers and exhausted limits cannot
produce a clean redundancy result. No writes, healing, resilvering or pool-wide
coverage are implied; enclosing object-set roots, labels and other datasets stay
outside this walk. Physical-copy and gang-tree audit controls execute in
`crates/ffs-zfs` via RCH. Gang audit charges
include a conservative whole-tree allowance before manifest I/O; an incomplete
graph or saturated diagnostic ledger never becomes a clean audit. See the
[physical-copy audit profile](docs/ZFS_REDUNDANCY_SCRUB.md)
for precise coverage, counters and qualification requirements.

## Mounted performance and three-way FUSE transport floor

FrankenFS benchmarks mounted ext4 and btrfs against the live Linux kernel in the same
invocation using balanced crossovers, A/A null controls (`<= 1.025×` spread), and during-run
external-load gating. Every admissible same-transport mounted row currently loses to the
in-kernel filesystem; see [`docs/MOUNTED_KERNEL_SCORECARD.md`](docs/MOUNTED_KERNEL_SCORECARD.md)
and [`docs/MOUNTED_BTRFS_SCORECARD.md`](docs/MOUNTED_BTRFS_SCORECARD.md) for full tables,
absolute arm medians, and withdrawn/blocked rows.

To measure how much of the gap is inherent `/dev/fuse` + vendored `fuser` transport versus
FrankenFS's own engine, the comparator includes pure safe-Rust `--reference-arm passthrough`
and `--reference-arm null` (zero backing syscalls, seeded in RAM) arms built into the exact
same `ffs-cli` ELF (`2026-12-04`, bare-metal `hz4`, Linux `7.0.0-44-generic`, ELF `cfd6fcef…`):

- **Read-only metadata & read paths are transport-dominated (FrankenFS matches or beats
  passthrough FUSE):**
  - `ext4 warm-stat` (**ADMITTED**, `ext_load=clear`): `FrankenFS ÷ kernel = 6.81–6.89×`,
    `Null-FUSE ÷ kernel = 6.84×`, **`FrankenFS ÷ Null-FUSE = 1.0074×`** (+0.74% engine cost);
    against `Passthrough-FUSE` (`7.95×` vs kernel), **`FrankenFS ÷ Passthrough = 0.8582×`**
    (14.2% faster). On Linux 7.0 without audit rules, a same-ELF admitted A/B toggling
    `FFS_FUSE_POSIX_ACL=0` (with `xattr_suppression=refused`) cuts `ext4 warm-stat` **6.30×**
    (`0.1588×`, `25.63 ms → 4.07 ms` vs `3.71 ms` kernel), proving the gap is the kernel's
    uncached `system.posix_acl_access` `getxattr` on `uid=0` root `/`.
  - `btrfs warm-stat` (**ADMITTED**, `ext_load=clear`): `FrankenFS ÷ kernel = 1.0154×`,
    `Null-FUSE ÷ kernel = 1.0185×`, **`FrankenFS ÷ Null-FUSE = 0.9969×`** (`CANDIDATE_NEUTRAL`).
  - `ext4 readdir-stat-8t` (**ADMITTED**, `ext_load=clear`): `FrankenFS ÷ kernel = 3.45×`,
    `Passthrough ÷ kernel = 7.99×`, **`FrankenFS ÷ Passthrough = 0.4329×`** (2.31× faster).
  - `btrfs parallel-read-8t` (**ADMITTED**, `ext_load=clear`): `FrankenFS ÷ kernel = 1.16×`,
    `Passthrough ÷ kernel = 1.37×`, **`FrankenFS ÷ Passthrough = 0.8469×`** (15.3% faster).
- **Mutating namespace work carries real engine overhead (diagnostic `BLOCKED_NULL` /
  `CONTENDED`, not admitted):** on `create-delete-storm`, FrankenFS sits `1.72×` slower than
  `Passthrough` on ext4 (`596.9 ms` vs `346.0 ms`; `Null-FUSE` `199.2 ms`, kernel `83.6 ms`)
  and `1.63×` slower on btrfs (`537.0 ms` vs `331.7 ms`; `Null-FUSE` `162.0 ms`, kernel
  `168.8 ms`).
- **Durability boundaries (`fsync-journal-commit`, diagnostic `BLOCKED_NULL` on SATA SSD):**
  `Null-FUSE` finishes in `0.205–0.241 ms` (`<1%` of wall time vs `30.7–45.5 ms` kernel),
  proving ~99% of `fsync` latency is storage/durability rather than FUSE transport.

## Bounded offline directory walks

The unified walker can inspect native FAT16, FAT32, NTFS and ZFS images, as
well as selected partitions, with bounded directory-page concurrency:

```bash
ffs --offline-image walk image.img --parallel --read-data --json
ffs --offline-image --partition 1 walk disk.img \
  --parallel --max-entries 250000 --max-depth 64 --max-pending 8192
```

The same implementation is selectable for raw ext4 and btrfs images with
`--json` or any explicit limit. Existing raw ext4/btrfs invocations without
these options retain the optimized walker and its performance-reporting output.

The bounded defaults are 1,000,000 examined directory entries, depth 256 below
the root, and 65,536 queued tasks or entries in an individual returned page.
Filtered dot and control entries still consume the entry budget. The queue
limit is not a byte-level memory ceiling: concurrent page results and the
visited-directory set also occupy memory. Parallel mode uses at most sixteen
workers and retains cancellation and request-scope cleanup.

`--read-data` requires complete reads through each file's scoped size.
Premature EOF, cyclic continuation cookies, repeated directory identities and
exhausted limits fail the command instead of producing a successful partial
summary. JSON contains stable directory, file, stat and byte counts; timing is
written separately to stderr. An ordinary directory named `.zfs` is included;
only the synthetic ZFS root control directory is excluded.

## Whole-image external repair archives

The unified repair command can save and check an external repair archive for
one complete regular image file, including images with unreadable native
filesystem metadata:

```bash
ffs --offline-image repair image.img --sidecar image.ffs-repair \
  --sidecar-action encode --json
ffs repair image.img --sidecar image.ffs-repair --sidecar-action verify --json
ffs repair image.img --sidecar image.ffs-repair --sidecar-action scrub --json
```

Encoding requires `--offline-image` to acknowledge that the image is not
mounted or being modified by another writer. It creates a new archive without
overwriting an existing path and leaves the image unchanged. Verification and
scrubbing both check the complete saved image generation and repair-symbol
digests without modifying either file. A completed check reports
`saved_generation_verified`; a false result produces a nonzero exit status.
Archive parsing and I/O failures also produce a nonzero exit status.

A mismatch can reflect legitimate image changes since encoding. These actions
never restore saved bytes, and no `restore` action is accepted. Coverage is one
whole image: partition selectors, NTFS-specific selectors, ZFS pool/member or
dataset selectors, and legacy repair options are refused instead of being
silently ignored.

## Permission aware ext4 page I/O

`ffs_core::vfs::page_io::Ext4PageFile` provides 4096-byte pages with explicit
filesystem credentials, POSIX ACL checks, and inode generation validation.
Reads zero-fill the EOF tail; writes stay within the existing file size.
Permission checks and data access share one request snapshot. UID zero has no
implicit permission override.

```rust
use asupersync::Cx;
use ffs_core::{
    OpenFs,
    vfs::page_io::{Ext4PageFile, PageCredentials, PageWriteOutcome, PAGE_BYTES},
};
use ffs_types::InodeNumber;

fn overwrite_first_page(
    fs: &OpenFs,
    cx: &Cx,
    ino: InodeNumber,
    credentials: &PageCredentials<'_>,
    data: &[u8; PAGE_BYTES],
) -> ffs_error::Result<PageWriteOutcome> {
    let attr = fs.getattr(cx, ino)?;
    let file = Ext4PageFile::new(fs, ino, attr.generation)?;
    file.write_page(cx, credentials, 0, data)
}
```

Enable writes on the ext4 mount before calling this example, and retain the
inode's lookup or open reference. A receipt with `commit_seq: Some(_)` records
MVCC publication; inspect `post_commit_errors` without retrying the operation
as an unpublished write. Use the existing fsync boundary for storage durability.

## Build and explore

Use the checked-in Rust toolchain and the platform/dependency instructions in the
[detailed guide](README_EXT4_BTRFS.md) and [AGENTS.md](AGENTS.md).

```sh
cargo build -p ffs-cli --bins

# Unified six-format entry point (auto-detects ext4/btrfs/FAT16/FAT32/NTFS/ZFS + MBR/GPT --partition).
cargo run -p ffs-cli -- inspect /path/to/fs.img --json
cargo run -p ffs-cli -- partitions /path/to/disk.img --json
cargo run -p ffs-cli -- --partition 1 ls /path/to/disk.img / --json

# Format-specific companion tools remain available for advanced offline flags.
cargo run -p ffs-cli --bin ffs-fat -- inspect /path/to/fat.img
cargo run -p ffs-cli --bin ffs-ntfs -- --help
cargo run -p ffs-cli --bin ffs-zfs -- --help
```

Read-only mount and native-image examples, supported feature masks, ownership
projection and rejection rules are in the corresponding profiles:

| Profile | Documentation |
|---|---|
| FAT reads, names, mounts, checking and fresh-image creation | [FAT profile](docs/FAT_READ_PROFILE.md) |
| Existing-image FAT creation and directory growth | [Create-only profile](docs/FAT_CREATE_PROFILE.md) |
| NTFS native reads and read-only mounts | [NTFS profile](docs/NTFS_READ_PROFILE.md) |
| Opt-in NTFS index-directed path lookup | [Indexed lookup profile](docs/NTFS_INDEXED_LOOKUP.md) |
| NTFS MFT physical mappings versus native allocation bitmaps | [Allocation-check profile](docs/NTFS_ALLOCATION_CHECK.md) |
| ZFS datasets, snapshots, topology and read-only mounts | [ZFS profile](docs/ZFS_READ_PROFILE.md) |
| ZFS committed-view extraction from explicitly incomplete mirrors | [Missing-mirror profile](docs/ZFS_MISSING_MIRROR_PROFILE.md) |
| ZFS committed-view extraction with missing RAIDZ1/2/3 children | [Missing-RAIDZ profile](docs/ZFS_MISSING_RAIDZ_PROFILE.md) |
| ZFS physical-copy and RAIDZ parity audit of selected DMU graphs | [Redundancy scrub profile](docs/ZFS_REDUNDANCY_SCRUB.md) |
| ZFS complete multi-vdev mirror/leaf extraction | [Striped-mirror profile](docs/ZFS_STRIPED_MIRRORS.md) |
| ext4/btrfs architecture, operation and evidence | [Detailed guide](README_EXT4_BTRFS.md), [current parity ledger](FEATURE_PARITY.md) |

## Architecture and remaining priorities

Native parsing belongs in `ffs-ondisk`; image and block I/O, transaction control,
filesystem operations, FUSE adaptation, repair and evidence have distinct
boundaries. The project uses `asupersync::Cx` for explicit budget/cancellation
propagation. Full context propagation and worker scoping remain work, not a
blanket property of every existing path.

The multi-format plan deliberately separates native compatibility from
FrankenFS-specific improvements. FAT directory creation (`mkdir`), offline
`unlink`/`rmdir`/`rename`/`resize`, pure-Rust `format` (FAT16/FAT32, NTFS,
and single-leaf OpenZFS `v5000`), unified offline `ffs-cli resize` (FAT16/FAT32
and NTFS), bounded MBR/GPT `--partition` slice discovery, unified six-format
read/inspect/check/scrub routing in `ffs-cli`, and six-format headless
`ffs-cli tui --snapshot-json` telemetry are implemented. The remaining
high-impact work includes FAT Windows naming/mounted power-cut qualification;
live Windows/OpenZFS interoperability qualification for NTFS and ZFS writable
profiles; ZFS ZIL writing and `device_rebuild`/`fast_dedup` write support;
multi-device btrfs RW; mounted kernel performance parity (`ext4`/`btrfs`);
and executable native-interchange, crash/reopen and mounted-operation evidence
for each admitted profile.

The [comprehensive plan](COMPREHENSIVE_PLAN_FOR_NTFS_FAT16_FAT32_AND_ZFS.md),
[implementation workpackages](docs/NTFS_FAT_ZFS_IMPLEMENTATION_WORKPACKAGES.md),
and `.beads/` track these separately. Implemented symbols, authored tests,
executed tests and native interoperability are different evidence levels.

For contributors, use the repository's prescribed remote execution workflow
when available. The focused FAT checks are:

```sh
rch exec -- cargo test -p ffs-fat
rch exec -- cargo test -p ffs --lib native::tests
rch exec -- cargo check -p ffs-cli --bin ffs-fat
rch exec -- cargo clippy -p ffs-cli --bin ffs-fat --all-targets -- -D warnings
cargo fmt --check
```

Passing those is necessary, not sufficient for filesystem readiness. Existing
native-format compatibility, fault-injection, mounted and release gates remain
in force; none are waived by adding a format or a new command.

Direct-to-`main` pushes enforce `git diff --check`, `cargo fmt --check`,
`cargo check --workspace --all-targets` and
`cargo clippy --workspace --all-targets -- -D warnings` (plus performance-ledger
preflight) through the repository hook installer:

```sh
./scripts/install_gate_hooks.sh
./scripts/verify_pre_push_gates.sh
./tests/gates/hook_refuses_red.sh
```

An emergency pre-push bypass requires both `FFS_PRE_PUSH_BYPASS=1` and an
explicit `Gate-Bypass: <reason>` commit trailer on `HEAD`, which is recorded in
`artifacts/gates/<timestamp>/summary.json`. On GitHub,
`.github/workflows/ci.yml`, `.github/workflows/xfstests.yml` and
`.github/workflows/artifact-gates.yml` execute automatically on every push to
`main` (including strict workspace Clippy, differential FAT/NTFS/ZFS native
reader/mount oracle checks, sandboxed inspection, canonical §22.1 gates, and
ext4/btrfs `xfstests` regression baselines). See
[docs/reality-check-bridge-writeup.md](docs/reality-check-bridge-writeup.md)
for the current dated audit of verified execution receipts versus remaining
live-qualification gaps.

### Source inventory

The current source-derived test inventory contains 24 crates under `crates/`,
68 fuzz targets, 174 Rust benchmark files, 132 tracked E2E scripts and
226 tracked insta snapshots. The evidence schema declares 26 evidence-event types.
These are source counts, not executed-test or readiness results.
The [fuzz inventory](fuzz/fuzz_targets/) has the badge count
![68 fuzz targets](https://img.shields.io/badge/fuzz%20targets-68-brightgreen).
The detailed guide retains [Decision 10: 132 E2E gate scripts](README_EXT4_BTRFS.md#decision-10-132-e2e-gate-scripts).

The btrfs reader declares 23 command variants for send streams and item-type
constants (26 currently). MVCC exposes 4 executable same-block merge mechanisms
through the 5-outcome `MergeProofMechanism` enum; the remaining outcome refuses
same-block merging. Enum and file counts do not qualify native interchange,
durability or mounted behavior.

## License

See [LICENSE](LICENSE) for the project's MIT + OpenAI/Anthropic Rider terms.
