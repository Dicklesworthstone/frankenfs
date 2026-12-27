//! bd-fos-ucr-37-ied: private preparation and a single publication decision,
//! through the exported interface only.
//!
//! [`Kernel`] plays the side that decides and that outlives every file server.
//! [`Disk`] remembers each write and sync, so a crash can be placed after any of
//! them. [`Model`] says what the filesystem must contain and shares no code with
//! the library; `e2fsck` and `debugfs` judge the images as well.
//!
//! `FFS_REQUIRE_ORACLES=1` turns missing e2fsprogs into a failure. To repeat:
//! `cargo test -p ffs-core --test publication -- --nocapture`

use asupersync::Cx;
use ffs_block::ByteDevice;
use ffs_core::publication::{
    CommittedDecision, FrozenPreparation, PUBLICATION_FILE, PublicationConfig, PublicationError,
    PublicationKey, PublicationReplay, frozen_payload,
};
use ffs_core::{
    Ext4DataErrPolicy, Ext4DataMode, Ext4JournalReplayMode, FileType, FsOps, MvccIsolationMode,
    OpenFs, OpenOptions, RepairFlushLifecycle, RequestOp, RequestScope, SetAttrRequest,
    XattrSetMode,
};
use ffs_error::FfsError;
use ffs_types::{BlockNumber, ByteOffset, InodeNumber};
use parking_lot::Mutex;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, UNIX_EPOCH};

const ROOT: InodeNumber = InodeNumber(2);
const BLOCK: usize = 4096;
const LABEL: &str = "user.label";
const MODES: [Ext4DataMode; 2] = [Ext4DataMode::Journal, Ext4DataMode::Ordered];

// ── Storage ──────────────────────────────────────────────────────────────

#[derive(Clone)]
enum Event {
    Write { at: usize, bytes: Vec<u8> },
    Sync,
}

/// What fails from now on.
#[derive(Default)]
struct Faults {
    reads: AtomicBool,
    writes: AtomicBool,
}

#[derive(Clone)]
struct Disk(Arc<Mutex<(Vec<u8>, Vec<Event>)>>, Arc<Faults>);

impl Disk {
    fn new(bytes: Vec<u8>) -> Self {
        let state = Arc::new(Mutex::new((bytes, Vec::new())));
        Self(state, Arc::default())
    }

    fn fail(&self, reads: bool, writes: bool) {
        self.1.reads.store(reads, Ordering::Release);
        self.1.writes.store(writes, Ordering::Release);
    }

    fn check(fault: &AtomicBool) -> ffs_error::Result<()> {
        if fault.load(Ordering::Acquire) {
            return Err(FfsError::Io(std::io::ErrorKind::Other.into()));
        }
        Ok(())
    }

    fn bytes(&self) -> Vec<u8> {
        self.0.lock().0.clone()
    }

    /// Forget the past and return the content that later events build on.
    fn start_history(&self) -> Vec<u8> {
        let mut disk = self.0.lock();
        disk.1.clear();
        disk.0.clone()
    }

    fn events(&self) -> Vec<Event> {
        self.0.lock().1.clone()
    }

    fn event_count(&self) -> usize {
        self.0.lock().1.len()
    }
}

fn range(at: ByteOffset, len: usize, size: usize) -> ffs_error::Result<std::ops::Range<usize>> {
    let start = usize::try_from(at.0).unwrap_or(usize::MAX);
    match start.checked_add(len) {
        Some(end) if end <= size => Ok(start..end),
        _ => Err(FfsError::Io(std::io::ErrorKind::UnexpectedEof.into())),
    }
}

impl ByteDevice for Disk {
    fn len_bytes(&self) -> u64 {
        self.0.lock().0.len() as u64
    }

    fn read_exact_at(&self, _cx: &Cx, at: ByteOffset, buf: &mut [u8]) -> ffs_error::Result<()> {
        Self::check(&self.1.reads)?;
        let disk = self.0.lock();
        buf.copy_from_slice(&disk.0[range(at, buf.len(), disk.0.len())?]);
        drop(disk);
        Ok(())
    }

    fn write_all_at(&self, _cx: &Cx, at: ByteOffset, buf: &[u8]) -> ffs_error::Result<()> {
        Self::check(&self.1.writes)?;
        let mut disk = self.0.lock();
        let target = range(at, buf.len(), disk.0.len())?;
        disk.1.push(Event::Write {
            at: target.start,
            bytes: buf.to_vec(),
        });
        disk.0[target].copy_from_slice(buf);
        drop(disk);
        Ok(())
    }

    fn sync(&self, _cx: &Cx) -> ffs_error::Result<()> {
        Self::check(&self.1.writes)?;
        self.0.lock().1.push(Event::Sync);
        Ok(())
    }
}

/// What became of the writes that no sync had covered when the crash came.
#[derive(Debug, Clone, Copy)]
enum Tail {
    AllArrived,
    /// An arbitrary half of their blocks.
    Half(u64),
}

impl Tail {
    fn arrived(self, event: usize, block: usize) -> bool {
        match self {
            Self::AllArrived => true,
            Self::Half(seed) => {
                let which = ((event as u64) << 32) | block as u64;
                let mixed = (which ^ seed).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                (mixed ^ (mixed >> 29)).wrapping_mul(0xBF58_476D_1CE4_E5B9) >> 63 == 0
            }
        }
    }
}

/// Storage after a crash that came when `cut` events had been issued.
fn crash_image(base: &[u8], events: &[Event], cut: usize, tail: Tail) -> Vec<u8> {
    let synced = events[..cut]
        .iter()
        .rposition(|event| matches!(event, Event::Sync))
        .unwrap_or(0);
    let mut image = base.to_vec();
    for (index, event) in events[..cut].iter().enumerate() {
        let Event::Write { at, bytes } = event else {
            continue;
        };
        for (number, block) in bytes.chunks(BLOCK).enumerate() {
            if index < synced || tail.arrived(index, number) {
                let start = at + number * BLOCK;
                image[start..start + block.len()].copy_from_slice(block);
            }
        }
    }
    image
}

// ── e2fsprogs ────────────────────────────────────────────────────────────

/// Run an e2fsprogs tool. `None`, or a failure if the environment requires the
/// oracles, when it is not installed.
fn tool(name: &str, args: &[&str]) -> Option<(bool, Vec<u8>)> {
    // The tools then stamp this time, so a fixture is the same in every run.
    let mut command = Command::new(name);
    command.env("E2FSPROGS_FAKE_TIME", "1700000000");
    match command.args(args).output() {
        Ok(output) => Some((
            output.status.success(),
            [output.stdout, output.stderr].concat(),
        )),
        Err(error) => {
            assert!(
                std::env::var_os("FFS_REQUIRE_ORACLES").is_none_or(|value| value != "1"),
                "FFS_REQUIRE_ORACLES=1 but `{name}` cannot run: {error}"
            );
            eprintln!("SKIP oracle_unavailable tool={name}");
            None
        }
    }
}

/// A fresh 16 MiB image with a 4 MiB journal.
fn formatted() -> Option<Vec<u8>> {
    formatted_with(&[])
}

/// The same with these options as well.
fn formatted_with(options: &[&str]) -> Option<Vec<u8>> {
    const USUAL: [&str; 14] = [
        "-q",
        "-F",
        "-b",
        "4096",
        "-I",
        "256",
        "-N",
        "512",
        "-J",
        "size=4",
        "-U",
        "37373737-3737-4737-8737-373737373737",
        "-E",
        "hash_seed=73737373-7373-4373-9373-737373737373",
    ];
    let dir = tempfile::TempDir::new().expect("temporary directory");
    let path = dir.path().join("fixture.ext4");
    let file = std::fs::File::create(&path).expect("create image");
    file.set_len(16 << 20).expect("size image");
    drop(file);
    let path = path.to_str().expect("UTF-8 path");
    let (ok, output) = tool("mkfs.ext4", &[&USUAL, options, &[path]].concat())?;
    assert!(ok, "{}", String::from_utf8_lossy(&output));
    Some(std::fs::read(path).expect("read image"))
}

/// Judge an image without this library's help.
fn assert_clean(dir: &Path, name: &str, image: &[u8], context: &str) {
    let path = dir.join(name);
    std::fs::write(&path, image).expect("write image");
    if let Some((ok, output)) = tool("e2fsck", &["-fn", path.to_str().expect("UTF-8 path")]) {
        assert!(ok, "{context}: {}", String::from_utf8_lossy(&output));
    }
}

// ── Mounting ─────────────────────────────────────────────────────────────

fn config(server_generation: u64) -> PublicationConfig {
    PublicationConfig {
        lineage: *b"ucr-37 test line",
        server_generation,
        seal_key: [0x37; 32],
    }
}

fn mount_options(mode: Ext4DataMode, defer_orphans: bool) -> OpenOptions {
    OpenOptions {
        ext4_journal_replay_mode: Ext4JournalReplayMode::Apply,
        ext4_defer_orphan_recovery: defer_orphans,
        ext4_data_mode: Some(mode),
        ..OpenOptions::default()
    }
}

fn mount_with(cx: &Cx, disk: &Disk, options: &OpenOptions) -> OpenFs {
    let mut fs = OpenFs::from_device(cx, Box::new(disk.clone()), options).expect("open image");
    fs.enable_writes(cx).expect("enable writes");
    assert!(
        fs.attach_ext4_internal_jbd2_writer(cx)
            .expect("attach journal")
    );
    fs
}

fn mount(cx: &Cx, disk: &Disk, mode: Ext4DataMode) -> OpenFs {
    mount_with(cx, disk, &mount_options(mode, true))
}

/// A formatted, mounted filesystem with publications open.
fn server(cx: &Cx, mode: Ext4DataMode) -> Option<(OpenFs, Disk)> {
    let disk = Disk::new(formatted()?);
    let fs = mount(cx, &disk, mode);
    let watermark = fs.open_publications(cx, config(1)).expect("open");
    assert_eq!(watermark.lsn, 0);
    Some((fs, disk))
}

// ── Requests, and what they mean ─────────────────────────────────────────

#[derive(Debug, Clone)]
enum Step {
    Create(&'static str),
    Mkdir(&'static str),
    /// Name, and target.
    Symlink(&'static str, &'static str),
    /// Append this many of this byte.
    Append(&'static str, u8, usize),
    /// Overwrite this many bytes from the start.
    Overwrite(&'static str, u8, usize),
    Truncate(&'static str, u64),
    Label(&'static str, &'static str),
    Rename(&'static str, &'static str),
    Unlink(&'static str),
    Rmdir(&'static str),
}

fn split(path: &str) -> (&str, &OsStr) {
    let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
    (parent, OsStr::new(name))
}

fn resolve(
    fs: &OpenFs,
    cx: &Cx,
    scope: &mut RequestScope,
    path: &str,
) -> ffs_error::Result<InodeNumber> {
    let mut ino = ROOT;
    for name in path.split('/').filter(|name| !name.is_empty()) {
        ino = FsOps::lookup(fs, cx, scope, ino, OsStr::new(name))?.ino;
    }
    Ok(ino)
}

fn perform(fs: &OpenFs, cx: &Cx, scope: &mut RequestScope, step: &Step) -> ffs_error::Result<()> {
    let path = match step {
        Step::Create(path)
        | Step::Mkdir(path)
        | Step::Symlink(path, _)
        | Step::Append(path, ..)
        | Step::Overwrite(path, ..)
        | Step::Truncate(path, _)
        | Step::Label(path, _)
        | Step::Rename(path, _)
        | Step::Unlink(path)
        | Step::Rmdir(path) => path,
    };
    let (parent, name) = split(path);
    let parent = resolve(fs, cx, scope, parent)?;
    match step {
        Step::Create(_) => FsOps::create(fs, cx, scope, parent, name, 0o644, 0, 0).map(drop),
        Step::Mkdir(_) => FsOps::mkdir(fs, cx, scope, parent, name, 0o755, 0, 0).map(drop),
        Step::Symlink(_, target) => {
            FsOps::symlink(fs, cx, scope, parent, name, Path::new(target), 0, 0).map(drop)
        }
        Step::Append(_, byte, len) => {
            let attr = FsOps::lookup(fs, cx, scope, parent, name)?;
            FsOps::write(fs, cx, scope, attr.ino, attr.size, &vec![*byte; *len])
                .map(|written| assert_eq!(written as usize, *len))
        }
        Step::Overwrite(_, byte, len) => {
            let ino = FsOps::lookup(fs, cx, scope, parent, name)?.ino;
            FsOps::write(fs, cx, scope, ino, 0, &vec![*byte; *len])
                .map(|written| assert_eq!(written as usize, *len))
        }
        Step::Truncate(_, size) => {
            let ino = FsOps::lookup(fs, cx, scope, parent, name)?.ino;
            let request = SetAttrRequest {
                size: Some(*size),
                ..SetAttrRequest::default()
            };
            FsOps::setattr(fs, cx, scope, ino, &request).map(drop)
        }
        Step::Label(_, value) => {
            let ino = FsOps::lookup(fs, cx, scope, parent, name)?.ino;
            let value = value.as_bytes();
            FsOps::setxattr(fs, cx, scope, ino, LABEL, value, XattrSetMode::Set)
        }
        Step::Rename(_, to) => {
            let (to_parent, to_name) = split(to);
            let to_parent = resolve(fs, cx, scope, to_parent)?;
            FsOps::rename(fs, cx, scope, parent, name, to_parent, to_name)
        }
        Step::Unlink(_) => FsOps::unlink(fs, cx, scope, parent, name),
        Step::Rmdir(_) => FsOps::rmdir(fs, cx, scope, parent, name),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    Dir,
    File {
        data: Vec<u8>,
        label: Option<Vec<u8>>,
    },
    Symlink(Vec<u8>),
}

/// Every path and what it holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Model(BTreeMap<String, Node>);

impl Model {
    fn file(&mut self, path: &str) -> (&mut Vec<u8>, &mut Option<Vec<u8>>) {
        match self.0.get_mut(path) {
            Some(Node::File { data, label }) => (data, label),
            other => panic!("{path} is {other:?}"),
        }
    }

    fn step(&mut self, step: &Step) {
        match step {
            Step::Create(path) => {
                let node = Node::File {
                    data: Vec::new(),
                    label: None,
                };
                self.0.insert((*path).to_owned(), node);
            }
            Step::Mkdir(path) => {
                self.0.insert((*path).to_owned(), Node::Dir);
            }
            Step::Symlink(path, target) => {
                let node = Node::Symlink(target.as_bytes().to_vec());
                self.0.insert((*path).to_owned(), node);
            }
            Step::Append(path, byte, len) => {
                let data = self.file(path).0;
                data.resize(data.len() + len, *byte);
            }
            Step::Overwrite(path, byte, len) => {
                let data = self.file(path).0;
                data.resize(data.len().max(*len), 0);
                data[..*len].fill(*byte);
            }
            Step::Truncate(path, size) => {
                let size = usize::try_from(*size).expect("test size");
                self.file(path).0.resize(size, 0);
            }
            Step::Label(path, value) => {
                *self.file(path).1 = Some(value.as_bytes().to_vec());
            }
            Step::Rename(from, to) => {
                let below = format!("{from}/");
                let moved: Vec<String> = self
                    .0
                    .keys()
                    .filter(|path| *path == from || path.starts_with(&below))
                    .cloned()
                    .collect();
                for path in moved {
                    let node = self.0.remove(&path).expect("listed");
                    self.0.insert(format!("{to}{}", &path[from.len()..]), node);
                }
            }
            Step::Unlink(path) | Step::Rmdir(path) => {
                self.0.remove(*path).expect("exists");
            }
        }
    }

    fn after(&self, steps: &[Step]) -> Self {
        let mut next = self.clone();
        for step in steps {
            next.step(step);
        }
        next
    }

    fn read(fs: &OpenFs, cx: &Cx) -> Self {
        let read = |(path, (ino, kind))| {
            let node = match kind {
                FileType::Directory => Node::Dir,
                FileType::Symlink => Node::Symlink(fs.readlink(cx, ino).expect("readlink")),
                _ => Node::File {
                    data: contents(fs, cx, ino),
                    label: FsOps::getxattr(fs, cx, ino, LABEL).expect("getxattr"),
                },
            };
            (path, node)
        };
        Self(walk(fs, cx).into_iter().map(read).collect())
    }

    /// The first difference, short enough to print.
    fn first_difference(&self, actual: &Self) -> Option<String> {
        let paths: BTreeSet<&String> = self.0.keys().chain(actual.0.keys()).collect();
        let describe = |node: Option<&Node>| match node {
            None => "nothing".to_owned(),
            Some(Node::File { data, label }) => {
                format!("{} bytes {} {label:?}", data.len(), blake3::hash(data))
            }
            Some(other) => format!("{other:?}"),
        };
        paths
            .into_iter()
            .find(|path| self.0.get(*path) != actual.0.get(*path))
            .map(|path| {
                format!(
                    "{path}: expected {}, found {}",
                    describe(self.0.get(path)),
                    describe(actual.0.get(path))
                )
            })
    }
}

/// Every path below the root, without the entries that are not the test's.
fn walk(fs: &OpenFs, cx: &Cx) -> BTreeMap<String, (InodeNumber, FileType)> {
    let mut paths = BTreeMap::new();
    let mut dirs = vec![(String::new(), ROOT)];
    while let Some((prefix, dir)) = dirs.pop() {
        let mut offset = 0;
        loop {
            let page = fs.readdir(cx, dir, offset).expect("readdir");
            let Some(last) = page.last() else { break };
            offset = last.offset;
            for entry in &page {
                let name = entry.name_str();
                let ours = !matches!(name.as_str(), "." | "..")
                    && (dir != ROOT || (name != "lost+found" && name != PUBLICATION_FILE));
                if !ours {
                    continue;
                }
                let path = format!("{prefix}{name}");
                if entry.kind == FileType::Directory {
                    dirs.push((format!("{path}/"), entry.ino));
                }
                let earlier = paths.insert(path, (entry.ino, entry.kind));
                assert!(earlier.is_none(), "duplicate name");
            }
        }
    }
    paths
}

fn contents(fs: &OpenFs, cx: &Cx, ino: InodeNumber) -> Vec<u8> {
    let size = fs.getattr(cx, ino).expect("getattr").size;
    fs.read(cx, ino, 0, u32::try_from(size).expect("test size"))
        .expect("read")
}

fn find(fs: &OpenFs, cx: &Cx, path: &str) -> Option<InodeNumber> {
    let mut ino = ROOT;
    for name in path.split('/') {
        match fs.lookup(cx, ino, OsStr::new(name)) {
            Ok(attr) => ino = attr.ino,
            Err(FfsError::NotFound(_)) => return None,
            Err(error) => panic!("lookup {path}: {error}"),
        }
    }
    Some(ino)
}

fn assert_model(fs: &OpenFs, cx: &Cx, expected: &Model) {
    if let Some(difference) = expected.first_difference(&Model::read(fs, cx)) {
        panic!("{difference}");
    }
}

// ── The deciding side ────────────────────────────────────────────────────

/// Numbers requests and keeps what was committed. It never looks inside a
/// record.
#[derive(Default)]
struct Kernel {
    requests: u64,
    log: Vec<(FrozenPreparation, CommittedDecision)>,
}

impl Kernel {
    fn request(&mut self) -> PublicationKey {
        self.requests += 1;
        PublicationKey {
            request_id: self.requests,
            slot_generation: 1,
        }
    }

    fn commit(&mut self, frozen: &FrozenPreparation) -> CommittedDecision {
        let decision = CommittedDecision {
            key: frozen.key,
            lsn: self.log.len() as u64 + 1,
            staging_digest: frozen.staging_digest,
        };
        self.log.push((frozen.clone(), decision));
        decision
    }

    /// Prepare `steps` as one request.
    fn prepare(
        &mut self,
        fs: &OpenFs,
        cx: &Cx,
        steps: &[Step],
    ) -> Result<FrozenPreparation, PublicationError> {
        self.prepare_with(fs, cx, |scope| {
            steps
                .iter()
                .try_for_each(|step| perform(fs, cx, scope, step))
        })
    }

    /// Prepare whatever `change` stages as one request.
    fn prepare_with(
        &mut self,
        fs: &OpenFs,
        cx: &Cx,
        change: impl FnOnce(&mut RequestScope) -> ffs_error::Result<()>,
    ) -> Result<FrozenPreparation, PublicationError> {
        let key = self.request();
        let mut scope = fs.begin_publication_scope(cx, RequestOp::Write)?;
        if let Err(error) = scope.stage(change) {
            fs.abandon_publication_scope(cx, scope)?;
            return Err(error.into());
        }
        let reply = format!("reply to {}", key.request_id);
        let frozen = fs.prepare_publication(cx, scope, key, reply.as_bytes())?;
        assert_eq!(
            frozen_payload(&frozen.record).expect("payload"),
            reply.as_bytes()
        );
        Ok(frozen)
    }

    /// Prepare, commit and apply `steps`.
    fn publish(&mut self, fs: &OpenFs, cx: &Cx, steps: &[Step]) {
        let frozen = self.prepare(fs, cx, steps).expect("prepare");
        let decision = self.commit(&frozen);
        fs.apply_publication(cx, &decision).expect("apply");
    }
}

/// The same operations without the protocol, as one ordinary request.
fn ordinary(fs: &OpenFs, cx: &Cx, steps: &[Step]) -> ffs_error::Result<()> {
    ordinary_with(fs, cx, |scope| {
        steps
            .iter()
            .try_for_each(|step| perform(fs, cx, scope, step))
    })
}

fn ordinary_with(
    fs: &OpenFs,
    cx: &Cx,
    change: impl FnOnce(&mut RequestScope) -> ffs_error::Result<()>,
) -> ffs_error::Result<()> {
    let mut scope = FsOps::begin_request_scope(fs, cx, RequestOp::Write)?;
    scope.mark_composite();
    let done =
        change(&mut scope).and_then(|()| FsOps::commit_request_scope(fs, cx, &mut scope).map(drop));
    FsOps::end_request_scope(fs, cx, RequestOp::Write, scope)?;
    done
}

fn is_conflict<T: std::fmt::Debug>(result: &Result<T, FfsError>) -> bool {
    matches!(result, Err(FfsError::MvccConflict { .. }))
}

/// A conflict about the head of the orphan list, which is in the superblock's
/// block, and not about a block that two requests happen to share.
fn is_about_the_list<T: std::fmt::Debug>(result: &Result<T, FfsError>) -> bool {
    matches!(result, Err(FfsError::MvccConflict { block: 0, .. }))
}

// ── Before and after the verdict ─────────────────────────────────────────

#[test]
fn a_preparation_is_invisible_until_its_verdict() {
    for mode in MODES {
        let cx = Cx::for_testing();
        let Some((fs, disk)) = server(&cx, mode) else {
            return;
        };
        let mut kernel = Kernel::default();
        let setup = [
            Step::Mkdir("d"),
            Step::Create("d/old"),
            Step::Append("d/old", b'o', 9000),
        ];
        kernel.publish(&fs, &cx, &setup);
        fs.sync_all_to_device(&cx).expect("sync");
        let before = Model::default().after(&setup);
        let quiet = disk.bytes();

        let steps = [
            Step::Create("new"),
            Step::Append("new", b'n', 6000),
            Step::Label("new", "fresh"),
            Step::Rename("d/old", "moved"),
            Step::Truncate("moved", 100),
            Step::Rmdir("d"),
        ];
        let after = before.after(&steps);
        let frozen = kernel.prepare(&fs, &cx, &steps).expect("prepare");

        // Every reader sees the old state, and so does the storage.
        assert_model(&fs, &cx, &before);
        assert_eq!(fs.publication_watermark().expect("open").lsn, 1);
        fs.sync_all_to_device(&cx).expect("sync");
        assert!(disk.bytes() == quiet, "a preparation reached the storage");

        // Whoever needs the same names loses the race, and nothing is mixed.
        let root =
            |from: &str, to: &str| fs.rename(&cx, ROOT, OsStr::new(from), ROOT, OsStr::new(to));
        assert!(is_conflict(&root("d", "e")));
        assert!(is_conflict(&fs.create(
            &cx,
            ROOT,
            OsStr::new("new"),
            0o644,
            0,
            0
        )));
        assert!(is_conflict(&ordinary(&fs, &cx, &[Step::Unlink("d/old")])));
        let rival = kernel.prepare(&fs, &cx, &[Step::Unlink("d/old")]);
        assert!(matches!(
            rival,
            Err(PublicationError::Filesystem(FfsError::MvccConflict { .. }))
        ));
        assert_model(&fs, &cx, &before);

        let decision = kernel.commit(&frozen);
        fs.apply_publication(&cx, &decision).expect("apply");
        assert_model(&fs, &cx, &after);
        let watermark = fs.publication_watermark().expect("open");
        assert_eq!(watermark.lsn, 2);
        assert_eq!(
            watermark.decision_digest,
            decision.digest(&config(1).lineage, 1)
        );
        // The verdict is used up, and the names are free again.
        assert!(matches!(
            fs.apply_publication(&cx, &decision),
            Err(PublicationError::Unknown(_))
        ));
        root("moved", "again").expect("rename after the verdict");
    }
}

#[test]
fn an_aborted_preparation_leaves_nothing() {
    let cx = Cx::for_testing();
    let Some((fs, disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let setup = [Step::Create("f"), Step::Append("f", b'f', 20_000)];
    kernel.publish(&fs, &cx, &setup);
    fs.sync_all_to_device(&cx).expect("sync");
    let expected = Model::default().after(&setup);
    let image = disk.bytes();
    let versions = fs.mvcc_version_count();
    let commits = fs.current_snapshot();

    let steps = [
        Step::Mkdir("d"),
        Step::Create("d/g"),
        Step::Append("d/g", b'g', 50_000),
        Step::Unlink("f"),
    ];
    let frozen = kernel.prepare(&fs, &cx, &steps).expect("prepare");
    fs.discard_publication(&cx, frozen.key).expect("discard");
    assert!(matches!(
        fs.discard_publication(&cx, frozen.key),
        Err(PublicationError::Unknown(_))
    ));

    // A request that was given up before it was prepared.
    let mut scope = fs
        .begin_publication_scope(&cx, RequestOp::Create)
        .expect("begin");
    scope
        .stage(|scope| perform(&fs, &cx, scope, &Step::Create("h")))
        .expect("stage");
    fs.abandon_publication_scope(&cx, scope).expect("abandon");

    // One whose caller was cancelled before its reply was frozen.
    let cancelled = Cx::for_testing();
    let mut scope = fs
        .begin_publication_scope(&cancelled, RequestOp::Create)
        .expect("begin");
    scope
        .stage(|scope| perform(&fs, &cancelled, scope, &Step::Create("i")))
        .expect("stage");
    cancelled.set_cancel_requested(true);
    let key = kernel.request();
    assert!(matches!(
        fs.prepare_publication(&cancelled, scope, key, b""),
        Err(PublicationError::Filesystem(FfsError::Cancelled))
    ));

    // One with a failed step. The caller drops the error and prepares it all
    // the same.
    let mut scope = fs
        .begin_publication_scope(&cx, RequestOp::Create)
        .expect("begin");
    for step in [Step::Create("j"), Step::Unlink("missing")] {
        let _dropped = scope.stage(|scope| perform(&fs, &cx, scope, &step));
    }
    let key = kernel.request();
    assert!(matches!(
        fs.prepare_publication(&cx, scope, key, b""),
        Err(PublicationError::StepFailed)
    ));

    fs.sync_all_to_device(&cx).expect("sync");
    assert_model(&fs, &cx, &expected);
    assert_eq!(fs.mvcc_version_count(), versions);
    assert_eq!(fs.current_snapshot(), commits);
    assert!(
        disk.bytes() == image,
        "an aborted request reached the storage"
    );

    // Neither the names nor the space are taken: the same request succeeds.
    kernel.publish(&fs, &cx, &steps);
    assert_model(&fs, &cx, &expected.after(&steps));
}

/// The kernel's slot is one atomic word. Whoever changes it from pending has
/// decided, and the filesystem follows.
#[test]
fn cancellation_races_the_verdict_and_one_of_them_wins() {
    const PENDING: u8 = 0;
    const COMMITTED: u8 = 1;
    const ABORTED: u8 = 2;
    let cx = Cx::for_testing();
    let Some((fs, _disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let setup = [Step::Create("log"), Step::Create("other")];
    kernel.publish(&fs, &cx, &setup);
    let mut expected = Model::default().after(&setup);
    let (mut committed, mut aborted) = (0, 0);
    for round in 0..60_u8 {
        let steps = [
            Step::Append("log", round, 700),
            Step::Overwrite("other", round, 300),
        ];
        let frozen = kernel.prepare(&fs, &cx, &steps).expect("prepare");
        let slot = AtomicU8::new(PENDING);
        let decide = |verdict| {
            slot.compare_exchange(PENDING, verdict, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        };
        // Two rounds of three fix who comes first, so both outcomes occur.
        let start = Barrier::new(2);
        std::thread::scope(|threads| {
            threads.spawn(|| {
                if round % 3 == 0 {
                    decide(ABORTED);
                }
                start.wait();
                decide(ABORTED);
            });
            if round % 3 == 1 {
                decide(COMMITTED);
            }
            start.wait();
            decide(COMMITTED);
        });
        if slot.load(Ordering::Acquire) == COMMITTED {
            let decision = kernel.commit(&frozen);
            // Cancelling the caller now is too late.
            let late = Cx::for_testing();
            late.set_cancel_requested(true);
            fs.apply_publication(&late, &decision).expect("apply");
            expected = expected.after(&steps);
            committed += 1;
        } else {
            fs.discard_publication(&cx, frozen.key).expect("discard");
            aborted += 1;
        }
        assert_model(&fs, &cx, &expected);
    }
    assert!(committed >= 20 && aborted >= 20);
    assert_eq!(
        fs.publication_watermark().expect("open").lsn,
        kernel.log.len() as u64
    );
}

/// The same race without a slot in front of it: the filesystem gets both
/// verdicts at once. One of them finds the preparation, the other finds
/// nothing, and the state follows the first.
#[test]
fn two_verdicts_on_one_preparation_cannot_both_be_carried_out() {
    let cx = Cx::for_testing();
    let Some((fs, disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let setup = [Step::Create("log"), Step::Create("other")];
    kernel.publish(&fs, &cx, &setup);
    let mut expected = Model::default().after(&setup);
    let (mut committed, mut aborted) = (0, 0);
    for round in 0..200_u8 {
        fs.sync_all_to_device(&cx).expect("sync");
        assert_counted(&fs, &cx, &Survey::of(&fs, &cx), "between the rounds");
        let quiet = disk.bytes();
        let steps = [
            Step::Append("log", round, 700),
            Step::Overwrite("other", round, 300),
        ];
        let frozen = kernel.prepare(&fs, &cx, &steps).expect("prepare");
        let decision = kernel.commit(&frozen);
        let start = Barrier::new(2);
        let head_start = Duration::from_micros(u64::from(round % 8) * 20);
        let (applied, discarded) = std::thread::scope(|threads| {
            let abort = threads.spawn(|| {
                let cx = Cx::for_testing();
                start.wait();
                // One round of eight gives neither side a lead.
                if round % 16 >= 8 {
                    std::thread::sleep(head_start);
                }
                fs.discard_publication(&cx, frozen.key)
            });
            // Its caller is cancelled as well, which must not matter.
            let cancelled = Cx::for_testing();
            cancelled.set_cancel_requested(true);
            start.wait();
            if round % 16 < 8 {
                std::thread::sleep(head_start);
            }
            let applied = fs.apply_publication(&cancelled, &decision);
            (applied, abort.join().expect("no panic"))
        });
        match (applied, discarded) {
            (Ok(_), Err(PublicationError::Unknown(_))) => {
                expected = expected.after(&steps);
                committed += 1;
            }
            (Err(PublicationError::Unknown(_)), Ok(())) => {
                kernel.log.pop();
                aborted += 1;
                // Nothing of it reached the journal or any other block.
                fs.sync_all_to_device(&cx).expect("sync");
                assert!(disk.bytes() == quiet, "round {round}: something is left");
            }
            both => panic!("round {round}: {both:?}"),
        }
        assert_model(&fs, &cx, &expected);
    }
    let dir = tempfile::TempDir::new().expect("temporary directory");
    fs.sync_all_to_device(&cx).expect("sync");
    assert_clean(dir.path(), "race", &disk.bytes(), "after all verdicts");
    assert!(
        committed > 0 && aborted > 0,
        "{committed} committed, {aborted} aborted"
    );
    assert_eq!(
        fs.publication_watermark().expect("open").lsn,
        kernel.log.len() as u64
    );
    eprintln!("PUBLICATION_VERDICT_RACE|committed={committed}|aborted={aborted}");
}

/// Names of files whose inodes and data lie in different blocks.
const APART: [&str; 3] = ["f00", "f20", "f40"];

/// Forty-eight small files, so that the ones in [`APART`] share no block.
fn spread_files(kernel: &mut Kernel, fs: &OpenFs, cx: &Cx) -> Model {
    const NAMES: [&str; 48] = [
        "f00", "f01", "f02", "f03", "f04", "f05", "f06", "f07", "f08", "f09", "f10", "f11", "f12",
        "f13", "f14", "f15", "f16", "f17", "f18", "f19", "f20", "f21", "f22", "f23", "f24", "f25",
        "f26", "f27", "f28", "f29", "f30", "f31", "f32", "f33", "f34", "f35", "f36", "f37", "f38",
        "f39", "f40", "f41", "f42", "f43", "f44", "f45", "f46", "f47",
    ];
    let steps: Vec<Step> = NAMES
        .iter()
        .flat_map(|name| [Step::Create(name), Step::Append(name, b'0', BLOCK)])
        .collect();
    kernel.publish(fs, cx, &steps);
    Model::default().after(&steps)
}

/// An abort is refused because a commit was offered before.
fn is_committed(fs: &OpenFs, cx: &Cx, key: PublicationKey) -> bool {
    let refused = fs.discard_publication(cx, key);
    matches!(refused, Err(PublicationError::Committed(refused)) if refused == key)
}

#[test]
fn verdicts_apply_in_order_and_only_to_what_was_prepared() {
    let cx = Cx::for_testing();
    let Some((fs, _disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let start = spread_files(&mut kernel, &fs, &cx);
    let one = [Step::Overwrite(APART[0], b'1', BLOCK)];
    let two = [Step::Overwrite(APART[2], b'2', BLOCK)];
    let first = kernel.prepare(&fs, &cx, &one).expect("prepare one");
    let second = kernel.prepare(&fs, &cx, &two).expect("prepare two");

    // An unrelated write is not held up by two open outcomes.
    let bystander = [Step::Overwrite(APART[1], b'x', BLOCK)];
    ordinary(&fs, &cx, &bystander).expect("unrelated write");
    let start = start.after(&bystander);

    // The same key again.
    let scope = fs
        .begin_publication_scope(&cx, RequestOp::Write)
        .expect("begin");
    assert!(matches!(
        fs.prepare_publication(&cx, scope, first.key, b""),
        Err(PublicationError::Duplicate(key)) if key == first.key
    ));

    // Verdicts that do not fit bind nobody: other bytes, or an old number.
    let label = [Step::Label(APART[1], "third")];
    let third = kernel.prepare(&fs, &cx, &label).expect("prepare three");
    let mut forged = CommittedDecision {
        key: third.key,
        lsn: 2,
        staging_digest: first.staging_digest,
    };
    assert!(matches!(
        fs.apply_publication(&cx, &forged),
        Err(PublicationError::DigestMismatch(key)) if key == third.key
    ));
    forged.staging_digest = third.staging_digest;
    forged.lsn = 1;
    assert!(matches!(
        fs.apply_publication(&cx, &forged),
        Err(PublicationError::OutOfOrder { applied: 1, lsn: 1 })
    ));
    fs.discard_publication(&cx, third.key).expect("discard");

    let record = first.record.clone();
    let first = kernel.commit(&first);
    let second = kernel.commit(&second);
    assert!(matches!(
        fs.apply_publication(&cx, &second),
        Err(PublicationError::OutOfOrder { applied: 1, lsn: 3 })
    ));
    // It came early. It is a verdict all the same.
    assert!(is_committed(&fs, &cx, second.key));
    // A replay is for a server that has not prepared it.
    assert!(matches!(
        fs.replay_publication(&cx, &record, &first),
        Err(PublicationError::Duplicate(key)) if key == first.key
    ));
    assert_model(&fs, &cx, &start);

    fs.apply_publication(&cx, &first).expect("apply one");
    assert_model(&fs, &cx, &start.after(&one));
    fs.apply_publication(&cx, &second).expect("apply two");
    assert_model(&fs, &cx, &start.after(&one).after(&two));
}

/// Independent items have a verdict each. An all-or-nothing list has one.
#[test]
fn a_batch_has_one_verdict_or_one_per_item() {
    let cx = Cx::for_testing();
    let Some((fs, _disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let start = spread_files(&mut kernel, &fs, &cx);
    let items = APART.map(|name| [Step::Overwrite(name, b'i', BLOCK)]);
    let frozen = items
        .each_ref()
        .map(|item| kernel.prepare(&fs, &cx, item).expect("prepare item"));
    let decision = kernel.commit(&frozen[0]);
    fs.apply_publication(&cx, &decision).expect("apply");
    fs.discard_publication(&cx, frozen[1].key).expect("discard");
    let decision = kernel.commit(&frozen[2]);
    fs.apply_publication(&cx, &decision).expect("apply");
    let independent = start.after(&items[0]).after(&items[2]);
    assert_model(&fs, &cx, &independent);

    let list = APART.map(|name| Step::Overwrite(name, b'l', BLOCK));
    let frozen = kernel.prepare(&fs, &cx, &list).expect("prepare list");
    fs.discard_publication(&cx, frozen.key).expect("discard");
    assert_model(&fs, &cx, &independent);

    // One item that fails takes the whole list with it.
    let mut broken = list.to_vec();
    broken.push(Step::Unlink("missing"));
    assert!(matches!(
        kernel.prepare(&fs, &cx, &broken),
        Err(PublicationError::Filesystem(FfsError::NotFound(_)))
    ));
    assert_model(&fs, &cx, &independent);

    kernel.publish(&fs, &cx, &list);
    assert_model(&fs, &cx, &independent.after(&list));
}

/// Tells other threads to stop, also when this one panics.
struct SetOnDrop<'a>(&'a AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Two threads read two files under one view again and again, while `write`
/// overwrites both in every round. Each view must show both files from the same
/// round. What has just been read is cached, so a commit must also keep the
/// bytes that it replaces out of that cache.
fn assert_views_are_whole(fs: &OpenFs, cx: &Cx, mut write: impl FnMut(u8, &[Step])) {
    let names = [APART[0], APART[2]];
    let inodes = names.map(|name| find(fs, cx, name).expect("exists"));
    let done = AtomicBool::new(false);
    let views = AtomicUsize::new(0);
    std::thread::scope(|threads| {
        for _ in 0..2 {
            threads.spawn(|| {
                let cx = Cx::for_testing();
                while !done.load(Ordering::Acquire) {
                    let mut scope =
                        FsOps::begin_request_scope(fs, &cx, RequestOp::Read).expect("begin");
                    let [a, b] = inodes.map(|ino| {
                        FsOps::read(fs, &cx, &mut scope, ino, 0, BLOCK as u32).expect("read")
                    });
                    FsOps::end_request_scope(fs, &cx, RequestOp::Read, scope).expect("end");
                    assert!(a == b, "{} and {}", a[0], b[0]);
                    assert!(a.iter().all(|byte| *byte == a[0]));
                    views.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        let _stop = SetOnDrop(&done);
        for round in 0..=u8::MAX {
            write(
                round,
                &names.map(|name| Step::Overwrite(name, round, BLOCK)),
            );
            std::thread::yield_now();
        }
    });
    assert!(views.into_inner() > 0);
}

#[test]
fn a_reader_never_sees_half_a_publication() {
    let cx = Cx::for_testing();
    let Some((fs, _disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    spread_files(&mut kernel, &fs, &cx);
    assert_views_are_whole(&fs, &cx, |round, steps| {
        let frozen = kernel.prepare(&fs, &cx, steps).expect("prepare");
        std::thread::yield_now();
        if round % 4 == 3 {
            fs.discard_publication(&cx, frozen.key).expect("discard");
        } else {
            let decision = kernel.commit(&frozen);
            fs.apply_publication(&cx, &decision).expect("apply");
        }
    });
}

#[test]
fn a_reader_never_sees_half_an_ordinary_request() {
    let cx = Cx::for_testing();
    let Some((fs, _disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    spread_files(&mut Kernel::default(), &fs, &cx);
    assert_views_are_whole(&fs, &cx, |_, steps| {
        ordinary(&fs, &cx, steps).expect("write");
    });
}

#[test]
fn what_cannot_be_staged_or_journaled_is_refused() {
    let cx = Cx::for_testing();
    for mode in MODES {
        let Some((fs, disk)) = server(&cx, mode) else {
            return;
        };
        let mut kernel = Kernel::default();
        kernel.publish(&fs, &cx, &[Step::Create("f")]);
        let present = Model::read(&fs, &cx);
        let refused: [(&str, Staged); 8] = [
            ("a nameless file", |fs, cx, scope| {
                FsOps::tmpfile(fs, cx, scope, ROOT, 0o600, 0, 0).map(drop)
            }),
            ("a new label", |fs, cx, scope| {
                FsOps::set_fs_label(fs, cx, scope, b"other")
            }),
            ("a trim", |fs, cx, scope| {
                FsOps::trim_range(fs, cx, scope, 0, u64::MAX, 0).map(drop)
            }),
            ("a sync", |fs, cx, scope| FsOps::sync_fs(fs, cx, scope)),
            ("a file sync", |fs, cx, scope| {
                let ino = resolve(fs, cx, scope, "f")?;
                FsOps::fsync(fs, cx, scope, ino, 0, false)
            }),
            ("a directory sync", |fs, cx, scope| {
                FsOps::fsyncdir(fs, cx, scope, ROOT, 0, false)
            }),
            ("a reclaim", |fs, cx, scope| {
                let ino = resolve(fs, cx, scope, "f")?;
                FsOps::finalize_unlinked_inode(fs, cx, scope, ino).map(drop)
            }),
            ("a commit without a verdict", |fs, cx, scope| {
                perform(fs, cx, scope, &Step::Create("published"))?;
                FsOps::commit_request_scope(fs, cx, scope).map(drop)
            }),
        ];
        for (name, operation) in refused {
            let events = disk.event_count();
            let mut scope = fs
                .begin_publication_scope(&cx, RequestOp::Create)
                .expect("begin");
            let result = scope.stage(|scope| operation(&fs, &cx, scope));
            assert!(
                matches!(&result, Err(FfsError::UnsupportedFeature(why)) if why.contains("cannot be staged")),
                "{name}: {result:?}"
            );
            let key = kernel.request();
            assert!(matches!(
                fs.prepare_publication(&cx, scope, key, b""),
                Err(PublicationError::StepFailed)
            ));
            assert_eq!(disk.event_count(), events, "{name} reached the storage");
            assert_model(&fs, &cx, &present);
        }
        assert!(
            fs.begin_publication_scope(&cx, RequestOp::Read).is_err(),
            "a read has no outcome"
        );

        // More file data than the journal takes at once. In ordered mode file
        // data does not go through the journal.
        let steps = [Step::Create("big"), Step::Append("big", b'b', 600 * BLOCK)];
        let prepared = kernel.prepare(&fs, &cx, &steps);
        if mode == Ext4DataMode::Journal {
            assert!(matches!(prepared, Err(PublicationError::TooLarge { .. })));
            assert_model(&fs, &cx, &present);
            kernel.publish(&fs, &cx, &[Step::Create("big")]);
        } else {
            let decision = kernel.commit(&prepared.expect("prepare"));
            fs.apply_publication(&cx, &decision).expect("apply");
            assert_model(&fs, &cx, &present.after(&steps));
        }
    }

    // Without a journal there is nothing to keep change and watermark together.
    let Some(image) = formatted() else { return };
    let mut fs = OpenFs::from_device(&cx, Box::new(Disk::new(image)), &OpenOptions::default())
        .expect("open");
    fs.enable_writes(&cx).expect("enable writes");
    assert!(matches!(
        fs.open_publications(&cx, config(1)),
        Err(PublicationError::Filesystem(FfsError::UnsupportedFeature(
            _
        )))
    ));
}

// ── Attributes on an image that does not declare them ────────────────────

/// Whether the superblock of `image` declares the feature `ext_attr`.
fn declares_attributes(image: &[u8]) -> bool {
    image[1024 + 0x5C] & 0x08 != 0
}

/// `mke2fs` can leave `ext_attr` out. As on Linux, the first attribute that is
/// stored declares it, whether it fits into the inode or needs its own block.
/// No crash separates the two (bd-qtlyr).
#[test]
fn the_first_attribute_declares_its_feature() {
    let cx = Cx::for_testing();
    let dir = tempfile::TempDir::new().expect("temporary directory");
    for mode in MODES {
        for size in [5, 900] {
            let Some(image) = formatted_with(&["-O", "^ext_attr"]) else {
                return;
            };
            assert!(!declares_attributes(&image));
            let disk = Disk::new(image);
            let fs = mount(&cx, &disk, mode);
            ordinary(&fs, &cx, &[Step::Create("a"), Step::Append("a", b'a', 100)]).expect("write");
            let file = find(&fs, &cx, "a").expect("created");
            let set = |size| fs.setxattr(&cx, file, LABEL, &vec![b'x'; size], XattrSetMode::Set);
            assert!(set(5000).is_err(), "it fits nowhere");
            fs.sync_all_to_device(&cx).expect("sync");
            assert!(!declares_attributes(&disk.bytes()), "none is stored");

            let base = disk.start_history();
            set(size).expect("store");
            fs.sync_all_to_device(&cx).expect("sync");
            assert!(declares_attributes(&disk.bytes()));
            let events = disk.events();
            let (mut without, mut with) = (0, 0);
            for cut in 0..=events.len() {
                for tail in [Tail::AllArrived, Tail::Half(cut as u64 * 31 + 7)] {
                    let context = format!("{mode:?}, {size} bytes, crash at {cut}, {tail:?}");
                    let disk = Disk::new(crash_image(&base, &events, cut, tail));
                    let fs = mount(&cx, &disk, mode);
                    let label = FsOps::getxattr(&fs, &cx, file, LABEL).expect("getxattr");
                    fs.sync_all_to_device(&cx).expect("sync");
                    let image = disk.bytes();
                    if let Some(label) = label {
                        assert_eq!(label, vec![b'x'; size], "{context}");
                        assert!(declares_attributes(&image), "{context}");
                        with += 1;
                    } else {
                        without += 1;
                    }
                    assert_clean(dir.path(), "attribute", &image, &context);
                }
            }
            assert!(without > 0 && with > 0, "{without} without, {with} with");
            eprintln!(
                "ATTRIBUTE_FEATURE|mode={mode:?}|bytes={size}|events={}|without={without}|with={with}",
                events.len()
            );
        }

        // The watermark of publications is an attribute as well.
        let Some(image) = formatted_with(&["-O", "^ext_attr"]) else {
            return;
        };
        let disk = Disk::new(image);
        let fs = mount(&cx, &disk, mode);
        fs.open_publications(&cx, config(1)).expect("open");
        Kernel::default().publish(&fs, &cx, &[Step::Create("b")]);
        fs.sync_all_to_device(&cx).expect("sync");
        assert!(declares_attributes(&disk.bytes()));
        assert_clean(dir.path(), "watermark", &disk.bytes(), "publications");
    }
}

// ── The watermark ────────────────────────────────────────────────────────

#[test]
fn clients_cannot_touch_the_watermark() {
    let cx = Cx::for_testing();
    let Some((fs, disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    kernel.publish(&fs, &cx, &[Step::Create("f")]);
    let name = OsStr::new(PUBLICATION_FILE);
    let ino = find(&fs, &cx, PUBLICATION_FILE).expect("exists");
    let other = OsStr::new("f");
    let attribute = "trusted.ffs.publication";

    assert!(fs.unlink(&cx, ROOT, name).is_err());
    assert!(fs.rename(&cx, ROOT, name, ROOT, OsStr::new("x")).is_err());
    assert!(fs.rename(&cx, ROOT, other, ROOT, name).is_err());
    assert!(fs.link(&cx, ino, ROOT, OsStr::new("x")).is_err());
    assert!(fs.write(&cx, ino, 0, b"x").is_err());
    assert!(
        fs.setxattr(&cx, ino, attribute, b"x", XattrSetMode::Set)
            .is_err()
    );
    assert!(fs.removexattr(&cx, ino, attribute).is_err());
    let request = SetAttrRequest {
        mode: Some(0o777),
        ..SetAttrRequest::default()
    };
    assert!(fs.setattr(&cx, ino, &request).is_err());
    // The flag that causes those refusals does not come off.
    let mut scope = FsOps::begin_request_scope(&fs, &cx, RequestOp::IoctlWrite).expect("begin");
    assert!(matches!(
        FsOps::set_inode_flags(&fs, &cx, &mut scope, ino, 0),
        Err(FfsError::RequestRejected { errno, .. }) if errno == libc::EPERM
    ));
    FsOps::end_request_scope(&fs, &cx, RequestOp::IoctlWrite, scope).expect("end");

    fs.sync_all_to_device(&cx).expect("sync");
    drop(fs);
    let fs = mount(&cx, &disk, Ext4DataMode::Journal);
    assert_eq!(fs.open_publications(&cx, config(2)).expect("open").lsn, 1);
}

#[test]
fn a_server_must_know_the_history_it_continues() {
    let cx = Cx::for_testing();
    let Some((fs, disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    assert!(matches!(
        fs.open_publications(&cx, config(1)),
        Err(PublicationError::AlreadyOpen)
    ));
    let mut kernel = Kernel::default();
    kernel.publish(&fs, &cx, &[Step::Create("f")]);
    fs.sync_all_to_device(&cx).expect("sync");
    drop(fs);

    let fs = mount(&cx, &disk, Ext4DataMode::Journal);
    let (record, decision) = (&kernel.log[0].0.record, kernel.log[0].1);
    assert!(matches!(
        fs.replay_publication(&cx, record, &decision),
        Err(PublicationError::NotOpen)
    ));
    let mut wrong = config(3);
    wrong.seal_key = [0; 32];
    assert!(matches!(
        fs.open_publications(&cx, wrong),
        Err(PublicationError::Corrupt(_))
    ));
    let mut wrong = config(3);
    wrong.lineage = [0; 16];
    assert!(matches!(
        fs.open_publications(&cx, wrong),
        Err(PublicationError::WrongLineage)
    ));
    assert_eq!(fs.open_publications(&cx, config(3)).expect("open").lsn, 1);
    drop(fs);

    // Generation 3 is on record without a single publication of its own.
    let fs = mount(&cx, &disk, Ext4DataMode::Journal);
    assert!(matches!(
        fs.open_publications(&cx, config(2)),
        Err(PublicationError::StaleServer {
            recorded: 3,
            offered: 2
        })
    ));
    fs.open_publications(&cx, config(4)).expect("open");

    // The same LSN with another verdict means that two histories exist.
    let mut other = Kernel::default();
    let Some((stranger, _)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    other.publish(&stranger, &cx, &[Step::Create("g")]);
    let (frozen, decision) = &other.log[0];
    assert!(matches!(
        fs.replay_publication(&cx, &frozen.record, decision),
        Err(PublicationError::Diverged { lsn: 1 })
    ));
    assert_model(&fs, &cx, &Model::default().after(&[Step::Create("f")]));
}

// ── Crashes ──────────────────────────────────────────────────────────────

enum Round {
    /// A request that the kernel commits.
    Commit(&'static [Step]),
    /// One that it aborts.
    Abort(&'static [Step]),
    /// Make everything durable, and let the kernel drop the records.
    Sync,
}

const HISTORY: &[Round] = &[
    Round::Commit(&[
        Step::Create("a"),
        Step::Append("a", b'a', 5000),
        Step::Label("a", "first"),
    ]),
    Round::Abort(&[Step::Create("never"), Step::Unlink("a")]),
    Round::Commit(&[
        Step::Mkdir("d"),
        Step::Create("d/b"),
        Step::Append("d/b", b'b', 9000),
        Step::Symlink("s", "d/b"),
    ]),
    Round::Sync,
    Round::Commit(&[Step::Append("a", b'A', 3000)]),
    Round::Commit(&[Step::Overwrite("d/b", b'B', 4500), Step::Label("a", "2nd")]),
    Round::Sync,
    Round::Abort(&[Step::Truncate("a", 0), Step::Append("d/b", b'x', 100)]),
    Round::Commit(&[Step::Rename("a", "d/c"), Step::Unlink("d/b")]),
    Round::Commit(&[Step::Create("e"), Step::Append("e", b'e', 9000)]),
    Round::Commit(&[Step::Truncate("d/c", 1234), Step::Append("e", b'E', 1)]),
    Round::Sync,
    // The blocks of a directory become file data before the next boundary.
    Round::Commit(&[Step::Mkdir("t"), Step::Create("t/x")]),
    Round::Commit(&[Step::Unlink("t/x"), Step::Rmdir("t")]),
    Round::Commit(&[Step::Create("r"), Step::Append("r", b'r', 9000)]),
    Round::Sync,
    Round::Commit(&[Step::Append("d/c", b'c', 5000), Step::Unlink("s")]),
];

struct Committed {
    record: Vec<u8>,
    decision: CommittedDecision,
    steps: &'static [Step],
    /// Events that had been issued when the kernel decided.
    decided_at: usize,
}

struct Past {
    base: Vec<u8>,
    events: Vec<Event>,
    committed: Vec<Committed>,
    /// The content after each number of committed requests.
    states: Vec<Model>,
    /// From this many events on, records up to this LSN had been dropped.
    dropped: Vec<(usize, u64)>,
}

fn live_through(cx: &Cx, mode: Ext4DataMode) -> Option<Past> {
    let (fs, disk) = server(cx, mode)?;
    let base = disk.start_history();
    let mut kernel = Kernel::default();
    let mut past = Past {
        base,
        events: Vec::new(),
        committed: Vec::new(),
        states: vec![Model::default()],
        dropped: vec![(0, 0)],
    };
    for round in HISTORY {
        match round {
            Round::Commit(steps) => {
                let frozen = kernel.prepare(&fs, cx, steps).expect("prepare");
                let decision = kernel.commit(&frozen);
                past.committed.push(Committed {
                    record: frozen.record,
                    decision,
                    steps,
                    decided_at: disk.event_count(),
                });
                let state = past.states.last().expect("not empty").after(steps);
                past.states.push(state);
                fs.apply_publication(cx, &decision).expect("apply");
            }
            Round::Abort(steps) => {
                let frozen = kernel.prepare(&fs, cx, steps).expect("prepare");
                fs.discard_publication(cx, frozen.key).expect("discard");
            }
            Round::Sync => {
                fs.sync_all_to_device(cx).expect("sync");
                let durable = fs.durable_publication_lsn().expect("open");
                assert_eq!(durable, kernel.log.len() as u64);
                past.dropped.push((disk.event_count(), durable));
            }
        }
        assert_model(&fs, cx, past.states.last().expect("not empty"));
    }
    past.events = disk.events();
    Some(past)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recovery {
    /// Replay the records that the kernel still has.
    Records,
    /// Control: trust the journal alone.
    Nothing,
    /// Control: run the committed requests again.
    Requests,
}

/// Start a new server on `image` and bring it up to `committed`.
fn recover(
    cx: &Cx,
    image: Vec<u8>,
    mode: Ext4DataMode,
    committed: &[Committed],
    dropped: u64,
    how: Recovery,
    generation: u64,
) -> (OpenFs, Disk, usize) {
    let disk = Disk::new(image);
    let fs = mount(cx, &disk, mode);
    let mut replayed = 0;
    match how {
        Recovery::Records => {
            let watermark = fs.open_publications(cx, config(generation)).expect("open");
            let recovered = watermark.lsn;
            assert!(recovered >= dropped, "{recovered} is below {dropped}");
            for entry in &committed[usize::try_from(dropped).expect("small")..] {
                let offer = || {
                    fs.replay_publication(cx, &entry.record, &entry.decision)
                        .expect("replay")
                };
                let first = offer();
                let is_new = entry.decision.lsn > recovered;
                assert_eq!(matches!(first, PublicationReplay::Applied(_)), is_new);
                assert_eq!(offer(), PublicationReplay::AlreadyApplied);
                replayed += usize::from(is_new);
            }
            let applied = fs.publication_watermark().expect("open").lsn;
            assert_eq!(applied, committed.len() as u64);
            fs.reclaim_deferred_ext4_orphans(cx).expect("reclaim");
        }
        Recovery::Nothing => {}
        Recovery::Requests => {
            for entry in committed {
                // It may have been applied already. That is the point.
                let _refused = ordinary(&fs, cx, entry.steps);
            }
        }
    }
    (fs, disk, replayed)
}

/// Crash after every single storage event, in both data modes, with the
/// verdict of the moment given and not yet given, and with all or half of the
/// unsynced writes lost. Whatever the kernel committed is there afterwards
/// exactly once, and nothing else is.
#[test]
fn every_crash_ends_in_exactly_what_was_committed() {
    for mode in MODES {
        let Some(past) = live_through(&Cx::for_testing(), mode) else {
            return;
        };
        let mut cases = Vec::new();
        for cut in 0..=past.events.len() {
            let decided = |last: fn(usize, usize) -> bool| {
                let entries = past.committed.iter();
                entries.filter(|entry| last(entry.decided_at, cut)).count()
            };
            let sure = decided(|at, cut| at < cut);
            let possible = decided(|at, cut| at <= cut);
            for count in sure..=possible {
                cases.push((cut, count, Tail::AllArrived));
                cases.push((cut, count, Tail::Half(cut as u64 * 31 + 7)));
            }
        }
        let next = AtomicUsize::new(0);
        let replayed = AtomicUsize::new(0);
        std::thread::scope(|threads| {
            for worker in 0..4 {
                let (past, cases, next, replayed) = (&past, &cases, &next, &replayed);
                threads.spawn(move || {
                    let cx = Cx::for_testing();
                    let dir = tempfile::TempDir::new().expect("temporary directory");
                    while let Some(case) = cases.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let (cut, count, tail) = *case;
                        let context =
                            format!("{mode:?}, crash at {cut}, {count} decided, {tail:?}");
                        let image = crash_image(&past.base, &past.events, cut, tail);
                        let dropped = past.dropped.iter().rev().find(|(at, _)| *at <= cut);
                        let (fs, disk, applied) = recover(
                            &cx,
                            image,
                            mode,
                            &past.committed[..count],
                            dropped.expect("starts at 0").1,
                            Recovery::Records,
                            2,
                        );
                        replayed.fetch_add(applied, Ordering::Relaxed);
                        let actual = Model::read(&fs, &cx);
                        if let Some(difference) = past.states[count].first_difference(&actual) {
                            panic!("{context}: {difference}");
                        }
                        fs.sync_all_to_device(&cx).expect("sync");
                        assert_clean(dir.path(), &format!("{worker}"), &disk.bytes(), &context);
                    }
                });
            }
        });
        let replayed = replayed.into_inner();
        assert!(replayed > 0);
        eprintln!(
            "PUBLICATION_CRASHES|mode={mode:?}|events={}|cases={}|publications={}|replayed={replayed}|base_blake3={}",
            past.events.len(),
            cases.len(),
            past.committed.len(),
            blake3::hash(&past.base)
        );

        // The comparison above can fail: it does for the obvious shortcuts.
        let cx = Cx::for_testing();
        for how in [Recovery::Nothing, Recovery::Requests] {
            let wrong = (0..=past.events.len()).rev().find_map(|cut| {
                let decided = past.committed.iter().filter(|c| c.decided_at < cut);
                let count = decided.count();
                let image = crash_image(&past.base, &past.events, cut, Tail::AllArrived);
                let committed = &past.committed[..count];
                let (fs, _, _) = recover(&cx, image, mode, committed, 0, how, 2);
                past.states[count]
                    .first_difference(&Model::read(&fs, &cx))
                    .map(|difference| (cut, difference))
            });
            let (cut, difference) = wrong.expect("a shortcut must be caught");
            eprintln!("PUBLICATION_CONTROL|mode={mode:?}|{how:?}|cut={cut}|{difference}");
        }
    }
}

/// The device blocks that have the data of a file.
fn data_blocks(fs: &OpenFs, cx: &Cx, path: &str) -> BTreeSet<u64> {
    let ino = find(fs, cx, path).expect("exists");
    let mut scope = FsOps::begin_request_scope(fs, cx, RequestOp::IoctlRead).expect("begin");
    let extents = FsOps::fiemap(fs, cx, &mut scope, ino, 0, u64::MAX).expect("fiemap");
    FsOps::end_request_scope(fs, cx, RequestOp::IoctlRead, scope).expect("end");
    let blocks = extents.iter().flat_map(|extent| {
        let first = extent.physical / BLOCK as u64;
        first..first + extent.length / BLOCK as u64
    });
    blocks.collect()
}

/// In ordered mode file data goes to its place before the journal has the
/// commit. A block that the same boundary takes from another file must not:
/// after a crash that file could still be there, with the new bytes in it. The
/// records would hide that, so here nobody replays them.
#[test]
fn no_crash_shows_new_bytes_in_an_old_file() {
    const OLD: &[Step] = &[Step::Create("old"), Step::Append("old", b'o', 3 * BLOCK)];
    // Each takes as many blocks as it frees, so no counter tells of a free.
    const ROUNDS: [&[Step]; 2] = [
        &[
            Step::Unlink("old"),
            Step::Create("new"),
            Step::Append("new", b'n', 3 * BLOCK),
        ],
        &[Step::Create("next"), Step::Append("next", b'x', 3 * BLOCK)],
    ];
    let cx = Cx::for_testing();
    let Some((fs, disk)) = server(&cx, Ext4DataMode::Ordered) else {
        return;
    };
    let mut kernel = Kernel::default();
    kernel.publish(&fs, &cx, OLD);
    fs.sync_all_to_device(&cx).expect("sync");
    let freed = data_blocks(&fs, &cx, "old");
    assert_eq!(freed.len(), 3);

    let base = disk.start_history();
    let mut states = vec![Model::default().after(OLD)];
    for steps in ROUNDS {
        kernel.publish(&fs, &cx, steps);
        states.push(states.last().expect("not empty").after(steps));
    }
    let is_reused = ["new", "next"]
        .iter()
        .any(|path| !data_blocks(&fs, &cx, path).is_disjoint(&freed));
    assert!(is_reused, "nobody took a block of the old file");
    fs.sync_all_to_device(&cx).expect("sync");
    let events = disk.events();
    let mut seen = BTreeSet::new();
    for cut in 0..=events.len() {
        for tail in [Tail::AllArrived, Tail::Half(cut as u64 * 31 + 7)] {
            let disk = Disk::new(crash_image(&base, &events, cut, tail));
            let fs = mount(&cx, &disk, Ext4DataMode::Ordered);
            let lsn = fs.open_publications(&cx, config(2)).expect("open").lsn;
            let state = &states[usize::try_from(lsn).expect("small") - 1];
            if let Some(difference) = state.first_difference(&Model::read(&fs, &cx)) {
                panic!("crash at {cut}, {tail:?}, applied up to {lsn}: {difference}");
            }
            seen.insert(lsn);
        }
    }
    assert_eq!(
        seen,
        BTreeSet::from([1, 3]),
        "one boundary, before and after"
    );
}

/// The server that recovers dies as well, after each of its storage events.
#[test]
fn a_crash_during_recovery_changes_nothing() {
    let cx = Cx::for_testing();
    let dir = tempfile::TempDir::new().expect("temporary directory");
    for mode in MODES {
        let Some(past) = live_through(&cx, mode) else {
            return;
        };
        // Just before the last sync began, so three records are outstanding.
        let count = past.committed.len() - 1;
        let cut = past.committed[count - 1].decided_at;
        let (_, dropped) = past.dropped[past.dropped.len() - 2];
        let image = crash_image(&past.base, &past.events, cut, Tail::AllArrived);
        let committed = &past.committed[..count];
        let start = |image, generation| {
            let how = Recovery::Records;
            recover(&cx, image, mode, committed, dropped, how, generation)
        };
        let (fs, disk, replayed) = start(image.clone(), 2);
        assert_eq!(replayed, 3);
        fs.sync_all_to_device(&cx).expect("sync");
        drop(fs);
        let events = disk.events();
        for cut in 0..=events.len() {
            for tail in [Tail::AllArrived, Tail::Half(cut as u64 * 17 + 5)] {
                let context = format!("{mode:?}, second crash at {cut}, {tail:?}");
                let (fs, disk, _) = start(crash_image(&image, &events, cut, tail), 3);
                let actual = Model::read(&fs, &cx);
                if let Some(difference) = past.states[count].first_difference(&actual) {
                    panic!("{context}: {difference}");
                }
                fs.sync_all_to_device(&cx).expect("sync");
                assert_clean(dir.path(), "second", &disk.bytes(), &context);
            }
        }
    }
}

/// The recovered filesystem as `debugfs` sees it, and the server goes on.
#[test]
fn a_recovered_server_continues_and_others_can_read_the_result() {
    let cx = Cx::for_testing();
    let Some(past) = live_through(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let count = past.committed.len();
    let image = crash_image(
        &past.base,
        &past.events,
        past.events.len(),
        Tail::AllArrived,
    );
    let (fs, disk, replayed) = recover(
        &cx,
        image,
        Ext4DataMode::Journal,
        &past.committed,
        past.dropped.last().expect("not empty").1,
        Recovery::Records,
        2,
    );
    assert_eq!(replayed, 1, "the last request came after the last sync");

    let mut kernel = Kernel {
        requests: 1000,
        log: Vec::new(),
    };
    let steps = [
        Step::Create("later"),
        Step::Append("later", b'L', 7000),
        Step::Append("e", b'L', 10),
    ];
    let frozen = kernel.prepare(&fs, &cx, &steps).expect("prepare");
    let decision = CommittedDecision {
        key: frozen.key,
        lsn: count as u64 + 1,
        staging_digest: frozen.staging_digest,
    };
    fs.apply_publication(&cx, &decision).expect("apply");
    let expected = past.states[count].after(&steps);
    assert_model(&fs, &cx, &expected);
    fs.sync_all_to_device(&cx).expect("sync");

    let dir = tempfile::TempDir::new().expect("temporary directory");
    assert_clean(dir.path(), "final", &disk.bytes(), "final image");
    let path = dir.path().join("final");
    for (name, node) in &expected.0 {
        let Node::File { data, .. } = node else {
            continue;
        };
        let out = dir.path().join("out");
        let request = format!("dump /{name} {}", out.display());
        let Some((ok, output)) = tool("debugfs", &["-R", &request, path.to_str().expect("UTF-8")])
        else {
            return;
        };
        assert!(ok, "{}", String::from_utf8_lossy(&output));
        assert!(std::fs::read(&out).expect("dumped") == *data, "{name}");
    }
}

/// A change beside the protocol that a crash could undo is made durable before
/// a record is prepared over it. One that nobody builds on is not.
#[test]
fn a_record_never_stands_on_a_change_that_a_crash_can_undo() {
    let cx = Cx::for_testing();
    let Some((fs, disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let start = spread_files(&mut kernel, &fs, &cx);
    fs.sync_all_to_device(&cx).expect("sync");

    let beside = [Step::Overwrite(APART[0], b'o', BLOCK)];
    ordinary(&fs, &cx, &beside).expect("ordinary write");
    let quiet = disk.event_count();
    kernel.publish(&fs, &cx, &[Step::Overwrite(APART[2], b'p', BLOCK)]);
    assert_eq!(disk.event_count(), quiet, "no boundary was needed");
    assert_eq!(fs.durable_publication_lsn().expect("open"), 1);

    let over = [Step::Append(APART[0], b'q', 10)];
    let frozen = kernel.prepare(&fs, &cx, &over).expect("prepare");
    assert!(disk.event_count() > quiet, "a boundary was needed");
    assert_eq!(fs.durable_publication_lsn().expect("open"), 2);
    let decision = kernel.commit(&frozen);

    // The server dies with the verdict given and nothing applied.
    let image = disk.bytes();
    drop(fs);
    let disk = Disk::new(image);
    let fs = mount(&cx, &disk, Ext4DataMode::Journal);
    assert_eq!(fs.open_publications(&cx, config(2)).expect("open").lsn, 2);
    let replay = fs.replay_publication(&cx, &frozen.record, &decision);
    assert!(matches!(replay, Ok(PublicationReplay::Applied(_))));
    let expected = start
        .after(&beside)
        .after(&[Step::Overwrite(APART[2], b'p', BLOCK)])
        .after(&over);
    assert_model(&fs, &cx, &expected);
}

/// If that boundary fails there is no preparation, and nothing stays held.
#[test]
fn a_preparation_whose_base_cannot_be_made_durable_is_given_up() {
    let cx = Cx::for_testing();
    let Some((fs, disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let start = spread_files(&mut kernel, &fs, &cx);
    fs.sync_all_to_device(&cx).expect("sync");
    let beside = [Step::Overwrite(APART[0], b'o', BLOCK)];
    ordinary(&fs, &cx, &beside).expect("ordinary write");
    let state = start.after(&beside);

    let over = [Step::Append(APART[0], b'q', 10)];
    disk.fail(false, true);
    let refused = kernel.prepare(&fs, &cx, &over);
    assert!(
        matches!(refused, Err(PublicationError::Filesystem(FfsError::Io(_)))),
        "{refused:?}"
    );
    disk.fail(false, false);
    assert_model(&fs, &cx, &state);
    let again = [Step::Overwrite(APART[0], b'r', 20)];
    ordinary(&fs, &cx, &again).expect("nobody holds the file");
    let state = state.after(&again);
    assert_model(&fs, &cx, &state);

    // The journal works again, and so does the protocol.
    kernel.publish(&fs, &cx, &over);
    let state = state.after(&over);
    fs.sync_all_to_device(&cx).expect("sync");
    let dir = tempfile::TempDir::new().expect("temporary directory");
    assert_clean(dir.path(), "faults", &disk.bytes(), "after the fault");
    let fs = mount(&cx, &Disk::new(disk.bytes()), Ext4DataMode::Journal);
    assert_eq!(fs.open_publications(&cx, config(2)).expect("open").lsn, 2);
    assert_model(&fs, &cx, &state);
}

/// Somebody else changed the image between the crash and the replay.
#[test]
fn replay_refuses_a_changed_image_and_fences_the_mount() {
    let cx = Cx::for_testing();
    let Some((fs, disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let start = spread_files(&mut kernel, &fs, &cx);
    fs.sync_all_to_device(&cx).expect("sync");
    let steps = [Step::Append(APART[0], b'q', 10)];
    let frozen = kernel.prepare(&fs, &cx, &steps).expect("prepare");
    let decision = kernel.commit(&frozen);
    let next = CommittedDecision {
        lsn: decision.lsn + 1,
        ..decision
    };
    drop(fs);

    let intruder = mount(&cx, &disk, Ext4DataMode::Journal);
    let intrusion = [Step::Overwrite(APART[0], b'!', 20)];
    ordinary(&intruder, &cx, &intrusion).expect("ordinary write");
    intruder.sync_all_to_device(&cx).expect("sync");
    drop(intruder);

    let fs = mount(&cx, &disk, Ext4DataMode::Journal);
    fs.open_publications(&cx, config(2)).expect("open");
    // A gap is a mistake of the caller. It leaves the mount as it is.
    assert!(matches!(
        fs.replay_publication(&cx, &frozen.record, &next),
        Err(PublicationError::OutOfOrder { applied: 1, lsn: 3 })
    ));
    let mut damaged = frozen.record.clone();
    damaged[100] ^= 1;
    assert!(matches!(
        fs.replay_publication(&cx, &damaged, &decision),
        Err(PublicationError::Corrupt(_))
    ));
    assert!(matches!(
        fs.replay_publication(&cx, &frozen.record, &decision),
        Err(PublicationError::BaseChanged { lsn: 2, .. })
    ));
    // The change is committed and missing, so nothing may be built on this.
    assert_model(&fs, &cx, &start.after(&intrusion));
    assert!(matches!(
        fs.begin_publication_scope(&cx, RequestOp::Write),
        Err(PublicationError::Fenced { lsn: 2 })
    ));
    assert!(matches!(
        fs.create(&cx, ROOT, OsStr::new("x"), 0o644, 0, 0),
        Err(FfsError::ReadOnly)
    ));
}

/// A record names the volume it was made for. The images are equal here, so
/// nothing else could tell.
#[test]
fn a_record_of_another_volume_is_refused() {
    let cx = Cx::for_testing();
    let Some(image) = formatted() else { return };
    let steps = [Step::Create("f"), Step::Append("f", b'f', 10)];
    let other = PublicationConfig {
        lineage: *b"another volume!!",
        ..config(1)
    };
    let fs = mount(&cx, &Disk::new(image.clone()), Ext4DataMode::Journal);
    fs.open_publications(&cx, other).expect("open");
    let mut kernel = Kernel::default();
    let frozen = kernel.prepare(&fs, &cx, &steps).expect("prepare");
    let decision = kernel.commit(&frozen);

    let fs = mount(&cx, &Disk::new(image), Ext4DataMode::Journal);
    fs.open_publications(&cx, config(1)).expect("open");
    let replay = fs.replay_publication(&cx, &frozen.record, &decision);
    assert!(
        matches!(replay, Err(PublicationError::WrongLineage)),
        "{replay:?}"
    );
    // It changed nothing, and the mount goes on.
    assert_model(&fs, &cx, &Model::default());
    Kernel::default().publish(&fs, &cx, &steps);
    assert_model(&fs, &cx, &Model::default().after(&steps));
}

/// A kernel uses its request slots again. The generation keeps a late verdict
/// on the request before from hitting the present one.
#[test]
fn a_slot_used_again_is_another_request() {
    let cx = Cx::for_testing();
    let Some((fs, _disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let start = spread_files(&mut kernel, &fs, &cx);
    let step = [Step::Overwrite(APART[0], b'1', BLOCK)];
    let old = kernel.prepare(&fs, &cx, &step).expect("prepare");
    let step = [Step::Overwrite(APART[2], b'2', BLOCK)];
    let key = PublicationKey {
        slot_generation: old.key.slot_generation + 1,
        ..old.key
    };
    let mut scope = fs
        .begin_publication_scope(&cx, RequestOp::Write)
        .expect("begin");
    scope
        .stage(|scope| perform(&fs, &cx, scope, &step[0]))
        .expect("stage");
    let new = fs
        .prepare_publication(&cx, scope, key, b"")
        .expect("another request");
    fs.discard_publication(&cx, old.key).expect("discard");

    // An abort is final.
    let late = CommittedDecision {
        key: old.key,
        lsn: 2,
        staging_digest: old.staging_digest,
    };
    let unknown = |key| matches!(key, Err(PublicationError::Unknown(key)) if key == old.key);
    assert!(unknown(fs.apply_publication(&cx, &late).map(drop)));
    assert!(unknown(fs.discard_publication(&cx, old.key)));
    assert_model(&fs, &cx, &start);

    let decision = kernel.commit(&new);
    assert_eq!(decision.lsn, 2);
    fs.apply_publication(&cx, &decision).expect("apply");
    assert_model(&fs, &cx, &start.after(&step));
}

// ── Every operation ──────────────────────────────────────────────────────

type Staged = fn(&OpenFs, &Cx, &mut RequestScope) -> ffs_error::Result<()>;

/// An operation, and what must be different afterwards. The texts are those of
/// [`Survey::seen`], written by hand. Paths that are not listed stay as they
/// are.
struct Operation {
    name: &'static str,
    change: Staged,
    difference: &'static [(&'static str, &'static str)],
}

const GONE: &str = "gone";
/// Set by a test. It is so long ago that [`Survey::of`] can tell.
const LONG_AGO: u64 = 1_000_000_000;
const GENERATION: u32 = 4242;
/// Blocks of `p`, in four extents, and of `q`, in six. An inode has room for
/// four, so one more in `p` takes a tree block, and emptying `q` frees one.
const P: [usize; 6] = [0, 2, 4, 6, 7, 8];
const Q: [usize; 6] = [0, 2, 4, 6, 8, 10];

/// What [`furnish`] makes. Below the root are `lost+found`, `b`, `d` and `e`.
/// No operation touches `b`.
const FURNITURE: &[(&str, &str)] = &[
    ("", "dir 755 x6 0:0"),
    (
        "a",
        "file 644 x1 0:0 blocks=1 user.large=2*2000 user.small=1*20",
    ),
    ("b", "dir 755 x2 0:0"),
    ("b/y", "file 644 x1 0:0 y*5000"),
    ("d", "dir 755 x2 0:0"),
    ("d/x", "file 644 x1 0:0 x*5000"),
    ("e", "dir 755 x2 0:0"),
    ("f", "file 644 x1 0:0 f*9000"),
    ("g", "file 644 x1 0:0 g*20000"),
    ("h", "file 644 x2 0:0 h*10"),
    ("h2", "file 644 x2 0:0 h*10"),
    ("n", "file 644 x1 0:0 n*45056"),
    (
        "p",
        "file 644 x1 0:0 p*4096 .*4096 p*4096 .*4096 p*4096 .*4096 p*12288",
    ),
    (
        "q",
        "file 644 x1 0:0 q*4096 .*4096 q*4096 .*4096 q*4096 .*4096 q*4096 .*4096 q*4096 .*4096 q*4096",
    ),
    ("s", "link to t*6 777 x1 0:0"),
];

fn put(
    fs: &OpenFs,
    cx: &Cx,
    scope: &mut RequestScope,
    ino: InodeNumber,
    at: usize,
    byte: u8,
    len: usize,
) -> ffs_error::Result<()> {
    let written = FsOps::write(fs, cx, scope, ino, at as u64, &vec![byte; len])?;
    assert_eq!(written as usize, len);
    Ok(())
}

fn attribute(
    fs: &OpenFs,
    cx: &Cx,
    scope: &mut RequestScope,
    path: &str,
    name: &str,
    value: &[u8],
) -> ffs_error::Result<()> {
    let ino = resolve(fs, cx, scope, path)?;
    FsOps::setxattr(fs, cx, scope, ino, name, value, XattrSetMode::Set)
}

fn attributes(
    fs: &OpenFs,
    cx: &Cx,
    scope: &mut RequestScope,
    path: &str,
    request: &SetAttrRequest,
) -> ffs_error::Result<()> {
    let ino = resolve(fs, cx, scope, path)?;
    FsOps::setattr(fs, cx, scope, ino, request).map(drop)
}

fn allocate(
    fs: &OpenFs,
    cx: &Cx,
    scope: &mut RequestScope,
    path: &str,
    range: std::ops::Range<u64>,
    mode: i32,
) -> ffs_error::Result<()> {
    let ino = resolve(fs, cx, scope, path)?;
    FsOps::fallocate(
        fs,
        cx,
        scope,
        ino,
        range.start,
        range.end - range.start,
        mode,
    )
}

fn move_name(
    fs: &OpenFs,
    cx: &Cx,
    scope: &mut RequestScope,
    from: &str,
    to: &str,
    flags: u32,
) -> ffs_error::Result<()> {
    let (from_parent, from) = split(from);
    let (to_parent, to) = split(to);
    let from_parent = resolve(fs, cx, scope, from_parent)?;
    let to_parent = resolve(fs, cx, scope, to_parent)?;
    FsOps::rename2(fs, cx, scope, from_parent, from, to_parent, to, flags)
}

fn flag(
    fs: &OpenFs,
    cx: &Cx,
    scope: &mut RequestScope,
    path: &str,
    flag: u32,
) -> ffs_error::Result<()> {
    let ino = resolve(fs, cx, scope, path)?;
    let flags = FsOps::get_inode_flags(fs, cx, scope, ino)?;
    FsOps::set_inode_flags(fs, cx, scope, ino, flags | flag)
}

fn furnish(fs: &OpenFs, cx: &Cx, scope: &mut RequestScope) -> ffs_error::Result<()> {
    let create = |scope: &mut RequestScope, parent: InodeNumber, name: &str| {
        FsOps::create(fs, cx, scope, parent, OsStr::new(name), 0o644, 0, 0).map(|attr| attr.ino)
    };
    for (name, len) in [("f", 9000), ("g", 20_000), ("h", 10), ("n", 11 * BLOCK)] {
        let ino = create(scope, ROOT, name)?;
        put(fs, cx, scope, ino, 0, name.as_bytes()[0], len)?;
    }
    for (name, blocks) in [("p", P), ("q", Q)] {
        let ino = create(scope, ROOT, name)?;
        for block in blocks {
            put(fs, cx, scope, ino, block * BLOCK, name.as_bytes()[0], BLOCK)?;
        }
    }
    let h = resolve(fs, cx, scope, "h")?;
    FsOps::link(fs, cx, scope, h, ROOT, OsStr::new("h2"))?;
    // Directories go to different block groups, and files to their directory's.
    for name in ["d", "e", "b"] {
        FsOps::mkdir(fs, cx, scope, ROOT, OsStr::new(name), 0o755, 0, 0)?;
    }
    for (dir, name) in [("d", "x"), ("b", "y")] {
        let dir = resolve(fs, cx, scope, dir)?;
        let ino = create(scope, dir, name)?;
        put(fs, cx, scope, ino, 0, name.as_bytes()[0], 5000)?;
    }
    let target = Path::new("tttttt");
    FsOps::symlink(fs, cx, scope, ROOT, OsStr::new("s"), target, 0, 0)?;
    create(scope, ROOT, "a")?;
    attribute(fs, cx, scope, "a", "user.small", &[b'1'; 20])?;
    attribute(fs, cx, scope, "a", "user.large", &[b'2'; 2000])
}

const ACCESS_LIST: &str = "system.posix_acl_access";
const DEFAULT_LIST: &str = "system.posix_acl_default";

/// Version 2: the owner rw-, user 1000 r--, the group r--, the mask rw-,
/// others nothing.
fn access_list() -> Vec<u8> {
    let mut list = 2_u32.to_le_bytes().to_vec();
    for (tag, allowed, id) in [
        (0x01_u16, 6_u16, u32::MAX),
        (0x02, 4, 1000),
        (0x04, 4, u32::MAX),
        (0x10, 6, u32::MAX),
        (0x20, 0, u32::MAX),
    ] {
        list.extend(tag.to_le_bytes());
        list.extend(allowed.to_le_bytes());
        list.extend(id.to_le_bytes());
    }
    list
}

/// Every kind of operation that changes something and can be staged.
/// [`ON_OPEN_FILES`] has those that leave something nameless, and
/// `a_nameless_file_gets_its_name_whole_or_not_at_all` the way back.
const OPERATIONS: &[Operation] = &[
    Operation {
        name: "a new file",
        change: |fs, cx, scope| perform(fs, cx, scope, &Step::Create("d/new")),
        difference: &[("d/new", "file 644 x1 0:0")],
    },
    Operation {
        name: "a new directory",
        change: |fs, cx, scope| perform(fs, cx, scope, &Step::Mkdir("new")),
        difference: &[("", "dir 755 x7 0:0"), ("new", "dir 755 x2 0:0")],
    },
    Operation {
        name: "a removed directory",
        change: |fs, cx, scope| perform(fs, cx, scope, &Step::Rmdir("e")),
        difference: &[("", "dir 755 x5 0:0"), ("e", GONE)],
    },
    Operation {
        name: "a second name",
        change: |fs, cx, scope| {
            let ino = resolve(fs, cx, scope, "f")?;
            FsOps::link(fs, cx, scope, ino, ROOT, OsStr::new("f2")).map(drop)
        },
        difference: &[
            ("f", "file 644 x2 0:0 f*9000"),
            ("f2", "file 644 x2 0:0 f*9000"),
        ],
    },
    Operation {
        name: "one name of two removed",
        change: |fs, cx, scope| perform(fs, cx, scope, &Step::Unlink("h2")),
        difference: &[("h", "file 644 x1 0:0 h*10"), ("h2", GONE)],
    },
    Operation {
        name: "the last name removed",
        change: |fs, cx, scope| perform(fs, cx, scope, &Step::Unlink("g")),
        difference: &[("g", GONE)],
    },
    Operation {
        name: "a device",
        change: |fs, cx, scope| {
            let mode = 0o020_666;
            FsOps::mknod(fs, cx, scope, ROOT, OsStr::new("null"), mode, 0x103, 0, 0).map(drop)
        },
        difference: &[("null", "CharDevice 259 666 x1 0:0")],
    },
    Operation {
        name: "a pipe",
        change: |fs, cx, scope| {
            FsOps::mknod(fs, cx, scope, ROOT, OsStr::new("pipe"), 0o010_600, 0, 0, 0).map(drop)
        },
        difference: &[("pipe", "Fifo 0 600 x1 0:0")],
    },
    Operation {
        name: "a link with a long target",
        change: |fs, cx, scope| {
            let target = "l".repeat(200);
            let name = OsStr::new("long");
            FsOps::symlink(fs, cx, scope, ROOT, name, Path::new(&target), 0, 0).map(drop)
        },
        difference: &[("long", "link to l*200 777 x1 0:0")],
    },
    Operation {
        name: "other permissions",
        change: |fs, cx, scope| {
            let request = SetAttrRequest {
                mode: Some(0o4750),
                ..SetAttrRequest::default()
            };
            attributes(fs, cx, scope, "f", &request)
        },
        difference: &[("f", "file 4750 x1 0:0 f*9000")],
    },
    Operation {
        name: "another owner",
        change: |fs, cx, scope| {
            let request = SetAttrRequest {
                uid: Some(1000),
                gid: Some(100),
                ..SetAttrRequest::default()
            };
            attributes(fs, cx, scope, "f", &request)
        },
        difference: &[("f", "file 644 x1 1000:100 f*9000")],
    },
    Operation {
        name: "other times",
        change: |fs, cx, scope| {
            let at = |seconds| Some(UNIX_EPOCH + Duration::from_secs(seconds));
            let request = SetAttrRequest {
                atime: at(LONG_AGO),
                mtime: at(LONG_AGO + 1),
                ..SetAttrRequest::default()
            };
            attributes(fs, cx, scope, "f", &request)
        },
        difference: &[(
            "f",
            "file 644 x1 0:0 f*9000 atime=1000000000 mtime=1000000001",
        )],
    },
    Operation {
        name: "a recorded access",
        change: |fs, cx, scope| {
            let ino = resolve(fs, cx, scope, "f")?;
            let now = UNIX_EPOCH + Duration::from_secs(LONG_AGO);
            FsOps::touch_atime(fs, cx, scope, ino, now, true).map(|done| assert!(done))
        },
        difference: &[("f", "file 644 x1 0:0 f*9000 atime=1000000000")],
    },
    Operation {
        name: "a shorter file",
        change: |fs, cx, scope| perform(fs, cx, scope, &Step::Truncate("g", 5000)),
        difference: &[("g", "file 644 x1 0:0 g*5000")],
    },
    Operation {
        name: "a longer file",
        change: |fs, cx, scope| perform(fs, cx, scope, &Step::Truncate("f", 12_000)),
        difference: &[("f", "file 644 x1 0:0 f*9000 .*3000")],
    },
    Operation {
        name: "an emptied file with a tree block",
        change: |fs, cx, scope| perform(fs, cx, scope, &Step::Truncate("q", 0)),
        difference: &[("q", "file 644 x1 0:0")],
    },
    Operation {
        name: "a write in the middle",
        change: |fs, cx, scope| {
            let ino = resolve(fs, cx, scope, "g")?;
            put(fs, cx, scope, ino, 5000, b'G', 6000)
        },
        difference: &[("g", "file 644 x1 0:0 g*5000 G*6000 g*9000")],
    },
    Operation {
        name: "a write far behind the end that needs a tree block",
        change: |fs, cx, scope| {
            let ino = resolve(fs, cx, scope, "p")?;
            put(fs, cx, scope, ino, 200_000, b'P', 10)
        },
        difference: &[(
            "p",
            "file 644 x1 0:0 p*4096 .*4096 p*4096 .*4096 p*4096 .*4096 p*12288 .*163136 P*10",
        )],
    },
    Operation {
        name: "reserved space",
        change: |fs, cx, scope| allocate(fs, cx, scope, "f", 9000..19_000, 0),
        difference: &[("f", "file 644 x1 0:0 f*9000 .*10000")],
    },
    Operation {
        name: "reserved space behind the end",
        change: |fs, cx, scope| {
            let mode = libc::FALLOC_FL_KEEP_SIZE;
            allocate(fs, cx, scope, "f", 40_960..81_920, mode)
        },
        difference: &[("f", "file 644 x1 0:0 f*9000 blocks=13")],
    },
    Operation {
        name: "a hole",
        change: |fs, cx, scope| {
            let mode = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
            allocate(fs, cx, scope, "g", 4096..12_288, mode)
        },
        difference: &[("g", "file 644 x1 0:0 g*4096 .*8192 g*7712")],
    },
    Operation {
        name: "a zeroed range",
        change: |fs, cx, scope| {
            allocate(fs, cx, scope, "g", 100..10_100, libc::FALLOC_FL_ZERO_RANGE)
        },
        difference: &[("g", "file 644 x1 0:0 g*100 .*10000 g*9900")],
    },
    Operation {
        name: "a zeroed range that goes beyond the end",
        change: |fs, cx, scope| {
            let mode = libc::FALLOC_FL_ZERO_RANGE | libc::FALLOC_FL_KEEP_SIZE;
            allocate(fs, cx, scope, "f", 8192..40_960, mode)
        },
        difference: &[("f", "file 644 x1 0:0 f*8192 .*808 blocks=10")],
    },
    Operation {
        name: "a range cut out",
        change: |fs, cx, scope| {
            let mode = libc::FALLOC_FL_COLLAPSE_RANGE;
            allocate(fs, cx, scope, "p", 4096..8192, mode)
        },
        difference: &[("p", "file 644 x1 0:0 p*8192 .*4096 p*4096 .*4096 p*12288")],
    },
    Operation {
        name: "a range put in",
        change: |fs, cx, scope| {
            let mode = libc::FALLOC_FL_INSERT_RANGE;
            allocate(fs, cx, scope, "g", 4096..12_288, mode)
        },
        difference: &[("g", "file 644 x1 0:0 g*4096 .*8192 g*15904")],
    },
    Operation {
        name: "a copied range",
        change: |fs, cx, scope| {
            let from = resolve(fs, cx, scope, "f")?;
            let to = resolve(fs, cx, scope, "g")?;
            FsOps::copy_file_range(fs, cx, scope, from, 0, to, 4096, 5000)
                .map(|copied| assert_eq!(copied, 5000))
        },
        difference: &[("g", "file 644 x1 0:0 g*4096 f*5000 g*10904")],
    },
    Operation {
        name: "exchanged extents that need a tree block",
        change: |fs, cx, scope| {
            let ino = resolve(fs, cx, scope, "p")?;
            let donor = resolve(fs, cx, scope, "n")?;
            fs.register_ioctl_fd_for_testing(7, donor)?;
            FsOps::move_ext(fs, cx, scope, ino, 7, 7, 5, 1).map(|moved| assert_eq!(moved, 1))
        },
        difference: &[
            ("n", "file 644 x1 0:0 n*20480 p*4096 n*20480"),
            (
                "p",
                "file 644 x1 0:0 p*4096 .*4096 p*4096 .*4096 p*4096 .*4096 p*4096 n*4096 p*4096",
            ),
        ],
    },
    Operation {
        name: "an attribute in the inode",
        change: |fs, cx, scope| attribute(fs, cx, scope, "f", "user.tiny", &[b'5'; 5]),
        difference: &[("f", "file 644 x1 0:0 f*9000 user.tiny=5*5")],
    },
    Operation {
        name: "an attribute in a block of its own",
        change: |fs, cx, scope| attribute(fs, cx, scope, "f", "user.big", &[b'6'; 3000]),
        difference: &[("f", "file 644 x1 0:0 f*9000 blocks=4 user.big=6*3000")],
    },
    Operation {
        name: "a replaced attribute",
        change: |fs, cx, scope| attribute(fs, cx, scope, "a", "user.large", &[b'9'; 1500]),
        difference: &[(
            "a",
            "file 644 x1 0:0 blocks=1 user.large=9*1500 user.small=1*20",
        )],
    },
    Operation {
        name: "removed attributes",
        change: |fs, cx, scope| {
            let ino = resolve(fs, cx, scope, "a")?;
            for name in ["user.small", "user.large"] {
                assert!(FsOps::removexattr(fs, cx, scope, ino, name)?);
            }
            Ok(())
        },
        difference: &[("a", "file 644 x1 0:0")],
    },
    Operation {
        name: "an access list",
        // The mask becomes the group's permissions.
        change: |fs, cx, scope| attribute(fs, cx, scope, "f", ACCESS_LIST, &access_list()),
        difference: &[(
            "f",
            "file 660 x1 0:0 f*9000 system.posix_acl_access=44 bytes",
        )],
    },
    Operation {
        name: "an access list, then other permissions",
        change: |fs, cx, scope| {
            attribute(fs, cx, scope, "f", ACCESS_LIST, &access_list())?;
            let request = SetAttrRequest {
                mode: Some(0o600),
                ..SetAttrRequest::default()
            };
            attributes(fs, cx, scope, "f", &request)
        },
        difference: &[(
            "f",
            "file 600 x1 0:0 f*9000 system.posix_acl_access=44 bytes",
        )],
    },
    Operation {
        name: "an access list that is removed again",
        change: |fs, cx, scope| {
            attribute(fs, cx, scope, "f", ACCESS_LIST, &access_list())?;
            let ino = resolve(fs, cx, scope, "f")?;
            FsOps::removexattr(fs, cx, scope, ino, ACCESS_LIST).map(|done| assert!(done))
        },
        difference: &[("f", "file 660 x1 0:0 f*9000")],
    },
    Operation {
        // acl(5): a new object takes the list over, less what its creator's
        // mode does not allow. A new directory passes it on as well. The list
        // of a new inode goes to an attribute block, which `i_blocks` counts.
        name: "births below a default access list",
        change: |fs, cx, scope| {
            attribute(fs, cx, scope, "d", DEFAULT_LIST, &access_list())?;
            perform(fs, cx, scope, &Step::Create("d/file"))?;
            perform(fs, cx, scope, &Step::Mkdir("d/dir"))
        },
        difference: &[
            ("d", "dir 755 x3 0:0 system.posix_acl_default=44 bytes"),
            (
                "d/dir",
                "dir 640 x2 0:0 system.posix_acl_access=44 bytes system.posix_acl_default=44 bytes",
            ),
            (
                "d/file",
                "file 640 x1 0:0 blocks=1 system.posix_acl_access=44 bytes",
            ),
        ],
    },
    Operation {
        name: "a flag",
        change: |fs, cx, scope| flag(fs, cx, scope, "f", ffs_types::EXT4_NODUMP_FL),
        difference: &[("f", "file 644 x1 0:0 f*9000 nodump")],
    },
    Operation {
        name: "a flag by the other interface",
        change: |fs, cx, scope| {
            let ino = resolve(fs, cx, scope, "f")?;
            let mut info = FsOps::get_inode_fsxattr(fs, cx, scope, ino)?;
            info.xflags |= ffs_core::vfs::xflags::FS_XFLAG_NODUMP;
            FsOps::set_inode_fsxattr(fs, cx, scope, ino, info)
        },
        difference: &[("f", "file 644 x1 0:0 f*9000 nodump")],
    },
    Operation {
        name: "a generation",
        change: |fs, cx, scope| {
            let ino = resolve(fs, cx, scope, "f")?;
            FsOps::set_inode_generation(fs, cx, scope, ino, GENERATION)
        },
        difference: &[("f", "file 644 x1 0:0 f*9000 generation=4242")],
    },
    Operation {
        name: "a name taken over",
        change: |fs, cx, scope| move_name(fs, cx, scope, "f", "g", 0),
        difference: &[("f", GONE), ("g", "file 644 x1 0:0 f*9000")],
    },
    Operation {
        name: "a directory in another directory",
        change: |fs, cx, scope| move_name(fs, cx, scope, "d", "e/d", libc::RENAME_NOREPLACE),
        difference: &[
            ("", "dir 755 x5 0:0"),
            ("d", GONE),
            ("d/x", GONE),
            ("e", "dir 755 x3 0:0"),
            ("e/d", "dir 755 x2 0:0"),
            ("e/d/x", "file 644 x1 0:0 x*5000"),
        ],
    },
    Operation {
        name: "two names exchanged",
        change: |fs, cx, scope| move_name(fs, cx, scope, "f", "d", libc::RENAME_EXCHANGE),
        difference: &[
            ("d", "file 644 x1 0:0 f*9000"),
            ("d/x", GONE),
            ("f", "dir 755 x2 0:0"),
            ("f/x", "file 644 x1 0:0 x*5000"),
        ],
    },
    Operation {
        name: "a name that leaves a whiteout",
        change: |fs, cx, scope| move_name(fs, cx, scope, "f", "w", libc::RENAME_WHITEOUT),
        difference: &[
            ("f", "CharDevice 0 0 x1 0:0"),
            ("w", "file 644 x1 0:0 f*9000"),
        ],
    },
    Operation {
        name: "a whiteout with an owner",
        change: |fs, cx, scope| {
            let (from, to) = (OsStr::new("f"), OsStr::new("w"));
            let flags = libc::RENAME_WHITEOUT;
            let owner = (1000, 100);
            FsOps::rename2_with_owner(fs, cx, scope, ROOT, from, ROOT, to, flags, owner)
        },
        difference: &[
            ("f", "CharDevice 0 0 x1 1000:100"),
            ("w", "file 644 x1 0:0 f*9000"),
        ],
    },
    Operation {
        name: "a directory that needs another block",
        change: |fs, cx, scope| {
            let e = resolve(fs, cx, scope, "e")?;
            // Names of 250 bytes, of which a block holds fifteen.
            for number in 0..20 {
                let name = format!("{number:0250}");
                FsOps::create(fs, cx, scope, e, OsStr::new(&name), 0o644, 0, 0)?;
            }
            for number in 0..20 {
                let name = format!("{number:0250}");
                FsOps::unlink(fs, cx, scope, e, OsStr::new(&name))?;
            }
            Ok(())
        },
        difference: &[("e", "dir 755 x2 0:0 grown")],
    },
];

/// Operations that take the last name from something that is open. It stays
/// until the last close, or until a recovery.
const ON_OPEN_FILES: &[Operation] = &[
    Operation {
        name: "the last name of an open file removed",
        change: |fs, cx, scope| perform(fs, cx, scope, &Step::Unlink("g")),
        difference: &[("g", GONE)],
    },
    Operation {
        name: "an open directory removed",
        change: |fs, cx, scope| perform(fs, cx, scope, &Step::Rmdir("e")),
        difference: &[("", "dir 755 x5 0:0"), ("e", GONE)],
    },
    Operation {
        name: "the name of an open file taken over",
        change: |fs, cx, scope| move_name(fs, cx, scope, "f", "g", 0),
        difference: &[("f", GONE), ("g", "file 644 x1 0:0 f*9000")],
    },
    Operation {
        name: "the name of an open directory taken over",
        change: |fs, cx, scope| move_name(fs, cx, scope, "d", "e", 0),
        difference: &[
            ("", "dir 755 x5 0:0"),
            ("d", GONE),
            ("d/x", GONE),
            ("e/x", "file 644 x1 0:0 x*5000"),
        ],
    },
];

/// `f*9000 .*100` for nine thousand times `f` and a hundred zeros.
fn runs(bytes: &[u8]) -> String {
    let runs = bytes.chunk_by(|a, b| a == b).map(|run| match run[0] {
        0 => format!(".*{}", run.len()),
        byte => format!("{}*{}", byte.escape_ascii(), run.len()),
    });
    runs.collect::<Vec<String>>().join(" ")
}

/// Everything a client can learn about a filesystem.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Survey {
    /// For every path and the root what an operation is about, in one line:
    /// kind, permissions, links, owner, content and attributes, and a flag, a
    /// time or a generation that a test has set. The blocks of a file are
    /// there if it has more than its size needs, and a directory is `grown`
    /// if it has more than one.
    seen: BTreeMap<String, String>,
    /// For the same paths every attribute there is, including the times that
    /// come from the clock.
    exact: BTreeMap<String, String>,
    free_blocks: u64,
    free_inodes: u64,
}

impl Survey {
    fn of(fs: &OpenFs, cx: &Cx) -> Self {
        let space = fs.statfs(cx, ROOT).expect("statfs");
        let mut survey = Self {
            free_blocks: space.blocks_free,
            free_inodes: space.files_free,
            ..Self::default()
        };
        let mut paths = walk(fs, cx);
        paths.insert(String::new(), (ROOT, FileType::Directory));
        for (path, (ino, kind)) in paths {
            let attr = fs.getattr(cx, ino).expect("getattr");
            assert_eq!(attr.kind, kind, "{path}");
            let mut scope =
                FsOps::begin_request_scope(fs, cx, RequestOp::IoctlRead).expect("begin");
            let flags = FsOps::get_inode_flags(fs, cx, &mut scope, ino).expect("flags");
            FsOps::end_request_scope(fs, cx, RequestOp::IoctlRead, scope).expect("end");
            let mut names = FsOps::listxattr(fs, cx, ino).expect("listxattr");
            names.sort();
            let values: Vec<(String, Vec<u8>)> = names
                .into_iter()
                .map(|name| {
                    let value = FsOps::getxattr(fs, cx, ino, &name).expect("getxattr");
                    (name, value.expect("listed"))
                })
                .collect();
            let mut words = vec![match kind {
                FileType::RegularFile => "file".to_owned(),
                FileType::Directory => "dir".to_owned(),
                FileType::Symlink => {
                    format!("link to {}", runs(&fs.readlink(cx, ino).expect("readlink")))
                }
                other => format!("{other:?} {}", attr.rdev),
            }];
            words.push(format!(
                "{:o} x{} {}:{}",
                attr.perm, attr.nlink, attr.uid, attr.gid
            ));
            if kind == FileType::RegularFile && attr.size > 0 {
                words.push(runs(&contents(fs, cx, ino)));
            }
            let (needed, blocks) = (attr.size.div_ceil(BLOCK as u64), attr.blocks / 8);
            if kind == FileType::RegularFile && blocks > needed {
                words.push(format!("blocks={blocks}"));
            }
            if kind == FileType::Directory && needed > 1 {
                words.push("grown".to_owned());
            }
            words.extend(values.iter().map(|(name, value)| {
                if name.starts_with("system.") {
                    format!("{name}={} bytes", value.len())
                } else {
                    format!("{name}={}", runs(value))
                }
            }));
            if flags & ffs_types::EXT4_NODUMP_FL != 0 {
                words.push("nodump".to_owned());
            }
            for (name, time) in [("atime", attr.atime), ("mtime", attr.mtime)] {
                let seconds = time
                    .duration_since(UNIX_EPOCH)
                    .expect("after 1970")
                    .as_secs();
                if seconds < LONG_AGO + 1000 {
                    words.push(format!("{name}={seconds}"));
                }
            }
            if attr.generation == u64::from(GENERATION) {
                words.push(format!("generation={GENERATION}"));
            }
            survey.seen.insert(path.clone(), words.join(" "));
            let exact = format!("{attr:?} flags={flags:#x} {values:?}");
            survey.exact.insert(path, exact);
        }
        survey
    }

    /// Panic with the first difference.
    fn assert_same(&self, actual: &Self, context: &str) {
        for (expected, actual) in [(&self.seen, &actual.seen), (&self.exact, &actual.exact)] {
            for path in expected.keys().chain(actual.keys()) {
                assert_eq!(expected.get(path), actual.get(path), "{context}: /{path}");
            }
        }
        assert_eq!(self.free_blocks, actual.free_blocks, "{context}: blocks");
        assert_eq!(self.free_inodes, actual.free_inodes, "{context}: inodes");
    }
}

/// The counters in memory, against the bitmaps and the group descriptors once
/// everything is written.
fn assert_counted(fs: &OpenFs, cx: &Cx, survey: &Survey, context: &str) {
    let counted = fs.free_space_summary(cx).expect("bitmaps");
    assert_eq!(counted.free_blocks_total, survey.free_blocks, "{context}");
    assert_eq!(counted.free_inodes_total, survey.free_inodes, "{context}");
}

/// An image on which `make` was done as one ordinary request, and is durable.
fn furnished(cx: &Cx, blank: &[u8], mode: Ext4DataMode, make: Staged) -> Vec<u8> {
    let disk = Disk::new(blank.to_vec());
    let fs = mount(cx, &disk, mode);
    fs.open_publications(cx, config(1)).expect("open");
    ordinary_with(&fs, cx, |scope| make(&fs, cx, scope)).expect("furnish");
    fs.sync_all_to_device(cx).expect("sync");
    disk.bytes()
}

/// What clients have open when an operation begins.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    Nothing,
    Everything,
    /// A file that never had a name.
    Nameless,
}

#[derive(Clone, Copy)]
struct How {
    held: Held,
    /// False for a filesystem that `e2fsck` does not know.
    by_e2fsck: bool,
}

impl How {
    fn judge(self, dir: &Path, image: &[u8], context: &str) {
        if self.by_e2fsck {
            assert_clean(dir, "image", image, context);
        }
    }

    /// A server over `image`, with everything durable.
    fn server(self, cx: &Cx, image: &[u8], mode: Ext4DataMode) -> (OpenFs, Disk, Handles) {
        let disk = Disk::new(image.to_vec());
        let fs = mount(cx, &disk, mode);
        fs.open_publications(cx, config(1)).expect("open");
        let handles = watch_handles(&fs);
        match self.held {
            Held::Nothing => {}
            Held::Everything => {
                let all = walk(&fs, cx).into_values().map(|(ino, _)| ino);
                handles.lock().extend(all);
            }
            Held::Nameless => {
                let ino = nameless(&fs, cx);
                handles.lock().insert(ino);
                ordinary_with(&fs, cx, |scope| put(&fs, cx, scope, ino, 0, b'~', 9000))
                    .expect("write");
            }
        }
        fs.sync_all_to_device(cx).expect("sync");
        (fs, disk, handles)
    }
}

/// A file as `O_TMPFILE` makes it. Nobody has counted a handle for it yet.
fn nameless(fs: &OpenFs, cx: &Cx) -> InodeNumber {
    let mut scope = FsOps::begin_request_scope(fs, cx, RequestOp::Create).expect("begin");
    let file = FsOps::tmpfile(fs, cx, &mut scope, ROOT, 0o600, 0, 0).expect("tmpfile");
    FsOps::commit_request_scope(fs, cx, &mut scope).expect("commit");
    FsOps::end_request_scope(fs, cx, RequestOp::Create, scope).expect("end");
    file.ino
}

fn orphans(fs: &OpenFs, cx: &Cx) -> Vec<InodeNumber> {
    fs.read_ext4_orphan_list(cx).expect("list").inodes
}

impl Operation {
    /// `after` is `before`, except for what this operation says.
    fn assert_done(&self, before: &Survey, after: &Survey, context: &str) {
        let mut expected = before.seen.clone();
        for (path, text) in self.difference {
            if *text == GONE {
                assert!(expected.remove(*path).is_some(), "{context}: {path}");
            } else {
                expected.insert((*path).to_owned(), (*text).to_owned());
            }
        }
        for path in expected.keys().chain(after.seen.keys()) {
            let (expected, actual) = (expected.get(path), after.seen.get(path));
            assert_eq!(expected, actual, "{context}: /{path}");
        }
    }
}

/// One operation through an abort, then a verdict, then a crash after every
/// storage event since that verdict. Returns the number of crashes.
fn judge(
    cx: &Cx,
    dir: &Path,
    mode: Ext4DataMode,
    image: &[u8],
    operation: &Operation,
    how: How,
) -> usize {
    let context = format!("{mode:?}, {}", operation.name);
    let (fs, disk, handles) = how.server(cx, image, mode);
    let quiet = disk.bytes();
    let before = Survey::of(&fs, cx);
    let listed = orphans(&fs, cx);
    assert_counted(&fs, cx, &before, &context);
    let mut kernel = Kernel::default();

    // Aborted. The operation is not to be seen before that, nor after it.
    let frozen = kernel
        .prepare_with(&fs, cx, |scope| (operation.change)(&fs, cx, scope))
        .unwrap_or_else(|error| panic!("{context}: {error}"));
    before.assert_same(&Survey::of(&fs, cx), &format!("{context}, prepared"));
    fs.discard_publication(cx, frozen.key).expect("discard");
    before.assert_same(&Survey::of(&fs, cx), &format!("{context}, aborted"));
    assert_eq!(orphans(&fs, cx), listed, "{context}, aborted");
    fs.sync_all_to_device(cx).expect("sync");
    assert!(disk.bytes() == quiet, "{context}: an abort left something");

    // Committed.
    let frozen = kernel
        .prepare_with(&fs, cx, |scope| (operation.change)(&fs, cx, scope))
        .unwrap_or_else(|error| panic!("{context}, again: {error}"));
    let decision = kernel.commit(&frozen);
    let base = disk.start_history();
    fs.apply_publication(cx, &decision).expect("apply");
    let after = Survey::of(&fs, cx);
    operation.assert_done(&before, &after, &context);
    assert_ne!(before, after, "{context}: nothing happened");
    fs.sync_all_to_device(cx).expect("sync");
    after.assert_same(&Survey::of(&fs, cx), &format!("{context}, durable"));
    assert_counted(&fs, cx, &after, &context);
    let events = disk.events();

    // What lost its last name while it was open goes with its last close.
    let left = orphans(&fs, cx);
    let expected = usize::from(how.held == Held::Everything);
    assert_eq!(left.len(), expected, "{context}: {left:?} is left");
    let mut closed = after.clone();
    for ino in &left {
        let reclaimed = last_close(&fs, cx, &handles, *ino);
        assert!(matches!(reclaimed, Ok(true)), "{context}: {reclaimed:?}");
        closed = Survey::of(&fs, cx);
        assert_eq!(closed.exact, after.exact, "{context}");
        assert_eq!(closed.free_inodes, after.free_inodes + 1, "{context}");
        assert!(closed.free_blocks > after.free_blocks, "{context}");
        fs.sync_all_to_device(cx).expect("sync");
    }
    how.judge(dir, &disk.bytes(), &context);
    drop(fs);

    let (mut crashes, mut replayed) = (0, 0);
    for cut in 0..=events.len() {
        for tail in [Tail::AllArrived, Tail::Half(cut as u64 * 31 + 7)] {
            let context = format!("{context}, crash at {cut} of {}, {tail:?}", events.len());
            let disk = Disk::new(crash_image(&base, &events, cut, tail));
            let fs = mount(cx, &disk, mode);
            let recovered = fs.open_publications(cx, config(2)).expect("open").lsn;
            if cut == 0 {
                // Control: without the record the change would be missing.
                assert_eq!(recovered, 0, "{context}");
                before.assert_same(&Survey::of(&fs, cx), &format!("{context}, not replayed"));
            }
            let replay = fs
                .replay_publication(cx, &frozen.record, &decision)
                .unwrap_or_else(|error| panic!("{context}: {error}"));
            let is_new = matches!(replay, PublicationReplay::Applied(_));
            assert_eq!(is_new, recovered == 0, "{context}");
            after.assert_same(&Survey::of(&fs, cx), &context);
            assert_eq!(orphans(&fs, cx), left, "{context}");
            let reclaimed = fs.reclaim_deferred_ext4_orphans(cx).expect("reclaim");
            assert_eq!(reclaimed, left.len(), "{context}");
            if reclaimed > 0 {
                let context = format!("{context}, reclaimed");
                closed.assert_same(&Survey::of(&fs, cx), &context);
            }
            fs.sync_all_to_device(cx).expect("sync");
            assert_counted(&fs, cx, &closed, &context);
            how.judge(dir, &disk.bytes(), &context);
            crashes += 1;
            replayed += usize::from(is_new);
        }
    }
    assert!(replayed > 0 && replayed < crashes, "{context}: {replayed}");
    crashes
}

/// One operation that is prepared, then a request that takes blocks from
/// another block group, then a boundary, then the verdict. The record may not
/// rest on anything that those two changed, whether the server goes on or dies
/// there. All group descriptors are in one block, and so are the superblock's
/// counters.
fn judge_beside(
    cx: &Cx,
    dir: &Path,
    mode: Ext4DataMode,
    image: &[u8],
    operation: &Operation,
    how: How,
) {
    let context = format!("{mode:?}, {}, with another request", operation.name);
    let (fs, disk, _handles) = how.server(cx, image, mode);
    let mut before = Survey::of(&fs, cx);
    let mut kernel = Kernel::default();
    let frozen = kernel
        .prepare_with(&fs, cx, |scope| (operation.change)(&fs, cx, scope))
        .unwrap_or_else(|error| panic!("{context}: {error}"));
    let quiet = disk.event_count();
    ordinary(&fs, cx, &[Step::Append("b/y", b'+', 3 * BLOCK)])
        .unwrap_or_else(|error| panic!("{context}: {error}"));
    fs.sync_all_to_device(cx).expect("sync");
    assert!(disk.event_count() > quiet, "{context}: no boundary");
    let image = disk.bytes();
    let text = "file 644 x1 0:0 y*5000 +*12288".to_owned();
    before.seen.insert("b/y".to_owned(), text);

    let decision = kernel.commit(&frozen);
    fs.apply_publication(cx, &decision).expect("apply");
    let after = Survey::of(&fs, cx);
    operation.assert_done(&before, &after, &context);
    let left = orphans(&fs, cx);
    drop(fs);

    let context = format!("{context}, crash");
    let disk = Disk::new(image);
    let fs = mount(cx, &disk, mode);
    assert_eq!(fs.open_publications(cx, config(2)).expect("open").lsn, 0);
    let replay = fs
        .replay_publication(cx, &frozen.record, &decision)
        .unwrap_or_else(|error| panic!("{context}: {error}"));
    assert!(matches!(replay, PublicationReplay::Applied(_)), "{context}");
    after.assert_same(&Survey::of(&fs, cx), &context);
    assert_eq!(orphans(&fs, cx), left, "{context}");
    fs.reclaim_deferred_ext4_orphans(cx).expect("reclaim");
    fs.sync_all_to_device(cx).expect("sync");
    assert_counted(&fs, cx, &Survey::of(&fs, cx), &context);
    how.judge(dir, &disk.bytes(), &context);
}

/// Small block groups, so that every directory of a furnished filesystem has
/// one of its own, and so that counters, bitmaps and descriptors of several
/// groups take part.
const SMALL_GROUPS: [&str; 2] = ["-g", "512"];

/// A prepared operation holds the blocks that it changes. `judge_beside` writes
/// to `b/y` meanwhile, so no other file with a name may have its inode in that
/// group. This does not look at the root, at files without a name, or at the
/// blocks that an operation allocates: if one of those lies there, the write to
/// `b/y` is refused and `judge_beside` fails.
fn assert_apart(cx: &Cx, blank: &[u8], image: &[u8]) {
    let per_group = &blank[1024 + 0x28..1024 + 0x2C];
    let per_group = u32::from_le_bytes(per_group.try_into().expect("four bytes"));
    let group = |ino: InodeNumber| (ino.0 - 1) / u64::from(per_group);
    let paths = walk(&mount(cx, &Disk::new(image.to_vec()), MODES[0]), cx);
    let beside = group(paths["b/y"].0);
    let there: Vec<&String> = paths
        .iter()
        .filter(|(_, (ino, _))| group(*ino) == beside)
        .map(|(path, _)| path)
        .collect();
    assert_eq!(there, ["b", "b/y"], "one block group");
}

/// Judge `operations` in both data modes, several at a time.
fn judge_all(what: &str, blank: &[u8], make: Staged, operations: &[Operation], how: How) {
    let cx = Cx::for_testing();
    let images = MODES.map(|mode| furnished(&cx, blank, mode, make));
    assert_apart(&cx, blank, &images[0]);
    let next = AtomicUsize::new(0);
    let crashes = AtomicUsize::new(0);
    std::thread::scope(|threads| {
        for _ in 0..4 {
            threads.spawn(|| {
                let cx = Cx::for_testing();
                let dir = tempfile::TempDir::new().expect("temporary directory");
                loop {
                    let case = next.fetch_add(1, Ordering::Relaxed);
                    let Some(operation) = operations.get(case / MODES.len()) else {
                        break;
                    };
                    let (mode, image) = (MODES[case % MODES.len()], &images[case % MODES.len()]);
                    let count = judge(&cx, dir.path(), mode, image, operation, how);
                    judge_beside(&cx, dir.path(), mode, image, operation, how);
                    crashes.fetch_add(count + 1, Ordering::Relaxed);
                }
            });
        }
    });
    eprintln!(
        "PUBLICATION_OPERATIONS|{what}|operations={}|modes={}|crashes={}|blank_blake3={}",
        operations.len(),
        MODES.len(),
        crashes.into_inner(),
        blake3::hash(blank)
    );
}

#[test]
fn every_operation_is_published_whole_or_not_at_all() {
    let Some(blank) = formatted_with(&SMALL_GROUPS) else {
        return;
    };
    let cx = Cx::for_testing();
    let image = furnished(&cx, &blank, Ext4DataMode::Journal, furnish);
    let fs = mount(&cx, &Disk::new(image), Ext4DataMode::Journal);
    let start: BTreeMap<String, String> = FURNITURE
        .iter()
        .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
        .collect();
    assert_eq!(Survey::of(&fs, &cx).seen, start);
    let mut how = How {
        held: Held::Nothing,
        by_e2fsck: true,
    };
    judge_all("ext4", &blank, furnish, OPERATIONS, how);
    how.held = Held::Everything;
    judge_all("all open", &blank, furnish, ON_OPEN_FILES, how);
}

/// `linkat` gives a name to a file that `O_TMPFILE` made. It is the one
/// operation that takes something off the orphan list.
#[test]
fn a_nameless_file_gets_its_name_whole_or_not_at_all() {
    const NAMED: Operation = Operation {
        name: "a name for a nameless file",
        change: |fs, cx, scope| {
            let ino = orphans(fs, cx)[0];
            FsOps::link(fs, cx, scope, ino, ROOT, OsStr::new("named")).map(drop)
        },
        difference: &[("named", "file 600 x1 0:0 ~*9000")],
    };
    let Some(blank) = formatted_with(&SMALL_GROUPS) else {
        return;
    };
    let how = How {
        held: Held::Nameless,
        by_e2fsck: true,
    };
    judge_all("nameless", &blank, furnish, &[NAMED], how);
}

/// Compressed files write their group descriptors with the inode instead of
/// leaving them to the next boundary. A record that names those descriptors
/// could not be replayed after one.
#[test]
fn compressed_files_are_published_whole_or_not_at_all() {
    const COMPRESSED: &[Operation] = &[
        Operation {
            name: "a new compressed file",
            change: |fs, cx, scope| {
                perform(fs, cx, scope, &Step::Create("new"))?;
                flag(fs, cx, scope, "new", ffs_types::EXT4_COMPR_FL)?;
                perform(fs, cx, scope, &Step::Append("new", b'N', 30_000))
            },
            difference: &[("new", "file 644 x1 0:0 N*30000")],
        },
        Operation {
            name: "a write into a compressed file",
            change: |fs, cx, scope| {
                let ino = resolve(fs, cx, scope, "c")?;
                put(fs, cx, scope, ino, 10_000, b'C', 5000)
            },
            difference: &[("c", "file 644 x1 0:0 c*10000 C*5000 c*25000")],
        },
        Operation {
            name: "a compressed file that is removed",
            change: |fs, cx, scope| perform(fs, cx, scope, &Step::Unlink("c")),
            difference: &[("c", GONE)],
        },
    ];
    let make: Staged = |fs, cx, scope| {
        perform(fs, cx, scope, &Step::Create("c"))?;
        flag(fs, cx, scope, "c", ffs_types::EXT4_COMPR_FL)?;
        perform(fs, cx, scope, &Step::Append("c", b'c', 40_000))?;
        perform(fs, cx, scope, &Step::Mkdir("b"))?;
        perform(fs, cx, scope, &Step::Create("b/y"))?;
        perform(fs, cx, scope, &Step::Append("b/y", b'y', 5000))
    };
    // `mke2fs` does not offer the feature, and `e2fsck` refuses it.
    let Some(mut blank) = formatted_with(&SMALL_GROUPS) else {
        return;
    };
    let superblock = &mut blank[1024..2048];
    superblock[0x60] |= 0x01;
    let checksum = ffs_ondisk::ext4::ext4_chksum_skip_zero_tail(!0, &superblock[..0x3FC]);
    superblock[0x3FC..].copy_from_slice(&checksum.to_le_bytes());

    let cx = Cx::for_testing();
    let image = furnished(&cx, &blank, Ext4DataMode::Journal, make);
    let fs = mount(&cx, &Disk::new(image), Ext4DataMode::Journal);
    let c = find(&fs, &cx, "c").expect("exists");
    let attr = fs.getattr(&cx, c).expect("getattr");
    assert!(attr.blocks * 512 < attr.size, "it is not compressed");
    let how = How {
        held: Held::Nothing,
        by_e2fsck: false,
    };
    judge_all("compressed", &blank, make, COMPRESSED, how);
}

/// Under serializable isolation a preparation also rests on what it read.
/// Nobody may change that before its verdict, because applying it cannot fail
/// any more.
#[test]
fn a_serializable_preparation_rests_on_what_it_read() {
    for isolation in [MvccIsolationMode::Snapshot, MvccIsolationMode::Serializable] {
        let serializable = isolation == MvccIsolationMode::Serializable;
        let cx = Cx::for_testing();
        let Some((fs, _disk)) = server(&cx, Ext4DataMode::Journal) else {
            return;
        };
        let mut kernel = Kernel::default();
        let start = spread_files(&mut kernel, &fs, &cx);
        fs.set_mvcc_isolation_mode(isolation);
        // Each of two requests reads the file that the other one writes.
        let crosswise = |scope: &mut RequestScope, read: &str, written: &Step| {
            let ino = resolve(&fs, &cx, scope, read)?;
            FsOps::read(&fs, &cx, scope, ino, 0, BLOCK as u32)?;
            perform(&fs, &cx, scope, written)
        };
        let first = Step::Overwrite(APART[0], b'1', BLOCK);
        let second = Step::Overwrite(APART[2], b'2', BLOCK);

        // The other one commits before this one is prepared.
        let mut scope = fs
            .begin_publication_scope(&cx, RequestOp::Write)
            .expect("begin");
        scope
            .stage(|scope| crosswise(scope, APART[0], &second))
            .expect("stage");
        ordinary_with(&fs, &cx, |scope| crosswise(scope, APART[2], &first))
            .expect("nothing is prepared yet");
        let state = start.after(&[first]);
        let key = kernel.request();
        let late = fs.prepare_publication(&cx, scope, key, b"");
        if serializable {
            assert!(
                matches!(
                    late,
                    Err(PublicationError::Filesystem(FfsError::MvccConflict { .. }))
                ),
                "{late:?}"
            );
        } else {
            late.expect("snapshots allow it");
            fs.discard_publication(&cx, key).expect("discard");
        }
        assert_model(&fs, &cx, &state);

        // This one is prepared first.
        let frozen = kernel
            .prepare_with(&fs, &cx, |scope| crosswise(scope, APART[0], &second))
            .expect("prepare");
        let beside = Step::Overwrite(APART[0], b'3', BLOCK);
        let other = ordinary_with(&fs, &cx, |scope| crosswise(scope, APART[1], &beside));
        assert_eq!(is_conflict(&other), serializable, "{other:?}");
        let state = if serializable {
            state
        } else {
            other.expect("snapshots allow it");
            state.after(&[beside])
        };
        let decision = kernel.commit(&frozen);
        fs.apply_publication(&cx, &decision).expect("apply");
        assert_model(&fs, &cx, &state.after(&[second]));
    }
}

/// What a serializable preparation has read is closed to every writer, also to
/// one whose scope was begun before the filesystem became serializable.
#[test]
fn a_scope_from_before_the_switch_respects_what_others_read() {
    let cx = Cx::for_testing();
    let Some((fs, _disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let start = spread_files(&mut kernel, &fs, &cx);
    let overwrite = Step::Overwrite(APART[0], b'1', BLOCK);
    let mut early = fs
        .begin_publication_scope(&cx, RequestOp::Write)
        .expect("begin");
    early
        .stage(|scope| perform(&fs, &cx, scope, &overwrite))
        .expect("stage");

    fs.set_mvcc_isolation_mode(MvccIsolationMode::Serializable);
    let written = Step::Overwrite(APART[2], b'2', BLOCK);
    let frozen = kernel
        .prepare_with(&fs, &cx, |scope| {
            let ino = resolve(&fs, &cx, scope, APART[0])?;
            FsOps::read(&fs, &cx, scope, ino, 0, BLOCK as u32)?;
            perform(&fs, &cx, scope, &written)
        })
        .expect("prepare");
    let late = fs.prepare_publication(&cx, early, kernel.request(), b"");
    assert!(
        matches!(
            late,
            Err(PublicationError::Filesystem(FfsError::MvccConflict { .. }))
        ),
        "{late:?}"
    );
    let decision = kernel.commit(&frozen);
    fs.apply_publication(&cx, &decision).expect("apply");
    assert_model(&fs, &cx, &start.after(&[written]));
}

/// A verdict that this mount cannot carry out any more ends its service. It
/// must not look like an ordinary refusal, after which life goes on.
#[test]
fn a_verdict_on_a_mount_without_write_authority_fences_it() {
    let cx = Cx::for_testing();
    let Some(image) = formatted() else { return };
    let disk = Disk::new(image);
    let options = OpenOptions {
        ext4_data_err_policy: Ext4DataErrPolicy::Abort,
        ..mount_options(Ext4DataMode::Journal, true)
    };
    let fs = mount_with(&cx, &disk, &options);
    fs.open_publications(&cx, config(1)).expect("open");
    let mut kernel = Kernel::default();
    let start = spread_files(&mut kernel, &fs, &cx);
    fs.sync_all_to_device(&cx).expect("sync");
    let steps = [Step::Append(APART[0], b'q', 10)];
    let frozen = kernel.prepare(&fs, &cx, &steps).expect("prepare");
    let decision = kernel.commit(&frozen);

    // The storage fails under some other request. The write itself stays in
    // memory, so that it takes a sync to meet the storage.
    let ino = find(&fs, &cx, APART[2]).expect("exists");
    disk.fail(true, true);
    fs.write(&cx, ino, 5, b"beside").expect("in memory");
    let failed = fs.fsync(&cx, ino, 0, false);
    assert!(matches!(failed, Err(FfsError::Io(_))), "{failed:?}");
    disk.fail(false, false);
    let refused = fs.create(&cx, ROOT, OsStr::new("x"), 0o644, 0, 0);
    assert!(matches!(refused, Err(FfsError::ReadOnly)), "{refused:?}");

    let lsn = decision.lsn;
    let applied = fs.apply_publication(&cx, &decision);
    assert!(
        matches!(applied, Err(PublicationError::Fenced { lsn: at }) if at == lsn),
        "{applied:?}"
    );
    assert!(matches!(
        fs.begin_publication_scope(&cx, RequestOp::Write),
        Err(PublicationError::Fenced { .. })
    ));
    let image = disk.bytes();
    drop(fs);

    let fs = mount(&cx, &Disk::new(image), Ext4DataMode::Journal);
    fs.open_publications(&cx, config(2)).expect("open");
    let replay = fs.replay_publication(&cx, &frozen.record, &decision);
    assert!(matches!(replay, Ok(PublicationReplay::Applied(_))));
    assert_model(&fs, &cx, &start.after(&steps));
}

/// Whoever wants to hear of written blocks may fail. The publication has
/// happened by then.
#[test]
fn a_listener_that_fails_does_not_undo_a_publication() {
    #[derive(Debug, Default)]
    struct Refuses(AtomicUsize);

    impl RepairFlushLifecycle for Refuses {
        fn on_flush_committed(&self, _cx: &Cx, blocks: &[BlockNumber]) -> ffs_error::Result<()> {
            assert_ne!(blocks, []);
            self.0.fetch_add(1, Ordering::Relaxed);
            Err(FfsError::RepairFailed("not now".to_owned()))
        }
    }

    let cx = Cx::for_testing();
    let Some(image) = formatted() else { return };
    let disk = Disk::new(image);
    let mut fs = mount(&cx, &disk, Ext4DataMode::Journal);
    let listener = Arc::new(Refuses::default());
    fs.open_publications(&cx, config(1)).expect("open");
    fs.attach_repair_flush_lifecycle(listener.clone());
    let mut kernel = Kernel::default();
    let steps = [Step::Create("f"), Step::Append("f", b'f', 9000)];
    kernel.publish(&fs, &cx, &steps);
    assert_eq!(listener.0.load(Ordering::Relaxed), 1);
    assert_eq!(fs.publication_watermark().expect("open").lsn, 1);
    assert_model(&fs, &cx, &Model::default().after(&steps));
}

// ── Files that lose their last name ──────────────────────────────────────

/// Two directories with a file each. No two of the four share an inode block.
fn two_directories(kernel: &mut Kernel, fs: &OpenFs, cx: &Cx) -> Model {
    let first = [
        Step::Mkdir("one"),
        Step::Create("one/a"),
        Step::Append("one/a", b'a', 9000),
    ];
    kernel.publish(fs, cx, &first);
    let files = spread_files(kernel, fs, cx);
    let second = [
        Step::Mkdir("two"),
        Step::Create("two/b"),
        Step::Append("two/b", b'b', 9000),
    ];
    kernel.publish(fs, cx, &second);
    let mut model = Model::default().after(&first);
    model.0.extend(files.0);
    model.after(&second)
}

type Handles = Arc<Mutex<BTreeSet<InodeNumber>>>;

fn watch_handles(fs: &OpenFs) -> Handles {
    let open = Handles::default();
    let oracle = Arc::clone(&open);
    fs.install_open_handle_oracle(Arc::new(move |ino| u64::from(oracle.lock().contains(&ino))));
    open
}

/// Close the last handle of `ino`, as a file server does. Returns whether that
/// reclaimed it.
fn last_close(
    fs: &OpenFs,
    cx: &Cx,
    handles: &Handles,
    ino: InodeNumber,
) -> ffs_error::Result<bool> {
    handles.lock().remove(&ino);
    let mut scope = FsOps::begin_request_scope(fs, cx, RequestOp::Release)?;
    let reclaimed = FsOps::finalize_unlinked_inode(fs, cx, &mut scope, ino);
    FsOps::end_request_scope(fs, cx, RequestOp::Release, scope)?;
    reclaimed
}

/// A last close happens once. If it comes while a preparation is open, it may
/// find a file that is not unlinked yet, or a bitmap that it may not touch.
/// The next verdict makes up for it, whichever way it goes.
#[test]
fn a_last_close_before_a_verdict_is_not_forgotten() {
    let cx = Cx::for_testing();
    let Some((fs, disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let handles = watch_handles(&fs);
    let mut expected = two_directories(&mut kernel, &fs, &cx);
    let free = || {
        let space = fs.statfs(&cx, ROOT).expect("statfs");
        (space.blocks_free, space.files_free)
    };
    let orphans = || fs.read_ext4_orphan_list(&cx).expect("list").inodes;
    let [a, b, c, d] =
        ["one/a", "two/b", APART[1], APART[2]].map(|path| find(&fs, &cx, path).expect("exists"));
    handles.lock().extend([a, b, c, d]);
    let (blocks, inodes) = free();

    // Closed between the preparation and its verdict.
    let unlink = [Step::Unlink("one/a")];
    let frozen = kernel.prepare(&fs, &cx, &unlink).expect("prepare");
    assert!(frozen.reclaims.is_empty(), "an open file is kept");
    let closed = last_close(&fs, &cx, &handles, a).expect("nothing to do yet");
    assert!(!closed, "it still has its name");
    assert_eq!(free(), (blocks, inodes));
    let decision = kernel.commit(&frozen);
    fs.apply_publication(&cx, &decision).expect("apply");
    expected = expected.after(&unlink);
    assert_model(&fs, &cx, &expected);
    assert_eq!(free(), (blocks + 3, inodes + 1));
    assert_eq!(orphans(), [] as [InodeNumber; 0]);

    // Closed while another preparation holds the bitmap, which is aborted.
    let unlink = [Step::Unlink("two/b")];
    kernel.publish(&fs, &cx, &unlink);
    let other = [Step::Append(APART[0], b'o', BLOCK)];
    let frozen = kernel.prepare(&fs, &cx, &other).expect("prepare");
    let closed = last_close(&fs, &cx, &handles, b);
    assert!(is_conflict(&closed), "{closed:?}");
    assert_eq!(orphans(), [b]);
    fs.discard_publication(&cx, frozen.key).expect("discard");
    expected = expected.after(&unlink);
    assert_model(&fs, &cx, &expected);
    assert_eq!(free(), (blocks + 6, inodes + 2));
    assert_eq!(orphans(), [] as [InodeNumber; 0]);

    // The same, and the other preparation is committed. It takes a block.
    let unlink = [Step::Unlink(APART[1])];
    kernel.publish(&fs, &cx, &unlink);
    let frozen = kernel.prepare(&fs, &cx, &other).expect("prepare");
    let closed = last_close(&fs, &cx, &handles, c);
    assert!(is_conflict(&closed), "{closed:?}");
    let decision = kernel.commit(&frozen);
    fs.apply_publication(&cx, &decision).expect("apply");
    expected = expected.after(&unlink).after(&other);
    assert_model(&fs, &cx, &expected);
    assert_eq!(free(), (blocks + 6, inodes + 3));
    assert_eq!(orphans(), [] as [InodeNumber; 0]);

    // The same after an ordinary unlink, of which no verdict ever heard.
    let unlink = [Step::Unlink(APART[2])];
    ordinary(&fs, &cx, &unlink).expect("ordinary unlink");
    let frozen = kernel.prepare(&fs, &cx, &other).expect("prepare");
    let closed = last_close(&fs, &cx, &handles, d);
    assert!(is_conflict(&closed), "{closed:?}");
    assert_eq!(orphans(), [d]);
    fs.discard_publication(&cx, frozen.key).expect("discard");
    expected = expected.after(&unlink);
    assert_model(&fs, &cx, &expected);
    assert_eq!(free(), (blocks + 7, inodes + 4));
    assert_eq!(orphans(), [] as [InodeNumber; 0]);

    fs.sync_all_to_device(&cx).expect("sync");
    let dir = tempfile::TempDir::new().expect("temporary directory");
    assert_clean(dir.path(), "closed", &disk.bytes(), "after the closes");
}

/// A nameless file is on the orphan list from its birth, and its opener is
/// counted only once the file server has answered. A verdict in between makes
/// up for the last close of another file and leaves this one alone.
#[test]
fn a_verdict_does_not_take_a_new_nameless_file() {
    let cx = Cx::for_testing();
    let Some((fs, disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let handles = watch_handles(&fs);
    let start = two_directories(&mut kernel, &fs, &cx);
    let files = ["one/a", "two/b"].map(|path| find(&fs, &cx, path).expect("exists"));
    handles.lock().extend(files);
    let free = || fs.statfs(&cx, ROOT).expect("statfs").files_free;
    let ino = nameless(&fs, &cx);
    ordinary_with(&fs, &cx, |scope| put(&fs, &cx, scope, ino, 0, b'~', 9000)).expect("write");
    let before = free();

    let unlinks = [[Step::Unlink("one/a")], [Step::Unlink("two/b")]];
    let frozen = kernel.prepare(&fs, &cx, &unlinks[0]).expect("prepare");
    assert!(!last_close(&fs, &cx, &handles, files[0]).expect("not yet"));
    let decision = kernel.commit(&frozen);
    fs.apply_publication(&cx, &decision).expect("apply");
    assert_eq!(orphans(&fs, &cx), [ino], "after a commit");
    assert_eq!(free(), before + 1);

    kernel.publish(&fs, &cx, &unlinks[1]);
    let other = [Step::Append(APART[0], b'o', BLOCK)];
    let frozen = kernel.prepare(&fs, &cx, &other).expect("prepare");
    let closed = last_close(&fs, &cx, &handles, files[1]);
    assert!(is_conflict(&closed), "{closed:?}");
    fs.discard_publication(&cx, frozen.key).expect("discard");
    assert_eq!(orphans(&fs, &cx), [ino], "after an abort");
    assert_eq!(free(), before + 2);
    let expected = start.after(&unlinks[0]).after(&unlinks[1]);
    assert_model(&fs, &cx, &expected);

    // The answer arrives, the opener reads, and closes the file.
    handles.lock().insert(ino);
    assert_eq!(contents(&fs, &cx, ino), vec![b'~'; 9000]);
    assert!(last_close(&fs, &cx, &handles, ino).expect("reclaim"));
    assert_eq!(orphans(&fs, &cx), []);
    assert_eq!(free(), before + 3);
    fs.sync_all_to_device(&cx).expect("sync");
    let dir = tempfile::TempDir::new().expect("temporary directory");
    assert_clean(dir.path(), "nameless", &disk.bytes(), "after the closes");
}

/// A server dies, and the next one replays the record that gives a file
/// without a name a new one. After that it is nobody's orphan, and no later
/// close or verdict may treat it as one. The file has been without a name
/// since its birth and is on the list that the crash left, or a record of the
/// same replay unlinks it first and so puts it on the list of this mount.
#[test]
fn a_replayed_name_takes_a_file_off_the_list_for_good() {
    let cx = Cx::for_testing();
    for unlinked in [false, true] {
        let Some((fs, disk)) = server(&cx, Ext4DataMode::Journal) else {
            return;
        };
        let mut kernel = Kernel::default();
        let handles = watch_handles(&fs);
        let mut expected = two_directories(&mut kernel, &fs, &cx);
        let (ino, byte) = if unlinked {
            (find(&fs, &cx, "one/a").expect("exists"), b'a')
        } else {
            let ino = nameless(&fs, &cx);
            ordinary_with(&fs, &cx, |scope| put(&fs, &cx, scope, ino, 0, b'~', 9000))
                .expect("write");
            (ino, b'~')
        };
        handles.lock().insert(ino);
        fs.sync_all_to_device(&cx).expect("sync");
        let image = disk.bytes();
        let known = kernel.log.len();

        if unlinked {
            let unlink = [Step::Unlink("one/a")];
            kernel.publish(&fs, &cx, &unlink);
            expected = expected.after(&unlink);
        }
        assert_eq!(orphans(&fs, &cx), [ino]);
        let name = kernel
            .prepare_with(&fs, &cx, |scope| {
                FsOps::link(&fs, &cx, scope, ino, ROOT, OsStr::new("named")).map(drop)
            })
            .expect("prepare the name");
        let decision = kernel.commit(&name);
        fs.apply_publication(&cx, &decision).expect("apply");
        drop(fs);

        let disk = Disk::new(image);
        let fs = mount(&cx, &disk, Ext4DataMode::Journal);
        let handles = watch_handles(&fs);
        let recovered = fs.open_publications(&cx, config(2)).expect("open").lsn;
        assert_eq!(recovered, known as u64);
        assert_eq!(orphans(&fs, &cx).contains(&ino), !unlinked);
        for (frozen, decision) in &kernel.log[known..] {
            let replay = fs.replay_publication(&cx, &frozen.record, decision);
            assert!(matches!(replay, Ok(PublicationReplay::Applied(_))));
        }
        assert_eq!(orphans(&fs, &cx), []);
        assert_eq!(fs.reclaim_deferred_ext4_orphans(&cx).expect("reclaim"), 0);
        expected = expected.after(&[Step::Create("named"), Step::Append("named", byte, 9000)]);
        assert_model(&fs, &cx, &expected);
        assert_eq!(find(&fs, &cx, "named"), Some(ino));

        // A client opens and closes it, and then there is another verdict.
        handles.lock().insert(ino);
        assert!(!last_close(&fs, &cx, &handles, ino).expect("nothing to do"));
        let other = [Step::Append(APART[0], b'o', BLOCK)];
        kernel.publish(&fs, &cx, &other);
        assert_model(&fs, &cx, &expected.after(&other));
        fs.sync_all_to_device(&cx).expect("sync");
        let dir = tempfile::TempDir::new().expect("temporary directory");
        assert_clean(dir.path(), "named", &disk.bytes(), "after the replay");
    }
}

/// The head of the orphan list is in the superblock, which no record has. If
/// an ordinary unlink of an open file has moved it, that must be durable
/// before a record is prepared over it, although the two share no block.
#[test]
fn a_record_that_extends_the_orphan_list_stands_on_a_durable_head() {
    let cx = Cx::for_testing();
    let Some((fs, disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let handles = watch_handles(&fs);
    let start = two_directories(&mut kernel, &fs, &cx);
    let files = ["one/a", "two/b"].map(|path| find(&fs, &cx, path).expect("exists"));
    handles.lock().extend(files);
    fs.sync_all_to_device(&cx).expect("sync");
    let known = kernel.log.len() as u64;

    let beside = [Step::Unlink("one/a")];
    ordinary(&fs, &cx, &beside).expect("ordinary unlink");
    let quiet = disk.event_count();
    let unlink = [Step::Unlink("two/b")];
    let frozen = kernel.prepare(&fs, &cx, &unlink).expect("prepare");
    assert!(disk.event_count() > quiet, "a boundary was needed");
    let decision = kernel.commit(&frozen);

    // The server dies with the verdict given and nothing applied.
    let image = disk.bytes();
    drop(fs);
    let disk = Disk::new(image);
    let fs = mount(&cx, &disk, Ext4DataMode::Journal);
    let recovered = fs.open_publications(&cx, config(2)).expect("open").lsn;
    assert_eq!(recovered, known);
    let replay = fs.replay_publication(&cx, &frozen.record, &decision);
    assert!(matches!(replay, Ok(PublicationReplay::Applied(_))));
    let listed: BTreeSet<InodeNumber> = orphans(&fs, &cx).into_iter().collect();
    assert_eq!(listed, files.into_iter().collect());
    assert_eq!(fs.reclaim_deferred_ext4_orphans(&cx).expect("reclaim"), 2);
    assert_model(&fs, &cx, &start.after(&beside).after(&unlink));
    fs.sync_all_to_device(&cx).expect("sync");
    let dir = tempfile::TempDir::new().expect("temporary directory");
    assert_clean(dir.path(), "head", &disk.bytes(), "after the reclaim");
}

#[test]
fn open_files_outlive_a_published_unlink() {
    let cx = Cx::for_testing();
    let Some((fs, disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let handles = watch_handles(&fs);
    let start = two_directories(&mut kernel, &fs, &cx);
    let [a, b] = ["one/a", "two/b"].map(|path| find(&fs, &cx, path).expect("exists"));
    handles.lock().extend([a, b]);

    // The preparation moves the head of the orphan list. Until its verdict
    // nobody else may, although they share no block.
    let unlink_a = [Step::Unlink("one/a")];
    let frozen = kernel.prepare(&fs, &cx, &unlink_a).expect("prepare");
    assert!(frozen.reclaims.is_empty(), "an open file is kept");
    let two = find(&fs, &cx, "two").expect("exists");
    let refused = fs.unlink(&cx, two, OsStr::new("b"));
    assert!(is_about_the_list(&refused), "{refused:?}");
    fs.discard_publication(&cx, frozen.key).expect("discard");
    assert_model(&fs, &cx, &start);

    kernel.publish(&fs, &cx, &unlink_a);
    fs.unlink(&cx, two, OsStr::new("b")).expect("unlink");
    let expected = start.after(&[Step::Unlink("one/a"), Step::Unlink("two/b")]);
    assert_model(&fs, &cx, &expected);
    assert_eq!(contents(&fs, &cx, a), vec![b'a'; 9000]);
    assert_eq!(contents(&fs, &cx, b), vec![b'b'; 9000]);

    // The last close of one of them reclaims it, beside the protocol. A third
    // file is unlinked while open, and the server dies before applying that.
    assert!(last_close(&fs, &cx, &handles, a).expect("reclaim"));
    let c = find(&fs, &cx, APART[1]).expect("exists");
    handles.lock().insert(c);
    let unlink_c = [Step::Unlink(APART[1])];
    let frozen = kernel.prepare(&fs, &cx, &unlink_c).expect("prepare");
    kernel.commit(&frozen);
    let expected = expected.after(&unlink_c);
    let image = disk.bytes();
    drop(fs);

    // No handle survived, so both orphans go once the record is replayed.
    let disk = Disk::new(image.clone());
    let fs = mount(&cx, &disk, Ext4DataMode::Journal);
    let recovered = fs.open_publications(&cx, config(2)).expect("open").lsn;
    for (frozen, decision) in &kernel.log {
        let replay = fs
            .replay_publication(&cx, &frozen.record, decision)
            .expect("replay");
        let is_new = decision.lsn > recovered;
        assert_eq!(matches!(replay, PublicationReplay::Applied(_)), is_new);
    }
    assert_model(&fs, &cx, &expected);
    assert_eq!(fs.reclaim_deferred_ext4_orphans(&cx).expect("reclaim"), 2);
    assert_eq!(fs.reclaim_deferred_ext4_orphans(&cx).expect("reclaim"), 0);
    fs.sync_all_to_device(&cx).expect("sync");
    assert_model(&fs, &cx, &expected);
    let dir = tempfile::TempDir::new().expect("temporary directory");
    assert_clean(dir.path(), "orphans", &disk.bytes(), "after the reclaim");

    // Control: an open that reclaims first has changed what the record needs.
    let disk = Disk::new(image);
    let fs = mount_with(&cx, &disk, &mount_options(Ext4DataMode::Journal, false));
    fs.open_publications(&cx, config(2)).expect("open");
    let (frozen, decision) = kernel.log.last().expect("not empty");
    assert!(matches!(
        fs.replay_publication(&cx, &frozen.record, decision),
        Err(PublicationError::BaseChanged { .. } | PublicationError::OrphanListChanged { .. })
    ));
}

/// A preparation says which inodes it frees. Committing it although one has
/// been opened since would hand out blocks that are being read.
#[test]
fn a_file_opened_after_its_unlink_was_prepared_is_not_reused() {
    let cx = Cx::for_testing();
    let Some((fs, _disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let handles = watch_handles(&fs);
    let setup = [Step::Create("f"), Step::Append("f", b'f', 9000)];
    kernel.publish(&fs, &cx, &setup);
    let ino = find(&fs, &cx, "f").expect("exists");
    let unlink = [Step::Unlink("f")];
    let frozen = kernel.prepare(&fs, &cx, &unlink).expect("prepare");
    assert_eq!(frozen.reclaims, [ino]);

    // As the interface asks: abort, and prepare again.
    handles.lock().insert(ino);
    fs.discard_publication(&cx, frozen.key).expect("discard");
    let frozen = kernel.prepare(&fs, &cx, &unlink).expect("prepare");
    assert_eq!(frozen.reclaims, [] as [InodeNumber; 0]);
    let decision = kernel.commit(&frozen);
    fs.apply_publication(&cx, &decision).expect("apply");
    assert_eq!(contents(&fs, &cx, ino), vec![b'f'; 9000]);

    // Against the interface, which cannot rule it out: the file was opened
    // while the verdict was on its way. The change waits for the last close,
    // and so does everything after it.
    let setup = [
        Step::Create("g"),
        Step::Append("g", b'g', 9000),
        Step::Create("h"),
    ];
    kernel.publish(&fs, &cx, &setup);
    let start = Model::read(&fs, &cx);
    let ino = find(&fs, &cx, "g").expect("exists");
    let unlink = [Step::Unlink("g")];
    let frozen = kernel.prepare(&fs, &cx, &unlink).expect("prepare");
    let decision = kernel.commit(&frozen);
    handles.lock().insert(ino);
    for _ in 0..2 {
        assert!(matches!(
            fs.apply_publication(&cx, &decision),
            Err(PublicationError::OpenedSince(opened)) if opened == ino.0
        ));
        assert_model(&fs, &cx, &start);
        // It is committed, so an abort is no way out.
        assert!(is_committed(&fs, &cx, frozen.key));
    }
    let later = CommittedDecision {
        lsn: decision.lsn + 1,
        ..decision
    };
    assert!(matches!(
        fs.apply_publication(&cx, &later),
        Err(PublicationError::OutOfOrder { .. })
    ));
    assert_eq!(contents(&fs, &cx, ino), vec![b'g'; 9000]);
    handles.lock().remove(&ino);
    fs.apply_publication(&cx, &decision).expect("apply");
    assert_model(&fs, &cx, &start.after(&unlink));
}

/// An ordinary request unlinks an open file while a publication that unlinks
/// another one is staged. The two share no block, only the head of the list.
#[test]
fn a_preparation_does_not_drop_an_orphan_that_it_never_saw() {
    let cx = Cx::for_testing();
    let Some((fs, _disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let handles = watch_handles(&fs);
    two_directories(&mut kernel, &fs, &cx);
    let files = ["one/a", "two/b"].map(|path| find(&fs, &cx, path).expect("exists"));
    handles.lock().extend(files);
    let listed = || fs.read_ext4_orphan_list(&cx).expect("list").inodes;

    let unlink = [Step::Unlink("two/b")];
    let mut scope = fs
        .begin_publication_scope(&cx, RequestOp::Unlink)
        .expect("begin");
    scope
        .stage(|scope| perform(&fs, &cx, scope, &unlink[0]))
        .expect("stage");
    ordinary(&fs, &cx, &[Step::Unlink("one/a")]).expect("beside");
    let late = match fs.prepare_publication(&cx, scope, kernel.request(), b"") {
        Err(PublicationError::Filesystem(error)) => Err(error),
        other => panic!("{other:?}"),
    };
    assert!(is_about_the_list::<()>(&late), "{late:?}");
    assert_eq!(listed(), [files[0]]);
    kernel.publish(&fs, &cx, &unlink);
    let both: BTreeSet<InodeNumber> = listed().into_iter().collect();
    assert_eq!(both, files.into_iter().collect());
}

/// Two ordinary requests that each unlink an open file, one begun before the
/// other committed. Before publications needed the comparison, the second one
/// silently dropped the first one's inode from the list.
#[test]
fn overlapping_unlinks_of_open_files_lose_no_orphan() {
    let cx = Cx::for_testing();
    let Some((fs, disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    let handles = watch_handles(&fs);
    two_directories(&mut kernel, &fs, &cx);
    let files = ["one/a", "two/b"].map(|path| find(&fs, &cx, path).expect("exists"));
    handles.lock().extend(files);

    let mut scopes = ["one/a", "two/b"].map(|path| {
        let mut scope = FsOps::begin_request_scope(&fs, &cx, RequestOp::Unlink).expect("begin");
        scope.mark_composite();
        perform(&fs, &cx, &mut scope, &Step::Unlink(path)).expect("stage");
        scope
    });
    FsOps::commit_request_scope(&fs, &cx, &mut scopes[0]).expect("first");
    let second = FsOps::commit_request_scope(&fs, &cx, &mut scopes[1]);
    for scope in scopes {
        FsOps::end_request_scope(&fs, &cx, RequestOp::Unlink, scope).expect("end");
    }
    assert!(is_about_the_list(&second), "{second:?}");
    ordinary(&fs, &cx, &[Step::Unlink("two/b")]).expect("again");
    fs.sync_all_to_device(&cx).expect("sync");
    drop(fs);

    let fs = mount(&cx, &disk, Ext4DataMode::Journal);
    let listed: BTreeSet<InodeNumber> = fs
        .read_ext4_orphan_list(&cx)
        .expect("list")
        .inodes
        .into_iter()
        .collect();
    assert_eq!(listed, files.into_iter().collect());
}
