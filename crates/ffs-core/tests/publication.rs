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
    Ext4DataMode, Ext4JournalReplayMode, FileType, FsOps, OpenFs, OpenOptions, RequestOp,
    RequestScope, SetAttrRequest, XattrSetMode,
};
use ffs_error::FfsError;
use ffs_types::{ByteOffset, InodeNumber};
use parking_lot::Mutex;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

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

#[derive(Clone)]
struct Disk(Arc<Mutex<(Vec<u8>, Vec<Event>)>>);

impl Disk {
    fn new(bytes: Vec<u8>) -> Self {
        Self(Arc::new(Mutex::new((bytes, Vec::new()))))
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
        let disk = self.0.lock();
        buf.copy_from_slice(&disk.0[range(at, buf.len(), disk.0.len())?]);
        drop(disk);
        Ok(())
    }

    fn write_all_at(&self, _cx: &Cx, at: ByteOffset, buf: &[u8]) -> ffs_error::Result<()> {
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
    match Command::new(name).args(args).output() {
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
    formatted_with("ext_attr")
}

/// The same with this change to the usual features.
fn formatted_with(features: &str) -> Option<Vec<u8>> {
    let dir = tempfile::TempDir::new().expect("temporary directory");
    let path = dir.path().join("fixture.ext4");
    let file = std::fs::File::create(&path).expect("create image");
    file.set_len(16 << 20).expect("size image");
    drop(file);
    let (ok, output) = tool(
        "mkfs.ext4",
        &[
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
            "-O",
            features,
            path.to_str().expect("UTF-8 path"),
        ],
    )?;
    assert!(ok, "{}", String::from_utf8_lossy(&output));
    Some(std::fs::read(&path).expect("read image"))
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

fn mount_with(cx: &Cx, disk: &Disk, mode: Ext4DataMode, defer_orphans: bool) -> OpenFs {
    let options = OpenOptions {
        ext4_journal_replay_mode: Ext4JournalReplayMode::Apply,
        ext4_defer_orphan_recovery: defer_orphans,
        ext4_data_mode: Some(mode),
        ..OpenOptions::default()
    };
    let mut fs = OpenFs::from_device(cx, Box::new(disk.clone()), &options).expect("open image");
    fs.enable_writes(cx).expect("enable writes");
    assert!(
        fs.attach_ext4_internal_jbd2_writer(cx)
            .expect("attach journal")
    );
    fs
}

fn mount(cx: &Cx, disk: &Disk, mode: Ext4DataMode) -> OpenFs {
    mount_with(cx, disk, mode, true)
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

    /// Read a filesystem back, without the entries that are not the test's.
    fn read(fs: &OpenFs, cx: &Cx) -> Self {
        let mut model = Self::default();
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
                    let node = match entry.kind {
                        FileType::Directory => {
                            dirs.push((format!("{path}/"), entry.ino));
                            Node::Dir
                        }
                        FileType::Symlink => {
                            Node::Symlink(fs.readlink(cx, entry.ino).expect("readlink"))
                        }
                        _ => Node::File {
                            data: contents(fs, cx, entry.ino),
                            label: FsOps::getxattr(fs, cx, entry.ino, LABEL).expect("getxattr"),
                        },
                    };
                    assert!(model.0.insert(path, node).is_none(), "duplicate name");
                }
            }
        }
        model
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
        let key = self.request();
        let mut scope = fs.begin_publication_scope(cx, RequestOp::Write)?;
        for step in steps {
            if let Err(error) = perform(fs, cx, scope.request(), step) {
                fs.abandon_publication_scope(cx, scope)?;
                return Err(error.into());
            }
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
    let mut scope = FsOps::begin_request_scope(fs, cx, RequestOp::Write)?;
    scope.mark_composite();
    let done = steps
        .iter()
        .try_for_each(|step| perform(fs, cx, &mut scope, step))
        .and_then(|()| FsOps::commit_request_scope(fs, cx, &mut scope).map(drop));
    FsOps::end_request_scope(fs, cx, RequestOp::Write, scope)?;
    done
}

fn is_conflict<T: std::fmt::Debug>(result: &Result<T, FfsError>) -> bool {
    matches!(result, Err(FfsError::MvccConflict { .. }))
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
    fs.discard_publication(frozen.key).expect("discard");
    assert!(matches!(
        fs.discard_publication(frozen.key),
        Err(PublicationError::Unknown(_))
    ));

    // A request that was given up before it was prepared.
    let mut scope = fs
        .begin_publication_scope(&cx, RequestOp::Create)
        .expect("begin");
    perform(&fs, &cx, scope.request(), &Step::Create("h")).expect("stage");
    fs.abandon_publication_scope(&cx, scope).expect("abandon");

    // One whose caller was cancelled before its reply was frozen.
    let cancelled = Cx::for_testing();
    let mut scope = fs
        .begin_publication_scope(&cancelled, RequestOp::Create)
        .expect("begin");
    perform(&fs, &cancelled, scope.request(), &Step::Create("i")).expect("stage");
    cancelled.set_cancel_requested(true);
    let key = kernel.request();
    assert!(matches!(
        fs.prepare_publication(&cancelled, scope, key, b""),
        Err(PublicationError::Filesystem(FfsError::Cancelled))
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
            fs.discard_publication(frozen.key).expect("discard");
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

    let first = kernel.commit(&first);
    let second = kernel.commit(&second);
    assert!(matches!(
        fs.apply_publication(&cx, &second),
        Err(PublicationError::OutOfOrder { applied: 1, lsn: 3 })
    ));
    let forged = CommittedDecision {
        staging_digest: second.staging_digest,
        ..first
    };
    assert!(matches!(
        fs.apply_publication(&cx, &forged),
        Err(PublicationError::DigestMismatch(_))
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
    fs.discard_publication(frozen[1].key).expect("discard");
    let decision = kernel.commit(&frozen[2]);
    fs.apply_publication(&cx, &decision).expect("apply");
    let independent = start.after(&items[0]).after(&items[2]);
    assert_model(&fs, &cx, &independent);

    let list = APART.map(|name| Step::Overwrite(name, b'l', BLOCK));
    let frozen = kernel.prepare(&fs, &cx, &list).expect("prepare list");
    fs.discard_publication(frozen.key).expect("discard");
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

/// A reader that opened one view finds both files from the same publication.
#[test]
fn a_reader_never_sees_half_a_publication() {
    let cx = Cx::for_testing();
    let Some((fs, _disk)) = server(&cx, Ext4DataMode::Journal) else {
        return;
    };
    let mut kernel = Kernel::default();
    spread_files(&mut kernel, &fs, &cx);
    let inodes = [APART[0], APART[2]].map(|name| find(&fs, &cx, name).expect("exists"));
    let done = AtomicBool::new(false);
    let views = AtomicUsize::new(0);
    std::thread::scope(|threads| {
        for _ in 0..2 {
            threads.spawn(|| {
                let cx = Cx::for_testing();
                while !done.load(Ordering::Acquire) {
                    let mut scope =
                        FsOps::begin_request_scope(&fs, &cx, RequestOp::Read).expect("begin");
                    let [a, b] = inodes.map(|ino| {
                        FsOps::read(&fs, &cx, &mut scope, ino, 0, BLOCK as u32).expect("read")
                    });
                    FsOps::end_request_scope(&fs, &cx, RequestOp::Read, scope).expect("end");
                    assert!(a == b, "{} and {}", a[0], b[0]);
                    assert!(a.iter().all(|byte| *byte == a[0]));
                    views.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        let _stop = SetOnDrop(&done);
        for round in 0..100 {
            let steps = [APART[0], APART[2]].map(|name| Step::Overwrite(name, round, BLOCK));
            let frozen = kernel.prepare(&fs, &cx, &steps).expect("prepare");
            std::thread::yield_now();
            if round % 4 == 3 {
                fs.discard_publication(frozen.key).expect("discard");
            } else {
                let decision = kernel.commit(&frozen);
                fs.apply_publication(&cx, &decision).expect("apply");
            }
        }
    });
    assert!(views.into_inner() > 0);
}

#[test]
fn what_cannot_be_staged_or_journaled_is_refused() {
    let cx = Cx::for_testing();
    for mode in MODES {
        let Some((fs, _disk)) = server(&cx, mode) else {
            return;
        };
        let mut kernel = Kernel::default();
        let mut scope = fs
            .begin_publication_scope(&cx, RequestOp::Create)
            .expect("begin");
        assert!(matches!(
            FsOps::tmpfile(&fs, &cx, scope.request(), ROOT, 0o600, 0, 0),
            Err(FfsError::UnsupportedFeature(_))
        ));
        fs.abandon_publication_scope(&cx, scope).expect("abandon");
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
            assert_model(&fs, &cx, &Model::default());
            kernel.publish(&fs, &cx, &[Step::Create("big")]);
        } else {
            let decision = kernel.commit(&prepared.expect("prepare"));
            fs.apply_publication(&cx, &decision).expect("apply");
            assert_model(&fs, &cx, &Model::default().after(&steps));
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
            let Some(image) = formatted_with("^ext_attr") else {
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
        let Some(image) = formatted_with("^ext_attr") else {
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
                fs.discard_publication(frozen.key).expect("discard");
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

/// The server that recovers dies as well, after each of its storage events.
#[test]
fn a_crash_during_recovery_changes_nothing() {
    let cx = Cx::for_testing();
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
                let (fs, _, _) = start(crash_image(&image, &events, cut, tail), 3);
                let actual = Model::read(&fs, &cx);
                if let Some(difference) = past.states[count].first_difference(&actual) {
                    panic!("{mode:?}, second crash at {cut}, {tail:?}: {difference}");
                }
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
    assert!(is_conflict(&fs.unlink(&cx, two, OsStr::new("b"))));
    fs.discard_publication(frozen.key).expect("discard");
    assert_model(&fs, &cx, &start);

    kernel.publish(&fs, &cx, &unlink_a);
    fs.unlink(&cx, two, OsStr::new("b")).expect("unlink");
    let expected = start.after(&[Step::Unlink("one/a"), Step::Unlink("two/b")]);
    assert_model(&fs, &cx, &expected);
    assert_eq!(contents(&fs, &cx, a), vec![b'a'; 9000]);
    assert_eq!(contents(&fs, &cx, b), vec![b'b'; 9000]);

    // The last close of one of them reclaims it, beside the protocol. A third
    // file is unlinked while open, and the server dies before applying that.
    handles.lock().remove(&a);
    let mut scope = FsOps::begin_request_scope(&fs, &cx, RequestOp::Release).expect("begin");
    assert!(FsOps::finalize_unlinked_inode(&fs, &cx, &mut scope, a).expect("reclaim"));
    FsOps::end_request_scope(&fs, &cx, RequestOp::Release, scope).expect("end");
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
    let fs = mount_with(&cx, &disk, Ext4DataMode::Journal, false);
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
    fs.discard_publication(frozen.key).expect("discard");
    let frozen = kernel.prepare(&fs, &cx, &unlink).expect("prepare");
    assert_eq!(frozen.reclaims, [] as [InodeNumber; 0]);
    let decision = kernel.commit(&frozen);
    fs.apply_publication(&cx, &decision).expect("apply");
    assert_eq!(contents(&fs, &cx, ino), vec![b'f'; 9000]);

    // Against the interface: the mount stops instead.
    let setup = [Step::Create("g"), Step::Append("g", b'g', 9000)];
    kernel.publish(&fs, &cx, &setup);
    let ino = find(&fs, &cx, "g").expect("exists");
    let frozen = kernel
        .prepare(&fs, &cx, &[Step::Unlink("g")])
        .expect("prepare");
    handles.lock().insert(ino);
    let decision = kernel.commit(&frozen);
    assert!(matches!(
        fs.apply_publication(&cx, &decision),
        Err(PublicationError::Fenced { .. })
    ));
    assert_eq!(contents(&fs, &cx, ino), vec![b'g'; 9000]);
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
    assert!(is_conflict(&second));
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
