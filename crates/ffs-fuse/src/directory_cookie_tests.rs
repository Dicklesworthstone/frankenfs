//! Real FUSE request/reply frames over a socket, without a kernel mount.
//!
//! Exercise the production trait callbacks and signed continuation boundary.
//! These are not evidence for the separate generic/310 concurrency hang.

use super::*;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

const LAST_COOKIE: u64 = u64::MAX >> 1;
const READDIR: u32 = 28;
const READDIRPLUS: u32 = 44;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryFailurePoint {
    Getattr,
    Admission,
}

#[derive(Clone, Copy, Debug)]
struct EntryFailure {
    ino: u64,
    point: EntryFailurePoint,
    errno: i32,
}

struct InterruptDeliveryProbe {
    admitted: std::sync::mpsc::Sender<()>,
    finalized: std::sync::mpsc::Sender<bool>,
}

#[derive(Default)]
struct DirectoryState {
    interrupt_delivery: Option<InterruptDeliveryProbe>,
    offsets: Mutex<Vec<u64>>,
    failure: Mutex<Option<EntryFailure>>,
    pending_pins: Mutex<Vec<std::sync::Weak<()>>>,
}

impl DirectoryState {
    fn check_entry(
        &self,
        cx: &Cx,
        ino: InodeNumber,
        point: EntryFailurePoint,
    ) -> ffs_error::Result<()> {
        cx.checkpoint().map_err(|_| FfsError::Cancelled)?;
        let failure = *self.failure.lock().unwrap();
        if let Some(failure) = failure
            && failure.ino == ino.0
            && failure.point == point
        {
            if failure.errno == libc::EINTR {
                // Attribute prefetch may inspect a later entry before any
                // prefix is published. Inject the request cancellation at
                // admission; getters independently preserve Cancelled errors.
                if point == EntryFailurePoint::Admission {
                    cx.set_cancel_requested(true);
                }
                return Err(FfsError::Cancelled);
            }
            return Err(FfsError::Io(std::io::Error::from_raw_os_error(
                failure.errno,
            )));
        }
        Ok(())
    }

    fn active_pins(&self) -> usize {
        self.pending_pins
            .lock()
            .unwrap()
            .iter()
            .map(std::sync::Weak::strong_count)
            .sum()
    }
}

struct CookieFs {
    entries: Vec<FfsDirEntry>,
    state: Arc<DirectoryState>,
    name_aliases: bool,
    page_size: usize,
}

impl FsOps for CookieFs {
    fn directory_has_name_aliases(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        parent: InodeNumber,
    ) -> ffs_error::Result<bool> {
        assert_eq!(parent, InodeNumber(1));
        Ok(self.name_aliases)
    }

    fn getattr(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<InodeAttr> {
        self.state
            .check_entry(cx, ino, EntryFailurePoint::Getattr)?;
        Ok(InodeAttr {
            ino,
            size: 0,
            blocks: 0,
            atime: SystemTime::UNIX_EPOCH,
            mtime: SystemTime::UNIX_EPOCH,
            ctime: SystemTime::UNIX_EPOCH,
            crtime: SystemTime::UNIX_EPOCH,
            kind: if ino.0 == 1 {
                FfsFileType::Directory
            } else {
                FfsFileType::RegularFile
            },
            perm: 0o755,
            nlink: 1,
            uid: 0,
            gid: 0,
            rdev: 0,
            blksize: 4096,
            generation: 7,
        })
    }

    fn pin_lookup_inode(
        &self,
        cx: &Cx,
        attr: &InodeAttr,
    ) -> ffs_error::Result<ffs_core::vfs::LookupPin> {
        self.state
            .check_entry(cx, attr.ino, EntryFailurePoint::Admission)?;
        if let Some(probe) = &self.state.interrupt_delivery {
            let request = fuser::current_read_request_interrupt().expect("READDIRPLUS interrupt");
            let (interrupted, observed) = std::sync::mpsc::channel();
            request.on_interrupt(move || {
                let _ = interrupted.send(());
            });
            probe.admitted.send(()).unwrap();
            observed.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(request.is_interrupted());
            assert!(cx.checkpoint().is_err());
            // Admission already succeeded. Exercise a late interrupt at the
            // boundary before the handler sends the positive reply.
        }
        let pin = Arc::new(());
        self.state
            .pending_pins
            .lock()
            .unwrap()
            .push(Arc::downgrade(&pin));
        Ok(ffs_core::vfs::LookupPin::new(pin))
    }

    fn finalize_unlinked_inode(
        &self,
        cx: &Cx,
        _scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<bool> {
        if let Some(probe) = &self.state.interrupt_delivery {
            assert_eq!(ino, InodeNumber(2));
            probe.finalized.send(cx.checkpoint().is_ok()).unwrap();
        }
        Ok(false)
    }

    fn lookup(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
        _name: &OsStr,
    ) -> ffs_error::Result<InodeAttr> {
        unreachable!("directory wire fixture does not look up names")
    }

    fn readdir(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        ino: InodeNumber,
        offset: u64,
    ) -> ffs_error::Result<ReaddirPage> {
        assert_eq!(ino, InodeNumber(1));
        self.state.offsets.lock().unwrap().push(offset);
        Ok(ReaddirPage::new(
            self.entries
                .iter()
                .filter(|entry| entry.offset > offset)
                .take(self.page_size)
                .cloned()
                .collect(),
        )
        .with_end_cookie(self.entries.last().map(|entry| entry.offset)))
    }

    fn read(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _offset: u64,
        _size: u32,
    ) -> ffs_error::Result<Vec<u8>> {
        unreachable!("directory wire fixture does not read file data")
    }

    fn readlink(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<Vec<u8>> {
        unreachable!("directory wire fixture does not read symlinks")
    }
}

struct Wire {
    stream: UnixStream,
    unique: u64,
    handle: u64,
}

struct Response {
    error: i32,
    body: Vec<u8>,
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_ne_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

impl Wire {
    fn send(&mut self, opcode: u32, body: &[u8]) -> u64 {
        self.unique += 1;
        let mut packet = vec![0; 40 + body.len()];
        let length = u32::try_from(packet.len()).unwrap();
        packet[..4].copy_from_slice(&length.to_ne_bytes());
        packet[4..8].copy_from_slice(&opcode.to_ne_bytes());
        packet[8..16].copy_from_slice(&self.unique.to_ne_bytes());
        packet[16..24].copy_from_slice(&1_u64.to_ne_bytes());
        packet[40..].copy_from_slice(body);
        self.stream.write_all(&packet).unwrap();
        self.unique
    }

    fn request(&mut self, opcode: u32, body: &[u8]) -> Response {
        self.send(opcode, body);
        let mut header = [0; 16];
        self.stream.read_exact(&mut header).unwrap();
        let length = usize::try_from(u32::from_ne_bytes(header[..4].try_into().unwrap())).unwrap();
        assert!((16..=8192).contains(&length), "bounded FUSE reply");
        assert_eq!(u64_at(&header, 8), self.unique, "one reply per request");
        let error = i32::from_ne_bytes(header[4..8].try_into().unwrap());
        let mut body = vec![0; length - 16];
        self.stream.read_exact(&mut body).unwrap();
        Response { error, body }
    }

    fn initialize(&mut self) {
        let flags =
            u32::try_from(fuse_consts::FUSE_DO_READDIRPLUS | fuse_consts::FUSE_READDIRPLUS_AUTO)
                .unwrap();
        let body: Vec<_> = [7_u32, 31, 4096, flags]
            .into_iter()
            .flat_map(u32::to_ne_bytes)
            .collect();
        let initialized = self.request(26, &body);
        assert_eq!(initialized.error, 0);
        assert_eq!(
            u32::from_ne_bytes(initialized.body[..4].try_into().unwrap()),
            7
        );
        let opened = self.request(27, &[0; 8]);
        assert_eq!(opened.error, 0);
        self.handle = u64_at(&opened.body, 0);
        assert_ne!(self.handle, 0);
    }

    fn readdir(&mut self, opcode: u32, offset: i64, size: u32) -> Response {
        let mut body = [0; 40];
        body[..8].copy_from_slice(&self.handle.to_ne_bytes());
        body[8..16].copy_from_slice(&offset.to_ne_bytes());
        body[16..20].copy_from_slice(&size.to_ne_bytes());
        self.request(opcode, &body)
    }

    fn release(&mut self) {
        let mut body = [0; 24];
        body[..8].copy_from_slice(&self.handle.to_ne_bytes());
        let response = self.request(29, &body);
        assert_eq!(response.error, 0);
        assert_eq!(response.body.as_slice(), b"");
    }
}

fn with_directory(
    cookies: &[u64],
    run: impl FnOnce(&mut Wire, &LookupRefcounts, &Mutex<Vec<u64>>),
) {
    with_directory_cache_policy(cookies, false, true, run);
}

fn with_directory_cache_policy(
    cookies: &[u64],
    name_aliases: bool,
    read_only: bool,
    run: impl FnOnce(&mut Wire, &LookupRefcounts, &Mutex<Vec<u64>>),
) {
    with_directory_backend(
        cookies,
        name_aliases,
        read_only,
        usize::MAX,
        |wire, inner, state| run(wire, &inner.lookup_refcounts, &state.offsets),
    );
}

fn with_directory_backend(
    cookies: &[u64],
    name_aliases: bool,
    read_only: bool,
    page_size: usize,
    run: impl FnOnce(&mut Wire, &FuseInner, &DirectoryState),
) {
    assert!(page_size > 0);
    let state = Arc::new(DirectoryState::default());
    let entries = cookies
        .iter()
        .enumerate()
        .map(|(index, &offset)| FfsDirEntry {
            ino: InodeNumber(u64::try_from(index).unwrap() + 2),
            offset,
            kind: FfsFileType::RegularFile,
            name: format!("f{index}").into_bytes(),
        })
        .collect();
    let mut fuse = FrankenFuse::with_options(
        Box::new(CookieFs {
            entries,
            state: Arc::clone(&state),
            name_aliases,
            page_size,
        }),
        &MountOptions {
            read_only,
            ..MountOptions::default()
        },
    );
    Arc::get_mut(&mut fuse.inner).unwrap().readdirplus_attr_memo =
        ReaddirplusAttrMemo::with_slots(16, true);
    let inner = Arc::clone(&fuse.inner);
    std::thread::scope(|scope| {
        // The peer closes during assertion unwind before the scoped join, so
        // a failed reply assertion cannot strand the session's blocking read.
        let (device, stream) = UnixStream::pair().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut session =
            fuser::Session::from_fd(fuse, OwnedFd::from(device), fuser::SessionACL::All);
        let worker = scope.spawn(move || session.run());
        let mut wire = Wire {
            stream,
            unique: 0,
            handle: 0,
        };
        wire.initialize();
        run(&mut wire, &inner, &state);
        wire.release();
        drop(wire);
        worker.join().unwrap().unwrap();
    });
}

fn entries(response: &Response, opcode: u32) -> Vec<(u64, u64, Vec<u8>)> {
    assert_eq!(response.error, 0);
    let mut result = Vec::new();
    let mut start = 0;
    while start < response.body.len() {
        // Linux fuse_entry_out precedes the same fuse_dirent in READDIRPLUS.
        let attr_bytes = if opcode == READDIRPLUS { 128 } else { 0 };
        let dirent = start + attr_bytes;
        let ino = u64_at(&response.body, dirent);
        let cookie = u64_at(&response.body, dirent + 8);
        let name_len = usize::try_from(u32::from_ne_bytes(
            response.body[dirent + 16..dirent + 20].try_into().unwrap(),
        ))
        .unwrap();
        let name_start = dirent + 24;
        let name = response.body[name_start..name_start + name_len].to_vec();
        if opcode == READDIRPLUS {
            assert_eq!(u64_at(&response.body, start), ino);
            assert_eq!(u64_at(&response.body, start + 8), 7);
        }
        result.push((ino, cookie, name));
        start = (name_start + name_len).next_multiple_of(8);
    }
    assert_eq!(start, response.body.len());
    result
}

#[test]
fn wire_directory_overflow_returns_errno_without_fabricated_entries_or_references() {
    for opcode in [READDIR, READDIRPLUS] {
        for cookie in [LAST_COOKIE + 1, u64::MAX] {
            with_directory(&[cookie], |wire, lookups, offsets| {
                for _ in 0..2 {
                    let response = wire.readdir(opcode, 0, 4096);
                    assert_eq!(response.error, -libc::EOVERFLOW);
                    assert_eq!(response.body.as_slice(), b"");
                    assert_eq!(lookups.count(2), 0);
                }
                assert_eq!(*offsets.lock().unwrap(), vec![0, 0]);
                let negative = wire.readdir(opcode, -1, 4096);
                assert_eq!(negative.error, -libc::EINVAL);
                assert_eq!(negative.body.as_slice(), b"");
                assert_eq!(*offsets.lock().unwrap(), vec![0, 0]);
            });
        }
    }
}

#[test]
fn wire_directory_valid_prefix_preserves_cookies_and_lookups_before_overflow() {
    for opcode in [READDIR, READDIRPLUS] {
        let one_entry = if opcode == READDIRPLUS { 160 } else { 32 };
        for size in [one_entry, 4096] {
            with_directory(
                &[1, LAST_COOKIE, LAST_COOKIE + 1, u64::MAX],
                |wire, lookups, offsets| {
                    let mut accepted = entries(&wire.readdir(opcode, 0, size), opcode);
                    if size == one_entry {
                        assert_eq!(accepted, vec![(2, 1, b"f0".to_vec())]);
                        accepted.extend(entries(&wire.readdir(opcode, 1, size), opcode));
                    }
                    assert_eq!(
                        accepted,
                        vec![(2, 1, b"f0".to_vec()), (3, LAST_COOKIE, b"f1".to_vec())]
                    );
                    for ino in [2, 3] {
                        assert_eq!(lookups.count(ino), u64::from(opcode == READDIRPLUS));
                    }
                    for _ in 0..2 {
                        let response = wire.readdir(opcode, i64::MAX, size);
                        assert_eq!(response.error, -libc::EOVERFLOW);
                        assert_eq!(response.body.as_slice(), b"");
                        assert_eq!(lookups.count(4), 0);
                        assert_eq!(lookups.count(5), 0);
                    }
                    let expected = if size == one_entry {
                        vec![0, 1, LAST_COOKIE, LAST_COOKIE]
                    } else {
                        vec![0, LAST_COOKIE, LAST_COOKIE]
                    };
                    assert_eq!(*offsets.lock().unwrap(), expected);
                },
            );
        }
    }
}

#[test]
fn wire_directory_maximum_signed_cookie_round_trips_to_real_eof() {
    for opcode in [READDIR, READDIRPLUS] {
        with_directory(&[LAST_COOKIE - 1, LAST_COOKIE], |wire, lookups, offsets| {
            assert_eq!(
                entries(&wire.readdir(opcode, 0, 4096), opcode),
                vec![
                    (2, LAST_COOKIE - 1, b"f0".to_vec()),
                    (3, LAST_COOKIE, b"f1".to_vec())
                ]
            );
            let eof = wire.readdir(opcode, i64::MAX, 4096);
            assert_eq!(eof.error, 0);
            assert_eq!(eof.body.as_slice(), b"");
            assert_eq!(*offsets.lock().unwrap(), vec![0, LAST_COOKIE]);
            for ino in [2, 3] {
                assert_eq!(lookups.count(ino), u64::from(opcode == READDIRPLUS));
            }
        });
    }
}

#[test]
fn wire_readdirplus_cannot_reintroduce_cached_aliases_on_writable_mounts() {
    for (name_aliases, read_only, ttl) in [
        (false, false, ATTR_TTL),
        (false, true, ATTR_TTL),
        (true, false, Duration::ZERO),
        (true, true, ATTR_TTL),
    ] {
        with_directory_cache_policy(&[1, 2], name_aliases, read_only, |wire, lookups, _| {
            let response = wire.readdir(READDIRPLUS, 0, 4096);
            assert_eq!(
                entries(&response, READDIRPLUS),
                vec![(2, 1, b"f0".to_vec()), (3, 2, b"f1".to_vec())]
            );
            for start in [0, 160] {
                assert_eq!(u64_at(&response.body, start + 16), ttl.as_secs());
                assert_eq!(u64_at(&response.body, start + 24), ttl.as_secs());
                assert_eq!(
                    &response.body[start + 32..start + 40],
                    &[0; 8],
                    "entry and attribute nanosecond lifetimes"
                );
            }
            for ino in [2, 3] {
                assert_eq!(
                    lookups.count(ino),
                    1,
                    "zero TTL still owns a lookup reference"
                );
            }
        });
    }
}

#[test]
fn wire_directory_small_buffer_is_an_error_until_an_entry_fits() {
    for opcode in [READDIR, READDIRPLUS] {
        let one_entry = if opcode == READDIRPLUS { 160 } else { 32 };
        with_directory_backend(&[1, 2], false, false, 2, |wire, inner, state| {
            for size in [0, one_entry - 1] {
                let response = wire.readdir(opcode, 0, size);
                assert_eq!(response.error, -libc::EINVAL);
                assert_eq!(response.body.len(), 0);
                assert_eq!(state.active_pins(), 0);
                for ino in [2, 3] {
                    assert_eq!(inner.lookup_refcounts.count(ino), 0);
                    assert!(inner.readdirplus_attr_memo.take(InodeNumber(ino)).is_none());
                }
            }
            // A full buffer after a valid entry still publishes that prefix.
            assert_eq!(
                entries(&wire.readdir(opcode, 0, one_entry), opcode),
                vec![(2, 1, b"f0".to_vec())]
            );
            assert_eq!(
                entries(&wire.readdir(opcode, 1, one_entry), opcode),
                vec![(3, 2, b"f1".to_vec())]
            );
            let eof = wire.readdir(opcode, 2, 0);
            assert_eq!(eof.error, 0);
            assert_eq!(eof.body.len(), 0);
            assert_eq!(*state.offsets.lock().unwrap(), vec![0, 0, 0, 1, 2]);
            assert_eq!(state.active_pins(), 0);
            for ino in [2, 3] {
                assert_eq!(
                    inner.lookup_refcounts.count(ino),
                    u64::from(opcode == READDIRPLUS)
                );
            }
        });
    }
}

#[test]
fn wire_readdirplus_failed_page_is_not_eof_and_retries_the_same_cookie() {
    for point in [EntryFailurePoint::Getattr, EntryFailurePoint::Admission] {
        for errno in [libc::EIO, libc::ENOENT, libc::ESTALE, libc::EINTR] {
            with_directory_backend(&[1, 2, 3], false, false, 1, |wire, inner, state| {
                *state.failure.lock().unwrap() = Some(EntryFailure {
                    ino: 2,
                    point,
                    errno,
                });
                let failed = wire.readdir(READDIRPLUS, 0, 4096);
                assert_eq!(failed.error, -errno, "{point:?}");
                assert_eq!(failed.body.len(), 0);
                assert_eq!(*state.offsets.lock().unwrap(), vec![0]);
                assert_eq!(state.active_pins(), 0);
                for ino in [2, 3, 4] {
                    assert_eq!(inner.lookup_refcounts.count(ino), 0);
                    assert!(inner.readdirplus_attr_memo.take(InodeNumber(ino)).is_none());
                }

                // No cookie was published on failure. Retrying it after repair
                // must still enumerate this page and the valid later pages.
                *state.failure.lock().unwrap() = None;
                for (offset, ino, cookie, name) in
                    [(0, 2, 1, b"f0"), (1, 3, 2, b"f1"), (2, 4, 3, b"f2")]
                {
                    assert_eq!(
                        entries(&wire.readdir(READDIRPLUS, offset, 4096), READDIRPLUS),
                        vec![(ino, cookie, name.to_vec())]
                    );
                }
                let eof = wire.readdir(READDIRPLUS, 3, 4096);
                assert_eq!(eof.error, 0);
                assert_eq!(eof.body.len(), 0);
                assert_eq!(*state.offsets.lock().unwrap(), vec![0, 0, 1, 2, 3]);
                assert_eq!(state.active_pins(), 0);
                for ino in [2, 3, 4] {
                    assert_eq!(inner.lookup_refcounts.count(ino), 1);
                    assert!(inner.readdirplus_attr_memo.take(InodeNumber(ino)).is_some());
                }
            });
        }
    }
}

#[test]
fn wire_readdirplus_preserves_prefix_before_attribute_or_admission_error() {
    for point in [EntryFailurePoint::Getattr, EntryFailurePoint::Admission] {
        for errno in [libc::EIO, libc::ENOENT, libc::ESTALE, libc::EINTR] {
            with_directory_backend(&[1, 2, 3], false, false, 3, |wire, inner, state| {
                *state.failure.lock().unwrap() = Some(EntryFailure {
                    ino: 3,
                    point,
                    errno,
                });
                assert_eq!(
                    entries(&wire.readdir(READDIRPLUS, 0, 4096), READDIRPLUS),
                    vec![(2, 1, b"f0".to_vec())]
                );
                assert_eq!(inner.lookup_refcounts.count(2), 1);
                assert!(inner.readdirplus_attr_memo.take(InodeNumber(2)).is_some());
                assert_eq!(state.active_pins(), 0);
                for ino in [3, 4] {
                    assert_eq!(inner.lookup_refcounts.count(ino), 0);
                    assert!(inner.readdirplus_attr_memo.take(InodeNumber(ino)).is_none());
                }

                // Resume from the prefix's actual cookie, exposing the exact
                // error when it is now the first entry instead of skipping it.
                let failed = wire.readdir(READDIRPLUS, 1, 4096);
                assert_eq!(failed.error, -errno, "{point:?}");
                assert_eq!(failed.body.len(), 0);
                assert_eq!(inner.lookup_refcounts.count(2), 1);
                assert_eq!(state.active_pins(), 0);

                *state.failure.lock().unwrap() = None;
                assert_eq!(
                    entries(&wire.readdir(READDIRPLUS, 1, 4096), READDIRPLUS),
                    vec![(3, 2, b"f1".to_vec()), (4, 3, b"f2".to_vec())]
                );
                let eof = wire.readdir(READDIRPLUS, 3, 4096);
                assert_eq!(eof.error, 0);
                assert_eq!(eof.body.len(), 0);
                assert_eq!(*state.offsets.lock().unwrap(), vec![0, 1, 1, 3]);
                assert_eq!(state.active_pins(), 0);
                for ino in [2, 3, 4] {
                    assert_eq!(inner.lookup_refcounts.count(ino), 1);
                }
            });
        }
    }
}

#[test]
fn wire_interrupted_readdirplus_cleans_up_after_positive_reply_delivery_fails() {
    let (admitted, ready) = std::sync::mpsc::channel();
    let (finalized, cleanup) = std::sync::mpsc::channel();
    let state = Arc::new(DirectoryState {
        interrupt_delivery: Some(InterruptDeliveryProbe {
            admitted,
            finalized,
        }),
        ..DirectoryState::default()
    });
    let fuse = FrankenFuse::with_options(
        Box::new(CookieFs {
            entries: vec![FfsDirEntry {
                ino: InodeNumber(2),
                offset: 1,
                name: b"entry".to_vec(),
                kind: FfsFileType::RegularFile,
            }],
            state: Arc::clone(&state),
            name_aliases: false,
            page_size: 1,
        }),
        &MountOptions {
            read_only: false,
            ..MountOptions::default()
        },
    );
    let refs = fuse.inner.lookup_refcounts.clone();
    std::thread::scope(|scope| {
        let (device, stream) = UnixStream::pair().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut session =
            fuser::Session::from_fd(fuse, OwnedFd::from(device), fuser::SessionACL::All);
        let worker = scope.spawn(move || session.run_with_workers(2));
        let mut wire = Wire {
            stream,
            unique: 0,
            handle: 0,
        };
        wire.initialize();
        let mut body = [0; 40];
        body[..8].copy_from_slice(&wire.handle.to_ne_bytes());
        body[16..20].copy_from_slice(&4096_u32.to_ne_bytes());
        let original = wire.send(READDIRPLUS, &body);
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
        // Keep the control channel writable, but reject the original response.
        wire.stream.shutdown(std::net::Shutdown::Read).unwrap();
        wire.send(36, &original.to_ne_bytes()); // FUSE_INTERRUPT
        assert!(cleanup.recv_timeout(Duration::from_secs(5)).unwrap());
        assert_eq!(refs.count(2), 0);
        assert_eq!(state.active_pins(), 0);
        drop(wire);
        worker.join().unwrap().unwrap();
    });
}
