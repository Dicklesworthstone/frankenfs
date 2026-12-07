//! COPY must apply the caller's privilege policy before exposing copied bytes.

use super::*;

const SOURCE: InodeNumber = InodeNumber(1);
const DESTINATION: InodeNumber = InodeNumber(2);
const UNPRIVILEGED: (u32, u32, u32) = (1000, 1000, u32::MAX);

#[derive(Debug, Clone, PartialEq, Eq)]
enum CopyEvent {
    Begin,
    Getattr(InodeNumber),
    SetMode(u16),
    RemoveCapability,
    Read,
    Write { mode: u16, capability: bool },
    Commit,
    End,
}

struct CopyState {
    mode: u16,
    capability: bool,
    source_kind: FfsFileType,
    destination_kind: FfsFileType,
    source_bytes: Vec<u8>,
    destination_bytes: Vec<u8>,
    mode_error: Option<i32>,
    capability_error: Option<i32>,
    events: Vec<CopyEvent>,
    locks: Option<Arc<FuseInodeLocks>>,
    active_destination_lock: Option<Arc<FuseInodeLock>>,
}

impl Default for CopyState {
    fn default() -> Self {
        Self {
            mode: 0o6666,
            capability: true,
            source_kind: FfsFileType::RegularFile,
            destination_kind: FfsFileType::RegularFile,
            source_bytes: b"new-data".to_vec(),
            destination_bytes: b"old-data".to_vec(),
            mode_error: None,
            capability_error: None,
            events: Vec::new(),
            locks: None,
            active_destination_lock: None,
        }
    }
}

impl CopyState {
    fn attr(&self, ino: InodeNumber) -> ffs_error::Result<InodeAttr> {
        let (kind, mode, size) = match ino {
            SOURCE => (self.source_kind, 0o644, self.source_bytes.len()),
            DESTINATION => (
                self.destination_kind,
                self.mode,
                self.destination_bytes.len(),
            ),
            _ => return Err(FfsError::NotFound("copy fixture inode".into())),
        };
        let mut attr = test_inode_attr(ino.0, kind, mode);
        attr.size = size as u64;
        Ok(attr)
    }

    fn assert_continuous_inode_guards(&mut self) {
        let locks = self.locks.as_ref().unwrap();
        assert!(locks.try_acquire(&[SOURCE]).is_none());
        assert!(locks.try_acquire(&[DESTINATION]).is_none());
        let current = Arc::clone(&locks.table.lock().unwrap().get(&DESTINATION).unwrap().lock);
        if let Some(previous) = &self.active_destination_lock {
            // Releasing the last guard evicts this slot. Reacquiring after
            // killpriv would have a new identity and allow a racing chmod.
            assert!(Arc::ptr_eq(previous, &current));
        } else {
            self.active_destination_lock = Some(current);
        }
    }
}

struct CopyPrivilegeFs(Arc<Mutex<CopyState>>);

impl FsOps for CopyPrivilegeFs {
    fn getattr(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<InodeAttr> {
        let mut state = self.0.lock().unwrap();
        state.events.push(CopyEvent::Getattr(ino));
        state.attr(ino)
    }

    fn lookup(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
        _name: &OsStr,
    ) -> ffs_error::Result<InodeAttr> {
        Err(FfsError::NotFound("copy fixture name".into()))
    }

    fn readdir(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _offset: u64,
    ) -> ffs_error::Result<ReaddirPage> {
        Ok(ReaddirPage::new(Vec::new()))
    }

    fn readlink(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::NotFound("copy fixture link".into()))
    }

    fn read(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        ino: InodeNumber,
        offset: u64,
        size: u32,
    ) -> ffs_error::Result<Vec<u8>> {
        assert_eq!(ino, SOURCE);
        let mut state = self.0.lock().unwrap();
        state.assert_continuous_inode_guards();
        state.events.push(CopyEvent::Read);
        let start = usize::try_from(offset)
            .unwrap()
            .min(state.source_bytes.len());
        let end = (start + size as usize).min(state.source_bytes.len());
        Ok(state.source_bytes[start..end].to_vec())
    }

    fn write(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        ino: InodeNumber,
        offset: u64,
        bytes: &[u8],
    ) -> ffs_error::Result<u32> {
        assert_eq!(ino, DESTINATION);
        let mut state = self.0.lock().unwrap();
        state.assert_continuous_inode_guards();
        let mode = state.mode;
        let capability = state.capability;
        state.events.push(CopyEvent::Write { mode, capability });
        let start = usize::try_from(offset).unwrap();
        let end = start + bytes.len();
        if state.destination_bytes.len() < end {
            state.destination_bytes.resize(end, 0);
        }
        state.destination_bytes[start..end].copy_from_slice(bytes);
        Ok(u32::try_from(bytes.len()).unwrap())
    }

    fn setattr(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        ino: InodeNumber,
        attrs: &SetAttrRequest,
    ) -> ffs_error::Result<InodeAttr> {
        assert_eq!(ino, DESTINATION);
        let mut state = self.0.lock().unwrap();
        state.assert_continuous_inode_guards();
        let mode = attrs.mode.unwrap();
        state.events.push(CopyEvent::SetMode(mode));
        if let Some(errno) = state.mode_error {
            return Err(FfsError::Io(std::io::Error::from_raw_os_error(errno)));
        }
        state.mode = mode;
        state.attr(ino)
    }

    fn removexattr(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        ino: InodeNumber,
        name: &str,
    ) -> ffs_error::Result<bool> {
        assert_eq!((ino, name), (DESTINATION, SECURITY_CAPABILITY_XATTR));
        let mut state = self.0.lock().unwrap();
        state.assert_continuous_inode_guards();
        state.events.push(CopyEvent::RemoveCapability);
        if let Some(errno) = state.capability_error {
            return Err(FfsError::Io(std::io::Error::from_raw_os_error(errno)));
        }
        Ok(std::mem::take(&mut state.capability))
    }

    fn begin_request_scope(&self, _cx: &Cx, op: RequestOp) -> ffs_error::Result<RequestScope> {
        assert_eq!(op, RequestOp::Write);
        self.0.lock().unwrap().events.push(CopyEvent::Begin);
        Ok(RequestScope::empty())
    }

    fn commit_request_scope(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
    ) -> ffs_error::Result<CommitSeq> {
        let mut state = self.0.lock().unwrap();
        state.assert_continuous_inode_guards();
        state.events.push(CopyEvent::Commit);
        Ok(CommitSeq(1))
    }

    fn end_request_scope(
        &self,
        _cx: &Cx,
        op: RequestOp,
        _scope: RequestScope,
    ) -> ffs_error::Result<()> {
        assert_eq!(op, RequestOp::Write);
        self.0.lock().unwrap().events.push(CopyEvent::End);
        Ok(())
    }
}

fn copy_fixture(state: CopyState, read_only: bool) -> (FrankenFuse, Arc<Mutex<CopyState>>) {
    let state = Arc::new(Mutex::new(state));
    let fuse = FrankenFuse::with_options(
        Box::new(CopyPrivilegeFs(Arc::clone(&state))),
        &MountOptions {
            read_only,
            ..MountOptions::default()
        },
    );
    state.lock().unwrap().locks = Some(Arc::clone(&fuse.inner.inode_locks));
    (fuse, state)
}

fn copy_errno(error: MutationDispatchError) -> i32 {
    match error {
        MutationDispatchError::Errno(errno) => errno,
        MutationDispatchError::Operation { error, .. } => error.to_errno(),
    }
}

#[test]
fn copy_killpriv_applies_group_and_fsetid_policy_under_one_guard_and_scope() {
    // An unreadable /proc status uses the existing conservative identity
    // fallback: nonroot lacks CAP_FSETID, root retains it.
    for (mode, caller, expected_mode) in [
        (0o6666, UNPRIVILEGED, 0o2666),
        (0o6666, (2000, 2000, u32::MAX), 0o0666),
        (0o6676, UNPRIVILEGED, 0o0676),
        (0o6755, (0, 2000, u32::MAX), 0o6755),
        (0o0644, UNPRIVILEGED, 0o0644),
    ] {
        let (fuse, state) = copy_fixture(
            CopyState {
                mode,
                ..CopyState::default()
            },
            false,
        );
        assert_eq!(
            fuse.dispatch_copy_file_range_with_caller(1, 0, 2, 0, 4, 0, Some(caller))
                .unwrap(),
            4
        );
        let state = state.lock().unwrap();
        assert_eq!(state.destination_bytes, b"new-data");
        assert_eq!(state.mode, expected_mode);
        assert!(
            !state.capability,
            "CAP_FSETID never preserves file capabilities"
        );
        let mut expected = vec![
            CopyEvent::Begin,
            CopyEvent::Getattr(SOURCE),
            CopyEvent::Getattr(DESTINATION),
        ];
        if mode != expected_mode {
            expected.push(CopyEvent::SetMode(expected_mode));
        }
        expected.extend([
            CopyEvent::RemoveCapability,
            CopyEvent::Read,
            CopyEvent::Write {
                mode: expected_mode,
                capability: false,
            },
            CopyEvent::Commit,
            CopyEvent::End,
        ]);
        assert_eq!(state.events, expected);
    }
}

#[test]
fn copy_killpriv_accepts_absence_and_aborts_data_on_privilege_errors() {
    for (mode_error, capability_error, capability, caller, expected_errno) in [
        (None, None, false, UNPRIVILEGED, None),
        (None, Some(libc::ENODATA), false, UNPRIVILEGED, None),
        (Some(libc::EIO), None, true, UNPRIVILEGED, Some(libc::EIO)),
        (
            None,
            Some(libc::EOPNOTSUPP),
            true,
            UNPRIVILEGED,
            Some(libc::EOPNOTSUPP),
        ),
        (
            None,
            Some(libc::EPERM),
            true,
            (0, 1000, u32::MAX),
            Some(libc::EPERM),
        ),
    ] {
        let (fuse, state) = copy_fixture(
            CopyState {
                capability,
                mode_error,
                capability_error,
                ..CopyState::default()
            },
            false,
        );
        let result = fuse.dispatch_copy_file_range_with_caller(1, 0, 2, 0, 4, 0, Some(caller));
        let state = state.lock().unwrap();
        if let Some(errno) = expected_errno {
            assert_eq!(copy_errno(result.unwrap_err()), errno);
            assert_eq!(state.destination_bytes, b"old-data");
            assert!(!state.events.iter().any(|event| matches!(
                event,
                CopyEvent::Read | CopyEvent::Write { .. } | CopyEvent::Commit
            )));
            assert_eq!(state.capability, capability);
            if mode_error.is_some() || caller.0 == 0 {
                assert_eq!(state.mode, 0o6666);
            }
        } else {
            assert_eq!(result.unwrap(), 4);
            assert_eq!(state.destination_bytes, b"new-data");
            assert_eq!(state.mode, 0o2666);
        }
    }
}

#[test]
fn copy_killpriv_validates_ranges_and_zero_length_before_backend_changes() {
    for (source, source_offset, destination, destination_offset, len, flags, read_only, errno) in [
        (1, 0, 2, 0, 4, 1, false, Some(libc::EINVAL)),
        (1, -1, 2, 0, 4, 0, false, Some(libc::EINVAL)),
        (1, 0, 2, -1, 4, 0, false, Some(libc::EINVAL)),
        (1, 0, 1, 2, 4, 0, false, Some(libc::EINVAL)),
        (1, i64::MAX, 2, 0, 2, 0, false, Some(libc::EINVAL)),
        (1, 0, 2, i64::MAX, 2, 0, false, Some(libc::EINVAL)),
        (1, 0, 2, 0, 4, 0, true, Some(libc::EROFS)),
        (1, 0, 2, 0, 0, 0, false, None),
        (1, 0, 1, 0, 0, 0, true, None),
    ] {
        let (fuse, state) = copy_fixture(CopyState::default(), read_only);
        let result = fuse.dispatch_copy_file_range_with_caller(
            source,
            source_offset,
            destination,
            destination_offset,
            len,
            flags,
            Some(UNPRIVILEGED),
        );
        if let Some(errno) = errno {
            assert_eq!(copy_errno(result.unwrap_err()), errno);
        } else {
            assert_eq!(result.unwrap(), 0);
        }
        let state = state.lock().unwrap();
        assert_eq!(state.events, [] as [CopyEvent; 0]);
        assert_eq!((state.mode, state.capability), (0o6666, true));
        assert_eq!(state.destination_bytes, b"old-data");
    }
}

#[test]
fn copy_killpriv_checks_file_types_and_source_eof_before_privilege_changes() {
    for (source_kind, destination_kind, offset, expected_errno) in [
        (
            FfsFileType::Directory,
            FfsFileType::RegularFile,
            0,
            Some(libc::EISDIR),
        ),
        (
            FfsFileType::RegularFile,
            FfsFileType::Directory,
            0,
            Some(libc::EISDIR),
        ),
        (
            FfsFileType::Symlink,
            FfsFileType::RegularFile,
            0,
            Some(libc::EINVAL),
        ),
        (
            FfsFileType::RegularFile,
            FfsFileType::Socket,
            0,
            Some(libc::EINVAL),
        ),
        (FfsFileType::RegularFile, FfsFileType::RegularFile, 8, None),
        (FfsFileType::RegularFile, FfsFileType::RegularFile, 32, None),
    ] {
        let (fuse, state) = copy_fixture(
            CopyState {
                source_kind,
                destination_kind,
                ..CopyState::default()
            },
            false,
        );
        let result =
            fuse.dispatch_copy_file_range_with_caller(1, offset, 2, 0, 4, 0, Some(UNPRIVILEGED));
        if let Some(errno) = expected_errno {
            assert_eq!(copy_errno(result.unwrap_err()), errno);
        } else {
            assert_eq!(result.unwrap(), 0);
        }
        let state = state.lock().unwrap();
        assert_eq!(
            state.events,
            [
                CopyEvent::Begin,
                CopyEvent::Getattr(SOURCE),
                CopyEvent::Getattr(DESTINATION),
                CopyEvent::End
            ]
        );
        assert_eq!((state.mode, state.capability), (0o6666, true));
        assert_eq!(state.destination_bytes, b"old-data");
    }
}

#[test]
fn copy_killpriv_clamps_large_requests_to_readable_source_bytes() {
    let (fuse, state) = copy_fixture(CopyState::default(), false);
    assert_eq!(
        fuse.dispatch_copy_file_range_with_caller(1, 0, 2, 0, u64::MAX, 0, Some(UNPRIVILEGED))
            .unwrap(),
        8
    );
    let state = state.lock().unwrap();
    assert_eq!(state.destination_bytes, b"new-data");
    assert_eq!((state.mode, state.capability), (0o2666, false));
}

struct WriteKillprivState {
    mode: u16,
    gid: u32,
    flags: u32,
    xattr_presence: ffs_core::vfs::XattrPresence,
    capability: bool,
    removexattr_eperm_on_append: bool,
    data: Vec<u8>,
    getattr_calls: usize,
    setattr_calls: usize,
    removexattr_calls: usize,
    getxattr_calls: usize,
}

impl Default for WriteKillprivState {
    fn default() -> Self {
        Self {
            mode: 0,
            gid: 0,
            flags: 0,
            xattr_presence: ffs_core::vfs::XattrPresence::Unknown,
            capability: false,
            removexattr_eperm_on_append: false,
            data: Vec::new(),
            getattr_calls: 0,
            setattr_calls: 0,
            removexattr_calls: 0,
            getxattr_calls: 0,
        }
    }
}

struct WriteKillprivFs(Arc<Mutex<WriteKillprivState>>);

impl FsOps for WriteKillprivFs {
    fn xattr_presence(&self, _cx: &Cx) -> ffs_core::vfs::XattrPresence {
        self.0.lock().unwrap().xattr_presence
    }

    fn read(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        offset: u64,
        size: u32,
    ) -> ffs_error::Result<Vec<u8>> {
        let state = self.0.lock().unwrap();
        let start = usize::try_from(offset).unwrap().min(state.data.len());
        let end = (start + size as usize).min(state.data.len());
        Ok(state.data[start..end].to_vec())
    }

    fn getattr(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        ino: InodeNumber,
    ) -> ffs_error::Result<InodeAttr> {
        let mut state = self.0.lock().unwrap();
        state.getattr_calls += 1;
        let mut attr = test_inode_attr(ino.0, FfsFileType::RegularFile, state.mode);
        attr.gid = state.gid;
        attr.size = state.data.len() as u64;
        Ok(attr)
    }

    fn lookup(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _parent: InodeNumber,
        _name: &OsStr,
    ) -> ffs_error::Result<InodeAttr> {
        Err(FfsError::NotFound("unused".into()))
    }

    fn readdir(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        _offset: u64,
    ) -> ffs_error::Result<ReaddirPage> {
        Ok(ReaddirPage::new(Vec::new()))
    }

    fn readlink(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<Vec<u8>> {
        Err(FfsError::NotFound("unused".into()))
    }

    fn get_inode_flags(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
    ) -> ffs_error::Result<u32> {
        Ok(self.0.lock().unwrap().flags)
    }

    fn getxattr(
        &self,
        _cx: &Cx,
        _ino: InodeNumber,
        name: &str,
    ) -> ffs_error::Result<Option<Vec<u8>>> {
        let mut state = self.0.lock().unwrap();
        state.getxattr_calls += 1;
        if name == SECURITY_CAPABILITY_XATTR && state.capability {
            Ok(Some(vec![1, 2, 3, 4]))
        } else {
            Ok(None)
        }
    }

    fn setxattr(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        name: &str,
        _value: &[u8],
        _mode: ffs_core::vfs::XattrSetMode,
    ) -> ffs_error::Result<()> {
        let mut state = self.0.lock().unwrap();
        if name == SECURITY_CAPABILITY_XATTR {
            state.capability = true;
        }
        Ok(())
    }

    fn removexattr(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        name: &str,
    ) -> ffs_error::Result<bool> {
        let mut state = self.0.lock().unwrap();
        state.removexattr_calls += 1;
        if state.removexattr_eperm_on_append && (state.flags & ffs_types::EXT4_APPEND_FL) != 0 {
            return Err(FfsError::Io(std::io::Error::from_raw_os_error(libc::EPERM)));
        }
        if name == SECURITY_CAPABILITY_XATTR && state.capability {
            state.capability = false;
            Ok(true)
        } else {
            Err(FfsError::Io(std::io::Error::from_raw_os_error(
                libc::ENODATA,
            )))
        }
    }

    fn setattr(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        ino: InodeNumber,
        attrs: &SetAttrRequest,
    ) -> ffs_error::Result<InodeAttr> {
        let mut state = self.0.lock().unwrap();
        state.setattr_calls += 1;
        if let Some(mode) = attrs.mode {
            state.mode = mode;
        }
        if let Some(gid) = attrs.gid {
            state.gid = gid;
        }
        let mut attr = test_inode_attr(ino.0, FfsFileType::RegularFile, state.mode);
        attr.gid = state.gid;
        attr.size = state.data.len() as u64;
        Ok(attr)
    }

    fn write(
        &self,
        _cx: &Cx,
        _scope: &mut RequestScope,
        _ino: InodeNumber,
        offset: u64,
        bytes: &[u8],
    ) -> ffs_error::Result<u32> {
        let mut state = self.0.lock().unwrap();
        let start = usize::try_from(offset).unwrap();
        let end = start + bytes.len();
        if state.data.len() < end {
            state.data.resize(end, 0);
        }
        state.data[start..end].copy_from_slice(bytes);
        Ok(u32::try_from(bytes.len()).unwrap())
    }
}

#[test]
fn write_killpriv_caches_clean_regular_file_and_invalidates_on_chmod_and_setxattr() {
    let state = Arc::new(Mutex::new(WriteKillprivState {
        mode: 0o0644,
        gid: 1000,
        xattr_presence: ffs_core::vfs::XattrPresence::ProvenAbsent,
        ..WriteKillprivState::default()
    }));
    let fuse = FrankenFuse::with_options(
        Box::new(WriteKillprivFs(Arc::clone(&state))),
        &MountOptions {
            read_only: false,
            ..MountOptions::default()
        },
    );
    let cx = Cx::for_testing();
    assert!(fuse.is_xattr_empty_fast_path_active());

    // First write verifies clean mode and skips `removexattr` via `xattr_empty_fast_path`.
    assert_eq!(
        fuse.dispatch_write_with_intent_and_killpriv(
            42,
            0,
            b"abc",
            WriteIntent::default(),
            Some(UNPRIVILEGED),
        )
        .unwrap(),
        3
    );
    {
        let s = state.lock().unwrap();
        assert_eq!(s.getattr_calls, 1);
        assert_eq!(s.removexattr_calls, 0);
        assert_eq!(s.setattr_calls, 0);
    }

    // Second write hits `write_priv_clean`: zero `getattr`, zero `removexattr`, zero `setattr`.
    assert_eq!(
        fuse.dispatch_write_with_intent_and_killpriv(
            42,
            3,
            b"def",
            WriteIntent::default(),
            Some(UNPRIVILEGED),
        )
        .unwrap(),
        3
    );
    {
        let s = state.lock().unwrap();
        assert_eq!(s.getattr_calls, 1);
        assert_eq!(s.removexattr_calls, 0);
        assert_eq!(s.setattr_calls, 0);
        assert_eq!(s.data, b"abcdef");
    }

    // `chmod u+s` invalidates `write_priv_clean`; next write must strip `S_ISUID`.
    fuse.dispatch_setattr(
        &cx,
        42,
        &SetAttrRequest {
            mode: Some(0o4755),
            ..SetAttrRequest::default()
        },
        0,
    )
    .unwrap();
    assert_eq!(
        fuse.dispatch_write_with_intent_and_killpriv(
            42,
            6,
            b"!",
            WriteIntent::default(),
            Some(UNPRIVILEGED),
        )
        .unwrap(),
        1
    );
    assert_eq!(state.lock().unwrap().mode, 0o0755);

    // Non-group-exec `S_ISGID` (`0o2644`) preserved for in-group writer must NOT
    // mark `write_priv_clean`, so an out-of-group writer still clears `S_ISGID`.
    fuse.dispatch_setattr(
        &cx,
        42,
        &SetAttrRequest {
            mode: Some(0o2644),
            ..SetAttrRequest::default()
        },
        0,
    )
    .unwrap();
    fuse.dispatch_write_with_intent_and_killpriv(
        42,
        7,
        b"g",
        WriteIntent::default(),
        Some((1000, 1000, u32::MAX)),
    )
    .unwrap();
    assert_eq!(
        state.lock().unwrap().mode,
        0o2644,
        "in-group writer must preserve non-group-exec S_ISGID"
    );
    fuse.dispatch_write_with_intent_and_killpriv(
        42,
        8,
        b"o",
        WriteIntent::default(),
        Some((2000, 2000, u32::MAX)),
    )
    .unwrap();
    assert_eq!(
        state.lock().unwrap().mode,
        0o0644,
        "out-of-group writer must strip S_ISGID even after an in-group write"
    );

    // `setxattr("security.capability")` disarms `xattr_empty_fast_path` and
    // invalidates both `write_priv_clean` and `missing_capability_xattr`.
    fuse.dispatch_setxattr(&cx, 42, SECURITY_CAPABILITY_XATTR, &[1, 2, 3, 4], 0, 0)
        .unwrap();
    assert!(state.lock().unwrap().capability);
    fuse.dispatch_write_with_intent_and_killpriv(
        42,
        9,
        b"c",
        WriteIntent::default(),
        Some(UNPRIVILEGED),
    )
    .unwrap();
    {
        let s = state.lock().unwrap();
        assert!(
            !s.capability,
            "write after setxattr(security.capability) must strip capability"
        );
        assert_eq!(s.removexattr_calls, 1);
    }
}

#[test]
fn write_killpriv_append_only_file_without_capability_succeeds_and_with_capability_fails() {
    let state = Arc::new(Mutex::new(WriteKillprivState {
        mode: 0o0644,
        gid: 1000,
        flags: ffs_types::EXT4_APPEND_FL,
        xattr_presence: ffs_core::vfs::XattrPresence::Unknown,
        capability: false,
        removexattr_eperm_on_append: true,
        data: b"seed".to_vec(),
        ..WriteKillprivState::default()
    }));
    let fuse = FrankenFuse::with_options(
        Box::new(WriteKillprivFs(Arc::clone(&state))),
        &MountOptions {
            read_only: false,
            ..MountOptions::default()
        },
    );
    let append_intent = WriteIntent::from_fuse(1, 0, libc::O_APPEND);

    // Append-only file without `security.capability` must succeed on non-root append
    // even when `ops.removexattr` rejects `EXT4_APPEND_FL` with `EPERM`, and reuse
    // the single `getattr` for both killpriv and `O_APPEND`.
    assert_eq!(
        fuse.dispatch_write_with_intent_and_killpriv(
            77,
            0,
            b"-app",
            append_intent,
            Some(UNPRIVILEGED),
        )
        .unwrap(),
        4
    );
    {
        let s = state.lock().unwrap();
        assert_eq!(s.data, b"seed-app");
        assert_eq!(s.getattr_calls, 1);
        assert_eq!(s.removexattr_calls, 1);
        assert_eq!(s.getxattr_calls, 1);
    }

    // Negative control: if the append-only file actually HAS `security.capability`,
    // `EPERM` from `removexattr` must still abort the write.
    fuse.inner.write_priv_clean.forget(77);
    fuse.inner.missing_capability_xattr.forget(InodeNumber(77));
    state.lock().unwrap().capability = true;
    let err = fuse
        .dispatch_write_with_intent_and_killpriv(77, 0, b"-bad", append_intent, Some(UNPRIVILEGED))
        .unwrap_err();
    assert_eq!(copy_errno(err), libc::EPERM);
    assert_eq!(state.lock().unwrap().data, b"seed-app");
}
