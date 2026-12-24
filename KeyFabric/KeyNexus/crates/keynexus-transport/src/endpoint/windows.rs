//! Windows: `%LOCALAPPDATA%\KeyFabric\run\<logon-sid>`, named pipes and client tokens.
//!
//! Every directory, pipe and file carries an access list set here. Nothing relies on what the
//! parent passes on: on ordinary machines Local AppData hands read access to other groups.
#![allow(unsafe_code)]

use std::ffi::{OsString, c_void};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::Duration;

use keynexus_types::InstanceId;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT, SE_KERNEL_OBJECT, SE_OBJECT_TYPE,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetLengthSid, GetSecurityDescriptorLength, GetTokenInformation,
    IsValidSid, OWNER_SECURITY_INFORMATION, PSID, RevertToSelf, SECURITY_ATTRIBUTES,
    SID_AND_ATTRIBUTES, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER,
    TokenGroups, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO,
    FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_FIRST_PIPE_INSTANCE,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_INFO_BY_HANDLE_CLASS, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileDispositionInfo, FileDispositionInfoEx, MOVEFILE_WRITE_THROUGH,
    MoveFileExW, PIPE_ACCESS_DUPLEX, ReadFile, SetFileInformationByHandle, WriteFile,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, ImpersonateNamedPipeClient, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
    WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, SHGetKnownFolderPath};
use windows_sys::core::BOOL;

use super::{EndpointError, pipe_name};
use crate::acl::{bounded_sid, dacl_is_private, descriptor_tail};
use crate::stream::{Deadline, TimedStream};

/// What each side of the pipe buffers. The largest frame passes in a few writes.
const PIPE_BUFFER: u32 = 8 * 1024;

const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;

/// S-1-5-18 (SYSTEM) and S-1-5-32-544 (Administrators). Both can take over anything this
/// user owns, so an entry for them exposes nothing more.
const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const ADMINISTRATORS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];

/// Local AppData as the system reports it, not as the environment claims.
pub(super) fn base_dir() -> Result<PathBuf, EndpointError> {
    let mut path = null_mut();
    // SAFETY: the folder id and output pointer are valid.
    let rc = unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, null_mut(), &mut path) };
    let dir = (rc >= 0 && !path.is_null()).then(|| {
        // SAFETY: on success `path` is a NUL-terminated string.
        let wide = unsafe {
            let len = (0..).take_while(|&i| *path.add(i) != 0).count();
            std::slice::from_raw_parts(path, len)
        };
        PathBuf::from(OsString::from_wide(wide))
    });
    // SAFETY: the caller frees `path` whether or not the call succeeded; null is allowed.
    unsafe { CoTaskMemFree(path.cast()) };
    dir.filter(|dir| dir.is_absolute())
        .ok_or(EndpointError::Unsupported)
}

/// Opens a directory itself, never what a junction or link points to, and checks it.
pub(super) fn open_dir(path: &Path, me: &Identity, others_may: u32) -> Result<File, EndpointError> {
    // Listing access makes the sharing mode count: without FILE_SHARE_DELETE the directory
    // stays where it is until the handle is closed.
    let dir = OpenOptions::new()
        .access_mode(FILE_GENERIC_READ)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|error| match error.kind() {
            io::ErrorKind::PermissionDenied => EndpointError::NotPrivate,
            _ => EndpointError::Failed,
        })?;
    let kind = dir
        .metadata()
        .map_err(|_| EndpointError::Failed)?
        .file_attributes();
    if kind & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != FILE_ATTRIBUTE_DIRECTORY
    {
        return Err(EndpointError::NotPrivate);
    }
    check_access(&dir, SE_FILE_OBJECT, me, others_may)?;
    Ok(dir)
}

/// Rounded up, never 0 (a default wait for pipes) nor `u32::MAX` (no limit at all).
fn millis(timeout: Duration) -> u32 {
    let ms = timeout.as_nanos().div_ceil(1_000_000);
    u32::try_from(ms).unwrap_or(u32::MAX).clamp(1, u32::MAX - 1)
}

fn last_error() -> u32 {
    // SAFETY: reads the calling thread's error code.
    unsafe { GetLastError() }
}

/// A SID in its binary form, which is unique for each SID.
type Sid = Vec<u8>;

/// # Safety
/// `sid` must be null or point to a readable SID.
unsafe fn copy_sid(sid: PSID) -> Result<Sid, EndpointError> {
    // SAFETY: the caller guarantees a readable SID; null is excluded first.
    unsafe {
        if sid.is_null() || IsValidSid(sid) == 0 {
            return Err(EndpointError::Failed);
        }
        Ok(std::slice::from_raw_parts(sid.cast(), GetLengthSid(sid) as usize).to_vec())
    }
}

/// `S-1-5-5-x-y`. Authorities of logon SIDs fit in the last four of their six bytes.
/// <summary>将已验证的登录 SID 直接写入一个字符串，保留原有字节序。</summary>
pub(super) fn sid_text(sid: &[u8]) -> String {
    use std::fmt::Write as _;

    let authority = u32::from_be_bytes([sid[4], sid[5], sid[6], sid[7]]);
    let (parts, _) = sid[8..].as_chunks::<4>();
    // 前缀最多 16 字节，每个子标识符最多为连字符加 10 位十进制数字。
    let mut text = String::with_capacity(16 + 11 * parts.len());
    write!(text, "S-{}-{authority}", sid[0]).expect("writing to a String");
    for &part in parts {
        write!(text, "-{}", u32::from_le_bytes(part)).expect("writing to a String");
    }
    text
}

/// <summary>核对登录 SID 的权限标识符、子标识符字节序和十进制边界。</summary>
#[test]
fn logon_sid_text_keeps_byte_order_and_full_width() {
    let sid = [
        1, 3, 0, 0, 0, 0, 0, 5, 5, 0, 0, 0, 4, 3, 2, 1, 255, 255, 255, 255,
    ];
    assert_eq!(sid_text(&sid), "S-1-5-5-16909060-4294967295");
    let mut zero = sid;
    zero[12..].fill(0);
    assert_eq!(sid_text(&zero), "S-1-5-5-0-0");
}

/// The result buffer, aligned for every TOKEN_* structure.
fn token_info(
    token: &OwnedHandle,
    class: TOKEN_INFORMATION_CLASS,
) -> Result<Vec<u64>, EndpointError> {
    let token = token.as_raw_handle();
    let mut len = 0;
    // SAFETY: asks for the required size only.
    unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut len) };
    if len == 0 {
        return Err(EndpointError::Failed);
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: the buffer holds at least `len` bytes.
    if unsafe { GetTokenInformation(token, class, buf.as_mut_ptr().cast(), len, &mut len) } == 0 {
        return Err(EndpointError::Failed);
    }
    Ok(buf)
}

/// Checks the object's owner and access list. Anyone but this user, its logon session, SYSTEM
/// and Administrators may have at most the rights in `others_may`. An applicable entry of
/// an unknown kind, or no access list at all, counts as open.
fn check_access(
    object: &impl AsRawHandle,
    kind: SE_OBJECT_TYPE,
    me: &Identity,
    others_may: u32,
) -> Result<(), EndpointError> {
    let trusted_sids: [&[u8]; 4] = [&me.user, &me.logon, SYSTEM, ADMINISTRATORS];
    let trusted = |sid: &[u8]| trusted_sids.contains(&sid);
    let mut descriptor = Descriptor(null_mut());
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    // SAFETY: the handle is open with READ_CONTROL and all output pointers are writable.
    let rc = unsafe {
        GetSecurityInfo(
            object.as_raw_handle(),
            kind,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor.0,
        )
    };
    if rc != 0 {
        return Err(EndpointError::Failed);
    }
    if descriptor.0.is_null() {
        return Err(EndpointError::Failed);
    }
    let descriptor_len = unsafe { GetSecurityDescriptorLength(descriptor.0) };
    if descriptor_len == 0 {
        return Err(EndpointError::Failed);
    }
    // SAFETY: GetSecurityInfo returns a live self-relative descriptor of this exact byte length.
    let descriptor_bytes = unsafe {
        std::slice::from_raw_parts(
            descriptor.0.cast::<u8>().cast_const(),
            descriptor_len as usize,
        )
    };
    let owner_sid = descriptor_tail(descriptor_bytes, owner.cast_const()).and_then(bounded_sid);
    let Some(owner_sid) = owner_sid else {
        return Err(EndpointError::Failed);
    };
    if !trusted(owner_sid) || dacl.is_null() {
        return Err(EndpointError::NotPrivate);
    }
    let Some(dacl_bytes) = descriptor_tail(descriptor_bytes, dacl.cast::<c_void>().cast_const())
    else {
        return Err(EndpointError::Failed);
    };
    match dacl_is_private(dacl_bytes, others_may, trusted) {
        Some(true) => Ok(()),
        Some(false) => Err(EndpointError::NotPrivate),
        None => Err(EndpointError::Failed),
    }
}

pub(super) fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

/// A security descriptor in memory that the system allocated.
pub(super) struct Descriptor(pub(super) *mut c_void);

// SAFETY: the memory is owned by this value alone and never changed after creation.
unsafe impl Send for Descriptor {}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the system with LocalAlloc and freed once; null is allowed.
        unsafe { LocalFree(self.0) };
    }
}

impl Descriptor {
    pub(super) fn parse(sddl: &str) -> Result<Self, EndpointError> {
        let sddl = wide(sddl.as_ref());
        let mut descriptor = Self(null_mut());
        // SAFETY: the text is NUL-terminated and the output pointer is writable.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor.0,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(EndpointError::Failed);
        }
        Ok(descriptor)
    }

    /// Valid while `self` is. Handles created with it are not inherited by child processes.
    pub(super) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

/// Who a process or a connected client runs as: the user and the logon session.
#[derive(Clone, Eq, PartialEq)]
pub(super) struct Identity {
    pub(super) user: Sid,
    pub(super) logon: Sid,
}

impl Identity {
    pub(super) fn current() -> Result<Self, EndpointError> {
        let mut token = null_mut();
        // SAFETY: the pseudo handle is always valid and the output pointer is writable.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(EndpointError::Failed);
        }
        // SAFETY: the token was just opened and has no other owner.
        Self::of_token(&unsafe { OwnedHandle::from_raw_handle(token) })
    }

    /// The client at the other end. The system only tells once some of its data was read.
    fn of_client(pipe: &OwnedHandle) -> Result<Self, EndpointError> {
        // On a thread of its own: should RevertToSelf fail, no other work runs as the client.
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .spawn_scoped(scope, || {
                    let mut token = null_mut();
                    // SAFETY: an open pipe handle, the pseudo handle of this thread and a
                    // writable output pointer. The token is opened with the process' own
                    // rights, as the client may allow nothing but being identified.
                    let ok = unsafe {
                        let ok = ImpersonateNamedPipeClient(pipe.as_raw_handle()) != 0
                            && OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) != 0;
                        RevertToSelf();
                        ok
                    };
                    if !ok {
                        // It left, or it does not let itself be identified.
                        return Err(EndpointError::WrongPeer);
                    }
                    // SAFETY: the token was just opened and has no other owner.
                    Self::of_token(&unsafe { OwnedHandle::from_raw_handle(token) })
                })
                .map_err(|_| EndpointError::Failed)?
                .join()
                .unwrap_or(Err(EndpointError::Failed))
        })
    }

    fn of_token(token: &OwnedHandle) -> Result<Self, EndpointError> {
        let user = token_info(token, TokenUser)?;
        // SAFETY: a TokenUser result starts with TOKEN_USER; its SID lies in the same buffer.
        let user = unsafe { copy_sid((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid)? };

        let groups = token_info(token, TokenGroups)?;
        // SAFETY: a TokenGroups result is a count followed by that many entries, whose SIDs
        // lie in the same buffer. The entries are reached without a reference to the
        // one-element array type.
        let logon = unsafe {
            let head = groups.as_ptr().cast::<TOKEN_GROUPS>();
            let first = (&raw const (*head).Groups).cast();
            let groups: &[SID_AND_ATTRIBUTES] =
                std::slice::from_raw_parts(first, (*head).GroupCount as usize);
            let logon = groups
                .iter()
                .find(|group| group.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID)
                .ok_or(EndpointError::Unsupported)?;
            copy_sid(logon.Sid)?
        };
        Ok(Self { user, logon })
    }
}

/// The directories of this logon session. While the handles are open, none of them can be
/// renamed or replaced.
pub(super) struct RunDirectory {
    registry: PathBuf,
    me: Identity,
    _held: Vec<File>,
}

impl RunDirectory {
    pub(super) fn open_in(base: &Path) -> Result<Self, EndpointError> {
        let me = Identity::current()?;
        let private = Descriptor::parse(&format!("D:P(A;OICI;FA;;;{})", sid_text(&me.user)))?;
        let mut path = base.to_path_buf();
        let mut held = Vec::new();
        // The controller accepts readers on the two levels that all of the user's sessions
        // share, so an existing one may have them. Those made here have none.
        for (name, others_may) in [
            ("KeyFabric", FILE_GENERIC_READ | FILE_GENERIC_EXECUTE),
            ("run", FILE_GENERIC_READ | FILE_GENERIC_EXECUTE),
            (&sid_text(&me.logon), 0),
            ("registry", 0),
        ] {
            path.push(name);
            let name = wide(path.as_os_str());
            // SAFETY: the path is NUL-terminated and the attributes live through the call.
            let made = unsafe { CreateDirectoryW(name.as_ptr(), &private.attributes()) };
            if made == 0 && last_error() != ERROR_ALREADY_EXISTS {
                return Err(EndpointError::Failed);
            }
            // New or not, only what the handle shows counts.
            held.push(open_dir(&path, &me, others_may)?);
        }
        Ok(Self {
            registry: path,
            me,
            _held: held,
        })
    }

    /// Writes the file under a temporary name no controller looks at, then renames it.
    pub(super) fn publish(&self, name: &str, json: &[u8]) -> Result<Publication, EndpointError> {
        let path = self.registry.join(name);
        let temporary = path.with_extension("tmp");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&temporary)
            .map_err(|error| match error.kind() {
                io::ErrorKind::AlreadyExists => EndpointError::AlreadyExists,
                _ => EndpointError::Failed,
            })?;
        // From here on, leaving early removes the file.
        let mut publication = Publication { file };
        check_access(&publication.file, SE_FILE_OBJECT, &self.me, 0)?;
        publication
            .file
            .write_all(json)
            .and_then(|()| publication.file.sync_all())
            .map_err(|_| EndpointError::Failed)?;
        let (from, to) = (wide(temporary.as_os_str()), wide(path.as_os_str()));
        // No replacing: a file of that name is not this publication's.
        // SAFETY: both paths are NUL-terminated.
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
            return Err(match last_error() {
                ERROR_ALREADY_EXISTS | ERROR_FILE_EXISTS => EndpointError::AlreadyExists,
                _ => EndpointError::Failed,
            });
        }
        Ok(publication)
    }
}

/// A file this process created. It is removed through its own handle, whatever else may have
/// taken its name by then.
pub(super) struct Publication {
    file: File,
}

impl Publication {
    pub(super) fn withdraw(&mut self) -> Result<(), EndpointError> {
        // The name disappears at once, even while a controller is reading.
        let now = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        };
        // File systems other than NTFS: once the last reader has closed it.
        let later = FILE_DISPOSITION_INFO { DeleteFile: true };
        if self.set(FileDispositionInfoEx, &now) || self.set(FileDispositionInfo, &later) {
            Ok(())
        } else {
            Err(EndpointError::Failed)
        }
    }

    /// `class` must be the one that describes `T`.
    fn set<T>(&self, class: FILE_INFO_BY_HANDLE_CLASS, info: &T) -> bool {
        // SAFETY: the handle is open with DELETE and `info` is readable for its size.
        unsafe {
            SetFileInformationByHandle(
                self.file.as_raw_handle(),
                class,
                (&raw const *info).cast(),
                size_of::<T>() as u32,
            ) != 0
        }
    }
}

impl Drop for Publication {
    fn drop(&mut self) {
        let _ = self.withdraw();
    }
}

/// One pipe name of which an instance is always waiting for the next client.
pub(super) struct Listener {
    name: Vec<u16>,
    access: Descriptor,
    me: Identity,
    waiting: Option<Stream>,
}

impl Listener {
    pub(super) fn bind(_: &RunDirectory, instance_id: &InstanceId) -> Result<Self, EndpointError> {
        let me = Identity::current()?;
        // Reading, writing and adding instances; not changing the access list or the owner.
        let rights = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
        let access = Descriptor::parse(&format!("D:P(A;;{rights:#x};;;{})", sid_text(&me.logon)))?;
        let mut listener = Self {
            name: wide(pipe_name(instance_id).as_ref()),
            access,
            me,
            waiting: None,
        };
        listener.waiting = Some(listener.instance(FILE_FLAG_FIRST_PIPE_INSTANCE)?);
        Ok(listener)
    }

    fn instance(&self, first: u32) -> Result<Stream, EndpointError> {
        // SAFETY: the name is NUL-terminated and the attributes live through the call.
        let handle = unsafe {
            CreateNamedPipeW(
                self.name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first,
                PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                &self.access.attributes(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(match last_error() {
                // Someone else already serves this name.
                ERROR_ACCESS_DENIED | ERROR_PIPE_BUSY => EndpointError::AlreadyExists,
                _ => EndpointError::Failed,
            });
        }
        // SAFETY: the handle was just opened and has no other owner.
        let pipe = unsafe { OwnedHandle::from_raw_handle(handle) };
        check_access(&pipe, SE_KERNEL_OBJECT, &self.me, 0)?;
        Stream::new(pipe)
    }

    pub(super) fn accept(&mut self, timeout: Duration) -> Result<Incoming, EndpointError> {
        let deadline = Deadline::after(timeout);
        loop {
            let mut left = Some(deadline.remaining().ok_or(EndpointError::TimedOut)?);
            let mut stream = match self.waiting.take() {
                Some(stream) => stream,
                None => self.instance(0)?,
            };
            // SAFETY: the pipe is open and `state` stays valid until `transfer` returns.
            let connected = stream.transfer(
                || left.take(),
                |pipe, state| unsafe { ConnectNamedPipe(pipe, state) },
            );
            match connected {
                Ok(_) | Err(ERROR_PIPE_CONNECTED) => {
                    // The next instance first, so that the name never becomes free. If that
                    // fails now, the next call tries again.
                    self.waiting = self.instance(0).ok();
                    return Ok(Incoming {
                        stream,
                        me: self.me.clone(),
                    });
                }
                Err(ERROR_OPERATION_ABORTED) => {
                    self.waiting = Some(stream);
                    return Err(EndpointError::TimedOut);
                }
                // It connected and left again. This instance cannot wait any more.
                Err(ERROR_NO_DATA) => self.waiting = Some(self.instance(0)?),
                Err(_) => return Err(EndpointError::Failed),
            }
        }
    }
}

/// A client whose identity is not known yet.
pub(super) struct Incoming {
    pub(super) stream: Stream,
    pub(super) me: Identity,
}

impl Incoming {
    /// Waits for the client's first byte, then compares its token. The byte is kept for the
    /// reader; nothing is done with it before the comparison.
    pub(super) fn verify(mut self, deadline: &Deadline) -> Result<Stream, EndpointError> {
        let mut first = [0];
        match deadline.retry(|left| self.stream.read_within(&mut first, left)) {
            Ok(1) => {}
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                return Err(EndpointError::TimedOut);
            }
            _ => return Err(EndpointError::Lost),
        }
        if Identity::of_client(&self.stream.pipe)? != self.me {
            return Err(EndpointError::WrongPeer);
        }
        self.stream.first = Some(first[0]);
        Ok(self.stream)
    }
}

pub(crate) struct Stream {
    pipe: OwnedHandle,
    /// Manual reset; signalled when the operation in progress completes.
    done: OwnedHandle,
    /// Read while verifying the client, not yet handed over.
    first: Option<u8>,
}

impl Stream {
    fn new(pipe: OwnedHandle) -> Result<Self, EndpointError> {
        // SAFETY: no attributes and no name.
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        if event.is_null() {
            return Err(EndpointError::Failed);
        }
        // SAFETY: the event was just created and has no other owner.
        let done = unsafe { OwnedHandle::from_raw_handle(event) };
        Ok(Self {
            pipe,
            done,
            first: None,
        })
    }

    /// Runs one overlapped operation and returns only after the system has let go of the
    /// buffer. The error is the system's code.
    ///
    /// `wait` gives each wait in turn, `None` once there is to be no more. Between waits the
    /// operation stays as it is. Only then is it cancelled: a cancelled write may have handed
    /// part of its bytes to the client and still report none.
    fn transfer(
        &mut self,
        mut wait: impl FnMut() -> Option<Duration>,
        start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> BOOL,
    ) -> Result<usize, u32> {
        let pipe = self.pipe.as_raw_handle();
        // SAFETY: OVERLAPPED is plain data and all zeros is valid.
        let mut state: OVERLAPPED = unsafe { std::mem::zeroed() };
        state.hEvent = self.done.as_raw_handle();
        // Only reached through this pointer until the operation is over.
        let state = &raw mut state;

        if start(pipe, state) == 0 {
            let error = last_error();
            if error != ERROR_IO_PENDING {
                return Err(error);
            }
            // 宿主回调可以展开。守卫必须在第一次询问之前就位，并早于栈上的
            // OVERLAPPED 和调用方借出的缓冲区析构。正常路径仍只取一次结果。
            let mut guard = DrainOnUnwind(Some(|| {
                let mut moved = 0;
                // SAFETY: 同一次操作仍独占 state，管道和事件仍存活。取消可能与完成
                // 竞争，无论取消结果如何都要等到系统交还操作状态与缓冲区。
                unsafe {
                    CancelIoEx(pipe, state);
                    GetOverlappedResult(pipe, state, &mut moved, 1);
                }
            }));
            loop {
                // SAFETY: the event is open.
                let waited = wait().map(|step| unsafe {
                    WaitForSingleObject(self.done.as_raw_handle(), millis(step))
                });
                match waited {
                    Some(WAIT_OBJECT_0) => break,
                    Some(WAIT_TIMEOUT) => {}
                    // No more time, or the wait itself failed.
                    _ => {
                        // SAFETY: names this very operation. If it has just completed, that
                        // is fine.
                        unsafe { CancelIoEx(pipe, state) };
                        break;
                    }
                }
            }
            // 后面直接等待终态，不再调用可能展开的宿主代码。
            guard.0 = None;
        }
        let mut moved = 0;
        // SAFETY: `state` belongs to this operation; waiting makes the buffer ours again.
        if unsafe { GetOverlappedResult(pipe, state, &mut moved, 1) } == 0 {
            return Err(last_error());
        }
        Ok(moved as usize)
    }

    /// <summary>仅供端点回归确认回调展开后操作的完成事件已经置位。</summary>
    #[cfg(test)]
    pub(super) fn transfer_finished(&self) -> bool {
        // SAFETY: stream 仍持有事件，只读其当前信号，不改变手动重置事件。
        unsafe { WaitForSingleObject(self.done.as_raw_handle(), 0) == WAIT_OBJECT_0 }
    }
}

/// <summary>在等待回调异常退出时同步收回在途操作。闭包借用栈上状态，不分配堆内存。</summary>
struct DrainOnUnwind<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> Drop for DrainOnUnwind<F> {
    /// <summary>只在未移交正常收尾路径时执行一次，保留原有异常。</summary>
    fn drop(&mut self) {
        if let Some(drain) = self.0.take() {
            drain();
        }
    }
}

/// A cancelled transfer (ERROR_OPERATION_ABORTED) gets the kind TimedOut.
fn io_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

impl TimedStream for Stream {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        if let (Some(slot), Some(first)) = (buf.first_mut(), self.first) {
            *slot = first;
            self.first = None;
            return Ok(1);
        }
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut once = Some(timeout);
        // SAFETY: `buf` is writable for `len` bytes and stays borrowed until `transfer` has
        // waited for completion. A read ends as soon as anything arrives, so one that is
        // cancelled has moved nothing.
        self.transfer(
            || once.take(),
            |pipe, state| unsafe { ReadFile(pipe, buf.as_mut_ptr(), len, null_mut(), state) },
        )
        .map_err(io_error)
    }

    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        let mut once = Some(timeout);
        self.write_while(buf, || once.take())
    }

    /// One write for the whole time, however often the host is asked meanwhile.
    fn write_by(&mut self, buf: &[u8], deadline: &Deadline) -> io::Result<usize> {
        let mut first = Some(
            deadline
                .step()
                .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?,
        );
        self.write_while(buf, || first.take().or_else(|| deadline.step()))
    }
}

impl Stream {
    fn write_while(
        &mut self,
        buf: &[u8],
        wait: impl FnMut() -> Option<Duration>,
    ) -> io::Result<usize> {
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: as for reading.
        self.transfer(wait, |pipe, state| unsafe {
            WriteFile(pipe, buf.as_ptr(), len, null_mut(), state)
        })
        .map_err(io_error)
    }
}
