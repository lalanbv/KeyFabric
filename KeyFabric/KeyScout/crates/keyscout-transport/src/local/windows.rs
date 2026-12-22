//! Windows: `%LOCALAPPDATA%\KeyFabric\run\<logon-sid>`, named pipes and process tokens.
#![allow(unsafe_code)]

use std::ffi::{OsString, c_void};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::Duration;

use keyscout_types::Id16;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_PIPE_BUSY,
    ERROR_SEM_TIMEOUT, GENERIC_READ, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    GetSecurityInfo, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SE_OBJECT_TYPE,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetLengthSid, GetSecurityDescriptorLength, GetTokenInformation,
    IsValidSid, OWNER_SECURITY_INFORMATION, PSID, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS,
    TOKEN_QUERY, TOKEN_USER, TokenGroups, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED,
    FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_DATA, OPEN_EXISTING, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    WriteFile,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, SHGetKnownFolderPath};
use windows_sys::core::BOOL;

use super::{Discovery, LocalError, scan};
use crate::acl::{bounded_sid, dacl_is_private, descriptor_tail};
use crate::endpoint::pipe_name;
use crate::exchange::{Deadline, TimedStream};

const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;

/// S-1-5-18 (SYSTEM) and S-1-5-32-544 (Administrators). Both can take over anything this
/// user owns, so an entry for them exposes nothing more.
const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const ADMINISTRATORS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];

/// Local AppData as the system reports it, not as the environment claims.
pub(super) fn base_dir() -> Result<PathBuf, LocalError> {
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
        .ok_or(LocalError::Unsupported)
}

pub(super) fn discover_in(base: &Path) -> Result<Discovery, LocalError> {
    let me = Identity::current()?;
    let mut path = base.to_path_buf();
    // While these handles are open no level can be renamed or replaced, so the path keeps
    // leading to the directories that were checked.
    let mut held = Vec::new();
    for (name, others_may) in [
        ("KeyFabric", FILE_GENERIC_READ | FILE_GENERIC_EXECUTE),
        ("run", FILE_GENERIC_READ | FILE_GENERIC_EXECUTE),
        (&sid_text(&me.logon), 0),
        ("registry", 0),
    ] {
        path.push(name);
        match open_dir(&path, &me, others_may) {
            Ok(dir) => held.push(dir),
            Err(LocalError::NotFound) => return Ok(Discovery::default()),
            Err(error) => return Err(error),
        }
    }
    let names = std::fs::read_dir(&path)
        .map_err(|_| LocalError::Failed)?
        .map(|entry| match entry {
            Ok(entry) => Ok(entry.file_name().into_string().ok()),
            Err(_) => Err(LocalError::Failed),
        });
    scan(names, |name| {
        // All sharing allowed: reading must not keep the host from withdrawing the file.
        let file = OpenOptions::new()
            .access_mode(FILE_GENERIC_READ)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path.join(name))
            .ok()?;
        let kind = file.metadata().ok()?.file_attributes();
        let plain = kind & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0;
        (plain && check_access(&file, SE_FILE_OBJECT, &me, 0).is_ok()).then_some(file)
    })
}

/// Opens a directory itself, never what a junction or link points to, and checks it.
pub(super) fn open_dir(path: &Path, me: &Identity, others_may: u32) -> Result<File, LocalError> {
    // Listing access makes the sharing mode count: without FILE_SHARE_DELETE the directory
    // stays where it is until the handle is closed.
    let dir = OpenOptions::new()
        .access_mode(FILE_GENERIC_READ)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => LocalError::NotFound,
            io::ErrorKind::PermissionDenied => LocalError::NotPrivate,
            _ => LocalError::Failed,
        })?;
    let kind = dir
        .metadata()
        .map_err(|_| LocalError::Failed)?
        .file_attributes();
    if kind & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != FILE_ATTRIBUTE_DIRECTORY
    {
        return Err(LocalError::NotPrivate);
    }
    check_access(&dir, SE_FILE_OBJECT, me, others_may)?;
    Ok(dir)
}

pub(super) fn connect(instance_id: &Id16, timeout: Duration) -> Result<Stream, LocalError> {
    connect_as(&Identity::current()?, instance_id, timeout)
}

pub(super) fn connect_as(
    me: &Identity,
    instance_id: &Id16,
    timeout: Duration,
) -> Result<Stream, LocalError> {
    let pipe = open_pipe(&pipe_name(instance_id), &Deadline::after(timeout))?;
    // The object's own owner and access list come first: a process id alone may be reused.
    check_access(&pipe, SE_KERNEL_OBJECT, me, 0)?;
    if server_identity(&pipe).as_ref() != Ok(me) {
        return Err(LocalError::WrongPeer);
    }
    Stream::new(pipe)
}

fn open_pipe(name: &str, deadline: &Deadline) -> Result<OwnedHandle, LocalError> {
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    loop {
        let left = deadline.remaining().map_err(|_| LocalError::TimedOut)?;
        // Reading plus writing data, not GENERIC_WRITE, which would include creating pipe
        // instances. Identification level lets the server see who connects but not act as them.
        // SAFETY: `name` is NUL-terminated; the other pointers may be null.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | FILE_WRITE_DATA,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            // SAFETY: the handle was just opened and has no other owner.
            return Ok(unsafe { OwnedHandle::from_raw_handle(handle) });
        }
        match last_error() {
            ERROR_PIPE_BUSY => {}
            ERROR_FILE_NOT_FOUND => return Err(LocalError::NotFound),
            // The pipe exists but its access list leaves this user or logon session out.
            ERROR_ACCESS_DENIED => return Err(LocalError::NotPrivate),
            _ => return Err(LocalError::Failed),
        }
        // Every instance is taken. A free one may be gone again by the next attempt.
        // SAFETY: `name` is NUL-terminated.
        if unsafe { WaitNamedPipeW(name.as_ptr(), millis(left)) } == 0 {
            match last_error() {
                ERROR_SEM_TIMEOUT => return Err(LocalError::TimedOut),
                ERROR_FILE_NOT_FOUND => return Err(LocalError::NotFound),
                _ => return Err(LocalError::Failed),
            }
        }
    }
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
unsafe fn copy_sid(sid: PSID) -> Result<Sid, LocalError> {
    // SAFETY: the caller guarantees a readable SID; null is excluded first.
    unsafe {
        if sid.is_null() || IsValidSid(sid) == 0 {
            return Err(LocalError::Failed);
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

/// Who a process runs as: the user and the logon session.
#[derive(Clone, Eq, PartialEq)]
pub(super) struct Identity {
    pub(super) user: Sid,
    pub(super) logon: Sid,
}

impl Identity {
    pub(super) fn current() -> Result<Self, LocalError> {
        // SAFETY: the pseudo handle is always valid.
        Self::of_process(unsafe { GetCurrentProcess() })
    }

    fn of_process(process: HANDLE) -> Result<Self, LocalError> {
        let mut token = null_mut();
        // SAFETY: `process` is a valid process handle and the output pointer is writable.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return Err(LocalError::Failed);
        }
        // SAFETY: the token was just opened and has no other owner.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };

        let user = token_info(&token, TokenUser)?;
        // SAFETY: a TokenUser result starts with TOKEN_USER; its SID lies in the same buffer.
        let user = unsafe { copy_sid((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid)? };

        let groups = token_info(&token, TokenGroups)?;
        // SAFETY: a TokenGroups result is a count followed by that many entries, whose SIDs
        // lie in the same buffer. The entries are reached without a reference to the
        // one-element array type.
        let logon = unsafe {
            let head = groups.as_ptr().cast::<TOKEN_GROUPS>();
            let first = (&raw const (*head).Groups).cast();
            let groups: &[windows_sys::Win32::Security::SID_AND_ATTRIBUTES] =
                std::slice::from_raw_parts(first, (*head).GroupCount as usize);
            let logon = groups
                .iter()
                .find(|group| group.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID)
                .ok_or(LocalError::Unsupported)?;
            copy_sid(logon.Sid)?
        };
        Ok(Self { user, logon })
    }
}

/// The result buffer, aligned for every TOKEN_* structure.
fn token_info(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> Result<Vec<u64>, LocalError> {
    let token = token.as_raw_handle();
    let mut len = 0;
    // SAFETY: asks for the required size only.
    unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut len) };
    if len == 0 {
        return Err(LocalError::Failed);
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: the buffer holds at least `len` bytes.
    if unsafe { GetTokenInformation(token, class, buf.as_mut_ptr().cast(), len, &mut len) } == 0 {
        return Err(LocalError::Failed);
    }
    Ok(buf)
}

fn server_identity(pipe: &OwnedHandle) -> Result<Identity, LocalError> {
    let mut pid = 0;
    // SAFETY: `pipe` is an open pipe handle and the output pointer is writable.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(LocalError::Failed);
    }
    // SAFETY: plain arguments.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(LocalError::Failed);
    }
    // SAFETY: the handle was just opened and has no other owner.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    Identity::of_process(process.as_raw_handle())
}

/// Checks the object's owner and access list. Anyone but this user, its logon session, SYSTEM
/// and Administrators may have at most the rights in `others_may`. An applicable entry of
/// an unknown kind, or no access list at all, counts as open.
fn check_access(
    object: &impl AsRawHandle,
    kind: SE_OBJECT_TYPE,
    me: &Identity,
    others_may: u32,
) -> Result<(), LocalError> {
    struct Descriptor(*mut c_void);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: allocated by GetSecurityInfo and freed once; null is allowed.
            unsafe { LocalFree(self.0) };
        }
    }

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
        return Err(LocalError::Failed);
    }
    if descriptor.0.is_null() {
        return Err(LocalError::Failed);
    }
    let descriptor_len = unsafe { GetSecurityDescriptorLength(descriptor.0) };
    if descriptor_len == 0 {
        return Err(LocalError::Failed);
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
        return Err(LocalError::Failed);
    };
    if !trusted(owner_sid) || dacl.is_null() {
        return Err(LocalError::NotPrivate);
    }
    let Some(dacl_bytes) = descriptor_tail(descriptor_bytes, dacl.cast::<c_void>().cast_const())
    else {
        return Err(LocalError::Failed);
    };
    match dacl_is_private(dacl_bytes, others_may, trusted) {
        Some(true) => Ok(()),
        Some(false) => Err(LocalError::NotPrivate),
        None => Err(LocalError::Failed),
    }
}

pub(crate) struct Stream {
    pipe: OwnedHandle,
    /// Manual reset; signalled when the transfer in progress completes.
    done: OwnedHandle,
}

impl Stream {
    fn new(pipe: OwnedHandle) -> Result<Self, LocalError> {
        // SAFETY: no attributes and no name.
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        if event.is_null() {
            return Err(LocalError::Failed);
        }
        // SAFETY: the event was just created and has no other owner.
        let done = unsafe { OwnedHandle::from_raw_handle(event) };
        Ok(Self { pipe, done })
    }

    /// Runs one overlapped transfer and returns only after the system has let go of the
    /// buffer. Bytes that moved before a timeout took effect are still reported.
    fn transfer(
        &mut self,
        timeout: Duration,
        start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> BOOL,
    ) -> io::Result<usize> {
        let pipe = self.pipe.as_raw_handle();
        // SAFETY: OVERLAPPED is plain data and all zeros is valid.
        let mut state: OVERLAPPED = unsafe { std::mem::zeroed() };
        state.hEvent = self.done.as_raw_handle();
        // Only reached through this pointer until the transfer is over.
        let state = &raw mut state;

        if start(pipe, state) == 0 {
            let error = last_error();
            if error != ERROR_IO_PENDING {
                return Err(io::Error::from_raw_os_error(error as i32));
            }
            // SAFETY: the event is open. Anything but completion ends in a cancellation.
            if unsafe { WaitForSingleObject(self.done.as_raw_handle(), millis(timeout)) }
                != WAIT_OBJECT_0
            {
                // SAFETY: names this very transfer. If it has just completed, that is fine.
                unsafe { CancelIoEx(pipe, state) };
            }
        }
        let mut moved = 0;
        // SAFETY: `state` belongs to this transfer; waiting makes the buffer ours again.
        if unsafe { GetOverlappedResult(pipe, state, &mut moved, 1) } == 0 {
            // A cancelled transfer (ERROR_OPERATION_ABORTED) has the kind TimedOut.
            return Err(io::Error::last_os_error());
        }
        Ok(moved as usize)
    }
}

impl TimedStream for Stream {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `buf` is writable for `len` bytes and stays borrowed until `transfer` has
        // waited for completion.
        self.transfer(timeout, |pipe, state| unsafe {
            ReadFile(pipe, buf.as_mut_ptr(), len, null_mut(), state)
        })
    }

    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: as above, for reading.
        self.transfer(timeout, |pipe, state| unsafe {
            WriteFile(pipe, buf.as_ptr(), len, null_mut(), state)
        })
    }

    /// Writes are unbuffered. FlushFileBuffers would wait, without limit, for the peer to read.
    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        Ok(())
    }
}
