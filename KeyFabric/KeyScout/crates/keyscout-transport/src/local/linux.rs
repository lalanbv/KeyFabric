//! Linux: `$XDG_RUNTIME_DIR/keyfabric`, Unix sockets and `SO_PEERCRED`.
#![allow(unsafe_code)]

use std::ffi::{CStr, CString, OsStr};
use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::time::Duration;

use keyscout_types::Id16;

use super::{Discovery, LocalError, scan};
use crate::endpoint::{EndpointError, SUN_PATH_CAPACITY_LINUX, socket_path};
use crate::exchange::{Deadline, TimedStream};

/// What the kernel reports for any user that this user namespace does not map.
const OVERFLOW_UID: u32 = 65_534;

/// `$XDG_RUNTIME_DIR`. There is no fallback to a shared temporary directory.
pub(super) fn base_dir() -> Result<PathBuf, LocalError> {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .ok_or(LocalError::Unsupported)
}

fn current_uid() -> Result<u32, LocalError> {
    // SAFETY: takes no arguments and cannot fail.
    let uid = unsafe { libc::geteuid() };
    if uid == OVERFLOW_UID {
        // Indistinguishable from every unmapped user.
        return Err(LocalError::Unsupported);
    }
    Ok(uid)
}

pub(super) fn discover_in(base: &Path) -> Result<Discovery, LocalError> {
    let uid = current_uid()?;
    let registry = match open_run_dir(base, uid).and_then(|run| open_dir(&run, c"registry", uid)) {
        Ok(registry) => registry,
        Err(LocalError::NotFound) => return Ok(Discovery::default()),
        Err(error) => return Err(error),
    };
    let names = Names::of(&registry)?;
    scan(names, |name| {
        let name = CString::new(name).ok()?;
        // O_NONBLOCK: opening a FIFO of that name must not wait for a writer.
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        let file = File::from(open_at(registry.as_fd(), &name, flags).ok()?);
        let meta = file.metadata().ok()?;
        (meta.is_file() && is_private(&meta, uid)).then_some(file)
    })
}

pub(super) fn connect(instance_id: &Id16, timeout: Duration) -> Result<Stream, LocalError> {
    connect_in(&base_dir()?, instance_id, timeout)
}

/// The directories are checked through handles, the connection then uses the path. Only root
/// or this user can change what the path leads to below the checked directories; should it
/// change above them, the peer's user still has to match.
pub(super) fn connect_in(
    base: &Path,
    instance_id: &Id16,
    timeout: Duration,
) -> Result<Stream, LocalError> {
    let deadline = Deadline::after(timeout);
    let uid = current_uid()?;
    let run_path = base.join("keyfabric").into_os_string().into_vec();
    let path =
        socket_path(&run_path, instance_id, SUN_PATH_CAPACITY_LINUX).map_err(
            |error| match error {
                EndpointError::PathTooLong => LocalError::PathTooLong,
                EndpointError::BadRunDirectory => LocalError::Unsupported,
            },
        )?;
    let sock_dir = open_run_dir(base, uid).and_then(|run| open_dir(&run, c"sock", uid))?;

    let name = Path::new(OsStr::from_bytes(&path))
        .file_name()
        .and_then(|name| CString::new(name.as_bytes()).ok())
        .ok_or(LocalError::Failed)?;
    // The host opens itself to connections only once the socket is private.
    let socket = open_at(sock_dir.as_fd(), &name, libc::O_PATH | libc::O_NOFOLLOW)?;
    let meta = File::from(socket)
        .metadata()
        .map_err(|_| LocalError::Failed)?;
    if !(meta.file_type().is_socket() && is_private(&meta, uid)) {
        return Err(LocalError::NotPrivate);
    }

    let stream = connect_path(&path, &deadline)?;
    check_peer(&stream, uid)?;
    Ok(Stream(stream))
}

/// Owned by `uid`, with no access for group or others.
fn is_private(meta: &Metadata, uid: u32) -> bool {
    meta.uid() == uid && meta.mode() & 0o077 == 0
}

/// `<base>/keyfabric`, after checking both levels.
fn open_run_dir(base: &Path, uid: u32) -> Result<OwnedFd, LocalError> {
    // A trailing slash would make O_NOFOLLOW follow the last component after all.
    let mut bytes = base.as_os_str().as_bytes();
    while let [rest @ .., b'/'] = bytes {
        bytes = rest;
    }
    let base = CString::new(bytes).map_err(|_| LocalError::Unsupported)?;
    // SAFETY: AT_FDCWD is always valid, and the path is absolute, so it is not used.
    let cwd = unsafe { BorrowedFd::borrow_raw(libc::AT_FDCWD) };
    let base = private_dir(open_at(cwd, &base, DIR_FLAGS)?, uid)?;
    open_dir(&base, c"keyfabric", uid)
}

const DIR_FLAGS: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;

fn open_dir(parent: &OwnedFd, name: &CStr, uid: u32) -> Result<OwnedFd, LocalError> {
    private_dir(open_at(parent.as_fd(), name, DIR_FLAGS)?, uid)
}

fn private_dir(dir: OwnedFd, uid: u32) -> Result<OwnedFd, LocalError> {
    let dir = File::from(dir);
    let meta = dir.metadata().map_err(|_| LocalError::Failed)?;
    if is_private(&meta, uid) {
        Ok(dir.into())
    } else {
        Err(LocalError::NotPrivate)
    }
}

fn open_at(dir: BorrowedFd<'_>, name: &CStr, flags: i32) -> Result<OwnedFd, LocalError> {
    // SAFETY: `name` is NUL-terminated and `dir` is open for the duration of the call.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(match io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOENT) => LocalError::NotFound,
            // A link, another kind of object, or someone else's directory.
            Some(libc::ENOTDIR | libc::ELOOP | libc::EACCES) => LocalError::NotPrivate,
            _ => LocalError::Failed,
        });
    }
    // SAFETY: `fd` was just opened and has no other owner.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The entry names of an open directory, without `.` and `..`.
struct Names(NonNull<libc::DIR>);

impl Names {
    fn of(dir: &OwnedFd) -> Result<Self, LocalError> {
        let fd = dir
            .try_clone()
            .map_err(|_| LocalError::Failed)?
            .into_raw_fd();
        // SAFETY: `fd` is an open directory; on success the DIR takes it over.
        match NonNull::new(unsafe { libc::fdopendir(fd) }) {
            Some(dir) => Ok(Self(dir)),
            None => {
                // SAFETY: fdopendir failed, so `fd` is still ours and has no other owner.
                drop(unsafe { OwnedFd::from_raw_fd(fd) });
                Err(LocalError::Failed)
            }
        }
    }
}

impl Iterator for Names {
    type Item = Result<Option<String>, LocalError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            // SAFETY: errno is thread-local. readdir sets it only on failure, hence the reset.
            // The stream is open and used by this value alone.
            let (entry, errno) = unsafe {
                *libc::__errno_location() = 0;
                let entry = libc::readdir64(self.0.as_ptr());
                (entry, *libc::__errno_location())
            };
            if entry.is_null() {
                return (errno != 0).then_some(Err(LocalError::Failed));
            }
            // SAFETY: `entry` stays valid until the next readdir; its name is NUL-terminated.
            // The pointer is taken without a reference: the record may be shorter than its type.
            let name = unsafe { CStr::from_ptr((&raw const (*entry).d_name).cast()) };
            if name != c"." && name != c".." {
                return Some(Ok(name.to_str().ok().map(str::to_owned)));
            }
        }
    }
}

impl Drop for Names {
    fn drop(&mut self) {
        // SAFETY: the stream is open and closed only here.
        unsafe { libc::closedir(self.0.as_ptr()) };
    }
}

/// `path` must fit `sun_path` with its NUL; `socket_path` has checked that.
fn connect_path(path: &[u8], deadline: &Deadline) -> Result<UnixStream, LocalError> {
    // SAFETY: sockaddr_un is plain data; all zeros is valid and provides the trailing NUL.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if path.len() >= addr.sun_path.len() {
        return Err(LocalError::PathTooLong);
    }
    for (slot, &byte) in addr.sun_path.iter_mut().zip(path) {
        *slot = byte as libc::c_char;
    }

    // SAFETY: plain arguments.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(LocalError::Failed);
    }
    // SAFETY: `fd` was just created and has no other owner.
    let stream = UnixStream::from(unsafe { OwnedFd::from_raw_fd(fd) });
    loop {
        // The send timeout also bounds a connect that waits for room in the listen queue.
        let left = deadline.remaining().map_err(|_| LocalError::TimedOut)?;
        stream
            .set_write_timeout(Some(left))
            .map_err(|_| LocalError::Failed)?;
        // SAFETY: `addr` is an initialised sockaddr_un of the given size.
        let rc = unsafe {
            libc::connect(
                stream.as_raw_fd(),
                (&raw const addr).cast(),
                size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            return Ok(stream);
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::EINTR) => {}
            Some(libc::EAGAIN) => return Err(LocalError::TimedOut),
            // A socket file without a listener is what a crashed host leaves behind.
            Some(libc::ENOENT | libc::ECONNREFUSED) => return Err(LocalError::NotFound),
            Some(libc::EACCES | libc::EPERM) => return Err(LocalError::NotPrivate),
            _ => return Err(LocalError::Failed),
        }
    }
}

/// The kernel recorded the listener's credentials when it began to listen.
pub(super) fn check_peer(stream: &UnixStream, uid: u32) -> Result<(), LocalError> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: OVERFLOW_UID,
        gid: 0,
    };
    let size = size_of::<libc::ucred>() as libc::socklen_t;
    let mut len = size;
    // SAFETY: `cred` and `len` are writable and `len` is the size of `cred`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    if rc == 0 && len == size && cred.uid == uid {
        Ok(())
    } else {
        Err(LocalError::WrongPeer)
    }
}

pub(super) struct Stream(UnixStream);

impl TimedStream for Stream {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.0.set_read_timeout(Some(timeout))?;
        self.0.read(buf)
    }

    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        self.0.set_write_timeout(Some(timeout))?;
        // Not `write`: a host program that is not Rust may die of the SIGPIPE.
        // SAFETY: `buf` is readable for its length and the socket is open.
        let sent = unsafe {
            libc::send(
                self.0.as_raw_fd(),
                buf.as_ptr().cast(),
                buf.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        usize::try_from(sent).map_err(|_| io::Error::last_os_error())
    }

    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        Ok(())
    }
}
