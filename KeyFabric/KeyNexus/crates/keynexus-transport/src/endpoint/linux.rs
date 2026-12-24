//! Linux: `$XDG_RUNTIME_DIR/keyfabric`, Unix sockets and `SO_PEERCRED`.
#![allow(unsafe_code)]

use std::ffi::{CStr, CString};
use std::fs::{File, Metadata};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use keynexus_types::InstanceId;

use super::EndpointError;
use crate::stream::{Deadline, TimedStream};

/// Connections the kernel holds until they are accepted: one full set of controllers.
const BACKLOG: i32 = 16;

/// What the kernel reports for any user that this user namespace does not map.
const OVERFLOW_UID: u32 = 65_534;

/// `$XDG_RUNTIME_DIR`. There is no fallback to a shared temporary directory.
pub(super) fn base_dir() -> Result<PathBuf, EndpointError> {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .ok_or(EndpointError::Unsupported)
}

fn current_uid() -> Result<u32, EndpointError> {
    // SAFETY: takes no arguments and cannot fail.
    let uid = unsafe { libc::geteuid() };
    if uid == OVERFLOW_UID {
        // Indistinguishable from every unmapped user.
        return Err(EndpointError::Unsupported);
    }
    Ok(uid)
}

/// Owned by `uid`, with no access for group or others.
fn is_private(meta: &Metadata, uid: u32) -> bool {
    meta.uid() == uid && meta.mode() & 0o077 == 0
}

const DIR_FLAGS: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;

fn open_dir(parent: &OwnedFd, name: &CStr, uid: u32) -> Result<OwnedFd, EndpointError> {
    private_dir(open_at(parent.as_fd(), name, DIR_FLAGS)?, uid)
}

fn private_dir(dir: OwnedFd, uid: u32) -> Result<OwnedFd, EndpointError> {
    let dir = File::from(dir);
    let meta = dir.metadata().map_err(|_| EndpointError::Failed)?;
    if is_private(&meta, uid) {
        Ok(dir.into())
    } else {
        Err(EndpointError::NotPrivate)
    }
}

fn open_at(dir: BorrowedFd<'_>, name: &CStr, flags: i32) -> Result<OwnedFd, EndpointError> {
    let mode: libc::c_uint = 0o600;
    // SAFETY: `name` is NUL-terminated and `dir` is open for the duration of the call. The
    // mode only counts together with O_CREAT.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        return Err(match io::Error::last_os_error().raw_os_error() {
            Some(libc::EEXIST) => EndpointError::AlreadyExists,
            // A link, another kind of object, or someone else's directory.
            Some(libc::ENOTDIR | libc::ELOOP | libc::EACCES) => EndpointError::NotPrivate,
            _ => EndpointError::Failed,
        });
    }
    // SAFETY: `fd` was just opened and has no other owner.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Makes `name` if it is missing, then checks whatever is there.
fn ensure_dir(parent: &OwnedFd, name: &CStr, uid: u32) -> Result<OwnedFd, EndpointError> {
    // SAFETY: `name` is NUL-terminated and `parent` is open.
    let rc = unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) };
    if rc != 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
        return Err(EndpointError::Failed);
    }
    open_dir(parent, name, uid)
}

/// Tells one file from every other while it exists.
#[derive(Clone, Copy, Eq, PartialEq)]
struct FileId(u64, u64);

impl FileId {
    fn of(meta: &Metadata) -> Self {
        Self(meta.dev(), meta.ino())
    }
}

/// The entry itself, not what a link points to.
fn look_up(dir: &OwnedFd, name: &CStr) -> Result<Metadata, EndpointError> {
    let entry = open_at(dir.as_fd(), name, libc::O_PATH | libc::O_NOFOLLOW)?;
    File::from(entry)
        .metadata()
        .map_err(|_| EndpointError::Failed)
}

/// Removes `name` only while it is still the file this process created. Only this user could
/// replace it between the two steps.
fn remove_own(dir: &OwnedFd, name: &CStr, own: FileId) -> Result<(), EndpointError> {
    if FileId::of(&look_up(dir, name)?) != own {
        return Err(EndpointError::NotPrivate);
    }
    // SAFETY: `name` is NUL-terminated and `dir` is open.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(EndpointError::Failed);
    }
    Ok(())
}

/// The checked directories. Files are reached through these handles; only `bind` needs a path.
pub(super) struct RunDirectory {
    path: PathBuf,
    sock: Arc<OwnedFd>,
    registry: Arc<OwnedFd>,
    uid: u32,
}

impl RunDirectory {
    pub(super) fn open_in(base: &Path) -> Result<Self, EndpointError> {
        let uid = current_uid()?;
        // A trailing slash would make O_NOFOLLOW follow the last component after all.
        let mut bytes = base.as_os_str().as_bytes();
        while let [rest @ .., b'/'] = bytes {
            bytes = rest;
        }
        let name = CString::new(bytes).map_err(|_| EndpointError::Unsupported)?;
        // SAFETY: AT_FDCWD is always valid, and the path is absolute, so it is not used.
        let cwd = unsafe { BorrowedFd::borrow_raw(libc::AT_FDCWD) };
        let base_dir = private_dir(open_at(cwd, &name, DIR_FLAGS)?, uid)?;
        let run = ensure_dir(&base_dir, c"keyfabric", uid)?;
        Ok(Self {
            path: base.join("keyfabric"),
            sock: Arc::new(ensure_dir(&run, c"sock", uid)?),
            registry: Arc::new(ensure_dir(&run, c"registry", uid)?),
            uid,
        })
    }

    /// Writes the file under a temporary name no controller looks at, then links it to the real
    /// one, which unlike a rename never replaces anything.
    pub(super) fn publish(&self, name: &str, json: &[u8]) -> Result<Publication, EndpointError> {
        let stem = name.strip_suffix(".json").unwrap_or(name);
        let temporary = CString::new(format!("{stem}.tmp")).map_err(|_| EndpointError::Failed)?;
        let name = CString::new(name).map_err(|_| EndpointError::Failed)?;
        let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
        let mut file = File::from(open_at(self.registry.as_fd(), &temporary, flags)?);
        let meta = file.metadata().map_err(|_| EndpointError::Failed)?;
        let own = FileId::of(&meta);
        let written = if is_private(&meta, self.uid) {
            file.write_all(json)
                .and_then(|()| file.sync_all())
                .map_err(|_| EndpointError::Failed)
        } else {
            Err(EndpointError::NotPrivate)
        };
        let linked = written.and_then(|()| {
            let dir = self.registry.as_raw_fd();
            // SAFETY: both names are NUL-terminated and the directory is open.
            match unsafe { libc::linkat(dir, temporary.as_ptr(), dir, name.as_ptr(), 0) } {
                0 => Ok(()),
                _ => Err(match io::Error::last_os_error().raw_os_error() {
                    Some(libc::EEXIST) => EndpointError::AlreadyExists,
                    _ => EndpointError::Failed,
                }),
            }
        });
        let _ = remove_own(&self.registry, &temporary, own);
        linked?;
        Ok(Publication {
            dir: Arc::clone(&self.registry),
            name,
            own,
            _file: file,
            withdrawn: false,
        })
    }
}

/// A registry file this process created.
pub(super) struct Publication {
    dir: Arc<OwnedFd>,
    name: CString,
    own: FileId,
    /// Keeps the inode number from being given to another file.
    _file: File,
    withdrawn: bool,
}

impl Publication {
    pub(super) fn withdraw(&mut self) -> Result<(), EndpointError> {
        if !self.withdrawn {
            remove_own(&self.dir, &self.name, self.own)?;
            self.withdrawn = true;
        }
        Ok(())
    }
}

impl Drop for Publication {
    fn drop(&mut self) {
        let _ = self.withdraw();
    }
}

fn socket_name(instance_id: &InstanceId) -> String {
    format!("{}.sock", instance_id.to_hex())
}

/// The address of `<run>/sock/<instance-hex>.sock`, if its raw bytes and a closing NUL fit.
/// The path is never shortened or moved.
fn socket_address(
    run: &Path,
    instance_id: &InstanceId,
) -> Result<libc::sockaddr_un, EndpointError> {
    // SAFETY: sockaddr_un is plain data; all zeros is valid and provides the closing NUL.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let path = run.join("sock").join(socket_name(instance_id));
    let path = path.into_os_string().into_vec();
    if path.len() >= addr.sun_path.len() {
        return Err(EndpointError::PathTooLong);
    }
    for (slot, &byte) in addr.sun_path.iter_mut().zip(&path) {
        *slot = byte as libc::c_char;
    }
    Ok(addr)
}

pub(super) struct Listener {
    socket: OwnedFd,
    dir: Arc<OwnedFd>,
    name: CString,
    own: FileId,
    uid: u32,
}

impl Listener {
    /// The socket lets nobody in before its file is private: `bind` creates the file with
    /// whatever the umask leaves, and clients are refused until `listen`, after the check.
    pub(super) fn bind(
        run: &RunDirectory,
        instance_id: &InstanceId,
    ) -> Result<Self, EndpointError> {
        let addr = socket_address(&run.path, instance_id)?;
        let name = CString::new(socket_name(instance_id)).map_err(|_| EndpointError::Failed)?;
        let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        // SAFETY: plain arguments.
        let fd = unsafe { libc::socket(libc::AF_UNIX, kind, 0) };
        if fd < 0 {
            return Err(EndpointError::Failed);
        }
        // SAFETY: `fd` was just created and has no other owner.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: `addr` is an initialised sockaddr_un of the given size.
        let rc = unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&raw const addr).cast(),
                size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(match io::Error::last_os_error().raw_os_error() {
                // Another instance, or what a crashed one left. Neither is ours to remove.
                Some(libc::EADDRINUSE) => EndpointError::AlreadyExists,
                _ => EndpointError::Failed,
            });
        }
        let own = FileId::of(&look_up(&run.sock, &name)?);
        // From here on, leaving early removes the socket file.
        let listener = Self {
            socket,
            dir: Arc::clone(&run.sock),
            name,
            own,
            uid: run.uid,
        };
        listener.make_private()?;
        // SAFETY: an open, bound socket.
        if unsafe { libc::listen(listener.socket.as_raw_fd(), BACKLOG) } != 0 {
            return Err(EndpointError::Failed);
        }
        Ok(listener)
    }

    /// Sets `0600` and reads it back. The process' umask is left alone: it is shared by all
    /// threads.
    fn make_private(&self) -> Result<(), EndpointError> {
        // SAFETY: `name` is NUL-terminated and `dir` is open.
        if unsafe { libc::fchmodat(self.dir.as_raw_fd(), self.name.as_ptr(), 0o600, 0) } != 0 {
            return Err(EndpointError::Failed);
        }
        let meta = look_up(&self.dir, &self.name)?;
        let ours = FileId::of(&meta) == self.own && meta.file_type().is_socket();
        if ours && meta.uid() == self.uid && meta.mode() & 0o7777 == 0o600 {
            Ok(())
        } else {
            Err(EndpointError::NotPrivate)
        }
    }

    pub(super) fn accept(&mut self, timeout: Duration) -> Result<Incoming, EndpointError> {
        let deadline = Deadline::after(timeout);
        loop {
            let left = deadline.remaining().ok_or(EndpointError::TimedOut)?;
            let mut ready = libc::pollfd {
                fd: self.socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ms = i32::try_from(left.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX);
            // SAFETY: one initialised entry.
            let rc = unsafe { libc::poll(&mut ready, 1, ms) };
            if rc == 0 {
                continue;
            }
            let mut fd = -1;
            if rc > 0 {
                // SAFETY: an open listening socket; the peer's address is not asked for.
                fd = unsafe {
                    libc::accept4(
                        self.socket.as_raw_fd(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        libc::SOCK_CLOEXEC,
                    )
                };
            }
            if fd >= 0 {
                // SAFETY: `fd` was just created and has no other owner.
                let stream = UnixStream::from(unsafe { OwnedFd::from_raw_fd(fd) });
                return Ok(Incoming {
                    stream,
                    uid: self.uid,
                });
            }
            match io::Error::last_os_error().raw_os_error() {
                // The client left again, or a signal arrived.
                Some(libc::EAGAIN | libc::ECONNABORTED | libc::EINTR) => {}
                _ => return Err(EndpointError::Failed),
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = remove_own(&self.dir, &self.name, self.own);
    }
}

/// A client whose identity is not known yet.
pub(super) struct Incoming {
    pub(super) stream: UnixStream,
    pub(super) uid: u32,
}

impl Incoming {
    /// Needs nothing from the client, so there is nothing to wait for.
    pub(super) fn verify(self, _: &Deadline) -> Result<Stream, EndpointError> {
        check_peer(&self.stream, self.uid)?;
        Ok(Stream(self.stream))
    }
}

/// The kernel recorded the client's credentials when it connected.
pub(super) fn check_peer(stream: &UnixStream, uid: u32) -> Result<(), EndpointError> {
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
        Err(EndpointError::WrongPeer)
    }
}

pub(crate) struct Stream(UnixStream);

impl TimedStream for Stream {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.0.set_read_timeout(Some(timeout))?;
        self.0.read(buf)
    }

    /// A timeout after part of `buf` left returns that part, so `write_by` may ask again.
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
}
