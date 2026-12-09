//! Linux FFI 集中在本文件；其余模块只调用这里的安全封装。

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// 探针比较的时钟。`Instant` 在 Linux 上取 `CLOCK_MONOTONIC`。
#[derive(Clone, Copy)]
pub enum Clock {
    Boottime,
    Monotonic,
    MonotonicRaw,
    MonotonicCoarse,
    Realtime,
}

impl Clock {
    fn id(self) -> libc::clockid_t {
        match self {
            Self::Boottime => libc::CLOCK_BOOTTIME,
            Self::Monotonic => libc::CLOCK_MONOTONIC,
            Self::MonotonicRaw => libc::CLOCK_MONOTONIC_RAW,
            Self::MonotonicCoarse => libc::CLOCK_MONOTONIC_COARSE,
            Self::Realtime => libc::CLOCK_REALTIME,
        }
    }
}

fn timespec_ns(ts: &libc::timespec) -> io::Result<u64> {
    let secs = u64::try_from(ts.tv_sec).map_err(|_| io::Error::other("tv_sec 为负"))?;
    let nanos = u64::try_from(ts.tv_nsec).map_err(|_| io::Error::other("tv_nsec 为负"))?;
    secs.checked_mul(1_000_000_000)
        .and_then(|s| s.checked_add(nanos))
        .ok_or_else(|| io::Error::other("纳秒换算溢出"))
}

fn gettime(id: libc::clockid_t) -> io::Result<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts 是有效的可写 timespec；clock_gettime 只写入该结构。
    if unsafe { libc::clock_gettime(id, &mut ts) } != 0 {
        return Err(io::Error::last_os_error());
    }
    timespec_ns(&ts)
}

/// 读取时钟，单位纳秒。
pub fn now_ns(clock: Clock) -> io::Result<u64> {
    gettime(clock.id())
}

/// `clock_getres` 报告的分辨率，单位纳秒。
pub fn resolution_ns(clock: Clock) -> io::Result<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: 同 gettime。
    if unsafe { libc::clock_getres(clock.id(), &mut ts) } != 0 {
        return Err(io::Error::last_os_error());
    }
    timespec_ns(&ts)
}

/// 用超出内核静态时钟编号范围的 ID 读取，确认读失败会以错误返回而非静默给值。
pub fn read_invalid_clock() -> io::Result<u64> {
    gettime(1_000)
}

pub fn uid() -> u32 {
    // SAFETY: getuid 无参数、总是成功。
    unsafe { libc::getuid() }
}

pub fn euid() -> u32 {
    // SAFETY: geteuid 无参数、总是成功。
    unsafe { libc::geteuid() }
}

pub fn gid() -> u32 {
    // SAFETY: getgid 无参数、总是成功。
    unsafe { libc::getgid() }
}

/// `SO_PEERCRED`：连接建立时内核记录的对端进程凭据，已映射到读取方的命名空间。
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

pub fn peer_cred(socket: &impl AsRawFd) -> io::Result<PeerCred> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred 与 len 有效且大小匹配；fd 在调用期间由调用方持有。
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::other("SO_PEERCRED 返回长度不符"));
    }
    Ok(PeerCred {
        pid: cred.pid,
        uid: cred.uid,
        gid: cred.gid,
    })
}

/// 以 `O_DIRECTORY | O_NOFOLLOW` 打开目录：最后一个路径分量是符号链接时失败
/// （同时带 `O_DIRECTORY` 时 Linux 返回 ENOTDIR，单独 `O_NOFOLLOW` 为 ELOOP）。
/// 中间分量仍会跟随，逐级校验须对每一级用 openat。
pub fn open_dir_nofollow(path: &Path) -> io::Result<OwnedFd> {
    let c = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    // SAFETY: c 是以 NUL 结尾的有效路径；返回的 fd 由 OwnedFd 接管。
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd 为刚打开、未被其他对象持有的描述符。
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `sockaddr_un.sun_path` 的容量（含结尾 NUL）。
pub fn sun_path_capacity() -> usize {
    // SAFETY: sockaddr_un 是纯数据结构，全零是有效值。
    let addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_path.len()
}

/// 当前 umask（读取时短暂置 0 再恢复；探针单线程运行此函数）。
pub fn current_umask() -> u32 {
    // SAFETY: umask 总是成功；立即恢复原值。
    let old = unsafe { libc::umask(0) };
    // SAFETY: 同上。
    unsafe { libc::umask(old) };
    old
}
