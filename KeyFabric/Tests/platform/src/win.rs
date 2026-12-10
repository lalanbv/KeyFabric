//! Windows FFI 封装。所有 `unsafe` 集中在本模块，对外只暴露安全函数。

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING,
    ERROR_TIMEOUT, ERROR_WRITE_FAULT, FILETIME, GENERIC_READ, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DACL_SECURITY_INFORMATION, DuplicateToken, GetTokenInformation,
    PSECURITY_DESCRIPTOR, RevertToSelf, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES,
    SecurityImpersonation, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_IMPERSONATE,
    TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER, TokenGroups, TokenSessionId, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_WRITE_DATA, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeClientSessionId,
    ImpersonateNamedPipeClient, PIPE_NOWAIT, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemTimePreciseAsFileTime, GetTickCount64,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken, SetThreadToken,
};
use windows_sys::Win32::System::WindowsProgramming::{
    QueryInterruptTime, QueryInterruptTimePrecise, QueryUnbiasedInterruptTime,
    QueryUnbiasedInterruptTimePrecise,
};

const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;

pub type WinResult<T> = Result<T, u32>;

fn last_error() -> u32 {
    // SAFETY: 仅读取线程局部错误码。
    unsafe { GetLastError() }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// 拥有一个内核句柄，离开作用域时关闭。
pub struct Handle(HANDLE);

impl Handle {
    fn new(h: HANDLE) -> WinResult<Self> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            Err(last_error())
        } else {
            Ok(Self(h))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: 句柄由本结构独占且有效。
        unsafe { CloseHandle(self.0) };
    }
}

/// LocalAlloc 分配的内存，离开作用域时释放。
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 指针由 Win32 以 LocalAlloc 分配，只释放一次。
            unsafe { LocalFree(self.0) };
        }
    }
}

fn pwstr_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: p 指向以 0 结尾的 UTF-16 字符串，由调用方保证在本函数期间有效。
    unsafe {
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

// ---------------- 时钟 ----------------

#[derive(Clone, Copy, Debug)]
pub struct ClockSample {
    /// 100 ns 单位
    pub interrupt_precise: u64,
    pub interrupt: u64,
    pub unbiased_precise: u64,
    pub unbiased: u64,
    /// 毫秒
    pub tick64: u64,
    pub qpc: i64,
    /// FILETIME，100 ns，自 1601-01-01
    pub wall: u64,
}

pub fn qpc_frequency() -> i64 {
    let mut f = 0i64;
    // SAFETY: 输出指针有效。
    unsafe { QueryPerformanceFrequency(&mut f) };
    f
}

pub fn qpc() -> i64 {
    let mut c = 0i64;
    // SAFETY: 输出指针有效。
    unsafe { QueryPerformanceCounter(&mut c) };
    c
}

pub fn interrupt_precise() -> u64 {
    let mut v = 0u64;
    // SAFETY: 输出指针有效。
    unsafe { QueryInterruptTimePrecise(&mut v) };
    v
}

pub fn interrupt() -> u64 {
    let mut v = 0u64;
    // SAFETY: 输出指针有效。
    unsafe { QueryInterruptTime(&mut v) };
    v
}

pub fn unbiased_precise() -> u64 {
    let mut v = 0u64;
    // SAFETY: 输出指针有效。
    unsafe { QueryUnbiasedInterruptTimePrecise(&mut v) };
    v
}

pub fn unbiased() -> u64 {
    let mut v = 0u64;
    // SAFETY: 输出指针有效。
    unsafe { QueryUnbiasedInterruptTime(&mut v) };
    v
}

pub fn tick64() -> u64 {
    // SAFETY: 无参数。
    unsafe { GetTickCount64() }
}

pub fn wall() -> u64 {
    let mut ft = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    // SAFETY: 输出指针有效。
    unsafe { GetSystemTimePreciseAsFileTime(&mut ft) };
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

pub fn sample_all() -> ClockSample {
    ClockSample {
        interrupt_precise: interrupt_precise(),
        interrupt: interrupt(),
        unbiased_precise: unbiased_precise(),
        unbiased: unbiased(),
        tick64: tick64(),
        qpc: qpc(),
        wall: wall(),
    }
}

// ---------------- 随机数 ----------------

pub fn random_bytes<const N: usize>() -> WinResult<[u8; N]> {
    let mut buf = [0u8; N];
    // SAFETY: 缓冲区有效，长度正确；使用系统首选 RNG。
    let status = unsafe {
        BCryptGenRandom(
            null_mut(),
            buf.as_mut_ptr(),
            N as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        Ok(buf)
    } else {
        Err(status as u32)
    }
}

// ---------------- 令牌与 SID ----------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub user_sid: String,
    pub logon_sid: Option<String>,
    pub session_id: u32,
}

fn token_info(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> WinResult<Vec<u64>> {
    let mut len = 0u32;
    // SAFETY: 先查询所需长度。
    unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut len) };
    if len == 0 {
        return Err(last_error());
    }
    // 以 u64 对齐分配，满足 TOKEN_* 结构的对齐要求。
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: 缓冲区至少 len 字节且对齐。
    if unsafe { GetTokenInformation(token, class, buf.as_mut_ptr().cast(), len, &mut len) } == 0 {
        return Err(last_error());
    }
    Ok(buf)
}

fn sid_string(sid: *mut c_void) -> WinResult<String> {
    let mut out: *mut u16 = null_mut();
    // SAFETY: sid 来自有效的令牌信息缓冲区。
    if unsafe { ConvertSidToStringSidW(sid, &mut out) } == 0 {
        return Err(last_error());
    }
    let _guard = Local(out.cast());
    Ok(pwstr_to_string(out))
}

fn logon_sid_attr(buf: &[u64]) -> Option<SID_AND_ATTRIBUTES> {
    // SAFETY: buf 是 TokenGroups 查询结果，按 TOKEN_GROUPS 布局解释。
    unsafe {
        let groups = &*(buf.as_ptr() as *const TOKEN_GROUPS);
        let items = std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize);
        items
            .iter()
            .copied()
            .find(|g| g.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID)
    }
}

fn identity_of(token: HANDLE) -> WinResult<Identity> {
    let user = token_info(token, TokenUser)?;
    // SAFETY: 按 TOKEN_USER 布局解释。
    let user_sid = sid_string(unsafe { (*(user.as_ptr() as *const TOKEN_USER)).User.Sid })?;
    let groups = token_info(token, TokenGroups)?;
    let logon_sid = match logon_sid_attr(&groups) {
        Some(a) => Some(sid_string(a.Sid)?),
        None => None,
    };
    let sess = token_info(token, TokenSessionId)?;
    Ok(Identity {
        user_sid,
        logon_sid,
        session_id: sess[0] as u32,
    })
}

fn process_token(access: u32) -> WinResult<Handle> {
    let mut t: HANDLE = null_mut();
    // SAFETY: 伪句柄 GetCurrentProcess 始终有效。
    if unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut t) } == 0 {
        return Err(last_error());
    }
    Handle::new(t)
}

pub fn current_identity() -> WinResult<Identity> {
    let t = process_token(TOKEN_QUERY)?;
    identity_of(t.0)
}

// ---------------- 安全描述符 ----------------

pub struct SecurityDescriptor(Local);

impl SecurityDescriptor {
    pub fn from_sddl(sddl: &str) -> WinResult<Self> {
        let w = wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: 输入为以 0 结尾的 SDDL，输出由 LocalAlloc 分配。
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        } == 0
        {
            return Err(last_error());
        }
        Ok(Self(Local(sd)))
    }

    pub fn dacl_sddl(&self) -> WinResult<String> {
        sd_to_dacl_sddl(self.0.0)
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: 0,
        }
    }
}

fn sd_to_dacl_sddl(sd: PSECURITY_DESCRIPTOR) -> WinResult<String> {
    let mut out: *mut u16 = null_mut();
    // SAFETY: sd 为有效安全描述符。
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut out,
            null_mut(),
        )
    } == 0
    {
        return Err(last_error());
    }
    let _g = Local(out.cast());
    Ok(pwstr_to_string(out))
}

pub fn handle_dacl_sddl(h: &Handle) -> WinResult<String> {
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: 句柄有效，只请求 DACL。
    let rc = unsafe {
        GetSecurityInfo(
            h.0,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(rc);
    }
    let _g = Local(sd);
    sd_to_dacl_sddl(sd)
}

pub fn path_dacl_sddl(path: &Path) -> WinResult<String> {
    let w = wide_path(path);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: 路径以 0 结尾，只请求 DACL。
    let rc = unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(rc);
    }
    let _g = Local(sd);
    sd_to_dacl_sddl(sd)
}

// ---------------- 命名管道 ----------------

pub struct PipeOptions<'a> {
    pub first_instance: bool,
    pub reject_remote: bool,
    pub max_instances: u32,
    pub sd: Option<&'a SecurityDescriptor>,
}

pub fn create_pipe(name: &str, o: &PipeOptions<'_>) -> WinResult<Handle> {
    let w = wide(name);
    let mut open_mode = PIPE_ACCESS_DUPLEX;
    if o.first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let mut pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT;
    if o.reject_remote {
        pipe_mode |= PIPE_REJECT_REMOTE_CLIENTS;
    }
    let sa = o.sd.map(SecurityDescriptor::attributes);
    let sa_ptr = sa.as_ref().map_or(null(), |s| s as *const _);
    // SAFETY: 名称以 0 结尾；sa 在调用期间有效。
    let h = unsafe {
        CreateNamedPipeW(
            w.as_ptr(),
            open_mode,
            pipe_mode,
            o.max_instances,
            4096,
            4096,
            0,
            sa_ptr,
        )
    };
    Handle::new(h)
}

/// 客户端以最小权限打开：读 + 写数据，不请求 GENERIC_WRITE。
pub fn open_pipe_client(name: &str) -> WinResult<Handle> {
    let w = wide(name);
    // SAFETY: 名称以 0 结尾。
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ | FILE_WRITE_DATA,
            0,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    Handle::new(h)
}

fn until_ready<T>(
    deadline: Instant,
    mut attempt: impl FnMut() -> WinResult<Option<T>>,
) -> WinResult<T> {
    while Instant::now() < deadline {
        if let Some(value) = attempt()? {
            return Ok(value);
        }
        std::thread::sleep(
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(5)),
        );
    }
    Err(ERROR_TIMEOUT)
}

pub fn connect_pipe(h: &Handle, deadline: Instant) -> WinResult<()> {
    until_ready(deadline, || {
        // SAFETY: 同步句柄，不使用 OVERLAPPED。
        if unsafe { ConnectNamedPipe(h.0, null_mut()) } != 0 {
            return Ok(None);
        }
        match last_error() {
            ERROR_PIPE_CONNECTED => Ok(Some(())),
            ERROR_PIPE_LISTENING => Ok(None),
            error => Err(error),
        }
    })
}

pub fn write_all(h: &Handle, data: &[u8]) -> WinResult<()> {
    let mut n = 0u32;
    // SAFETY: 缓冲区有效。
    if unsafe { WriteFile(h.0, data.as_ptr(), data.len() as u32, &mut n, null_mut()) } == 0 {
        return Err(last_error());
    }
    if n as usize == data.len() {
        Ok(())
    } else {
        Err(ERROR_WRITE_FAULT)
    }
}

fn read_chunk(h: &Handle, buf: &mut [u8]) -> WinResult<usize> {
    let mut read = 0u32;
    // SAFETY: 缓冲区剩余部分有效。
    if unsafe {
        ReadFile(
            h.0,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut read,
            null_mut(),
        )
    } == 0
    {
        Err(last_error())
    } else if read == 0 {
        Err(ERROR_BROKEN_PIPE)
    } else {
        Ok(read as usize)
    }
}

pub fn read_exact(h: &Handle, buf: &mut [u8], deadline: Option<Instant>) -> WinResult<()> {
    let mut offset = 0;
    while offset < buf.len() {
        offset += match deadline {
            Some(deadline) => until_ready(deadline, || match read_chunk(h, &mut buf[offset..]) {
                Err(ERROR_NO_DATA) => Ok(None),
                other => other.map(Some),
            })?,
            None => read_chunk(h, &mut buf[offset..])?,
        };
    }
    Ok(())
}

pub struct PeerInfo {
    pub pid: u32,
    pub session_id: u32,
    pub identity: Identity,
}

struct RevertOnDrop;

impl Drop for RevertOnDrop {
    fn drop(&mut self) {
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

pub fn peer_info(server: &Handle) -> WinResult<PeerInfo> {
    let mut pid = 0u32;
    let mut sess = 0u32;
    // SAFETY: 已连接的服务端句柄。
    if unsafe { GetNamedPipeClientProcessId(server.0, &mut pid) } == 0 {
        return Err(last_error());
    }
    // SAFETY: 同上。
    if unsafe { GetNamedPipeClientSessionId(server.0, &mut sess) } == 0 {
        return Err(last_error());
    }
    // SAFETY: 模拟客户端后读取线程令牌，随后无论成败都恢复自身身份。
    let token = unsafe {
        if ImpersonateNamedPipeClient(server.0) == 0 {
            return Err(last_error());
        }
        let _revert = RevertOnDrop;
        let mut token = null_mut();
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) == 0 {
            return Err(last_error());
        }
        Handle::new(token)?
    };
    Ok(PeerInfo {
        pid,
        session_id: sess,
        identity: identity_of(token.0)?,
    })
}

/// 在当前线程上模拟「去掉登录 SID」的受限令牌（登录 SID 变为仅拒绝），
/// 近似另一登录会话中的同一用户；返回闭包结果后恢复自身身份。
pub fn with_logon_sid_disabled<R>(f: impl FnOnce() -> R) -> WinResult<R> {
    let t =
        process_token(TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_IMPERSONATE)?;
    let groups = token_info(t.0, TokenGroups)?;
    let logon = logon_sid_attr(&groups).ok_or(0u32)?;
    let disable = [SID_AND_ATTRIBUTES {
        Sid: logon.Sid,
        Attributes: 0,
    }];
    let mut restricted: HANDLE = null_mut();
    // SAFETY: 基于自身令牌创建受限令牌，禁用列表来自同一令牌。
    if unsafe {
        CreateRestrictedToken(
            t.0,
            0,
            1,
            disable.as_ptr(),
            0,
            null(),
            0,
            null(),
            &mut restricted,
        )
    } == 0
    {
        return Err(last_error());
    }
    let restricted = Handle::new(restricted)?;
    let mut imp: HANDLE = null_mut();
    // SAFETY: 复制为模拟令牌。
    if unsafe { DuplicateToken(restricted.0, SecurityImpersonation, &mut imp) } == 0 {
        return Err(last_error());
    }
    let imp = Handle::new(imp)?;
    // SAFETY: 为当前线程设置模拟令牌，闭包结束后 RevertToSelf。
    if unsafe { SetThreadToken(null(), imp.0) } == 0 {
        return Err(last_error());
    }
    let _revert = RevertOnDrop;
    Ok(f())
}

// ---------------- 目录 ----------------

pub fn create_dir(path: &Path, sd: &SecurityDescriptor) -> WinResult<()> {
    let w = wide_path(path);
    let sa = sd.attributes();
    // SAFETY: 路径以 0 结尾；sa 有效。
    if unsafe { CreateDirectoryW(w.as_ptr(), &sa) } == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}
