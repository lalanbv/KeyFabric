//! Linux 运行目录与 Unix socket 探针。合同见 05-security.md「配对与平台约束」：
//! 经验证的 `$XDG_RUNTIME_DIR/keyfabric`，目录 0700、候选 0600；基于路径的 Unix socket
//! 与 SO_PEERCRED；不用 abstract socket，不以通用临时目录降级。端点名见 04-protocol.md §1。
//!
//! 为不触碰真实的 `keyfabric` 目录，探针在验证过的 `$XDG_RUNTIME_DIR` 下另建
//! `kf06-probe-<随机>/keyfabric` 同构树，结束时删除；`$XDG_RUNTIME_DIR` 不合格时改在
//! 临时目录模拟，并标明这不是合同允许的位置。

use std::fs::{self, DirBuilder, File};
use std::io::{self, ErrorKind, Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::child;
use crate::linux;
use crate::lower_hex;
use crate::report::Report;
use crate::scratch::ScratchDir;

const PING: &[u8; 8] = b"kf06ping";
const PONG: &[u8; 8] = b"kf06pong";
const PEER_TIMEOUT: Duration = Duration::from_secs(10);

fn random_hex<const N: usize>() -> io::Result<String> {
    let mut bytes = [0_u8; N];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(lower_hex(&bytes))
}

fn mode(path: &Path) -> io::Result<u32> {
    Ok(fs::symlink_metadata(path)?.mode() & 0o7777)
}

/// 合同前提：`$XDG_RUNTIME_DIR` 存在、是目录而非符号链接、归当前 UID、组和其他用户无权限。
fn validate_xdg(r: &mut Report) -> Option<PathBuf> {
    let Some(raw) = std::env::var_os("XDG_RUNTIME_DIR") else {
        r.info(
            "xdg_runtime_dir",
            "未设置。宿主须拒绝启用外部控制，不能以临时目录降级",
        );
        return None;
    };
    let path = PathBuf::from(raw);
    let problem = match fs::symlink_metadata(&path) {
        Err(e) => Some(format!("无法 lstat：{e}")),
        Ok(m) if m.file_type().is_symlink() => Some("是符号链接".to_string()),
        Ok(m) if !m.is_dir() => Some("不是目录".to_string()),
        Ok(m) if m.uid() != linux::uid() => {
            Some(format!("属主 UID {} ≠ 当前 {}", m.uid(), linux::uid()))
        }
        Ok(m) if m.mode() & 0o077 != 0 => {
            Some(format!("权限 {:o} 对组或其他用户开放", m.mode() & 0o7777))
        }
        Ok(_) => None,
    };
    let shown = path.display();
    match problem {
        None => {
            r.pass(
                "xdg_runtime_dir",
                format!(
                    "{shown}（目录、非链接、属当前 UID、权限 {:o}）",
                    mode(&path).unwrap_or(0)
                ),
            );
            Some(path)
        }
        Some(p) => {
            r.info(
                "xdg_runtime_dir",
                format!("{shown} 不满足合同前提：{p}。宿主须拒绝启用外部控制"),
            );
            None
        }
    }
}

/// 建立 `<base>/keyfabric`（0700）与其下的 `sock/`（0700），返回 (base, keyfabric)。
fn make_tree(r: &mut Report, xdg: Option<&Path>) -> Option<(ScratchDir, PathBuf)> {
    let tag = match random_hex::<8>() {
        Ok(t) => t,
        Err(e) => {
            r.fail("rundir.random", format!("{e}"));
            return None;
        }
    };
    let parent = match xdg {
        Some(p) => p.to_path_buf(),
        None => {
            r.info(
                "rundir.location",
                "以下在临时目录模拟同构树，仅用于观察权限行为；合同不允许生产使用此位置",
            );
            std::env::temp_dir()
        }
    };
    let base = parent.join(format!("kf06-probe-{tag}"));
    let scratch = match ScratchDir::create(base) {
        Ok(scratch) => scratch,
        Err(error) => {
            r.fail("rundir.scratch", format!("临时目录创建失败：{error}"));
            return None;
        }
    };
    let kf = scratch.path().join("keyfabric");
    let mut b = DirBuilder::new();
    b.recursive(true).mode(0o700);
    if let Err(e) = b.create(kf.join("sock")) {
        r.fail("rundir.create", format!("{}: {e}", kf.display()));
        scratch.finish(r, "rundir.cleanup");
        return None;
    }
    Some((scratch, kf))
}

pub fn run_rundir(r: &mut Report) {
    r.section("运行目录：$XDG_RUNTIME_DIR/keyfabric 的归属、权限与链接");
    r.info(
        "identity.self",
        format!(
            "uid={} euid={} gid={} umask={:03o}",
            linux::uid(),
            linux::euid(),
            linux::gid(),
            linux::current_umask()
        ),
    );
    let xdg = validate_xdg(r);
    let Some((scratch, kf)) = make_tree(r, xdg.as_deref()) else {
        return;
    };
    let base = scratch.path();
    for dir in [&kf, &kf.join("sock")] {
        let ok = fs::symlink_metadata(dir)
            .map(|m| m.is_dir() && m.uid() == linux::uid() && m.mode() & 0o7777 == 0o700)
            .unwrap_or(false);
        r.check(
            "rundir.mode_0700",
            ok,
            format!(
                "{}：权限 {:o}，属当前 UID（mode 0700 创建，umask 不能放宽）",
                dir.strip_prefix(base).unwrap_or(dir).display(),
                mode(dir).unwrap_or(0)
            ),
        );
    }

    match linux::open_dir_nofollow(&kf) {
        Ok(fd) => {
            let meta = File::from(fd).metadata();
            r.check(
                "rundir.open_handle",
                meta.map(|m| m.uid() == linux::uid() && m.mode() & 0o077 == 0)
                    .unwrap_or(false),
                "以 O_DIRECTORY|O_NOFOLLOW 打开后经 fstat 核对属主与权限（按句柄，不按路径重查）",
            );
        }
        Err(e) => r.fail("rundir.open_handle", format!("{e}")),
    }

    let link = base.join("link-to-keyfabric");
    match symlink(&kf, &link) {
        Ok(()) => {
            match linux::open_dir_nofollow(&link) {
                Err(e) => r.pass(
                    "rundir.symlink_rejected",
                    format!("最后一级为符号链接时 O_NOFOLLOW 打开失败（{e}）"),
                ),
                Ok(_) => r.fail("rundir.symlink_rejected", "符号链接被跟随"),
            }
            r.info(
                "rundir.symlink_intermediate",
                match linux::open_dir_nofollow(&link.join("sock")) {
                    Ok(_) => {
                        "中间分量为符号链接时 O_NOFOLLOW 仍会跟随：实现须从受信目录逐级 openat"
                    }
                    Err(_) => "中间分量为符号链接时打开失败",
                },
            );
        }
        Err(e) => r.info("rundir.symlink_rejected", format!("无法创建符号链接：{e}")),
    }
    scratch.finish(r, "rundir.cleanup");
}

fn time_left(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(ErrorKind::TimedOut.into());
    }
    Ok(left)
}

fn accept_until(listener: &UnixListener, deadline: Instant) -> io::Result<UnixStream> {
    listener.set_nonblocking(true)?;
    loop {
        match listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false)?;
                return Ok(s);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(time_left(deadline)?.min(Duration::from_millis(10)));
            }
            Err(e) => return Err(e),
        }
    }
}

/// 截止覆盖整段数据，对方逐字节发送不能延长。
fn read_until(stream: &mut UnixStream, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        stream.set_read_timeout(Some(time_left(deadline)?))?;
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => filled += n,
            Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn run_sock(r: &mut Report) {
    r.section("Unix socket：端点、权限、抢占与对端身份");
    let xdg = validate_xdg(r);
    let Some((scratch, kf)) = make_tree(r, xdg.as_deref()) else {
        return;
    };
    sock_cases(r, &kf);
    scratch.finish(r, "rundir.cleanup");
}

fn bind_checked<Listener>(
    path: &Path,
    bind: impl FnOnce(&Path) -> io::Result<Listener>,
) -> io::Result<Listener> {
    if path.as_os_str().len() >= linux::sun_path_capacity() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Unix socket 路径（含终止 NUL）超过 sun_path 容量",
        ));
    }
    bind(path)
}

fn sock_cases(r: &mut Report, kf: &Path) {
    let hex = match random_hex::<16>() {
        Ok(h) => h,
        Err(e) => return r.fail("endpoint.random", format!("{e}")),
    };
    let path = kf.join("sock").join(format!("{hex}.sock"));
    let len = path.as_os_str().len();
    let cap = linux::sun_path_capacity();
    let endpoint = format!(
        "sock/<32 位小写十六进制>.sock；本次路径 {len} 字节，sun_path 容量 {cap}（含 NUL），余量 {}",
        cap.saturating_sub(len + 1)
    );
    let listener = match bind_checked(&path, |path| UnixListener::bind(path)) {
        Ok(l) => l,
        Err(e) => return r.fail("sock.bind", format!("{endpoint}；{e}")),
    };
    r.pass("endpoint.name", endpoint);
    let bound_mode = mode(&path).unwrap_or(0);
    r.info(
        "sock.mode_after_bind",
        format!("{bound_mode:o}（由 umask 决定；父目录 0700 已阻止其他 UID 访问）"),
    );
    if let Err(error) = fs::set_permissions(&path, fs::Permissions::from_mode(0o600)) {
        return r.fail("sock.mode_0600", format!("chmod 0600 失败：{error}"));
    }
    match mode(&path) {
        Ok(0o600) => r.pass("sock.mode_0600", "bind 后 chmod 0600，回读为 0600"),
        Ok(actual) => return r.fail("sock.mode_0600", format!("回读为 {actual:04o}，应为 0600")),
        Err(error) => return r.fail("sock.mode_0600", format!("回读失败：{error}")),
    }

    match UnixListener::bind(&path) {
        Err(e) if e.kind() == ErrorKind::AddrInUse => r.pass(
            "squat.second_bind",
            "同一路径再次 bind 失败（EADDRINUSE），不会覆盖已有端点",
        ),
        Err(e) => r.pass("squat.second_bind", format!("再次 bind 失败：{e}")),
        Ok(_) => r.fail("squat.second_bind", "同一路径再次 bind 成功"),
    }
    let squatted = kf.join("sock").join(format!("{}.sock", "0".repeat(32)));
    if fs::write(&squatted, b"").is_ok() {
        match UnixListener::bind(&squatted) {
            Err(e) => r.pass(
                "squat.pre_created_name",
                format!(
                    "名称已被普通文件占用时 bind 失败（{e}）；宿主可检测并拒绝启动，不删除未知文件"
                ),
            ),
            Ok(_) => r.fail("squat.pre_created_name", "占用名称上 bind 成功"),
        }
    }
    let stale = kf.join("sock").join(format!("{}.sock", "f".repeat(32)));
    if let Ok(l) = UnixListener::bind(&stale) {
        drop(l);
        let refused = matches!(UnixStream::connect(&stale), Err(e) if e.kind() == ErrorKind::ConnectionRefused);
        r.info(
            "squat.stale_socket",
            format!(
                "监听关闭后 socket 文件仍在；连接{}。这只说明无人监听，不能证明是本实例的旧对象（合同：不能证明则保留并忽略）",
                if refused { "被拒绝（ECONNREFUSED）" } else { "结果异常" }
            ),
        );
        r.check(
            "squat.stale_not_rebound",
            UnixListener::bind(&stale).is_err(),
            "残留 socket 文件上直接 bind 失败，须由宿主自行证明归属后才清理",
        );
    }

    peer_same_uid(r, &listener, &path);
    peer_other_uid(r, &path);

    match SocketAddr::from_abstract_name(format!("keyfabric-probe-{hex}").as_bytes())
        .and_then(|a| UnixListener::bind_addr(&a))
    {
        Ok(_) => r.info(
            "sock.abstract",
            "abstract socket 可直接创建，不对应任何文件、不受目录权限约束；合同禁止使用",
        ),
        Err(e) => r.info("sock.abstract", format!("abstract socket 创建失败：{e}")),
    }
    r.manual(
        "sock.same_uid_sessions",
        "同 UID 的两个登录会话无法靠目录权限隔离（合同：以用户为发现边界，逐实例配对）；需第二个交互会话验证",
    );
}

fn peer_same_uid(r: &mut Report, listener: &UnixListener, path: &Path) {
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => return r.fail("peer.spawn", format!("{e}")),
    };
    match Command::new(exe)
        .arg("sock-client")
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => {
            // 失败已写入报告。
            let _ = serve_child(r, listener, child, Instant::now() + PEER_TIMEOUT);
        }
        Err(e) => r.fail("peer.spawn", format!("{e}")),
    }
}

/// 一次往返依次经过的阶段。到达某一阶段表示之前的阶段都已成功。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Accept,
    Credential,
    Read,
    Write,
    Exit,
}

impl Stage {
    fn failed(self, error: impl Into<io::Error>) -> PeerFailure {
        PeerFailure {
            stage: self,
            error: error.into(),
        }
    }
}

/// 失败的阶段与原错误。
#[derive(Debug)]
struct PeerFailure {
    stage: Stage,
    error: io::Error,
}

impl PeerFailure {
    fn report(&self, r: &mut Report) {
        let (id, what) = match self.stage {
            Stage::Accept => ("peer.accept", "接受连接"),
            Stage::Credential => ("peer.cred_before_read", "核对对端凭据"),
            Stage::Read => ("peer.roundtrip", "读取合成 ping"),
            Stage::Write => ("peer.roundtrip", "写回合成 pong"),
            Stage::Exit => ("peer.roundtrip", "等待客户端正常退出"),
        };
        r.fail(id, format!("{what}失败：{}", self.error));
    }
}

/// 接受 `child` 的连接并完成一次 ping/pong。连接、核对、收发和等待退出共用一个截止；
/// 失败时只报告原因，再终止并回收子进程。
fn serve_child(
    r: &mut Report,
    listener: &UnixListener,
    mut child: Child,
    deadline: Instant,
) -> Result<(), PeerFailure> {
    let result = exchange_with(r, listener, child.id(), deadline).and_then(|()| {
        let status = child::wait(&mut child, deadline).map_err(|e| Stage::Exit.failed(e))?;
        if status.success() {
            Ok(())
        } else {
            Err(Stage::Exit.failed(io::Error::other(format!("客户端退出 {status}"))))
        }
    });
    match &result {
        Ok(()) => r.pass(
            "peer.roundtrip",
            "同 UID 子进程完成一次合成 ping/pong 并退出",
        ),
        Err(failure) => {
            failure.report(r);
            child::stop(&mut child, r);
        }
    }
    result
}

fn exchange_with(
    r: &mut Report,
    listener: &UnixListener,
    child_pid: u32,
    deadline: Instant,
) -> Result<(), PeerFailure> {
    let mut stream = accept_until(listener, deadline).map_err(|e| Stage::Accept.failed(e))?;
    // 读首帧之前就核对：Linux 在 connect 时记录凭据。
    let c = linux::peer_cred(&stream).map_err(|e| Stage::Credential.failed(e))?;
    let detail = format!(
        "读首帧前 SO_PEERCRED：pid {}（子进程 {child_pid}）、uid {}、gid {}。凭据取自 connect 时刻，PID 可被复用，不作认证",
        c.pid, c.uid, c.gid
    );
    if u32::try_from(c.pid) != Ok(child_pid) || c.uid != linux::uid() || c.gid != linux::gid() {
        return Err(Stage::Credential.failed(io::Error::other(detail)));
    }
    r.pass("peer.cred_before_read", detail);
    let mut buf = [0_u8; 8];
    read_until(&mut stream, &mut buf, deadline).map_err(|e| Stage::Read.failed(e))?;
    if &buf != PING {
        return Err(Stage::Read.failed(ErrorKind::InvalidData));
    }
    time_left(deadline)
        .and_then(|left| stream.set_write_timeout(Some(left)))
        .and_then(|()| stream.write_all(PONG))
        .map_err(|e| Stage::Write.failed(e))
}

/// 有免密 sudo 时以 nobody 身份运行客户端，确认其他 UID 被 0700 目录挡在 connect 之前。
fn peer_other_uid(r: &mut Report, path: &Path) {
    let sudo_ok = Command::new("sudo")
        .args(["-n", "-u", "nobody", "true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !sudo_ok {
        return r.manual(
            "peer.other_uid_denied",
            "无免密 sudo，需以另一 UID 手动连接验证（预期 EACCES）",
        );
    }
    // 先把二进制复制到所有人可读执行的位置，避免 nobody 因家目录权限无法执行。
    let Ok(exe) = std::env::current_exe() else {
        return r.manual("peer.other_uid_denied", "无法定位探针二进制");
    };
    let Ok(tag) = random_hex::<8>() else {
        return r.manual("peer.other_uid_denied", "无法生成临时名");
    };
    let base = Path::new("/tmp").join(format!("kf06-client-{tag}"));
    let scratch = match ScratchDir::create(base) {
        Ok(scratch) => scratch,
        Err(error) => {
            return r.manual(
                "peer.other_uid_denied",
                format!("无法创建客户端临时目录：{error}"),
            );
        }
    };
    let copy = scratch.path().join("client");
    let prepared = stage_peer_client(&exe, &copy)
        .and_then(|()| fs::set_permissions(scratch.path(), fs::Permissions::from_mode(0o711)));
    if let Err(e) = prepared {
        scratch.finish(r, "peer.client_cleanup");
        return r.manual("peer.other_uid_denied", format!("无法准备客户端副本：{e}"));
    }
    let out = Command::new("sudo")
        .args(["-n", "-u", "nobody"])
        .arg(&copy)
        .arg("sock-client")
        .arg(path)
        .stderr(Stdio::null())
        .output();
    scratch.finish(r, "peer.client_cleanup");
    let text = out
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    if text.starts_with("connect-error PermissionDenied") {
        r.pass(
            "peer.other_uid_denied",
            format!("nobody 连接被拒绝（{text}）：0700 目录在 connect 前阻止其他 UID"),
        );
    } else if text == "connected" || text.starts_with("pong") {
        r.fail("peer.other_uid_denied", format!("nobody 连接成功：{text}"));
    } else {
        r.manual(
            "peer.other_uid_denied",
            format!("nobody 客户端未给出可判定结果：{text:?}"),
        );
    }
}

fn stage_peer_client(source: &Path, destination: &Path) -> io::Result<()> {
    let mut source = File::open(source)?;
    let mut destination = File::options()
        .write(true)
        .create_new(true)
        .open(destination)?;
    io::copy(&mut source, &mut destination)?;
    destination.set_permissions(fs::Permissions::from_mode(0o755))
}

/// 子进程客户端：连接、发送合成 ping，打印结果供父进程判定。
pub fn client(path: &str) -> i32 {
    match UnixStream::connect(path) {
        Ok(mut s) => {
            let _ = s.set_read_timeout(Some(PEER_TIMEOUT));
            let mut buf = [0_u8; 8];
            if s.write_all(PING).is_ok() && s.read_exact(&mut buf).is_ok() && &buf == PONG {
                println!("pong");
                0
            } else {
                println!("connected");
                2
            }
        }
        Err(e) => {
            println!(
                "connect-error {:?} {}",
                e.kind(),
                e.raw_os_error().unwrap_or(0)
            );
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    #[test]
    fn socket_path_limit_counts_raw_bytes_and_reserves_the_nul_before_bind() {
        let capacity = linux::sun_path_capacity();
        let mut bytes = vec![0x80; capacity - 1];
        let path = Path::new(OsStr::from_bytes(&bytes));
        assert_eq!(
            bind_checked(path, |path| Ok(path.as_os_str().len())).unwrap(),
            capacity - 1
        );

        bytes.push(b'x');
        let path = Path::new(OsStr::from_bytes(&bytes));
        let error = bind_checked::<()>(path, |_| panic!("must not bind an overlong socket path"))
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }

    const MODE: &str = "KF06_TEST_CLIENT";
    const SOCKET: &str = "KF06_TEST_SOCKET";

    #[test]
    #[ignore = "every_outcome_of_the_peer_ends_and_leaves_no_child 的子进程"]
    fn peer_client() {
        let (Ok(mode), Ok(path)) = (std::env::var(MODE), std::env::var(SOCKET)) else {
            return;
        };
        let _open = match &*mode {
            "answers" => return assert_eq!(client(&path), 0),
            // 收妥回复，但不退出。
            "lingers" => {
                assert_eq!(client(&path), 0);
                None
            }
            "silent" => Some(UnixStream::connect(&path).unwrap()),
            "partial" => {
                let mut stream = UnixStream::connect(&path).unwrap();
                stream.write_all(&PING[..3]).unwrap();
                Some(stream)
            }
            _ => None,
        };
        // 远长于测试的期限；由父进程终止。
        std::thread::sleep(Duration::from_secs(60));
    }

    #[test]
    fn every_outcome_of_the_peer_ends_and_leaves_no_child() {
        let base = std::env::temp_dir().join(format!("kf06-{}", random_hex::<8>().unwrap()));
        let scratch = ScratchDir::create(base).unwrap();
        // 超时的阶段说明之前各段都已成功：读取超时表示已接受连接且凭据正确，
        // 退出超时表示往返已完成。
        for (mode, limit, timed_out) in [
            ("absent", Duration::from_secs(1), Some(Stage::Accept)),
            ("silent", Duration::from_secs(2), Some(Stage::Read)),
            ("partial", Duration::from_secs(2), Some(Stage::Read)),
            ("lingers", Duration::from_secs(2), Some(Stage::Exit)),
            ("answers", PEER_TIMEOUT, None),
        ] {
            let path = scratch.path().join(format!("{mode}.sock"));
            let listener = UnixListener::bind(&path).unwrap();
            let child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "unix::tests::peer_client", "--ignored"])
                .env(MODE, mode)
                .env(SOCKET, &path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let pid = child.id();
            let mut report = Report::default();
            let start = Instant::now();
            let result = serve_child(&mut report, &listener, child, start + limit);
            let took = start.elapsed();
            assert!(took < limit + Duration::from_secs(3), "{mode}: {took:?}");
            assert_eq!(took >= limit, timed_out.is_some(), "{mode}: {took:?}");
            assert_eq!(
                result.map_err(|failure| (failure.stage, failure.error.kind())),
                timed_out.map_or(Ok(()), |stage| Err((stage, ErrorKind::TimedOut))),
                "{mode}"
            );
            assert_eq!(
                report.failures(),
                usize::from(timed_out.is_some()),
                "{mode}"
            );
            // 未回收的子进程在这里仍会以僵尸状态出现。
            assert!(!Path::new(&format!("/proc/{pid}")).exists(), "{mode}");
        }
        let mut report = Report::default();
        scratch.finish(&mut report, "test.cleanup");
        assert_eq!(report.failures(), 0);
    }
}
