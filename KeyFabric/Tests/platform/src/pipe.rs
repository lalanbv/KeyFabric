//! 命名管道探针。合同见 04-protocol.md §1（端点名）与 05-security.md「配对与平台约束」：
//! 显式 DACL、登录 SID、PIPE_REJECT_REMOTE_CLIENTS，核验对端 OS 身份，客户端不请求 GENERIC_WRITE。

use std::io;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_DATA, ERROR_TIMEOUT};

use crate::lower_hex;
use crate::report::Report;
use crate::win::{self, PipeOptions, SecurityDescriptor};

const PING: &[u8; 8] = b"kf06ping";
const PONG: &[u8; 8] = b"kf06pong";
const PEER_TIMEOUT: Duration = Duration::from_secs(5);

fn wait_for_child(child: &mut Child, deadline: Instant) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(remaining.min(Duration::from_millis(5)));
    }
}

fn stop_child(child: &mut Child, report: &mut Report) {
    let kill = child.kill();
    if let Err(error) = wait_for_child(child, Instant::now() + PEER_TIMEOUT) {
        report.fail(
            "peer.cleanup",
            format!("子进程未确认退出：{error}（终止请求 {kill:?}）"),
        );
    }
}

/// 公开主体在 SDDL 中的缩写：Everyone、Anonymous、Authenticated Users、Builtin Users、Interactive。
fn broad_principals(sddl: &str) -> Vec<&'static str> {
    [";WD)", ";AN)", ";AU)", ";BU)", ";IU)"]
        .into_iter()
        .filter(|p| sddl.contains(p))
        .map(|p| match p {
            ";WD)" => "Everyone",
            ";AN)" => "Anonymous",
            ";AU)" => "Authenticated Users",
            ";BU)" => "Users",
            _ => "Interactive",
        })
        .collect()
}

pub fn run(r: &mut Report) {
    r.section("命名管道：端点、DACL、抢占与对端身份");
    let me = match win::current_identity() {
        Ok(id) => id,
        Err(e) => return r.fail("identity.self", format!("读取自身令牌失败：{e}")),
    };
    r.info(
        "identity.self",
        format!(
            "user={} logon={:?} session={}",
            me.user_sid, me.logon_sid, me.session_id
        ),
    );
    let Some(logon) = me.logon_sid.clone() else {
        return r.fail(
            "identity.logon_sid",
            "进程令牌中没有登录 SID，无法按合同构造 DACL",
        );
    };
    r.pass("identity.logon_sid", &logon);

    let id = match win::random_bytes::<16>() {
        Ok(b) => b,
        Err(e) => return r.fail("endpoint.random", format!("BCryptGenRandom 失败：{e:#x}")),
    };
    let name = format!(r"\\.\pipe\keyfabric-{}", lower_hex(&id));
    r.check(
        "endpoint.name",
        name.len() == r"\\.\pipe\keyfabric-".len() + 32,
        &name,
    );

    let sddl = format!("D:P(A;;GA;;;{logon})");
    let sd = match SecurityDescriptor::from_sddl(&sddl) {
        Ok(sd) => sd,
        Err(e) => return r.fail("dacl.build", format!("{sddl}: {e}")),
    };
    let opts = PipeOptions {
        first_instance: true,
        reject_remote: true,
        max_instances: 4,
        sd: Some(&sd),
    };
    let host = match win::create_pipe(&name, &opts) {
        Ok(h) => h,
        Err(e) => {
            return r.fail(
                "pipe.create",
                format!("FIRST_PIPE_INSTANCE + REJECT_REMOTE + 显式 DACL 创建失败：{e}"),
            );
        }
    };
    r.pass(
        "pipe.create",
        "FILE_FLAG_FIRST_PIPE_INSTANCE、PIPE_REJECT_REMOTE_CLIENTS、显式 DACL",
    );

    match win::handle_dacl_sddl(&host) {
        Ok(read) => {
            let broad = broad_principals(&read);
            r.check(
                "dacl.readback",
                read.starts_with("D:P") && read.contains(&logon) && broad.is_empty(),
                format!("{read}（受保护、仅登录 SID、无宽泛主体）"),
            );
        }
        Err(e) => r.fail("dacl.readback", format!("GetSecurityInfo 失败：{e}")),
    }

    // 同名第二个「首实例」：须失败，防止重复监听。
    match win::create_pipe(&name, &opts) {
        Err(ERROR_ACCESS_DENIED) => r.pass(
            "squat.second_first_instance",
            "同名再次以 FIRST_PIPE_INSTANCE 创建被拒绝（ERROR_ACCESS_DENIED）",
        ),
        Err(e) => r.fail(
            "squat.second_first_instance",
            format!("被拒绝但错误码为 {e}，预期 5"),
        ),
        Ok(_) => r.fail("squat.second_first_instance", "同名第二个首实例创建成功"),
    }

    // 攻击者抢先占用名称（默认安全描述符、无首实例标志）；宿主随后创建须失败。
    let squat_id = match win::random_bytes::<16>() {
        Ok(bytes) => bytes,
        Err(error) => return r.fail("squat.random", format!("BCryptGenRandom 失败：{error:#x}")),
    };
    let squat_name = format!(r"\\.\pipe\keyfabric-{}", lower_hex(&squat_id));
    match win::create_pipe(
        &squat_name,
        &PipeOptions {
            first_instance: false,
            reject_remote: false,
            max_instances: 255,
            sd: None,
        },
    ) {
        Ok(squatter) => {
            match win::create_pipe(&squat_name, &opts) {
                Err(e) => r.pass(
                    "squat.pre_created_name",
                    format!("名称已被占用时宿主创建失败（错误 {e}），可检测抢占并拒绝启动监听"),
                ),
                Ok(_) => r.fail(
                    "squat.pre_created_name",
                    "名称被他人先占时宿主仍创建成功，可能连接到抢占者",
                ),
            }
            match win::handle_dacl_sddl(&squatter) {
                Ok(d) => {
                    let broad = broad_principals(&d);
                    let note = if broad.is_empty() {
                        "无宽泛主体".to_string()
                    } else {
                        format!("包含 {}", broad.join("、"))
                    };
                    r.info(
                        "dacl.default",
                        format!("不指定安全描述符时的默认 DACL：{d}（{note}）"),
                    );
                }
                Err(e) => r.info("dacl.default", format!("读取默认 DACL 失败：{e}")),
            }
        }
        Err(e) => r.fail("squat.pre_created_name", format!("无法模拟抢占：{e}")),
    }

    // 跨进程客户端：核验对端 PID、会话、用户与登录 SID。
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return r.fail("peer.spawn", format!("{e}")),
    };
    let mut child = match Command::new(exe)
        .args(["pipe-client", &name])
        .stdout(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return r.fail("peer.spawn", format!("{e}")),
    };
    let child_pid = child.id();
    let deadline = Instant::now() + PEER_TIMEOUT;
    if let Err(e) = win::connect_pipe(&host, deadline) {
        stop_child(&mut child, r);
        return r.fail("peer.connect", format!("ConnectNamedPipe 失败：{e}"));
    }
    r.pass(
        "peer.connect",
        "客户端以 GENERIC_READ | FILE_WRITE_DATA 打开（不请求 GENERIC_WRITE）",
    );
    // Windows 要求先从管道读到数据才能模拟客户端：先验证这一约束，再读首帧。
    const ERROR_CANNOT_IMPERSONATE: u32 = 1368;
    match win::peer_info(&host) {
        Err(ERROR_CANNOT_IMPERSONATE) => r.pass(
            "peer.impersonate_before_read",
            "读到数据前模拟客户端被拒绝（ERROR_CANNOT_IMPERSONATE）：传输层须先读首帧再核验对端令牌",
        ),
        Err(e) => r.info("peer.impersonate_before_read", format!("读数据前模拟返回错误 {e}")),
        Ok(_) => r.info("peer.impersonate_before_read", "读数据前即可模拟客户端"),
    }
    let mut buf = [0u8; 8];
    if let Err(error) = win::read_exact(&host, &mut buf, Some(deadline)) {
        stop_child(&mut child, r);
        return r.fail("peer.read", format!("未收到完整的探测数据：{error}"));
    }
    let verified = match win::peer_info(&host) {
        Ok(p) => {
            r.check(
                "peer.pid",
                p.pid == child_pid,
                format!(
                    "GetNamedPipeClientProcessId = {}，子进程 {child_pid}",
                    p.pid
                ),
            );
            r.check(
                "peer.session",
                p.session_id == me.session_id,
                format!("客户端会话 {}，自身 {}", p.session_id, me.session_id),
            );
            r.check(
                "peer.user_sid",
                p.identity.user_sid == me.user_sid,
                format!("模拟客户端令牌得到 {}", p.identity.user_sid),
            );
            r.check(
                "peer.logon_sid",
                p.identity.logon_sid == me.logon_sid,
                format!("客户端登录 SID {:?}", p.identity.logon_sid),
            );
            p.pid == child_pid
                && p.session_id == me.session_id
                && p.identity.user_sid == me.user_sid
                && p.identity.logon_sid == me.logon_sid
        }
        Err(e) => {
            r.fail("peer.identity", format!("读取对端身份失败：{e}"));
            false
        }
    };
    let sent = if !verified {
        Err(ERROR_ACCESS_DENIED)
    } else if &buf != PING {
        Err(ERROR_INVALID_DATA)
    } else if Instant::now() >= deadline {
        Err(ERROR_TIMEOUT)
    } else {
        win::write_all(&host, PONG)
    };
    if let Err(error) = sent {
        stop_child(&mut child, r);
        return r.fail("peer.roundtrip", format!("未完成安全交接：{error}"));
    }
    let status = match wait_for_child(&mut child, deadline) {
        Ok(status) => status,
        Err(error) => {
            stop_child(&mut child, r);
            return r.fail("peer.roundtrip", format!("等待客户端退出失败：{error}"));
        }
    };
    r.check(
        "peer.roundtrip",
        status.success(),
        format!("8 字节往返：服务端已交接，客户端退出 {status}"),
    );
    if !status.success() {
        return;
    }

    // 去掉登录 SID 的同用户令牌（近似另一登录会话）须被 DACL 拒绝。
    match win::create_pipe(
        &name,
        &PipeOptions {
            first_instance: false,
            ..opts
        },
    ) {
        Ok(_spare) => match win::with_logon_sid_disabled(|| win::open_pipe_client(&name)) {
            Ok(Err(ERROR_ACCESS_DENIED)) => r.pass(
                "dacl.other_logon_denied",
                "同一用户但无本登录 SID 的令牌打开被拒绝（ERROR_ACCESS_DENIED）",
            ),
            Ok(Err(e)) => r.fail(
                "dacl.other_logon_denied",
                format!("被拒绝但错误码为 {e}，预期 5"),
            ),
            Ok(Ok(_)) => r.fail("dacl.other_logon_denied", "去掉登录 SID 后仍能打开管道"),
            Err(e) => r.fail("dacl.other_logon_denied", format!("无法构造受限令牌：{e}")),
        },
        Err(e) => r.fail("dacl.other_logon_denied", format!("无法创建备用实例：{e}")),
    }

    r.manual(
        "remote.reject",
        "PIPE_REJECT_REMOTE_CLIENTS 已设置；从另一台机器经 SMB 打开须被拒绝，需双机环境人工验证",
    );
    r.manual("other_user", "另一 Windows 账户（runas /user:<其他账户>）运行 pipe-client 须被拒绝，需第二个账户人工验证");
    r.manual(
        "other_session",
        "另一交互登录会话（快速切换用户 / RDP）须被拒绝，需人工验证；本探针以受限令牌近似",
    );
}

/// 子进程：连接、发送 PING、等待 PONG。
pub fn client(name: &str) -> i32 {
    let h = match win::open_pipe_client(name) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("pipe-client: open failed {e}");
            return 2;
        }
    };
    let mut buf = [0u8; 8];
    match win::write_all(&h, PING).and_then(|()| win::read_exact(&h, &mut buf, None)) {
        Ok(()) if &buf == PONG => 0,
        Ok(()) => 3,
        Err(e) => {
            eprintln!("pipe-client: io failed {e}");
            4
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_client_and_incomplete_read_report_timeout() {
        let id = win::random_bytes::<16>().unwrap();
        let name = format!(r"\\.\pipe\kf06-test-{}", lower_hex(&id));
        let server = win::create_pipe(
            &name,
            &PipeOptions {
                first_instance: true,
                reject_remote: true,
                max_instances: 1,
                sd: None,
            },
        )
        .unwrap();
        let short = Duration::from_millis(20);
        assert_eq!(
            win::connect_pipe(&server, Instant::now() + short),
            Err(ERROR_TIMEOUT)
        );

        let client = win::open_pipe_client(&name).unwrap();
        win::connect_pipe(&server, Instant::now() + PEER_TIMEOUT).unwrap();
        win::write_all(&client, &PING[..3]).unwrap();
        let mut received = [0; PING.len()];
        assert_eq!(
            win::read_exact(&server, &mut received, Some(Instant::now() + short)),
            Err(ERROR_TIMEOUT)
        );
    }
}
