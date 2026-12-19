//! KF-06 平台证据探针（Windows x64、Linux x64）。
//!
//! 只使用合成数据，不处理真实凭证，不是生产 transport。各项判定对应的合同：
//! - 时间源：KeyFabric/Docs/27-runtime-lifecycle-contract.md §2
//! - 端点与身份：KeyFabric/Docs/04-protocol.md §1、05-security.md「配对与平台约束」
//!
//! FFI 只在 `win.rs`（Windows）与 `linux.rs`（Linux）中。
//!
//! 用法见 README.md。退出码：0 全部 PASS（MANUAL 项另行人工完成），1 有 FAIL，2 参数或平台不支持。

#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(any(windows, target_os = "linux"))]
mod child;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod pipe;
// 不支持的平台只有提示，报告方法未使用。
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
mod report;
#[cfg(windows)]
mod rundir;
#[cfg(any(windows, target_os = "linux"))]
mod scratch;
#[cfg(windows)]
mod time;
#[cfg(target_os = "linux")]
mod time_linux;
#[cfg(target_os = "linux")]
mod unix;
#[cfg(windows)]
mod win;

use std::process::ExitCode;

#[cfg(any(windows, target_os = "linux"))]
fn lower_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}

#[cfg(not(target_os = "linux"))]
const USAGE: &str = "用法: keyfabric-platform-probe <all | env | time resolution | time mark <文件> | time compare <文件> | pipe | rundir>";
#[cfg(target_os = "linux")]
const USAGE: &str = "用法: keyfabric-platform-probe <all | env | time resolution | time mark <文件> | time compare <文件> | sock | rundir>";

/// CPUID.1:ECX[31]：是否运行在 hypervisor 之下。
#[cfg(all(target_arch = "x86_64", any(windows, target_os = "linux")))]
fn hypervisor_bit() -> &'static str {
    // SAFETY: x86_64 上 CPUID 指令始终可用。Rust 1.85 要求 unsafe，较新版本已改为安全函数。
    #[allow(unused_unsafe)]
    let ecx = unsafe { std::arch::x86_64::__cpuid(1) }.ecx;
    if ecx & (1 << 31) != 0 {
        "1（运行在虚拟化环境或启用了 VBS/Hyper-V 的宿主）"
    } else {
        "0"
    }
}

#[cfg(windows)]
fn env_info(r: &mut report::Report) {
    use std::process::Command;
    r.section("环境");
    let run = |cmd: &str, args: &[&str]| {
        Command::new(cmd)
            .args(args)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_else(|e| format!("无法运行：{e}"))
    };
    r.info("os", run("cmd", &["/C", "ver"]));
    r.info("arch", std::env::consts::ARCH);
    #[cfg(target_arch = "x86_64")]
    r.info("hypervisor_bit", hypervisor_bit());
    let sleep = run("powercfg", &["/a"]);
    for line in sleep.lines().filter(|l| !l.trim().is_empty()).take(14) {
        r.info("powercfg /a", line.trim());
    }
}

#[cfg(windows)]
fn dispatch(args: &[String], r: &mut report::Report) -> Option<i32> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["pipe-client", name] => return Some(pipe::client(name)),
        ["all"] => {
            env_info(r);
            time::resolution(r);
            pipe::run(r);
            rundir::run(r);
        }
        ["env"] => env_info(r),
        ["time", "resolution"] => time::resolution(r),
        ["time", "mark", path] => time::mark(r, path),
        ["time", "compare", path] => time::compare(r, path),
        ["pipe"] => pipe::run(r),
        ["rundir"] => rundir::run(r),
        _ => return None,
    }
    Some(if r.failures() == 0 { 0 } else { 1 })
}

#[cfg(target_os = "linux")]
fn env_info(r: &mut report::Report) {
    use std::fs;
    r.section("环境");
    let read = |p: &str| fs::read_to_string(p).map(|s| s.trim().to_string());
    let pretty = read("/etc/os-release")
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("PRETTY_NAME="))
                .map(|v| v.trim_matches('"').to_string())
        })
        .unwrap_or_else(|| "未知".to_string());
    r.info("os", pretty);
    r.info(
        "kernel",
        read("/proc/sys/kernel/osrelease").unwrap_or_else(|e| format!("读取失败：{e}")),
    );
    r.info("arch", std::env::consts::ARCH);
    #[cfg(target_arch = "x86_64")]
    r.info("hypervisor_bit", hypervisor_bit());
    let virt = std::process::Command::new("systemd-detect-virt")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|_| "命令不可用".to_string());
    r.info("systemd-detect-virt", virt);
    let containers: Vec<&str> = ["/.dockerenv", "/run/.containerenv"]
        .into_iter()
        .filter(|p| std::path::Path::new(p).exists())
        .collect();
    r.info(
        "container_marker",
        if containers.is_empty() {
            "未发现 /.dockerenv、/run/.containerenv".to_string()
        } else {
            containers.join(", ")
        },
    );
    r.info(
        "namespace.uid_map",
        read("/proc/self/uid_map")
            .map(|t| {
                let joined = t.split_whitespace().collect::<Vec<_>>().join(" ");
                if joined == "0 0 4294967295" {
                    format!("{joined}（初始 user namespace）")
                } else {
                    format!("{joined}（非初始 user namespace：SO_PEERCRED 的 UID 按此映射）")
                }
            })
            .unwrap_or_else(|e| format!("读取失败：{e}")),
    );
    for (id, p) in [
        ("power.state", "/sys/power/state"),
        ("power.mem_sleep", "/sys/power/mem_sleep"),
    ] {
        r.info(id, read(p).unwrap_or_else(|e| format!("不可读：{e}")));
    }
}

#[cfg(target_os = "linux")]
fn dispatch(args: &[String], r: &mut report::Report) -> Option<i32> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["sock-client", path] => return Some(unix::client(path)),
        ["all"] => {
            env_info(r);
            time_linux::resolution(r);
            unix::run_sock(r);
            unix::run_rundir(r);
        }
        ["env"] => env_info(r),
        ["time", "resolution"] => time_linux::resolution(r),
        ["time", "mark", path] => time_linux::mark(r, path),
        ["time", "compare", path] => time_linux::compare(r, path),
        ["sock"] => unix::run_sock(r),
        ["rundir"] => unix::run_rundir(r),
        _ => return None,
    }
    Some(if r.failures() == 0 { 0 } else { 1 })
}

#[cfg(not(any(windows, target_os = "linux")))]
fn dispatch(_: &[String], _: &mut report::Report) -> Option<i32> {
    eprintln!("当前只实现了 Windows x64 与 Linux x64 探针。");
    Some(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut r = report::Report::default();
    match dispatch(&args, &mut r) {
        Some(code) => {
            if !matches!(
                args.first().map(String::as_str),
                Some("pipe-client" | "sock-client")
            ) {
                println!("\n结果：{} 项 FAIL", r.failures());
            }
            ExitCode::from(code as u8)
        }
        None => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
