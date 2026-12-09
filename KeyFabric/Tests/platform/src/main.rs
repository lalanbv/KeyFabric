//! KF-06 平台证据探针（Windows x64 首批）。
//!
//! 只使用合成数据，不处理真实凭证，不是生产 transport。各项判定对应的合同：
//! - 时间源：KeyFabric/Docs/27-runtime-lifecycle-contract.md §2
//! - 端点与身份：KeyFabric/Docs/04-protocol.md §1、05-security.md「配对与平台约束」
//!
//! 用法见 README.md。退出码：0 全部 PASS（MANUAL 项另行人工完成），1 有 FAIL，2 参数或平台不支持。

#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(windows)]
mod pipe;
// 非 Windows 目前只有不支持提示，报告方法尚未使用。
#[cfg_attr(not(windows), allow(dead_code))]
mod report;
#[cfg(windows)]
mod rundir;
#[cfg(windows)]
mod time;
#[cfg(windows)]
mod win;

use std::process::ExitCode;

const USAGE: &str = "用法: keyfabric-platform-probe <all | env | time resolution | time mark <文件> | time compare <文件> | pipe | rundir>";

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
    {
        // CPUID.1:ECX[31] = hypervisor present
        // SAFETY: x86_64 上 CPUID 指令始终可用。Rust 1.85 要求 unsafe，较新版本已改为安全函数。
        #[allow(unused_unsafe)]
        let ecx = unsafe { std::arch::x86_64::__cpuid(1) }.ecx;
        r.info(
            "hypervisor_bit",
            if ecx & (1 << 31) != 0 {
                "1（运行在虚拟化环境或启用了 VBS/Hyper-V 的宿主）"
            } else {
                "0"
            },
        );
    }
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

#[cfg(not(windows))]
fn dispatch(_: &[String], _: &mut report::Report) -> Option<i32> {
    eprintln!(
        "当前只实现了 Windows x64 探针；Linux（Unix socket、SO_PEERCRED、CLOCK_BOOTTIME）待补。"
    );
    Some(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut r = report::Report::default();
    match dispatch(&args, &mut r) {
        Some(code) => {
            if args.first().map(String::as_str) != Some("pipe-client") {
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
