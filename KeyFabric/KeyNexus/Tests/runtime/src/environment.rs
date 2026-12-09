//! Run conditions printed with every report (`Docs/07`: toolchain, CPU, OS,
//! build). Collected before measuring; fields the process cannot see
//! reliably are left for the operator to fill in.

use std::process::Command;

pub struct Environment {
    pub os: &'static str,
    pub arch: &'static str,
    pub cpu: String,
    pub logical_cpus: usize,
    /// `rustc -V` on the current `PATH` (or `$RUSTC`) at run time, which may
    /// differ from the compiler that built this binary under an override.
    pub rustc: String,
    pub debug_assertions: bool,
}

impl Environment {
    pub fn collect() -> Self {
        Self {
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            cpu: cpu_name().unwrap_or_else(|| "未知".to_owned()),
            logical_cpus: std::thread::available_parallelism().map_or(0, usize::from),
            rustc: rustc_version().unwrap_or_else(|| "未知".to_owned()),
            debug_assertions: cfg!(debug_assertions),
        }
    }

    /// Markdown lines for the report header, ending with the manual fields.
    pub fn report_lines(&self) -> Vec<String> {
        let build = if self.debug_assertions {
            "调试构建（debug_assertions 开启）：结果不得作为基线"
        } else {
            "release（debug_assertions 关闭）"
        };
        vec![
            format!("- 系统：{} / {}", self.os, self.arch),
            format!("- CPU：{}（逻辑处理器 {}）", self.cpu, self.logical_cpus),
            format!("- 工具链（运行时 `rustc -V`）：{}", self.rustc),
            format!("- 构建：{build}"),
            "- 需手工记录：电源计划与频率策略、后台负载、是否固定核心、虚拟化".to_owned(),
        ]
    }
}

fn first_line(output: std::process::Output) -> Option<String> {
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let line = text.lines().next()?.trim();
    (!line.is_empty()).then(|| line.to_owned())
}

fn rustc_version() -> Option<String> {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    first_line(Command::new(rustc).arg("-V").output().ok()?)
}

#[cfg(windows)]
fn cpu_name() -> Option<String> {
    let output = Command::new("reg")
        .args([
            "query",
            r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            "/v",
            "ProcessorNameString",
        ])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let from_registry = text
        .lines()
        .find_map(|line| line.split_once("REG_SZ"))
        .map(|(_, value)| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    from_registry.or_else(|| std::env::var("PROCESSOR_IDENTIFIER").ok())
}

#[cfg(target_os = "linux")]
fn cpu_name() -> Option<String> {
    let text = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    text.lines()
        .find_map(|line| line.strip_prefix("model name"))
        .and_then(|rest| rest.split_once(':'))
        .map(|(_, value)| value.trim().to_owned())
}

#[cfg(target_os = "macos")]
fn cpu_name() -> Option<String> {
    first_line(
        Command::new("sysctl")
            .args(["-n", "machdep.cpu.brand_string"])
            .output()
            .ok()?,
    )
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn cpu_name() -> Option<String> {
    None
}
