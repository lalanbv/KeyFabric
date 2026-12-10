//! Linux 时间源探针。合同见 KeyFabric/Docs/27-runtime-lifecycle-contract.md §2：
//! 优先候选为含 suspend 的 CLOCK_BOOTTIME，须与不含 suspend 的 CLOCK_MONOTONIC 区分。

use std::cmp::Ordering;
use std::fs;
use std::time::Instant;

use crate::linux::{self, Clock};
use crate::report::Report;

const CLOCKS: [(&str, &str, Clock); 5] = [
    ("boottime", "CLOCK_BOOTTIME", Clock::Boottime),
    (
        "monotonic",
        "CLOCK_MONOTONIC (std::time::Instant)",
        Clock::Monotonic,
    ),
    ("monotonic_raw", "CLOCK_MONOTONIC_RAW", Clock::MonotonicRaw),
    (
        "monotonic_coarse",
        "CLOCK_MONOTONIC_COARSE",
        Clock::MonotonicCoarse,
    ),
    ("wall", "CLOCK_REALTIME（墙钟，仅作对照）", Clock::Realtime),
];

/// 与 Windows 探针相同：至少读这么多次，粗粒度时钟继续读到足够变化或达到时限。
const READS: usize = 200_000;
const MIN_CHANGES: usize = 20;
const MAX_SECS: f64 = 1.0;

pub fn resolution(r: &mut Report) {
    r.section("时间源：分辨率、单调性与读取开销（单进程连续读取）");
    for (id, api, clock) in CLOCKS {
        let res = match linux::resolution_ns(clock) {
            Ok(ns) => format!("clock_getres {ns} ns"),
            Err(e) => format!("clock_getres 失败：{e}"),
        };
        let mut prev = match linux::now_ns(clock) {
            Ok(v) => v,
            Err(e) => {
                let detail = format!("{api}：读取失败 {e}");
                if id == "boottime" {
                    r.fail("clock.boottime.available", detail);
                } else {
                    r.info(&format!("clock.{id}"), detail);
                }
                continue;
            }
        };
        let start = Instant::now();
        let (mut min_step, mut max_step) = (u64::MAX, 0_u64);
        let (mut backwards, mut changes, mut reads, mut errors) =
            (0_usize, 0_usize, 0_usize, 0_usize);
        while reads < READS || (changes < MIN_CHANGES && start.elapsed().as_secs_f64() < MAX_SECS) {
            reads += 1;
            let Ok(v) = linux::now_ns(clock) else {
                errors += 1;
                continue;
            };
            match v.cmp(&prev) {
                Ordering::Less => backwards += 1,
                Ordering::Greater => {
                    changes += 1;
                    min_step = min_step.min(v - prev);
                    max_step = max_step.max(v - prev);
                }
                Ordering::Equal => {}
            }
            prev = v;
        }
        let ns_per_read = start.elapsed().as_nanos() as f64 / reads as f64;
        let step = if changes == 0 {
            "读取期间未变化".to_string()
        } else {
            format!("最小步进 {min_step} ns，最大步进 {max_step} ns，变化 {changes} 次")
        };
        let detail = format!(
            "{api}：{res}，{step}，倒退 {backwards} 次，读错 {errors} 次，约 {ns_per_read:.0} ns/次"
        );
        if id == "wall" {
            r.info(&format!("clock.{id}"), detail);
        } else {
            r.check(
                &format!("clock.{id}.monotonic"),
                backwards == 0 && errors == 0,
                detail,
            );
        }
    }

    match linux::read_invalid_clock() {
        Err(e) => r.pass(
            "clock.read_failure",
            format!("无效时钟 ID 返回错误（{e}）；读失败可被检测，不会静默给值"),
        ),
        Ok(v) => r.fail("clock.read_failure", format!("无效时钟 ID 竟返回 {v} ns")),
    }

    match (
        linux::now_ns(Clock::Boottime),
        linux::now_ns(Clock::Monotonic),
    ) {
        (Ok(boot), Ok(mono)) => r.info(
            "since_boot.sleep_bias",
            format!(
                "BOOTTIME − MONOTONIC = {:.3} s（开机以来计入 BOOTTIME 而未计入 MONOTONIC 的累计 suspend；为 0 表示开机后未挂起）",
                boot.saturating_sub(mono) as f64 / 1e9
            ),
        ),
        _ => r.info("since_boot.sleep_bias", "无法同时读取 BOOTTIME 与 MONOTONIC"),
    }
    match fs::read_to_string("/proc/self/timens_offsets") {
        Ok(t) => r.info(
            "namespace.time_offsets",
            format!(
                "{}（非零表示处于带偏移的 time namespace，BOOTTIME/MONOTONIC 与宿主不同基准）",
                t.split_whitespace().collect::<Vec<_>>().join(" ")
            ),
        ),
        Err(_) => r.info(
            "namespace.time_offsets",
            "无 /proc/self/timens_offsets（内核未启用 time namespace）",
        ),
    }
}

const MARK_HEADER: &str = "kf06-time-mark-linux-v1";

struct Mark {
    boot_id: String,
    boottime: u64,
    monotonic: u64,
    monotonic_raw: u64,
    wall: u64,
}

fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn sample() -> std::io::Result<Mark> {
    Ok(Mark {
        boot_id: boot_id(),
        boottime: linux::now_ns(Clock::Boottime)?,
        monotonic: linux::now_ns(Clock::Monotonic)?,
        monotonic_raw: linux::now_ns(Clock::MonotonicRaw)?,
        wall: linux::now_ns(Clock::Realtime)?,
    })
}

fn encode(m: &Mark) -> String {
    format!(
        "{MARK_HEADER}\nboot_id={}\nboottime={}\nmonotonic={}\nmonotonic_raw={}\nwall={}\n",
        m.boot_id, m.boottime, m.monotonic, m.monotonic_raw, m.wall
    )
}

fn decode(text: &str) -> Option<Mark> {
    let mut lines = text.lines();
    if lines.next()? != MARK_HEADER {
        return None;
    }
    let mut get = |k: &str| -> Option<String> {
        lines
            .next()?
            .strip_prefix(&format!("{k}="))
            .map(str::to_string)
    };
    Some(Mark {
        boot_id: get("boot_id")?,
        boottime: get("boottime")?.parse().ok()?,
        monotonic: get("monotonic")?.parse().ok()?,
        monotonic_raw: get("monotonic_raw")?.parse().ok()?,
        wall: get("wall")?.parse().ok()?,
    })
}

pub fn mark(r: &mut Report, path: &str) {
    r.section("时间源：记录挂起前样本");
    let m = match sample() {
        Ok(m) => m,
        Err(e) => return r.fail("time.mark", format!("读取时钟失败：{e}")),
    };
    match fs::write(path, encode(&m)) {
        Ok(()) => r.pass(
            "time.mark",
            format!("已写入 {path}。现在挂起（systemctl suspend）至少 60 秒，唤醒后运行 time compare {path}"),
        ),
        Err(e) => r.fail("time.mark", format!("无法写入 {path}: {e}")),
    }
}

pub fn compare(r: &mut Report, path: &str) {
    r.section("时间源：挂起前后经过时间对比");
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => return r.fail("time.compare.read", format!("无法读取 {path}: {e}")),
    };
    let Some(a) = decode(&text) else {
        return r.fail("time.compare.read", "标记文件格式不符");
    };
    let b = match sample() {
        Ok(m) => m,
        Err(e) => return r.fail("time.compare.sample", format!("读取时钟失败：{e}")),
    };
    if a.boot_id != b.boot_id {
        return r.fail(
            "time.compare.boot_id",
            "boot_id 不同：两次记录之间系统已重启，单调时钟不可比",
        );
    }
    let ms = |x: u64, y: u64| (y as i128 - x as i128) as f64 / 1e6;
    let wall = ms(a.wall, b.wall);
    let boot = ms(a.boottime, b.boottime);
    let mono = ms(a.monotonic, b.monotonic);
    let raw = ms(a.monotonic_raw, b.monotonic_raw);
    let sleep = boot - mono;
    for (id, v) in [
        ("wall", wall),
        ("boottime", boot),
        ("monotonic", mono),
        ("monotonic_raw", raw),
    ] {
        r.info(&format!("delta.{id}"), format!("{v:.1} ms"));
    }
    r.info(
        "delta.sleep_estimate",
        format!("BOOTTIME − MONOTONIC = {sleep:.1} ms"),
    );
    for (id, v) in [
        ("boottime", boot),
        ("monotonic", mono),
        ("monotonic_raw", raw),
    ] {
        r.info(
            &format!("deviation.{id}"),
            format!("{:+.1} ms（相对墙钟，正值表示多计）", v - wall),
        );
    }
    if sleep < 5_000.0 {
        r.manual(
            "time.sleep_observed",
            "两次记录之间未检测到 ≥5 s 的 suspend；本次只能作为无挂起对照。请 mark 后挂起至少 60 秒再 compare",
        );
        return;
    }
    r.pass(
        "time.sleep_observed",
        format!("检测到约 {:.1} s 的 suspend", sleep / 1000.0),
    );
    // 墙钟可能被 NTP 调整，容差与 Windows 探针相同：2 s 或 0.5% 中较大者。
    let tol = (wall.abs() * 0.005).max(2_000.0);
    r.check(
        "time.boottime.includes_sleep",
        (boot - wall).abs() <= tol,
        format!("CLOCK_BOOTTIME 差值 {boot:.1} ms，墙钟 {wall:.1} ms，容差 ±{tol:.0} ms（合同候选：须含 suspend）"),
    );
    r.check(
        "time.monotonic.excludes_sleep",
        (mono - (wall - sleep)).abs() <= tol,
        format!(
            "CLOCK_MONOTONIC 差值 {mono:.1} ms，比墙钟少约 {:.1} ms（不含 suspend，不可替代；std::time::Instant 同此）",
            wall - mono
        ),
    );
}
