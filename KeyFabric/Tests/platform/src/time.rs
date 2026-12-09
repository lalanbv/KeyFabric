//! 时间源探针。合同见 KeyFabric/Docs/27-runtime-lifecycle-contract.md §2：
//! Windows 优先候选为含睡眠偏差的 QueryInterruptTimePrecise。

use std::cmp::Ordering;
use std::fs;
use std::time::Instant;

use crate::report::Report;
use crate::win;

/// 单个时钟：名称、是否预期含睡眠、读取函数（统一换算为 100 ns）。
struct Clock {
    id: &'static str,
    api: &'static str,
    read: fn() -> u64,
}

fn qpc_100ns() -> u64 {
    let f = win::qpc_frequency() as u128;
    (win::qpc() as u128 * 10_000_000 / f) as u64
}

fn clocks() -> [Clock; 7] {
    [
        Clock {
            id: "interrupt_precise",
            api: "QueryInterruptTimePrecise",
            read: win::interrupt_precise,
        },
        Clock {
            id: "interrupt",
            api: "QueryInterruptTime",
            read: win::interrupt,
        },
        Clock {
            id: "unbiased_precise",
            api: "QueryUnbiasedInterruptTimePrecise",
            read: win::unbiased_precise,
        },
        Clock {
            id: "unbiased",
            api: "QueryUnbiasedInterruptTime",
            read: win::unbiased,
        },
        Clock {
            id: "tick64",
            api: "GetTickCount64 (ms)",
            read: || win::tick64() * 10_000,
        },
        Clock {
            id: "qpc",
            api: "QueryPerformanceCounter (std::time::Instant)",
            read: qpc_100ns,
        },
        Clock {
            id: "wall",
            api: "GetSystemTimePreciseAsFileTime（墙钟，仅作对照）",
            read: win::wall,
        },
    ]
}

/// 每个时钟至少读取这么多次；粗粒度时钟继续读到观察到 MIN_CHANGES 次变化或达到 MAX_SECS。
const READS: usize = 200_000;
const MIN_CHANGES: usize = 20;
const MAX_SECS: f64 = 1.0;

/// 分辨率、单调性、读取开销。
pub fn resolution(r: &mut Report) {
    r.section("时间源：分辨率、单调性与读取开销（单进程连续读取）");
    r.info("qpc_frequency", format!("{} Hz", win::qpc_frequency()));
    for c in clocks() {
        let start = Instant::now();
        let mut prev = (c.read)();
        let mut min_step = u64::MAX;
        let mut max_step = 0u64;
        let mut backwards = 0usize;
        let mut changes = 0usize;
        let mut reads = 0usize;
        while reads < READS || (changes < MIN_CHANGES && start.elapsed().as_secs_f64() < MAX_SECS) {
            let v = (c.read)();
            reads += 1;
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
            format!(
                "最小步进 {} ns，最大步进 {} ns，变化 {changes} 次",
                min_step * 100,
                max_step * 100
            )
        };
        let detail = format!(
            "{}：{step}，倒退 {backwards} 次，约 {ns_per_read:.0} ns/次",
            c.api
        );
        if c.id == "wall" {
            r.info(&format!("clock.{}", c.id), detail);
        } else {
            r.check(&format!("clock.{}.monotonic", c.id), backwards == 0, detail);
        }
    }
    let s = win::sample_all();
    let biased = s.interrupt_precise.saturating_sub(s.unbiased_precise);
    r.info(
        "since_boot.sleep_bias",
        format!(
            "interrupt − unbiased = {:.3} s（开机以来计入 interrupt time 而未计入 unbiased 的累计挂起时长；为 0 表示开机后未睡眠，或二者都不计睡眠）",
            biased as f64 / 1e7
        ),
    );
}

fn encode(s: &win::ClockSample) -> String {
    format!(
        "kf06-time-mark-v1\ninterrupt_precise={}\ninterrupt={}\nunbiased_precise={}\nunbiased={}\ntick64_ms={}\nqpc={}\nqpc_frequency={}\nwall_filetime={}\n",
        s.interrupt_precise,
        s.interrupt,
        s.unbiased_precise,
        s.unbiased,
        s.tick64,
        s.qpc,
        win::qpc_frequency(),
        s.wall
    )
}

fn decode(text: &str) -> Option<(win::ClockSample, i64)> {
    let mut lines = text.lines();
    if lines.next()? != "kf06-time-mark-v1" {
        return None;
    }
    let mut get = |k: &str| -> Option<String> {
        let line = lines.next()?;
        line.strip_prefix(&format!("{k}=")).map(str::to_string)
    };
    let s = win::ClockSample {
        interrupt_precise: get("interrupt_precise")?.parse().ok()?,
        interrupt: get("interrupt")?.parse().ok()?,
        unbiased_precise: get("unbiased_precise")?.parse().ok()?,
        unbiased: get("unbiased")?.parse().ok()?,
        tick64: get("tick64_ms")?.parse().ok()?,
        qpc: get("qpc")?.parse().ok()?,
        wall: 0,
    };
    let freq: i64 = get("qpc_frequency")?.parse().ok()?;
    let wall: u64 = get("wall_filetime")?.parse().ok()?;
    Some((win::ClockSample { wall, ..s }, freq))
}

pub fn mark(r: &mut Report, path: &str) {
    r.section("时间源：记录睡眠前样本");
    let s = win::sample_all();
    match fs::write(path, encode(&s)) {
        Ok(()) => r.pass(
            "time.mark",
            format!(
                "已写入 {path}。现在让电脑睡眠（或休眠）至少 60 秒，唤醒后运行 time compare {path}"
            ),
        ),
        Err(e) => r.fail("time.mark", format!("无法写入 {path}: {e}")),
    }
}

pub fn compare(r: &mut Report, path: &str) {
    r.section("时间源：睡眠前后经过时间对比");
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => return r.fail("time.compare.read", format!("无法读取 {path}: {e}")),
    };
    let Some((a, freq)) = decode(&text) else {
        return r.fail("time.compare.read", "标记文件格式不符");
    };
    if freq != win::qpc_frequency() {
        r.info(
            "qpc_frequency.changed",
            "QPC 频率与标记时不同（可能已重启），QPC 差值不可比",
        );
    }
    let b = win::sample_all();
    let ms = |x: u64, y: u64| (y as i128 - x as i128) as f64 / 10_000.0;
    let wall = ms(a.wall, b.wall);
    let ip = ms(a.interrupt_precise, b.interrupt_precise);
    let i = ms(a.interrupt, b.interrupt);
    let up = ms(a.unbiased_precise, b.unbiased_precise);
    let u = ms(a.unbiased, b.unbiased);
    let tick = (b.tick64 as i128 - a.tick64 as i128) as f64;
    let qpc = (b.qpc as i128 - a.qpc as i128) as f64 * 1000.0 / freq as f64;
    let sleep = ip - up;

    for (id, v) in [
        ("wall", wall),
        ("interrupt_precise", ip),
        ("interrupt", i),
        ("unbiased_precise", up),
        ("unbiased", u),
        ("tick64", tick),
        ("qpc", qpc),
    ] {
        r.info(&format!("delta.{id}"), format!("{v:.1} ms"));
    }
    r.info(
        "delta.sleep_estimate",
        format!("interrupt_precise − unbiased_precise = {sleep:.1} ms"),
    );
    // 各时钟相对墙钟的偏差：用于估计挂起恢复后的可信误差，而非仅判断是否含睡眠。
    for (id, v) in [
        ("interrupt_precise", ip),
        ("interrupt", i),
        ("tick64", tick),
        ("qpc", qpc),
    ] {
        r.info(
            &format!("deviation.{id}"),
            format!("{:+.1} ms（相对墙钟，正值表示多计）", v - wall),
        );
    }

    if sleep < 5_000.0 {
        r.manual(
            "time.sleep_observed",
            "两次记录之间未检测到 ≥5 s 的挂起；本次只能作为无睡眠对照。请 mark 后让电脑睡眠或休眠至少 60 秒再 compare",
        );
        return;
    }
    r.pass(
        "time.sleep_observed",
        format!("检测到约 {:.1} s 的挂起", sleep / 1000.0),
    );
    // 墙钟可能被 NTP/用户调整，容差取 2 s 或 0.5% 中较大者。
    let tol = (wall.abs() * 0.005).max(2_000.0);
    let near = |v: f64| (v - wall).abs() <= tol;
    r.check(
        "time.interrupt_precise.includes_sleep",
        near(ip),
        format!("QueryInterruptTimePrecise 差值 {ip:.1} ms，墙钟 {wall:.1} ms，容差 ±{tol:.0} ms（合同候选：须含睡眠）"),
    );
    r.check(
        "time.unbiased.excludes_sleep",
        (up - (wall - sleep)).abs() <= tol,
        format!("QueryUnbiasedInterruptTimePrecise 差值 {up:.1} ms，比墙钟少约 {:.1} ms（合同：不可替代）", wall - up),
    );
    r.info(
        "time.tick64.includes_sleep",
        format!(
            "GetTickCount64 差值 {tick:.0} ms，与墙钟{}",
            if near(tick) {
                "一致（含睡眠）"
            } else {
                "不一致"
            }
        ),
    );
    let qpc_kind = if near(qpc) {
        "含睡眠"
    } else if (qpc - up).abs() <= tol {
        "不含睡眠"
    } else if qpc > up && qpc - wall > 0.0 {
        "含睡眠但超出墙钟"
    } else {
        "无法归类"
    };
    r.info(
        "time.qpc.includes_sleep",
        format!(
            "QPC / std::time::Instant 差值 {qpc:.1} ms，{qpc_kind}（Rust 不保证 Instant 是否计入挂起，本机实测仅供参考）"
        ),
    );
}
