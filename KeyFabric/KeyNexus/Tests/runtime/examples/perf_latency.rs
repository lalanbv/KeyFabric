//! KF-05 latency rounds: p50/p95/p99/max per independent round, single thread
//! and same-slot contention, plus separate lock-wait rounds. Built without the
//! counting allocator; allocations are counted by `perf_alloc`. Subject: the
//! stand-in slot, not KeyNexus.
//!
//! cargo run --manifest-path Tests/runtime/Cargo.toml --locked --release --example perf_latency

use std::process::ExitCode;
use std::time::Instant;

use keynexus_runtime_check::cli::Args;
use keynexus_runtime_check::environment::Environment;
use keynexus_runtime_check::latency::{self, Summary};
use keynexus_runtime_check::stand_in::{KEY_CAPACITY, Scenario, admit_and_clear, settle};

struct Settings {
    samples: usize,
    rounds: usize,
    warmup: usize,
    threads: usize,
    per_thread: usize,
}

fn settings(args: &Args) -> Result<Settings, String> {
    args.check_known(
        &["--quick"],
        &[
            "--samples",
            "--rounds",
            "--warmup",
            "--threads",
            "--per-thread",
        ],
    )?;
    let quick = args.flag("--quick");
    let pick = |full: usize, small: usize| if quick { small } else { full };
    Ok(Settings {
        samples: args.count("--samples", pick(100_000, 2_000))?,
        rounds: args.count("--rounds", pick(5, 2))?,
        warmup: args.count("--warmup", pick(10_000, 200))?,
        threads: args.count("--threads", 8)?,
        per_thread: args.count("--per-thread", pick(20_000, 500))?,
    })
}

fn table_header() {
    println!("| 场景 | 轮 | 样本 | p50 | p95 | p99 | 最大 |");
    println!("|---|---|---|---|---|---|---|");
}

fn row(name: &str, round: &str, summary: &Summary) {
    println!(
        "| {name} | {round} | {} | {} | {} | {} | {} |",
        summary.samples, summary.p50, summary.p95, summary.p99, summary.max
    );
}

/// Rounds are independent: each prepares a fresh slot and its own samples.
/// The comparison figure is the worst round's p99, not an average of rounds.
fn report_rounds(name: &str, rounds: usize, mut round: impl FnMut() -> Summary) {
    let mut worst_p99 = 0;
    let mut worst_max = 0;
    for index in 1..=rounds {
        let summary = round();
        worst_p99 = worst_p99.max(summary.p99);
        worst_max = worst_max.max(summary.max);
        row(name, &index.to_string(), &summary);
    }
    println!("| {name} | 各轮最差 | — | — | — | {worst_p99} | {worst_max} |");
}

fn single_thread(settings: &Settings, scenario: Scenario) -> Summary {
    let slot = scenario.prepare();
    let expected = scenario.expected();
    let mut out = vec![0_u8; KEY_CAPACITY];
    let mut buf = Vec::with_capacity(settings.samples);
    latency::sample(&mut buf, settings.warmup, settings.samples, || {
        let start = Instant::now();
        admit_and_clear(&slot, &mut out, expected);
        latency::elapsed_ns(start)
    })
    .expect("buffer reserved for the round");
    latency::summarize(&mut buf).expect("round has samples")
}

/// Same-slot contention; `lock_wait` selects the lock-wait measurement in
/// place of whole-operation latency.
fn contended(settings: &Settings, lock_wait: bool) -> Summary {
    let slot = Scenario::Admit256.prepare();
    let expected = Scenario::Admit256.expected();
    let per_thread = latency::sample_contended(
        settings.threads,
        settings.warmup,
        settings.per_thread,
        |_| vec![0_u8; KEY_CAPACITY],
        |out| {
            if lock_wait {
                let (outcome, waited) = slot.admit_into_with_lock_wait(out);
                settle(outcome, expected, out);
                waited
            } else {
                let start = Instant::now();
                admit_and_clear(&slot, out, expected);
                latency::elapsed_ns(start)
            }
        },
    );
    let mut merged: Vec<u64> = per_thread.into_iter().flatten().collect();
    latency::summarize(&mut merged).expect("round has samples")
}

fn main() -> ExitCode {
    let settings = match settings(&Args::from_env()) {
        Ok(settings) => settings,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    let environment = Environment::collect();

    println!("# KF-05 时延轮次（标定对象，非 KeyNexus；单位 ns）\n");
    for line in environment.report_lines() {
        println!("{line}");
    }
    println!(
        "- 每轮预热 {} 次；单线程每轮 {} 个样本，竞争每线程 {} 个；{} 轮独立重建 slot",
        settings.warmup, settings.samples, settings.per_thread, settings.rounds
    );
    println!(
        "- 百分位：最近秩 rank = ceil(p × n)，不插值；「各轮最差」取各轮 p99 与最大值中的最大者\n"
    );

    let floor = latency::timer_floor(settings.warmup, settings.samples).expect("timer samples");
    let granularity = floor.granularity.map_or_else(
        || "未观察到非零读数".to_owned(),
        |tick| format!("{tick} ns"),
    );
    println!(
        "计时下限（空操作的一对 `Instant::now()`；最小非零读数 {granularity}，短于它的操作无法逐次分辨）："
    );
    table_header();
    row("计时下限", "1", &floor.summary);
    println!();

    println!("单线程：");
    table_header();
    for scenario in Scenario::ALL {
        report_rounds(scenario.name(), settings.rounds, || {
            single_thread(&settings, scenario)
        });
    }
    println!();

    println!("同 slot 竞争（{} 线程，合并全部样本）：", settings.threads);
    table_header();
    report_rounds("admit-256 整次", settings.rounds, || {
        contended(&settings, false)
    });
    report_rounds("admit-256 锁等待", settings.rounds, || {
        contended(&settings, true)
    });
    println!();

    if environment.debug_assertions {
        println!("注意：调试构建，以上数字不得作为基线。");
    }
    println!(
        "候选阈值（Docs/07）：≤256 字节单线程 p99 ≤5 μs，8 线程同 slot p99 ≤30 μs。此处仅供对照；标定对象不是 KeyNexus，不据此判定达标。"
    );
    ExitCode::SUCCESS
}
