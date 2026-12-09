//! KF-05 allocation round: counts heap allocations one operation at a time.
//! Latency is measured by `perf_latency`, a separate binary without the
//! counting allocator. Subject: the stand-in slot, not KeyNexus.
//!
//! cargo run --manifest-path Tests/runtime/Cargo.toml --locked --release --example perf_alloc

use std::process::ExitCode;
use std::sync::Barrier;

use keynexus_runtime_check::alloc_count::{self, CountingAllocator, GateCount};
use keynexus_runtime_check::cli::Args;
use keynexus_runtime_check::environment::Environment;
use keynexus_runtime_check::stand_in::{KEY_CAPACITY, Scenario, admit_and_clear};

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

const CONTROL_OPS: u64 = 100;

struct Settings {
    ops: u64,
    warmup: u64,
    threads: usize,
    per_thread: u64,
}

fn settings(args: &Args) -> Result<Settings, String> {
    args.check_known(
        &["--quick"],
        &["--ops", "--warmup", "--threads", "--per-thread"],
    )?;
    let quick = args.flag("--quick");
    let pick = |full: usize, small: usize| if quick { small } else { full };
    let as_u64 = |count: usize| u64::try_from(count).map_err(|_| "取值过大".to_owned());
    Ok(Settings {
        ops: as_u64(args.count("--ops", pick(100_000, 1_000))?)?,
        warmup: as_u64(args.count("--warmup", pick(1_000, 100))?)?,
        threads: args.count("--threads", 8)?,
        per_thread: as_u64(args.count("--per-thread", pick(20_000, 500))?)?,
    })
}

fn row(name: &str, threads: usize, result: &GateCount, verdict: &str) {
    let first = result
        .first_offending_op
        .map_or_else(|| "—".to_owned(), |index| index.to_string());
    println!(
        "| {name} | {threads} | {} | {} | {} | {first} | {} | {} | {} | {} | {verdict} |",
        result.ops,
        result.ops_with_allocations,
        result.max_allocations_per_op,
        result.total.alloc,
        result.total.alloc_zeroed,
        result.total.realloc,
        result.total.dealloc,
    );
}

fn contended(settings: &Settings) -> GateCount {
    let slot = Scenario::Admit256.prepare();
    let expected = Scenario::Admit256.expected();
    let barrier = Barrier::new(settings.threads);
    let (slot, barrier) = (&slot, &barrier);
    let mut merged = GateCount::default();
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..settings.threads)
            .map(|_| {
                scope.spawn(move || {
                    let mut out = vec![0_u8; KEY_CAPACITY];
                    barrier.wait();
                    alloc_count::count_per_op(settings.warmup, settings.per_thread, || {
                        admit_and_clear(slot, &mut out, expected);
                    })
                })
            })
            .collect();
        for worker in workers {
            merged.merge(&worker.join().expect("counting thread panicked"));
        }
    });
    merged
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

    println!("# KF-05 零堆分配计数（标定对象，非 KeyNexus）\n");
    for line in environment.report_lines() {
        println!("{line}");
    }
    println!(
        "- 预热：每线程 {} 次，不计入；每次操作单独计数，按线程归属\n",
        settings.warmup
    );

    if !alloc_count::counter_installed() {
        eprintln!("计数分配器未生效，结果无效");
        return ExitCode::FAILURE;
    }

    println!(
        "| 场景 | 线程 | 计量次数 | 含分配的次数 | 单次最多 | 首次出现 | alloc | alloc_zeroed | realloc | dealloc | 结论 |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|---|");

    let mut subject_passes = true;
    let mut out = vec![0_u8; KEY_CAPACITY];
    for scenario in Scenario::ALL {
        let slot = scenario.prepare();
        let expected = scenario.expected();
        let result = alloc_count::count_per_op(settings.warmup, settings.ops, || {
            admit_and_clear(&slot, &mut out, expected);
        });
        let passes = result.passes();
        subject_passes &= passes;
        row(
            scenario.name(),
            1,
            &result,
            if passes { "0 分配" } else { "有分配" },
        );
    }

    let result = contended(&settings);
    let passes = result.passes();
    subject_passes &= passes;
    row(
        "admit-256 同 slot 竞争",
        settings.threads,
        &result,
        if passes { "0 分配" } else { "有分配" },
    );

    // Negative control: one allocation per operation must be seen every time.
    let control = alloc_count::count_per_op(0, CONTROL_OPS, || {
        drop(std::hint::black_box(Vec::<u8>::with_capacity(16)));
    });
    let control_detected = control.ops_with_allocations == CONTROL_OPS;
    row(
        "对照：每次分配一次",
        1,
        &control,
        if control_detected {
            "已检出"
        } else {
            "漏检"
        },
    );

    println!();
    if !control_detected {
        println!("结论：计数方法漏检，本次结果无效。");
        return ExitCode::FAILURE;
    }
    if subject_passes {
        println!("结论：标定对象各场景逐次 0 分配；计数方法可用。不代表 KeyNexus 已达标。");
        ExitCode::SUCCESS
    } else {
        println!("结论：标定对象出现分配，先排查支架或标定对象。");
        ExitCode::FAILURE
    }
}
