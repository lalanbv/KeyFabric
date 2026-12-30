//! <summary>单列八读一写时间交集。仅在显式选择的示例中使用，不在准入或写入处添加测点。</summary>

use super::super::window::longest_shortfall;
use super::{
    ExitCode, LatencySummary, READERS, ROUNDS, RoundResult, SAMPLES, Trace, WARMUP, finish,
    measure, publish, summarize,
};

/// <summary>每名读者只计完整落在九方交集内的样本。缺证时长也包含两端没有完整项的区间。</summary>
struct Reader {
    timing: LatencySummary,
    millis: usize,
    short_one_ns: u128,
    short_five_hundred_ns: u128,
}

/// <summary>四组分别为交集读、写完后读、其余读和交集写。整轮读写仍由原表给出。</summary>
struct Window {
    span_ns: u128,
    min_reads: usize,
    groups: [Option<LatencySummary>; 4],
    readers: [Reader; READERS],
}

type Observation = Result<Window, &'static str>;

/// <summary>成功分组与缺证诊断共用九方边界。保留相等或逆序的原时刻。</summary>
fn intersection(traces: &[Trace], samples: usize) -> (super::Instant, super::Instant) {
    let lo = traces.iter().map(|t| t.clock[0].0).max().unwrap();
    let hi = traces.iter().map(|t| t.clock[samples - 1].1).min().unwrap();
    (lo, hi)
}

/// <summary>九方均已退出。禁止在分位数排序后再把时刻与耗时配对。</summary>
fn observe(traces: &[Trace], samples: usize) -> Observation {
    assert_eq!(traces.len(), READERS + 1);
    assert!(samples > 0);
    for trace in traces {
        assert_eq!(trace.clock.len(), samples);
        assert_eq!(trace.ns.len(), samples);
        let mut previous = trace.clock[0].0;
        for (&(start, end), &ns) in trace.clock.iter().zip(&trace.ns) {
            assert!(previous <= start && start <= end, "同一线程的时刻乱序");
            assert_eq!(end.duration_since(start).as_nanos(), u128::from(ns));
            previous = end;
        }
    }
    let (lo, hi) = intersection(traces, samples);
    if lo >= hi {
        return Err("九方时间无正交集");
    }
    let writer_end = traces[READERS].clock[samples - 1].1;

    // 每一方的开始和结束各自单调。只取两端均在 [lo, hi) 内的样本。
    // 若单项横跨整个交集，两个分界可能反序，不能用相减得到见证数。
    let mut cuts = [(0, 0, 0); READERS + 1];
    let mut sizes = [0; 4];
    let mut min_reads = samples;
    for (id, trace) in traces.iter().enumerate() {
        let first = trace.clock.partition_point(|&(s, _)| s < lo);
        let limit = trace.clock.partition_point(|&(_, e)| e < hi);
        if first >= limit {
            return Err(if id == READERS {
                "写者没有窗内完整操作"
            } else {
                "有读者没有窗内完整操作"
            });
        }
        let count = limit - first;
        if id == READERS {
            sizes[3] = count;
            cuts[id] = (first, limit, samples);
        } else {
            let after = trace.clock.partition_point(|&(s, _)| s < writer_end);
            assert!(limit <= after);
            sizes[0] += count;
            sizes[1] += samples - after;
            sizes[2] += first + (after - limit);
            min_reads = min_reads.min(count);
            cuts[id] = (first, limit, after);
        }
    }
    assert_eq!(sizes[..3].iter().sum::<usize>(), READERS * samples);
    // 先得到精确容量再归并。不得对分组的分位数做平均，也不把空组记为零时延。
    let mut bins = sizes.map(Vec::with_capacity);
    let readers = std::array::from_fn(|id| {
        let trace = &traces[id];
        let (first, limit, after) = cuts[id];
        let offset = bins[0].len();
        bins[0].extend_from_slice(&trace.ns[first..limit]);
        bins[1].extend_from_slice(&trace.ns[after..]);
        bins[2].extend_from_slice(&trace.ns[..first]);
        bins[2].extend_from_slice(&trace.ns[limit..after]);

        // 本人的非空片段直接在合池中排序，原时刻和耗时仍按采样顺序一一对应。
        // 之后合池对全部原值重新排序，少数人的长尾即使落在合池 p99 之后也有单列。
        let times = &trace.clock[first..limit];
        let values = &mut bins[0][offset..];
        let timing = summarize(values);
        // 已按耗时升序排列，二分寻找首个达到一毫秒的样本，包含恰好等于阈值的所有项。
        let millis = values.len() - values.partition_point(|&ns| ns < 1_000_000);
        Reader {
            timing,
            millis,
            short_one_ns: longest_shortfall(times, lo, hi, 1),
            short_five_hundred_ns: longest_shortfall(times, lo, hi, 500),
        }
    });
    let (first, limit, _) = cuts[READERS];
    bins[3].extend_from_slice(&traces[READERS].ns[first..limit]);
    for (bin, size) in bins.iter().zip(sizes) {
        assert_eq!(bin.len(), size);
    }
    Ok(Window {
        span_ns: hi.duration_since(lo).as_nanos(),
        min_reads,
        groups: bins.map(|mut bin| (!bin.is_empty()).then(|| summarize(&mut bin))),
        readers,
    })
}

/// <summary>先检查整组时间证据，再由原发布路径核对全部版本。任一条件缺失均禁止输出部分时延表。</summary>
fn publish_window(
    rounds: &[RoundResult],
    windows: &[Observation],
    mut emit: impl FnMut(std::fmt::Arguments<'_>),
) -> ExitCode {
    assert_eq!(rounds.len(), ROUNDS);
    assert_eq!(windows.len(), ROUNDS);
    let mut valid = true;
    for (index, window) in windows.iter().enumerate() {
        if let Err(reason) = window {
            eprintln!("第 {} 轮{reason}", index + 1);
            valid = false;
        }
    }
    if !valid {
        // 同轮若还缺共同提交，保留原诊断中的版本边界。
        super::versions_valid(rounds);
        return ExitCode::FAILURE;
    }
    if publish(rounds, &mut emit) != ExitCode::SUCCESS {
        return ExitCode::FAILURE;
    }
    emit(format_args!(
        "# 九方时间交集对照（ns，含额外时刻存储，不判定发行）"
    ));
    emit(format_args!(
        "| 轮 | 组别 | 跨度 | 窗内每读者最少 | 样本 | p50 | p95 | p99 | 最大 |"
    ));
    emit(format_args!("|---|---|---:|---:|---:|---:|---:|---:|---:|"));
    for (index, observation) in windows.iter().enumerate() {
        let w = observation.as_ref().unwrap();
        let (round, span, min) = (index + 1, w.span_ns, w.min_reads);
        let names = ["交集读", "写完后读", "其余读", "交集写"];
        for (name, group) in names.iter().zip(&w.groups) {
            if let Some(g) = group {
                emit(format_args!(
                    "| {round} | {name} | {span} | {min} | {} | {} | {} | {} | {} |",
                    g.samples, g.p50_ns, g.p95_ns, g.p99_ns, g.max_ns
                ));
            } else {
                emit(format_args!(
                    "| {round} | {name} | {span} | {min} | 0 | — | — | — | — |"
                ));
            }
        }
    }
    // 追加独立表，以角色开头，保留原来两表的数值轮号与列顺序。
    emit(format_args!("# 九方交集逐人读（ns，仅完整项）"));
    emit(format_args!(
        "| 角色 | 轮 | 样本 | p50 | p95 | p99 | 最大 | ≥1ms项 | 不足1项最长 | 不足500项最长 |"
    ));
    emit(format_args!(
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
    ));
    for (index, observation) in windows.iter().enumerate() {
        let window = observation.as_ref().unwrap();
        for (id, reader) in window.readers.iter().enumerate() {
            let g = reader.timing;
            emit(format_args!(
                "| 窗内读{} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                id + 1,
                index + 1,
                g.samples,
                g.p50_ns,
                g.p95_ns,
                g.p99_ns,
                g.max_ns,
                reader.millis,
                reader.short_one_ns,
                reader.short_five_hundred_ns
            ));
        }
    }
    ExitCode::SUCCESS
}

/// <summary>缺证轮的单线程边界。只保存相对时刻、版本和计数，不能由它重建或发布时延分位数。</summary>
struct Progress {
    start_ns: u128,
    end_ns: u128,
    first: u64,
    last: u64,
    starts_before_left: usize,
    ends_before_right: usize,
}

/// <summary>全部轨迹通过顺序和耗时核对后才进入。即使首个读者已经缺证，仍检查余下读者和写者。</summary>
fn progress(traces: &[Trace], samples: usize) -> [Progress; READERS + 1] {
    let origin = traces.iter().map(|t| t.clock[0].0).min().unwrap();
    let (left, right) = intersection(traces, samples);
    std::array::from_fn(|id| {
        let trace = &traces[id];
        Progress {
            start_ns: trace.clock[0].0.duration_since(origin).as_nanos(),
            end_ns: trace.clock[samples - 1].1.duration_since(origin).as_nanos(),
            first: trace.first,
            last: trace.last,
            starts_before_left: trace.clock.partition_point(|&(s, _)| s < left),
            ends_before_right: trace.clock.partition_point(|&(_, e)| e < right),
        }
    })
}

impl Progress {
    /// <summary>只有开始不早于左界、结束严格早于右界才计入。交集为空或跨过两界时不能反向相减。</summary>
    fn complete(&self) -> usize {
        self.ends_before_right
            .saturating_sub(self.starts_before_left)
    }
}

/// <summary>单线程时序、写者连续版本和读者范围均已核对。只检查已保存的首末读，不推断中间读的版本。</summary>
fn check_endpoint_order(traces: &[Trace], samples: usize) {
    let writer = &traces[READERS];
    let base = writer.first - 1;
    let endpoints = traces[..READERS].iter().flat_map(|reader| {
        [
            (reader.first, reader.clock[0]),
            (reader.last, reader.clock[samples - 1]),
        ]
    });
    for (rev, (start, end)) in endpoints.clone() {
        // 从预热版起恰好推进了 k 次写。第 k 次写尚未开始就读到它，或下一次写
        // 已完成才开始读旧版，都与单写者顺序矛盾。时间戳相等时不推定先后。
        let k = usize::try_from(rev - base).expect("版本超出采样范围");
        assert!(
            k == 0 || writer.clock[k - 1].0 <= end,
            "读操作在对应版本写入前已结束"
        );
        assert!(
            k == samples || start <= writer.clock[k].1,
            "读操作在下一版写完后仍读到旧版"
        );
        // 两个读都与同一次写重叠时，上述两项可能都通过。再核对固定的 16 个端点，
        // 已返回新版的读严格早于另一读开始时，后者不能回到旧版。
        for (other, (next_start, _)) in endpoints.clone() {
            assert!(end >= next_start || rev <= other, "读者间版本与时序矛盾");
        }
    }
}

/// <summary>固定轮数全部完成后才输出诊断。失去版本见证的轮次即使九方时间都有证也要保留。</summary>
fn run_group(
    warmup: usize,
    samples: usize,
    mut collect: impl FnMut() -> Vec<Trace>,
    emit: impl FnMut(std::fmt::Arguments<'_>),
    mut diagnostic: impl FnMut(std::fmt::Arguments<'_>),
) -> ExitCode {
    let mut rounds = Vec::with_capacity(ROUNDS);
    let mut windows = Vec::with_capacity(ROUNDS);
    let mut failures = [const { None }; ROUNDS];
    for failure in &mut failures {
        let traces = collect();
        let observation = observe(&traces, samples);
        // finish 会消耗原始轨迹。先用原版本判据决定是否需要保留九方边界。
        let (lower, upper) = super::window(&traces, warmup, samples);
        check_endpoint_order(&traces, samples);
        if observation.is_err() || lower >= upper {
            *failure = Some(progress(&traces, samples));
        }
        windows.push(observation);
        rounds.push(finish(traces, warmup, samples));
    }

    let status = publish_window(&rounds, &windows, emit);
    for (index, failure) in failures.iter().enumerate() {
        if let Some(rows) = failure {
            for (id, p) in rows.iter().enumerate() {
                let role = if id == READERS { "写" } else { "读" };
                diagnostic(format_args!(
                    "九方缺证（ns） 轮={} 序={} 角色={role} 首起={} 末止={} 首版={} 末版={} 左前起={} 右前止={} 完整={}",
                    index + 1,
                    id + 1,
                    p.start_ns,
                    p.end_ns,
                    p.first,
                    p.last,
                    p.starts_before_left,
                    p.ends_before_right,
                    p.complete()
                ));
            }
        }
    }
    status
}

/// <summary>沿用原负载、会合、状态复核和清理。每轮只保留摘要，不补采缺证轮。</summary>
pub(crate) fn report_window() -> ExitCode {
    eprintln!("九方时间交集对照，含额外时刻存储，不判定发行");
    run_group(
        WARMUP,
        SAMPLES,
        || measure::<true>(WARMUP, SAMPLES),
        super::super::print_report_row,
        |line| eprintln!("{line}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::catch_unwind;
    use std::time::{Duration, Instant};

    /// <summary>同一时间轴构造左端相等、右端相等、零时长和写完后才开始的样本。</summary>
    fn fixture() -> Vec<Trace> {
        let base = Instant::now();
        let at = |ns| base + Duration::from_nanos(ns);
        (0..=READERS)
            .map(|id| {
                let writer = id == READERS;
                let times = if writer {
                    [(10, 11), (11, 12), (16, 16), (20, 21), (27, 30)]
                } else {
                    [(0, 10), (10, 11), (14, 18), (20, 30), (30, 50)]
                };
                Trace {
                    first: if writer { 3 } else { 2 },
                    last: 7,
                    ns: times.iter().map(|(s, e)| e - s).collect(),
                    clock: times.map(|(s, e)| (at(s), at(e))).to_vec(),
                }
            })
            .collect()
    }

    /// <summary>交集为 [10, 30)。每位读者只有两项在窗内，恰好从写完开始的末项不能丢失。</summary>
    #[test]
    fn write_window_partitions_preserve_every_read_and_endpoint() {
        let traces = fixture();
        let w = observe(&traces, 5).unwrap();
        assert_eq!((w.span_ns, w.min_reads), (20, 2));
        let values = w.groups.map(|g| {
            let t = g.unwrap();
            (t.samples, t.p50_ns, t.p99_ns, t.max_ns)
        });
        assert_eq!(
            values,
            [
                (16, 1, 4, 4),
                (8, 20, 20, 20),
                (16, 10, 10, 10),
                (4, 1, 1, 1)
            ]
        );
        let original = finish(traces, 1, 5).unwrap();
        assert_eq!(original[READERS + 1].timing.samples, 40);
        assert_eq!(original[READERS + 1].timing.max_ns, 20);
    }

    /// <summary>读者八仅三项完整，全部排在合池 p99 之后。毫秒边界、最短与最长缺证窗均按本人取值。</summary>
    #[test]
    fn write_window_preserves_tail_hidden_by_pool() {
        let mut traces = fixture();
        let base = traces[0].clock[0].0;
        let at = |ns| base + Duration::from_nanos(ns);
        let hi = 10_000_000;
        for (id, trace) in traces.iter_mut().enumerate() {
            trace.clock.clear();
            trace.ns.clear();
            for i in 0..501 {
                let (start, end) = if id == READERS - 1 {
                    match i {
                        0 => (0, 1_000_000),
                        1 => (1_000_000, 1_999_999),
                        2 => (1_999_999, 3_999_999),
                        // 恰好在右端结束的毫秒项不能计入，后续同刻项也在窗外。
                        3 => (3_999_999, hi),
                        _ => (hi, hi),
                    }
                } else if i == 500 {
                    (500, hi)
                } else {
                    (i, i + 1)
                };
                trace.clock.push((at(start), at(end)));
                trace.ns.push(end - start);
            }
        }
        let w = observe(&traces, 501).unwrap();
        let pool = w.groups[0].unwrap();
        assert_eq!(
            (pool.samples, pool.p99_ns, pool.max_ns),
            (3503, 1, 2_000_000)
        );
        assert_eq!(w.min_reads, 3);
        let rare = &w.readers[READERS - 1];
        assert_eq!(rare.timing.samples, 3);
        assert_eq!(
            (rare.timing.p50_ns, rare.timing.p99_ns),
            (1_000_000, 2_000_000)
        );
        assert_eq!(rare.millis, 2);
        assert_eq!(rare.short_one_ns, 8_000_000);
        assert_eq!(rare.short_five_hundred_ns, w.span_ns);
        for regular in &w.readers[..READERS - 1] {
            assert_eq!(regular.timing.samples, 500);
            assert_eq!((regular.timing.max_ns, regular.millis), (1, 0));
            assert_eq!(regular.short_one_ns, w.span_ns - 500);
            assert_eq!(regular.short_five_hundred_ns, w.span_ns - 1);
        }
        // 若个人排序污染原轨迹，原顺序中倒置的前两项会在再次核对时触发不匹配。
        assert!(observe(&traces, 501).is_ok());
    }

    /// <summary>即使全组有共同提交，也要拒绝读者或写者跨过整窗以及没有正交集。</summary>
    #[test]
    fn write_window_requires_each_reader_and_writer_to_finish_inside() {
        for id in [READERS - 1, READERS] {
            let mut t = fixture();
            let base = t[0].clock[0].0;
            let at = |ns| base + Duration::from_nanos(ns);
            let times = if id == READERS {
                [(10, 51), (51, 52), (53, 55), (55, 59), (60, 62)]
            } else {
                [(0, 1), (4, 8), (9, 31), (31, 39), (43, 50)]
            };
            t[id].clock = times.map(|(s, e)| (at(s), at(e))).to_vec();
            t[id].ns = times.map(|(s, e)| e - s).to_vec();
            assert!(observe(&t, 5).is_err());
            assert!(finish(t, 1, 5).is_ok());
        }
        let mut t = fixture();
        let offset = Duration::from_nanos(30);
        for (s, e) in &mut t[0].clock {
            *s += offset;
            *e += offset;
        }
        assert_eq!(observe(&t, 5).err(), Some("九方时间无正交集"));
    }

    /// <summary>最先结束的是读者。按实际写者末次完成而非交集右端分组，最少项数取所有读者的下界。</summary>
    #[test]
    fn write_window_separates_early_reader_exit_from_writer_exit() {
        let mut t = fixture();
        let base = t[0].clock[0].0;
        let at = |ns| base + Duration::from_nanos(ns);
        let times = [(0, 8), (8, 12), (14, 15), (16, 18), (18, 20)];
        t[0].clock = times.map(|(s, e)| (at(s), at(e))).to_vec();
        t[0].ns = times.map(|(s, e)| e - s).to_vec();
        // 这一读者只有一项在窗内，末项在交集之后但写完之前启动。
        let times = [(0, 9), (10, 12), (13, 20), (20, 21), (21, 37)];
        t[3].clock = times.map(|(s, e)| (at(s), at(e))).to_vec();
        t[3].ns = times.map(|(s, e)| e - s).to_vec();
        let w = observe(&t, 5).unwrap();
        assert_eq!((w.span_ns, w.min_reads), (10, 1));
        assert_eq!(w.readers[3].timing.samples, 1);
        assert_eq!(w.readers[3].timing.p99_ns, 2);
        assert_eq!(w.readers[3].short_one_ns, 9);
        assert_eq!(w.groups.map(|g| g.unwrap().samples), [15, 6, 19, 3]);
        assert_eq!(w.groups[2].unwrap().max_ns, 16);
    }

    /// <summary>末轮缺任一类证据时不输出前四轮。空的可选组仅展示样本数。</summary>
    #[test]
    fn write_window_rejects_partial_publication_and_marks_empty_groups() {
        let mut windows = Vec::new();
        let mut rounds = Vec::new();
        for _ in 0..ROUNDS {
            let mut t = fixture();
            for id in 0..READERS {
                t[id].clock = t[READERS].clock.clone();
                t[id].ns = t[READERS].ns.clone();
            }
            windows.push(observe(&t, 5));
            rounds.push(finish(t, 1, 5));
        }
        let mut lines = Vec::new();
        assert_eq!(
            publish_window(&rounds, &windows, |r| lines.push(r.to_string())),
            ExitCode::SUCCESS
        );
        assert_eq!(lines.len(), 9 + (14 + READERS) * ROUNDS);
        for (index, line) in lines[9 + 14 * ROUNDS..].iter().enumerate() {
            let id = index % READERS + 1;
            let round = index / READERS + 1;
            assert_eq!(
                line,
                &format!("| 窗内读{id} | {round} | 4 | 1 | 1 | 1 | 1 | 0 | 9 | 20 |")
            );
        }
        assert_eq!(
            lines
                .iter()
                .filter(|s| s.contains("| 写完后读 | 20 | 4 | 0 | — | — | — | — |"))
                .count(),
            ROUNDS
        );
        let last = windows.pop().unwrap();
        windows.push(Err("写者没有窗内完整操作"));
        assert_eq!(
            publish_window(&rounds, &windows, |_| panic!("不得发布时间缺证轮")),
            ExitCode::FAILURE
        );
        windows[ROUNDS - 1] = last;
        rounds[ROUNDS - 1] = Err((3, 3));
        assert_eq!(
            publish_window(&rounds, &windows, |_| panic!("不得发布版本缺证轮")),
            ExitCode::FAILURE
        );
    }

    /// <summary>损坏轨迹是实现错误，不能按普通的调度缺证处理。</summary>
    #[test]
    fn write_window_rejects_damaged_or_reordered_traces() {
        for fault in 0..6 {
            let mut t = fixture();
            match fault {
                0 => {
                    t[0].clock.pop();
                }
                1 => {
                    t[READERS].ns.pop();
                }
                2 => {
                    t[2].ns[2] += 1;
                }
                3 => {
                    // 耗时仍逐项匹配，只破坏同一线程的顺序。
                    t[3].clock.swap(1, 2);
                    t[3].ns.swap(1, 2);
                }
                4 => {
                    // 逆序时饱和时长也可能为零，需要独立核对起止关系。
                    let (start, end) = t[4].clock[2];
                    t[4].clock[2] = (end, start);
                    t[4].ns[2] = 0;
                }
                _ => {
                    t.pop();
                }
            }
            assert!(catch_unwind(|| observe(&t, 5)).is_err());
        }
    }

    /// <summary>时间失败、仅版本失败、两者都失败及成功轮交错。最后一轮也保留九方，整组不许发布时延。</summary>
    #[test]
    fn failed_rounds_keep_all_nine_boundaries_after_collection() {
        let collected = std::cell::Cell::new(0);
        let mut lines = Vec::new();
        let status = run_group(
            1,
            5,
            || {
                let n = collected.get() + 1;
                collected.set(n);
                let mut t = fixture();
                if n == 1 || n == ROUNDS {
                    let base = t[0].clock[0].0;
                    // 左界 10，右界 30。两个读者跨过两界，写者在右界才完成首项。
                    for id in [0, READERS - 1, READERS] {
                        let times = if id == READERS {
                            [(10, 30), (31, 32), (32, 33), (33, 34), (34, 35)]
                        } else {
                            [(0, 1), (4, 8), (9, 31), (31, 39), (43, 50)]
                        };
                        t[id].clock = times
                            .map(|(s, e)| {
                                (
                                    base + Duration::from_nanos(s),
                                    base + Duration::from_nanos(e),
                                )
                            })
                            .to_vec();
                        t[id].ns = times.map(|(s, e)| e - s).to_vec();
                    }
                    // 一名旁观读者决定右界，末项与右界相等不计入。
                    t[1].clock[4] = (
                        base + Duration::from_nanos(30),
                        base + Duration::from_nanos(30),
                    );
                    t[1].ns[4] = 0;
                    // 写者此时只完成了第 3 版，不能让旁观读者提前看到第 7 版。
                    t[1].last = 3;
                }
                if n == 3 {
                    // 同刻完成前三次写，第四次写跨至右界。第 5 版在首读和末读均可见。
                    let (lo, hi) = (t[READERS].clock[0].0, t[READERS].clock[4].1);
                    t[READERS].clock = vec![(lo, lo), (lo, lo), (lo, lo), (lo, hi), (hi, hi)];
                    t[READERS].ns = vec![0, 0, 0, 20, 0];
                    t[2].first = 5;
                    t[3].last = 5;
                } else if n == ROUNDS {
                    t[2].first = 3;
                    t[3].last = 3;
                }
                t
            },
            |_| panic!("不得发布成功轮或失败轮的分位数"),
            |line| {
                assert_eq!(collected.get(), ROUNDS);
                lines.push(line.to_string());
            },
        );
        assert_eq!(status, ExitCode::FAILURE);
        assert_eq!(lines.len(), 3 * (READERS + 1));
        for (batch, n) in lines.chunks_exact(READERS + 1).zip([1, 3, ROUNDS]) {
            for (id, line) in batch.iter().enumerate() {
                let role = if id == READERS { "写" } else { "读" };
                assert!(
                    line.starts_with(&format!("九方缺证（ns） 轮={n} 序={} 角色={role} ", id + 1))
                );
                let expected = match (n, id) {
                    (3, READERS) => 3,
                    (3, _) => 2,
                    (_, 0 | READERS) => 0,
                    _ if id == READERS - 1 => 0,
                    _ => 2,
                };
                assert!(line.ends_with(&format!(" 完整={expected}")), "{line}");
            }
        }
        assert!(lines[0].ends_with("首起=0 末止=50 首版=2 末版=7 左前起=3 右前止=2 完整=0"));
        assert!(lines[READERS].ends_with("首起=10 末止=35 首版=3 末版=7 左前起=0 右前止=0 完整=0"));
        assert!(lines[READERS + 3].contains("首版=5 末版=7"));
        assert!(lines[READERS + 4].contains("首版=2 末版=5"));
    }

    /// <summary>逐项枚举交集内的完整操作，涵盖两界相等、相离、停顿、同刻零时长及跨界。</summary>
    #[test]
    fn failed_progress_matches_direct_clock_filter() {
        let mut t = fixture();
        let base = t[0].clock[0].0;
        for id in 0..=READERS {
            let original = t[id].clock.clone();
            for shift in 0..=60 {
                let delta = Duration::from_nanos(shift);
                for (item, &(s, e)) in t[id].clock.iter_mut().zip(&original) {
                    *item = (s + delta, e + delta);
                }
                let lo = t.iter().map(|r| r.clock.first().unwrap().0).max().unwrap();
                let hi = t.iter().map(|r| r.clock.last().unwrap().1).min().unwrap();
                let rows = progress(&t, 5);
                for (r, p) in t.iter().zip(&rows) {
                    let count = r.clock.iter().filter(|&&(s, e)| lo <= s && e < hi).count();
                    assert_eq!(p.complete(), count);
                    assert_eq!(p.start_ns, r.clock[0].0.duration_since(base).as_nanos());
                    assert_eq!(p.end_ns, r.clock[4].1.duration_since(base).as_nanos());
                }
                assert_eq!(
                    observe(&t, 5).is_ok(),
                    rows.iter().all(|row| row.complete() != 0)
                );
            }
            t[id].clock = original;
        }
    }

    /// <summary>成功时原表逐行一致，标准错误不增加缺证行。</summary>
    #[test]
    fn successful_group_preserves_tables_without_failure_rows() {
        let mut rounds = Vec::new();
        let mut windows = Vec::new();
        for _ in 0..ROUNDS {
            let t = fixture();
            windows.push(observe(&t, 5));
            rounds.push(finish(t, 1, 5));
        }
        let mut expected = Vec::new();
        let mut actual = Vec::new();
        assert_eq!(
            publish_window(&rounds, &windows, |r| expected.push(r.to_string())),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_group(
                1,
                5,
                fixture,
                |r| actual.push(r.to_string()),
                |_| panic!("成功轮不输出缺证行")
            ),
            ExitCode::SUCCESS
        );
        assert_eq!(actual, expected);
    }

    /// <summary>让读者首项恰好处于第一次写结束的时刻，第二项也在同刻完成。</summary>
    fn read_at_first_write_end(t: &mut [Trace]) {
        let at = t[READERS].clock[0].1;
        for i in 0..2 {
            t[READERS - 1].clock[i] = (at, at);
            t[READERS - 1].ns[i] = 0;
        }
    }

    /// <summary>首尾版本边界均允许同刻交接，读写重叠也不能按开始时刻排序。</summary>
    #[test]
    fn overlapping_or_tied_endpoints_are_not_contradictions() {
        let status = run_group(
            1,
            5,
            || {
                let mut t = fixture();
                // 第一次写在 10 开始，读者一在 10 结束。最后一次写在 30 结束，读者二在 30 开始。
                t[0].first = 3;
                t[1].last = 6;
                // 读者八从 10 开始，虽与已见新版的首读同刻交接，仍可能先读到预热版。
                read_at_first_write_end(&mut t);
                t[READERS - 1].clock[0].0 = t[READERS].clock[0].0;
                t[READERS - 1].ns[0] = 1;
                t
            },
            |_| {},
            |_| panic!("同刻或重叠不应缺证"),
        );
        assert_eq!(status, ExitCode::SUCCESS);
    }

    /// <summary>仅末轮损坏。各方时间、计数、版本和交集分别都合法，仍须拒绝整组且不输出任何表格。</summary>
    #[test]
    fn conflicting_read_endpoints_never_publish_latency() {
        for fault in 0..5 {
            let round = std::cell::Cell::new(0);
            let rows = std::cell::Cell::new(0);
            let result = catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_group(
                    1,
                    5,
                    || {
                        round.set(round.get() + 1);
                        let mut t = fixture();
                        if round.get() == ROUNDS {
                            let base = t[0].clock[0].0;
                            let at = |ns| base + Duration::from_nanos(ns);
                            match fault {
                                // 首读在 10 结束，写入第 4 版最早在 11 开始。
                                0 => t[0].first = 4,
                                // 末读在 30 开始，第 6 版至迟在 21 已完成。
                                1 => t[READERS - 1].last = 5,
                                2 => {
                                    // 同在第一次写的闭区间，先完成的读已见第 3 版，后开始的读仍见第 2 版。
                                    t[0].first = 3;
                                    read_at_first_write_end(&mut t);
                                }
                                3 => {
                                    // 末读在第 7 版写入前就已返回第 7 版。
                                    t[1].clock[3] = (at(20), at(24));
                                    t[1].clock[4] = (at(25), at(26));
                                    t[1].ns[3..].copy_from_slice(&[4, 1]);
                                }
                                _ => {
                                    // 首读在第 3 版完成后才开始，却仍读到预热版。
                                    t[2].clock[0] = (at(12), at(12));
                                    t[2].clock[1] = (at(13), at(13));
                                    t[2].ns[..2].fill(0);
                                }
                            }
                        }
                        t
                    },
                    |_| rows.set(rows.get() + 1),
                    |_| rows.set(rows.get() + 1),
                )
            }));
            assert_eq!(round.get(), ROUNDS);
            assert_eq!(rows.get(), 0, "错误场景 {fault} 发布了部分结果");
            let error = result.expect_err("时序矛盾不能当作普通缺证");
            let expected = match fault {
                0 | 3 => "读操作在对应版本写入前已结束",
                1 | 4 => "读操作在下一版写完后仍读到旧版",
                _ => "读者间版本与时序矛盾",
            };
            // 不能把数组越界等无关异常算成命中目标断言。
            let message = error
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| error.downcast_ref::<String>().map(String::as_str));
            assert_eq!(message, Some(expected));
        }
    }
}
