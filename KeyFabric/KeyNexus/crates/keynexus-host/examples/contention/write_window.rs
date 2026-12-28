//! <summary>单列八读一写时间交集。仅在显式选择的示例中使用，不在准入或写入处添加测点。</summary>

use super::{
    ExitCode, LatencySummary, READERS, ROUNDS, RoundResult, SAMPLES, Trace, WARMUP, finish,
    measure, publish, summarize,
};

/// <summary>四组分别为交集读、写完后读、其余读和交集写。整轮读写仍由原表给出。</summary>
struct Window {
    span_ns: u128,
    min_reads: usize,
    groups: [Option<LatencySummary>; 4],
}

type Observation = Result<Window, &'static str>;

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
    let lo = traces.iter().map(|t| t.clock[0].0).max().unwrap();
    let hi = traces.iter().map(|t| t.clock[samples - 1].1).min().unwrap();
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
    for (id, trace) in traces.iter().enumerate() {
        let (first, limit, after) = cuts[id];
        if id == READERS {
            bins[3].extend_from_slice(&trace.ns[first..limit]);
        } else {
            bins[0].extend_from_slice(&trace.ns[first..limit]);
            bins[1].extend_from_slice(&trace.ns[after..]);
            bins[2].extend_from_slice(&trace.ns[..first]);
            bins[2].extend_from_slice(&trace.ns[limit..after]);
        }
    }
    for (bin, size) in bins.iter().zip(sizes) {
        assert_eq!(bin.len(), size);
    }
    Ok(Window {
        span_ns: hi.duration_since(lo).as_nanos(),
        min_reads,
        groups: bins.map(|mut bin| (!bin.is_empty()).then(|| summarize(&mut bin))),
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
    ExitCode::SUCCESS
}

/// <summary>沿用原负载、会合、状态复核和清理。每轮只保留摘要，不补采缺证轮。</summary>
pub(crate) fn report_window() -> ExitCode {
    eprintln!("九方时间交集对照，含额外时刻存储，不判定发行");
    let mut rounds = Vec::with_capacity(ROUNDS);
    let mut windows = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let traces = measure::<true>(WARMUP, SAMPLES);
        windows.push(observe(&traces, SAMPLES));
        rounds.push(finish(traces, WARMUP, SAMPLES));
    }
    publish_window(&rounds, &windows, super::super::print_report_row)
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
        assert_eq!(lines.len(), 6 + 14 * ROUNDS);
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
}
