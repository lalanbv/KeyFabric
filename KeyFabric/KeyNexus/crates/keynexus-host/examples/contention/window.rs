//! 八读同槽的实际采样区间。线程会合只说明可以开始，不代表已执行操作。

#[path = "bursts.rs"]
mod bursts;
#[path = "progress.rs"]
mod progress;

use super::tails::Split;
// 让混写交集沿用同一套左闭右开边界，其他纯读统计保持私有。
pub(super) use progress::longest_shortfall;
use std::fmt;
use std::time::Instant;

pub(super) const READERS: usize = 8;
const LIMIT_NS: u64 = 30_000;
const SLICES: usize = 8;
const MILLIS_NS: u128 = 1_000_000;

/// <summary>全轮按创建次序保留八人的原始范围与两类累计时长。没有共同窗时仍能逐人核对。</summary>
#[derive(Debug, Default)]
struct ReaderTimes {
    starts: [u128; READERS],
    ends: [u128; READERS],
    items: [u128; READERS],
    gaps: [u128; READERS],
}

impl fmt::Display for ReaderTimes {
    /// <summary>起止共用全轮原点，累计时长不含首项前与末项后的时间。</summary>
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "首项开始={:?} 末项结束={:?} 单项合计={:?} 空档合计={:?}",
            self.starts, self.ends, self.items, self.gaps
        )
    }
}

/// <summary>边界均相对最早首项开始。没有交集时保留原始逆序边界。</summary>
#[derive(Debug)]
pub(super) struct Progress {
    lower_ns: u128,
    upper_ns: u128,
    times: ReaderTimes,
    complete: [usize; READERS],
    // 各读者的时刻单调，窗内完整项在原数组中必连续。仅在每人至少一项时使用首下标。
    first: [usize; READERS],
    max_ns: u64,
    slow_inside: usize,
    slow_outside: usize,
    // 对每个等长时间段取八个读者的最小完整操作数。只有全员有进展时才非零。
    min_per_slice: [usize; SLICES],
    // 仅在交集为正时有定义。各人不足目标数的最长子窗可跨越上述固定分段。
    below_one_ns: [u128; READERS],
    below_500_ns: [u128; READERS],
    millis_inside: usize,
    millis_outside: usize,
    long_gaps: usize,
    max_gap_ns: u128,
    // 每人在共同窗内至少完成一项和五百项。两种要求都只看本轮已有样本。
    one: Option<usize>,
    five_hundred: Option<usize>,
    // 下标为单次毫秒项内有完整操作的其他读者人数。两组沿用上面的全窗边界。
    peers_inside: [usize; READERS],
    peers_outside: [usize; READERS],
    // 全轮最大项至少一毫秒时，保留并列最大项中的最少和最多见证人数。
    peak_peers: Option<(usize, usize)>,
    // 仅每人五百项的短场，包含共同窗口之外的操作，不参与原有进展和分位数判定。
    short_overlap: Option<progress::Overlap>,
    // 在原地分组之前保存按读者计算的结果，起点始终使用本人原轮序号。
    whole: Option<bursts::Group>,
    inside: Option<bursts::Group>,
}

impl Progress {
    /// <summary>独立行保留旧表和诊断格式，八方缺证时也能核对局部交叠。</summary>
    pub(super) fn report_windows(&self, mode: &str, index: usize) {
        if let Some(s) = &self.short_overlap {
            eprintln!(
                "同槽短场交叠 模式={mode} 场次={index} 每人交叠项={:?} 最多同时在途={} 零时长项={}",
                s.items, s.peak, s.zero
            );
        }
        if self.lower_ns < self.upper_ns {
            eprintln!(
                "同槽缺证（ns） 模式={mode} 场次={index} 交集={} 不足1项最长={:?} 不足500项最长={:?}",
                self.upper_ns - self.lower_ns,
                self.below_one_ns,
                self.below_500_ns
            );
        } else {
            eprintln!("同槽缺证（ns） 模式={mode} 场次={index} 无正交集");
        }
        bursts::report(mode, index, "全轮", &self.whole);
        bursts::report(mode, index, "交集", &self.inside);
        eprintln!("同槽逐人时间（ns） 模式={mode} 场次={index} {}", self.times);
    }

    /// <summary>每个读者至少有一次完整操作，跨越交集的慢操作不能充当进展。</summary>
    fn observed(&self) -> bool {
        self.lower_ns < self.upper_ns && !self.complete.contains(&0)
    }

    /// <summary>任一读者缺证时保留原始计数，禁止以其他人的样本发布八方交集分位数。</summary>
    pub(super) fn tails(&self, ns: &mut [u64]) -> Option<Split> {
        if !self.observed() {
            return None;
        }
        let ranges = self
            .first
            .iter()
            .zip(self.complete)
            .map(|(&start, count)| start..start + count);
        let split = Split::measure(ns, ranges);
        assert!(split.matches(self.complete.iter().sum(), ns.len(), self.max_ns));
        Some(split)
    }
}

impl fmt::Display for Progress {
    /// <summary>按创建次序列出计数，不把调度不足当成量测程序失败。</summary>
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = if self.observed() {
            "已观察"
        } else {
            "未证实"
        };
        write!(
            f,
            "共同进展={state} 最晚开始={} 最早结束={} 窗内完整={:?} 超过{LIMIT_NS}ns（内/外）={}/{} 八段最少={:?} 毫秒项（内/外）={}/{} 毫秒空档={} 最大空档ns={}",
            self.lower_ns,
            self.upper_ns,
            self.complete,
            self.slow_inside,
            self.slow_outside,
            self.min_per_slice,
            self.millis_inside,
            self.millis_outside,
            self.long_gaps,
            self.max_gap_ns,
        )?;
        for (target, required) in [(1, self.one), (500, self.five_hundred)] {
            write!(f, " 前缀{target}=")?;
            match required {
                Some(n) => write!(f, "{n}")?,
                None => write!(f, "—")?,
            }
        }
        write!(
            f,
            " 毫秒项同伴（内/外）={:?}/{:?}",
            self.peers_inside, self.peers_outside
        )?;
        match self.peak_peers {
            Some((low, high)) => write!(f, " 毫秒峰同伴={low}..{high}"),
            None => write!(f, " 毫秒峰同伴=—"),
        }
    }
}

/// <summary>回收后逐项核对时序。全部原始时延进入同一场的分位数，交集只用于诊断。</summary>
pub(super) fn analyze(
    batches: Vec<Vec<(Instant, Instant)>>,
    per_thread: usize,
) -> (Vec<u64>, Progress) {
    assert_eq!(batches.len(), READERS, "读者数量不符");
    assert!(
        per_thread > 0 && batches.iter().all(|b| b.len() == per_thread),
        "同槽样本不完整"
    );
    let origin = batches.iter().map(|b| b[0].0).min().unwrap();
    let lower = batches.iter().map(|b| b[0].0).max().unwrap();
    let upper = batches.iter().map(|b| b[per_thread - 1].1).min().unwrap();
    let span_ns = upper
        .checked_duration_since(lower)
        .unwrap_or_default()
        .as_nanos();
    let mut progress = Progress {
        lower_ns: lower.checked_duration_since(origin).unwrap().as_nanos(),
        upper_ns: upper.checked_duration_since(origin).unwrap().as_nanos(),
        times: ReaderTimes::default(),
        complete: [0; READERS],
        first: [0; READERS],
        max_ns: 0,
        slow_inside: 0,
        slow_outside: 0,
        min_per_slice: [usize::MAX; SLICES],
        below_one_ns: [0; READERS],
        below_500_ns: [0; READERS],
        millis_inside: 0,
        millis_outside: 0,
        long_gaps: 0,
        max_gap_ns: 0,
        one: None,
        five_hundred: None,
        peers_inside: [0; READERS],
        peers_outside: [0; READERS],
        peak_peers: None,
        short_overlap: None,
        whole: None,
        inside: None,
    };
    let mut all = Vec::with_capacity(READERS * per_thread);
    for (reader, (count, batch)) in progress.complete.iter_mut().zip(&batches).enumerate() {
        let mut slices = [0; SLICES];
        // 首项不含起步偏移。项间空档含校验、记录、可能的会合与调度，不能归入准入时延。
        let mut prior = batch[0].0;
        progress.times.starts[reader] = prior.duration_since(origin).as_nanos();
        let mut items_ns = 0_u128;
        let mut gaps_ns = 0_u128;
        for &(start, end) in batch {
            assert!(start >= prior && end >= start, "同槽采样时钟回退");
            let gap_ns = start.duration_since(prior).as_nanos();
            gaps_ns += gap_ns;
            progress.max_gap_ns = progress.max_gap_ns.max(gap_ns);
            progress.long_gaps += usize::from(gap_ns >= MILLIS_NS);
            prior = end;
            // 两类区间互不重叠。用原始纳秒分别累加，避免从分位数或截断后的单项反推总时长。
            let elapsed_ns = end.duration_since(start).as_nanos();
            items_ns += elapsed_ns;
            let ns = u64::try_from(elapsed_ns).unwrap_or(u64::MAX);
            all.push(ns);
            // 左闭右开。与上界同刻的完成不能证明早于最早离场。低分辨率下允许零耗时。
            let inside = lower <= start && end < upper;
            if u128::from(ns) >= MILLIS_NS {
                let peers = progress::peers(&batches, reader, start, end);
                if ns > progress.max_ns {
                    progress.peak_peers = Some((peers, peers));
                } else if ns == progress.max_ns {
                    let (low, high) = progress.peak_peers.as_mut().expect("至少已有一个毫秒峰");
                    *low = (*low).min(peers);
                    *high = (*high).max(peers);
                }
                if inside {
                    progress.peers_inside[peers] += 1;
                } else {
                    progress.peers_outside[peers] += 1;
                }
            }
            progress.max_ns = progress.max_ns.max(ns);
            if inside {
                if *count == 0 {
                    progress.first[reader] = all.len() - 1;
                }
                *count += 1;
                progress.slow_inside += usize::from(ns > LIMIT_NS);
                progress.millis_inside += usize::from(u128::from(ns) >= MILLIS_NS);
                // 有窗内完整操作才可能进入这里，跨度必为正。先乘再除保留不能整除的尾段。
                let slice = |t: Instant| {
                    (t.duration_since(lower).as_nanos() * SLICES as u128 / span_ns) as usize
                };
                let first = slice(start);
                if first == slice(end) {
                    slices[first] += 1;
                }
            } else {
                progress.slow_outside += usize::from(ns > LIMIT_NS);
                progress.millis_outside += usize::from(u128::from(ns) >= MILLIS_NS);
            }
        }
        progress.times.ends[reader] = prior.duration_since(origin).as_nanos();
        progress.times.items[reader] = items_ns;
        progress.times.gaps[reader] = gaps_ns;
        if span_ns > 0 {
            // 本人全部时刻已核对，复用交集分位数的同一段完整项。零项时没有首下标。
            let first = if *count == 0 {
                0
            } else {
                progress.first[reader] - reader * per_thread
            };
            let items = &batch[first..first + *count];
            let one = progress::longest_shortfall(items, lower, upper, 1);
            let many = progress::longest_shortfall(items, lower, upper, 500);
            assert!(one <= many && many <= span_ns);
            assert_eq!(one == span_ns, *count == 0);
            assert_eq!(many == span_ns, *count < 500);
            progress.below_one_ns[reader] = one;
            progress.below_500_ns[reader] = many;
        }
        for (minimum, n) in progress.min_per_slice.iter_mut().zip(slices) {
            *minimum = (*minimum).min(n);
        }
    }
    // 任一线程时刻失序会在上面的原始逐项检查中拒绝整轮。回收后才做统计，不补采。
    if per_thread == super::SHORT_SAMPLES {
        progress.short_overlap = Some(progress::overlap(&batches));
    }
    progress.one = progress::shortest(&batches, lower, 1);
    progress.five_hundred = progress::shortest(&batches, lower, 500);
    assert_eq!(progress.one.is_some(), progress.observed());
    assert_eq!(
        progress.peak_peers.is_some(),
        u128::from(progress.max_ns) >= MILLIS_NS
    );
    assert_eq!(
        progress.five_hundred.is_some(),
        progress.complete.iter().all(|&n| n >= 500)
    );
    assert_eq!(
        progress.peers_inside.iter().sum::<usize>(),
        progress.millis_inside
    );
    assert_eq!(
        progress.peers_outside.iter().sum::<usize>(),
        progress.millis_outside
    );
    // 全部时序检查已经结束。只读原序数组，保留原有的分组、整轮排序和退出条件。
    let starts = std::array::from_fn(|i| i * per_thread);
    progress.whole = bursts::analyze(&all, &batches, &starts, &[per_thread; READERS]);
    progress.inside = bursts::analyze(&all, &batches, &progress.first, &progress.complete);
    (all, progress)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::catch_unwind;
    use std::time::Duration;

    /// <summary>共同窗可包含全员的串行调用。错峰时也能有局部交叠，两种情形均不能改变原进展判定。</summary>
    #[test]
    fn short_overlap_and_common_progress_are_independent() {
        const N: usize = super::super::SHORT_SAMPLES;
        let base = Instant::now();
        let item = |n: usize| {
            let start = base + Duration::from_nanos(n as u64);
            (start, start + Duration::from_nanos(1))
        };
        let mut serial = Vec::new();
        for reader in 0..READERS {
            let mut batch = vec![item(reader)];
            let offset = READERS + reader * (N - 2);
            batch.extend((offset..offset + N - 2).map(item));
            batch.push(item(READERS * (N - 1) + reader));
            serial.push(batch);
        }
        let (all, p) = analyze(serial, N);
        assert!(p.observed());
        assert_eq!(all, vec![1; N * READERS]);
        let s = p.short_overlap.unwrap();
        assert_eq!((s.items, s.peak, s.zero), ([0; READERS], 1, 0));

        let shared: Vec<_> = (0..N).map(item).collect();
        let mut batches = vec![shared; READERS];
        let (_, p) = analyze(batches.clone(), N);
        let s = p.short_overlap.unwrap();
        assert_eq!((s.items, s.peak, s.zero), ([N; READERS], READERS, 0));
        batches[0] = (N..2 * N).map(item).collect();
        let (mut all, p) = analyze(batches, N);
        assert!(p.tails(&mut all).is_none());
        let s = p.short_overlap.unwrap();
        assert_eq!(s.items, [0, N, N, N, N, N, N, N]);
        assert_eq!(s.peak, READERS - 1);
        assert_eq!(all.len(), N * READERS);
    }

    /// <summary>同一单调原点构造确定时序，无需依赖真实线程调度。</summary>
    fn trace(base: Instant, pairs: &[(u64, u64)]) -> Vec<(Instant, Instant)> {
        pairs
            .iter()
            .map(|&(a, b)| {
                (
                    base + Duration::from_nanos(a),
                    base + Duration::from_nanos(b),
                )
            })
            .collect()
    }

    /// <summary>固定八段全部有证，仍可有比一段更长的跨段缺证窗。共同窗外的两端不计入。</summary>
    #[test]
    fn shortfall_crosses_certified_slices() {
        let base = Instant::now();
        let mut batches = vec![
            trace(
                base,
                &[
                    (10, 10),
                    (11, 11),
                    (20, 20),
                    (39, 39),
                    (40, 40),
                    (50, 50),
                    (60, 60),
                    (70, 70),
                    (80, 80),
                    (89, 90),
                ]
            );
            READERS
        ];
        batches[3] = trace(
            base,
            &[
                (0, 10),
                (10, 11),
                (20, 20),
                (30, 30),
                (40, 40),
                (50, 50),
                (60, 60),
                (70, 70),
                (80, 80),
                (90, 120),
            ],
        );
        let (all, p) = analyze(batches, 10);
        assert_eq!(all.len(), 80);
        assert_eq!(p.min_per_slice, [1; SLICES]);
        assert_eq!(p.below_one_ns, [18, 18, 18, 9, 18, 18, 18, 18]);
        assert_eq!(p.below_500_ns, [80; READERS]);
        assert!(p.observed());
    }

    /// <summary>包含左边界与零耗时，排除右边界和跨界项，仍逐项保留慢样本及恰好达标项。</summary>
    #[test]
    fn half_open_window_preserves_all_durations() {
        let base = Instant::now();
        let mut batches =
            vec![trace(base, &[(0, 40_000), (40_000, 70_000), (70_000, 110_001)]); READERS];
        batches[3] = trace(
            base,
            &[(40_000, 40_000), (40_000, 70_001), (70_001, 110_000)],
        );
        let (all, p) = analyze(batches, 3);
        assert!(p.short_overlap.is_none());
        assert_eq!((p.lower_ns, p.upper_ns), (40_000, 110_000));
        assert!(p.observed());
        assert_eq!(p.complete, [1, 1, 1, 2, 1, 1, 1, 1]);
        assert_eq!((p.slow_inside, p.slow_outside), (1, 15));
        assert_eq!(all.len(), 24);
        assert_eq!(&all[9..12], &[0, 30_001, 39_999]);
        assert_eq!(all.iter().filter(|&&n| n > LIMIT_NS).count(), 16);
        let mut reordered = all.clone();
        let tails = p.tails(&mut reordered).unwrap();
        assert_eq!(
            tails.to_string(),
            "有证项=9 p99=30001 最大=30001 其余项=15 p99=40001 最大=40001 峰值归属=其余"
        );
        reordered.sort_unstable();
        let mut expected = all;
        expected.sort_unstable();
        assert_eq!(reordered, expected);
    }

    /// <summary>有正交集仍可能有读者在窗口内从未完整执行一次操作。</summary>
    #[test]
    fn a_spanning_operation_cannot_witness_progress() {
        let base = Instant::now();
        let mut batches = vec![trace(base, &[(10, 11), (12, 13), (15, 20)]); READERS];
        batches[1] = trace(base, &[(0, 1), (2, 22), (23, 24)]);
        let (all, p) = analyze(batches, 3);
        assert_eq!((p.lower_ns, p.upper_ns), (10, 20));
        assert_eq!(p.complete, [2, 0, 2, 2, 2, 2, 2, 2]);
        assert_eq!(p.below_one_ns, [7, 10, 7, 7, 7, 7, 7, 7]);
        assert_eq!(p.below_500_ns, [10; READERS]);
        assert!(!p.observed());
        assert_eq!(all.len(), 24);
        assert_eq!(p.tails(&mut all.clone()), None);
    }

    /// <summary>相接或错开的读者仍有完整合池数据，但都不能报告共同进展。</summary>
    #[test]
    fn disjoint_or_touching_readers_keep_raw_samples() {
        let base = Instant::now();
        for start in [10, 11] {
            let mut batches = vec![trace(base, &[(0, 1), (1, 10)]); READERS];
            batches[7] = trace(base, &[(start, 12), (12, 13)]);
            let (all, p) = analyze(batches, 2);
            assert_eq!((p.lower_ns, p.upper_ns), (u128::from(start), 10));
            assert_eq!(p.times.starts[7], u128::from(start));
            assert_eq!(p.times.ends[7], 13);
            assert_eq!(p.times.items[7], 13 - u128::from(start));
            assert_eq!(p.times.gaps, [0; READERS]);
            assert!(!p.observed() && p.complete == [0; READERS]);
            assert_eq!(all.len(), 16);
            assert!(p.to_string().contains("共同进展=未证实"));
            assert_eq!(p.tails(&mut all.clone()), None);
        }
    }

    /// <summary>最早起步者不在首位。相接、零时长、多个空档和跨界样本都按个人全轮核对。</summary>
    #[test]
    fn reader_times_separate_startup_items_and_gaps() {
        let base = Instant::now();
        let mut batches = vec![trace(base, &[(15, 17), (18, 18), (20, 24)]); READERS];
        batches[3] = trace(base, &[(10, 15), (15, 19), (23, 30)]);
        batches[6] = trace(base, &[(13, 13), (19, 19), (22, 22)]);
        let (all, p) = analyze(batches, 3);
        assert!(p.observed());
        assert_eq!((p.lower_ns, p.upper_ns), (5, 12));
        assert_eq!(
            p.times.to_string(),
            "首项开始=[5, 5, 5, 0, 5, 5, 3, 5] 末项结束=[14, 14, 14, 20, 14, 14, 12, 14] 单项合计=[6, 6, 6, 16, 6, 6, 0, 6] 空档合计=[3, 3, 3, 4, 3, 3, 9, 3]"
        );
        for (reader, values) in all.chunks_exact(3).enumerate() {
            let items = values.iter().map(|&v| u128::from(v)).sum::<u128>();
            assert_eq!(items, p.times.items[reader]);
            assert_eq!(
                p.times.ends[reader] - p.times.starts[reader],
                items + p.times.gaps[reader]
            );
        }
    }

    /// <summary>全轮同刻时保留八个零，单笔和连续零时长都不产生空档或共同进展。</summary>
    #[test]
    fn coincident_reader_times_preserve_zero_totals() {
        let base = Instant::now();
        for n in [1, 500] {
            let (all, p) = analyze(vec![vec![(base, base); n]; READERS], n);
            assert!(!p.observed());
            assert_eq!(all, vec![0; n * READERS]);
            assert_eq!(p.times.starts, [0; READERS]);
            assert_eq!(p.times.ends, [0; READERS]);
            assert_eq!(p.times.items, [0; READERS]);
            assert_eq!(p.times.gaps, [0; READERS]);
        }
    }

    /// <summary>全窗有进展不代表每段都完整。横跨边界、恰好结束在上界的项只保留原时延。</summary>
    #[test]
    fn reader_slices_require_every_reader_inside_each_half_open_slice() {
        let base = Instant::now();
        let pairs = [
            (0, 0),
            (10, 19),
            (20, 21),
            (30, 31),
            (40, 41),
            (50, 51),
            (60, 61),
            (70, 79),
            (79, 80),
        ];
        let mut batches = vec![trace(base, &pairs); READERS];
        let (_, full) = analyze(batches.clone(), pairs.len());
        assert_eq!(full.min_per_slice, [1; SLICES]);
        batches[6][1].1 = batches[6][2].0;
        let (all, partial) = analyze(batches, pairs.len());
        assert!(partial.observed());
        assert_eq!(partial.min_per_slice, [1, 0, 1, 1, 1, 1, 1, 1]);
        assert_eq!(all.len(), READERS * pairs.len());
    }

    /// <summary>首项起步偏移不算空档，整毫秒计入，跨界和离场项不能移入窗内。</summary>
    #[test]
    fn reader_millis_distinguish_item_gaps_and_startup() {
        let base = Instant::now();
        let mut batches =
            vec![trace(base, &[(0, 1), (2, 3_000_000), (3_000_000, 6_000_000)]); READERS];
        batches[0] = trace(
            base,
            &[
                (2_000_000, 3_000_000),
                (4_000_000, 4_999_999),
                (5_000_000, 6_000_000),
            ],
        );
        let (all, p) = analyze(batches, 3);
        assert_eq!((p.millis_inside, p.millis_outside), (1, 15));
        assert_eq!((p.long_gaps, p.max_gap_ns), (1, MILLIS_NS));
        // 后续三毫秒项取代早先的一毫秒峰。只有第一个读者在其间有完整操作。
        assert_eq!(p.peak_peers, Some((1, 1)));
        assert_eq!(all.iter().filter(|&&ns| ns >= 1_000_000).count(), 16);
        assert_eq!(p.min_per_slice, [0; SLICES]);
    }

    /// <summary>缺线程、空批、短批、项内回退和相邻操作倒序均不产生可发布的分布。</summary>
    #[test]
    fn incomplete_or_reversed_timing_is_invalid() {
        let base = Instant::now();
        assert!(catch_unwind(|| analyze(vec![Vec::new(); READERS], 0)).is_err());
        assert!(catch_unwind(|| analyze(vec![trace(base, &[(0, 1)]); READERS - 1], 1)).is_err());
        for invalid in [
            trace(base, &[(0, 1)]),
            trace(base, &[(0, 1), (3, 2)]),
            trace(base, &[(0, 2), (1, 3)]),
        ] {
            let mut batches = vec![trace(base, &[(0, 1), (1, 2)]); READERS];
            batches[2] = invalid;
            assert!(catch_unwind(|| analyze(batches, 2)).is_err());
        }
    }

    /// <summary>五百项不等于五百项均落在共同窗内。跳过所有与右界同刻的操作后才足够。</summary>
    #[test]
    fn shortest_prefix_needs_a_strictly_later_end_for_every_reader() {
        let base = Instant::now();
        let mut pairs: Vec<_> = (0..=500).map(|i| (i, i)).collect();
        pairs.extend([(500, 500), (501, 501), (502, 502)]);
        let mut batches = vec![trace(base, &pairs); READERS];
        batches[2][0] = (
            base + Duration::from_nanos(1),
            base + Duration::from_nanos(1),
        );
        for length in [500, 501, 502, 503, 504] {
            let input = batches.iter().map(|b| b[..length].to_vec()).collect();
            let (all, p) = analyze(input, length);
            assert_eq!(p.one, Some(3));
            assert_eq!(p.five_hundred, (length >= 503).then_some(503));
            assert_eq!(all, vec![0; READERS * length]);
            if length < 503 {
                assert!(p.to_string().contains("前缀1=3 前缀500=—"));
            } else {
                assert!(p.to_string().contains("前缀1=3 前缀500=503"));
            }
        }
    }

    /// <summary>按单项左闭右开统计其他读者。跨左界、刚好抵达右界均无效，一人多项只计一次。</summary>
    #[test]
    fn millisecond_peers_separate_inside_outside_and_partial_progress() {
        let base = Instant::now();
        let mut batches =
            vec![trace(base, &[(0, 1), (10, 11), (12, 13), (2_000_000, 2_000_001)]); READERS];
        batches[0] = trace(
            base,
            &[
                (0, 1),
                (10, 1_000_010),
                (1_000_020, 1_000_021),
                (2_000_000, 3_000_000),
            ],
        );
        let (_, p) = analyze(batches.clone(), 4);
        assert_eq!(p.peers_inside, [0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(p.peers_outside, p.peers_inside);
        batches[1] = trace(
            base,
            &[(0, 1), (9, 11), (12, 1_000_010), (3_000_000, 3_000_000)],
        );
        batches[2] = trace(
            base,
            &[
                (0, 1),
                (10, 10),
                (1_000_010, 1_000_010),
                (1_999_999, 2_000_001),
            ],
        );
        let (_, p) = analyze(batches, 4);
        assert_eq!(p.peers_inside, [0, 0, 0, 0, 0, 0, 1, 0]);
        assert_eq!(p.peers_outside, [0, 0, 0, 0, 0, 1, 0, 0]);
        assert_eq!((p.millis_inside, p.millis_outside), (1, 1));
        assert_eq!(p.peak_peers, Some((5, 6)));
        assert!(p.to_string().contains("毫秒峰同伴=5..6"));
        let same = vec![trace(base, &[(0, 1_000_000)]); READERS];
        let (_, p) = analyze(same, 1);
        assert_eq!(p.peers_outside, [READERS, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(p.one, None);
    }
}
