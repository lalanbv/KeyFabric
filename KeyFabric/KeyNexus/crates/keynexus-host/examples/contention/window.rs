//! 八读同槽的实际采样区间。线程会合只说明可以开始，不代表已执行操作。

use super::tails::Split;
use std::fmt;
use std::time::Instant;

pub(super) const READERS: usize = 8;
const LIMIT_NS: u64 = 30_000;
const SLICES: usize = 8;
const MILLIS_NS: u128 = 1_000_000;

/// <summary>边界均相对最早首项开始。没有交集时保留原始逆序边界。</summary>
#[derive(Debug)]
pub(super) struct Progress {
    lower_ns: u128,
    upper_ns: u128,
    complete: [usize; READERS],
    // 各读者的时刻单调，窗内完整项在原数组中必连续。仅在每人至少一项时使用首下标。
    first: [usize; READERS],
    max_ns: u64,
    slow_inside: usize,
    slow_outside: usize,
    // 对每个等长时间段取八个读者的最小完整操作数。只有全员有进展时才非零。
    min_per_slice: [usize; SLICES],
    millis_inside: usize,
    millis_outside: usize,
    long_gaps: usize,
    max_gap_ns: u128,
}

impl Progress {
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
        )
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
        complete: [0; READERS],
        first: [0; READERS],
        max_ns: 0,
        slow_inside: 0,
        slow_outside: 0,
        min_per_slice: [usize::MAX; SLICES],
        millis_inside: 0,
        millis_outside: 0,
        long_gaps: 0,
        max_gap_ns: 0,
    };
    let mut all = Vec::with_capacity(READERS * per_thread);
    for (reader, (count, batch)) in progress.complete.iter_mut().zip(batches).enumerate() {
        let mut slices = [0; SLICES];
        // 首项不含起步偏移。项间空档含校验、记录、可能的会合与调度，不能归入准入时延。
        let mut prior = batch[0].0;
        for (start, end) in batch {
            assert!(start >= prior && end >= start, "同槽采样时钟回退");
            let gap_ns = start.duration_since(prior).as_nanos();
            progress.max_gap_ns = progress.max_gap_ns.max(gap_ns);
            progress.long_gaps += usize::from(gap_ns >= MILLIS_NS);
            prior = end;
            let ns = u64::try_from(end.duration_since(start).as_nanos()).unwrap_or(u64::MAX);
            progress.max_ns = progress.max_ns.max(ns);
            all.push(ns);
            // 左闭右开。与上界同刻的完成不能证明早于最早离场。低分辨率下允许零耗时。
            if lower <= start && end < upper {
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
        for (minimum, n) in progress.min_per_slice.iter_mut().zip(slices) {
            *minimum = (*minimum).min(n);
        }
    }
    (all, progress)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::catch_unwind;
    use std::time::Duration;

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
            assert!(!p.observed() && p.complete == [0; READERS]);
            assert_eq!(all.len(), 16);
            assert!(p.to_string().contains("共同进展=未证实"));
            assert_eq!(p.tails(&mut all.clone()), None);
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
}
