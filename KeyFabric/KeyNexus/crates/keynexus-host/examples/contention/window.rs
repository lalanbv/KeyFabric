//! 八读同槽的实际采样区间。线程会合只说明可以开始，不代表已执行操作。

use std::fmt;
use std::time::Instant;

pub(super) const READERS: usize = 8;
const LIMIT_NS: u64 = 30_000;

/// <summary>边界均相对最早首项开始。没有交集时保留原始逆序边界。</summary>
#[derive(Debug)]
pub(super) struct Progress {
    lower_ns: u128,
    upper_ns: u128,
    complete: [usize; READERS],
    slow_inside: usize,
    slow_outside: usize,
}

impl Progress {
    /// <summary>每个读者至少有一次完整操作，跨越交集的慢操作不能充当进展。</summary>
    fn observed(&self) -> bool {
        self.lower_ns < self.upper_ns && !self.complete.contains(&0)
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
            "共同进展={state} 最晚开始={} 最早结束={} 窗内完整={:?} 超过{LIMIT_NS}ns（内/外）={}/{}",
            self.lower_ns, self.upper_ns, self.complete, self.slow_inside, self.slow_outside,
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
    let mut progress = Progress {
        lower_ns: lower.checked_duration_since(origin).unwrap().as_nanos(),
        upper_ns: upper.checked_duration_since(origin).unwrap().as_nanos(),
        complete: [0; READERS],
        slow_inside: 0,
        slow_outside: 0,
    };
    let mut all = Vec::with_capacity(READERS * per_thread);
    for (count, batch) in progress.complete.iter_mut().zip(batches) {
        let mut prior = origin;
        for (start, end) in batch {
            assert!(start >= prior && end >= start, "同槽采样时钟回退");
            prior = end;
            let ns = u64::try_from(end.duration_since(start).as_nanos()).unwrap_or(u64::MAX);
            all.push(ns);
            // 左闭右开。与上界同刻的完成不能证明早于最早离场。低分辨率下允许零耗时。
            if lower <= start && end < upper {
                *count += 1;
                progress.slow_inside += usize::from(ns > LIMIT_NS);
            } else {
                progress.slow_outside += usize::from(ns > LIMIT_NS);
            }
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
        }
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
