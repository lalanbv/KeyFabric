//! 过载控制的分段诊断。每段按宿主样本序号划界，禁止用段号代替实际时刻。

use super::tails::Split;
use super::{LOAD_WORKER_LIMIT, LoadWitness};
use std::fmt;
use std::ops::Range;
use std::time::Instant;

pub(super) const SEGMENTS: usize = 8;
pub(super) type Trace = [Option<LoadWitness>; SEGMENTS];
pub(super) type Cuts = [Option<Instant>; SEGMENTS - 1];

/// <summary>相邻两段共用同一分界，非整除时保留尾项，样本数小于八时允许空段。</summary>
pub(super) fn range(segment: usize, samples: usize) -> Range<usize> {
    segment * samples / SEGMENTS..(segment + 1) * samples / SEGMENTS
}

/// <summary>第一项沿用整窗判据。分段只认对应阶段中完整的实际操作，迟到或跨段均留空。</summary>
pub(super) fn inspect(
    trace: Trace,
    cuts: &Cuts,
    start: Instant,
    end: Instant,
) -> Option<(LoadWitness, u8)> {
    let first = trace.iter().flatten().next().copied()?;
    if !first.is_within(start, end) {
        return None;
    }
    let mut mask = 0;
    for (segment, item) in trace.into_iter().enumerate() {
        let lower = if segment == 0 {
            Some(start)
        } else {
            cuts[segment - 1]
        };
        let upper = if segment + 1 == SEGMENTS {
            Some(end)
        } else {
            cuts[segment]
        };
        if let (Some(item), Some(lower), Some(upper)) = (item, lower, upper) {
            if start <= lower && upper <= end && item.is_within(lower, upper) {
                mask |= 1 << segment;
            }
        }
    }
    Some((first, mask))
}

/// <summary>低位对应最早一段。主线程回收后按原始顺序标出最慢项和毫秒项，再做合池排序。</summary>
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Coverage {
    pub(super) masks: [u8; LOAD_WORKER_LIMIT],
    peak: usize,
    millis: usize,
    millis_with_both: usize,
    pub(super) tails: Split,
}

impl Coverage {
    /// <summary>由两条原始位图重算完整段的样本数，拒绝未定位、分组总量或峰值不符的摘要。</summary>
    pub(super) fn matches(&self, samples: usize, max_ns: u64) -> bool {
        let both = self.masks[0] & self.masks[1];
        let covered = (0..SEGMENTS)
            .filter(|segment| both & (1 << segment) != 0)
            .map(|segment| range(segment, samples).len())
            .sum();
        self.tails.matches(covered, samples, max_ns)
    }

    /// <summary>同样的峰值取首次，分段缺证不剔除耗时，也不冒充每一项都有同步负载。</summary>
    pub(super) fn locate(&mut self, ns: &mut [u64]) {
        let both = self.masks[0] & self.masks[1];
        let mut max = 0;
        for segment in 0..SEGMENTS {
            let items = &ns[range(segment, ns.len())];
            if items.is_empty() {
                for mask in &mut self.masks {
                    *mask &= !(1 << segment);
                }
            }
            for &value in items {
                if self.peak == 0 || value > max {
                    max = value;
                    self.peak = segment + 1;
                }
                if value >= 1_000_000 {
                    self.millis += 1;
                    self.millis_with_both += usize::from(both & (1 << segment) != 0);
                }
            }
        }
        // 首次峰值段和毫秒数依赖原顺序。全部定位后才允许原地分组。
        let samples = ns.len();
        let ranges = (0..SEGMENTS)
            .filter(|segment| both & (1 << segment) != 0)
            .map(|segment| range(segment, samples));
        self.tails = Split::measure(ns, ranges);
    }
}

impl fmt::Display for Coverage {
    /// <summary>从左到右按时间输出，零位表示没有取得该段证据。</summary>
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b] = self.masks.map(u8::reverse_bits);
        write!(
            f,
            "线程1={a:08b} 线程2={b:08b} 同段={:08b} 峰值段={} 毫秒项={} 双见证段毫秒项={}",
            a & b,
            self.peak,
            self.millis,
            self.millis_with_both
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// <summary>首段跨界仍是完整全窗见证。晚到、跨边界和与终点同刻的项不能补齐缺段。</summary>
    #[test]
    fn whole_window_does_not_certify_missing_segments() {
        let start = Instant::now();
        let tick = |n| start + Duration::from_nanos(n);
        let cuts = std::array::from_fn(|i| Some(tick((i as u64 + 1) * 10)));
        let pair = |a, b| {
            Some(LoadWitness {
                started: tick(a),
                finished: tick(b),
            })
        };
        let trace = [
            pair(2, 10),
            None,
            pair(20, 29),
            pair(39, 41),
            None,
            None,
            pair(70, 71),
            pair(79, 80),
        ];
        let (first, mask) = inspect(trace, &cuts, start, tick(80)).unwrap();
        assert_eq!(first.started, tick(2));
        assert_eq!(mask, 1 << 2);
        let mut late = [None; SEGMENTS];
        late[7] = pair(70, 70);
        assert_eq!(inspect(late, &cuts, start, tick(80)).unwrap().1, 1 << 7);
        late[7] = pair(70, 80);
        assert!(inspect(late, &cuts, start, tick(80)).is_none());
    }

    /// <summary>非整分样本保留尾项，毫秒门槛含等号，只有双方均有记录的段能计入双见证。</summary>
    #[test]
    fn control_peaks_use_unsorted_sample_order_and_both_workers() {
        let mut coverage = Coverage {
            masks: [0b10000111, 0b00001101],
            ..Coverage::default()
        };
        coverage.locate(&mut [0, 999_999, 2_000_000, 1_000_000, 4, 0, 1, 7, 2_000_000]);
        assert_eq!(
            coverage.to_string(),
            "线程1=11100001 线程2=10110000 同段=10100000 峰值段=3 毫秒项=3 双见证段毫秒项=1"
        );
        assert_eq!(
            coverage.tails.to_string(),
            "有证项=2 p99=2000000 最大=2000000 其余项=7 p99=2000000 最大=2000000 峰值归属=两组"
        );
        let mut single = Coverage {
            masks: [u8::MAX; LOAD_WORKER_LIMIT],
            ..Coverage::default()
        };
        single.locate(&mut [0]);
        assert!(single.matches(1, 0));
        assert!(!single.matches(1, 1));
        assert!(!single.matches(2, 0));
        assert!(!Coverage::default().matches(1, 0));
        assert_eq!(single.masks, [128, 128]);
        assert_eq!(single.peak, 8);
        assert_eq!(
            single.tails.to_string(),
            "有证项=1 p99=0 最大=0 其余项=0 p99=— 最大=— 峰值归属=有证"
        );
        for total in [1, 7, 8, 9, 500, 16_384, 50_000] {
            assert!(
                (0..SEGMENTS)
                    .flat_map(|part| range(part, total))
                    .eq(0..total)
            );
        }
    }
}
