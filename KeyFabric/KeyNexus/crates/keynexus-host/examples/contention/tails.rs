//! 回收后在同一份时延数组中分组。原始总表仍用所有样本，不调整候选门槛。

use std::fmt;
use std::ops::Range;

/// <summary>空组以 None 表示，与实测为零的时延分开。</summary>
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Tail {
    count: usize,
    p99: u64,
    max: u64,
}

impl Tail {
    /// <summary>最近秩 ceil(99n/100) 等于 n − floor(n/100)。仅在该秩之后查找更大的值。</summary>
    fn measure(values: &mut [u64]) -> Option<Self> {
        let count = values.len();
        if count == 0 {
            return None;
        }
        let rank = count - count / 100;
        let (_, &mut p99, upper) = values.select_nth_unstable(rank - 1);
        let max = upper.iter().copied().max().unwrap_or(p99);
        Some(Self { count, p99, max })
    }
}

/// <summary>有完整见证的组和其余组分别统计。只保存摘要，不复制样本。</summary>
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Split {
    covered: Option<Tail>,
    rest: Option<Tail>,
}

impl Split {
    /// <summary>调用方须先完成全部依赖时序的检查。按原顺序传入不相交区间。</summary>
    pub(super) fn measure(ns: &mut [u64], ranges: impl IntoIterator<Item = Range<usize>>) -> Self {
        let mut selected = 0;
        let mut end = 0;
        for range in ranges {
            assert!(end <= range.start && range.start <= range.end && range.end <= ns.len());
            end = range.end;
            // 前缀只含已选项。间隙短于新段时只需把段尾换入间隙，段首已在所需前缀内。
            // 不触碰后续区间。两个切片必不相交，整段相邻时无需移位。
            let moved = (range.start - selected).min(range.len());
            if moved > 0 {
                let (left, right) = ns[..end].split_at_mut(end - moved);
                left[selected..selected + moved].swap_with_slice(right);
            }
            selected += range.len();
        }
        let (covered, rest) = ns.split_at_mut(selected);
        Self {
            covered: Tail::measure(covered),
            rest: Tail::measure(rest),
        }
    }

    /// <summary>发布前对照独立记录的有效项数、全轮样本数和原始最大值。</summary>
    pub(super) fn matches(&self, covered: usize, total: usize, max: u64) -> bool {
        let count = |tail: Option<Tail>| tail.map_or(0, |t| t.count);
        count(self.covered) == covered
            && count(self.rest).checked_add(covered) == Some(total)
            && self.covered.map(|t| t.max).max(self.rest.map(|t| t.max)) == Some(max)
    }
}

impl fmt::Display for Split {
    /// <summary>同值峰值可分属两组，不能由首次最大值的位置推断其余项都更快。</summary>
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (label, tail) in [("有证", self.covered), ("其余", self.rest)] {
            if let Some(Tail { count, p99, max }) = tail {
                write!(f, "{label}项={count} p99={p99} 最大={max} ")?;
            } else {
                write!(f, "{label}项=0 p99=— 最大=— ")?;
            }
        }
        let peak = match (self.covered, self.rest) {
            (Some(a), Some(b)) if a.max == b.max => "两组",
            (Some(a), Some(b)) if a.max < b.max => "其余",
            (Some(_), _) => "有证",
            (None, Some(_)) => "其余",
            (None, None) => "无样本",
        };
        write!(f, "峰值归属={peak}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// <summary>独立排序校对最近秩，覆盖非整除、相邻区间、零值、重复极值及两个空组。</summary>
    #[test]
    fn partitions_match_sorted_reference_and_keep_every_sample() {
        let reference = |mut data: Vec<u64>| {
            data.sort_unstable();
            let count = data.len();
            data.last().map(|&max| Tail {
                count,
                p99: data[(count * 99).div_ceil(100) - 1],
                max,
            })
        };
        for len in [0, 1, 2, 7, 8, 9, 99, 100, 101, 199, 200, 201, 809] {
            let original: Vec<_> = (0..len)
                .map(|i| match i % 101 {
                    1 => u64::MAX,
                    2 => 0,
                    _ => ((i * 31) % 103) as u64,
                })
                .collect();
            for mask in 0..=u8::MAX {
                let mut ns = original.clone();
                let ranges = (0..8)
                    .filter(|p| mask & (1 << p) != 0)
                    .map(|p| p * len / 8..(p + 1) * len / 8);
                let mut marked = vec![false; len];
                for r in ranges.clone() {
                    marked[r].fill(true);
                }
                let group = |want| {
                    original
                        .iter()
                        .zip(&marked)
                        .filter_map(|(&n, &yes)| (yes == want).then_some(n))
                        .collect()
                };
                let result = Split::measure(&mut ns, ranges);
                assert_eq!(result.covered, reference(group(true)));
                assert_eq!(result.rest, reference(group(false)));
                let covered = marked.iter().filter(|&&yes| yes).count();
                let max = original.iter().copied().max().unwrap_or(0);
                assert_eq!(result.matches(covered, len, max), len > 0);
                assert!(!result.matches(covered + 1, len, max));
                assert!(!result.matches(covered, len + 1, max));
                assert!(!result.matches(covered, len, max ^ 1));
                let mut expected = original.clone();
                expected.sort_unstable();
                ns.sort_unstable();
                assert_eq!(ns, expected);
            }
        }
    }

    /// <summary>零耗时也是真实项。缺组不能列为零，并列峰值不得只报首组。</summary>
    #[test]
    fn empty_and_tied_groups_are_distinct() {
        assert_eq!(
            Split::measure(&mut [0, 0], [0..1, 1..1]).to_string(),
            "有证项=1 p99=0 最大=0 其余项=1 p99=0 最大=0 峰值归属=两组"
        );
        assert_eq!(
            Split::measure(&mut [0, 1], []).to_string(),
            "有证项=0 p99=— 最大=— 其余项=2 p99=1 最大=1 峰值归属=其余"
        );
        assert_eq!(
            Split::measure(&mut [0, 1], [0..1, 1..2]).to_string(),
            "有证项=2 p99=1 最大=1 其余项=0 p99=— 最大=— 峰值归属=有证"
        );
    }

    /// <summary>拒绝重叠、倒序、越界，避免计入同一笔两次。</summary>
    #[test]
    fn inconsistent_ranges_are_rejected() {
        for bad in [
            [0..2, 1..3],
            [2..3, 0..1],
            // 先留一个空位，使第二段起点不小于已选项数。即使关闭溢出检查，
            // 也必须由区间顺序判定拒绝重叠与逆序，不能靠计算间隙时下溢。
            [1..2, 1..3],
            [2..3, 1..2],
            [0..1, 1..5],
            [0..1, Range { start: 3, end: 2 }],
        ] {
            assert!(std::panic::catch_unwind(|| Split::measure(&mut [1, 2, 3], bad)).is_err());
        }
    }
}
