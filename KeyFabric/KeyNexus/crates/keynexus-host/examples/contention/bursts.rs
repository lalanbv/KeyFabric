//! 从同一名读者的原序时延找出连续五百次准入的最差 p99，不跨读者拼窗。

use super::super::SHORT_SAMPLES as WIDTH;
use super::{LIMIT_NS, READERS};

// 最近秩为 n − floor(n / 100)，五百项对应第六大。相同时每项都要计入。
const TOP: usize = WIDTH / 100 + 1;

/// <summary>首次位置按本人的原始采样序号从一开始，超限数按不同的窗口起点计。</summary>
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Worst {
    p99: u64,
    first: usize,
    above: usize,
}

/// <summary>检查每个连续窗口。输入只含同一读者的连续项，offset 是该段之前的本人项数。</summary>
fn scan(ns: &[u64], offset: usize) -> Worst {
    assert!(ns.len() >= WIDTH);
    let mut worst = Worst {
        p99: 0,
        first: offset + 1,
        above: 0,
    };
    let mut slow = 0;
    let mut kept = [(0usize, 0u64); TOP];
    let mut len = 0;
    for (end, &value) in ns.iter().enumerate() {
        // 退出与进入各算一次。恰好五项超过门槛时第 495 项仍然达标。
        if end >= WIDTH {
            slow -= usize::from(ns[end - WIDTH] > LIMIT_NS);
        }
        slow += usize::from(value > LIMIT_NS);
        worst.above += usize::from(end + 1 >= WIDTH && slow >= TOP);

        // 只有新加入一个严格更大的值才可能刷新纪录。旧候选按序保存，
        // 仅在此时清除已滑出窗口的前缀，每项最多移过五个位置。
        if value <= worst.p99 {
            continue;
        }
        let start = (end + 1).saturating_sub(WIDTH);
        let mut expired = 0;
        while expired < len && kept[expired].0 < start {
            expired += 1;
        }
        if expired != 0 {
            kept.copy_within(expired..len, 0);
            len -= expired;
        }
        kept[len] = (end, value);
        len += 1;
        if len == TOP {
            // 之前最多有五项超过旧纪录。凑足六项时，最小者恰为新的第六大。
            // 首窗未满时这些项必然都在首窗内，后续只能提高纪录，起点仍为一。
            worst.p99 = kept.iter().map(|item| item.1).min().unwrap();
            worst.first = offset + start + 1;
            len = 0;
            for i in 0..TOP {
                if kept[i].1 > worst.p99 {
                    kept[len] = kept[i];
                    len += 1;
                }
            }
        }
    }
    assert_eq!(worst.above > 0, worst.p99 > LIMIT_NS);
    worst
}

/// <summary>只在八人均有足量样本时计算该范围。各段的起始下标相对整轮合池数组。</summary>
pub(super) fn measure(
    ns: &[u64],
    per_thread: usize,
    first: &[usize; READERS],
    counts: &[usize; READERS],
) -> Option<[Worst; READERS]> {
    if counts.iter().any(|&n| n < WIDTH) {
        return None;
    }
    Some(std::array::from_fn(|reader| {
        let start = first[reader];
        let end = start + counts[reader];
        assert!(reader * per_thread <= start && end <= (reader + 1) * per_thread);
        scan(&ns[start..end], start - reader * per_thread)
    }))
}

/// <summary>全轮和交集按同一读者顺序独立列出。缺证不能发布部分读者的结果。</summary>
pub(super) fn report(mode: &str, index: usize, scope: &str, data: &Option<[Worst; READERS]>) {
    if let Some(rows) = data {
        eprintln!(
            "同槽连续{WIDTH}（ns） 模式={mode} 场次={index} 范围={scope} 最差p99={:?} 首窗起项={:?} 超限窗={:?}",
            rows.map(|r| r.p99),
            rows.map(|r| r.first),
            rows.map(|r| r.above)
        );
    } else {
        eprintln!(
            "同槽连续{WIDTH}（ns） 模式={mode} 场次={index} 范围={scope} 未满足每人{WIDTH}项"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// <summary>独立基准逐窗排序，用最近秩正向定义计算，不复用候选筛选或超限计数。</summary>
    fn reference(ns: &[u64], offset: usize) -> Worst {
        let mut best = 0;
        let mut first = offset + 1;
        let mut above = 0;
        for (i, window) in ns.windows(500).enumerate() {
            let mut sorted = [0; 500];
            sorted.copy_from_slice(window);
            sorted.sort_unstable();
            let p99 = sorted[494];
            if p99 > best {
                first = offset + i + 1;
                best = p99;
            }
            above += usize::from(p99 > 30_000);
        }
        Worst {
            p99: best,
            first,
            above,
        }
    }

    /// <summary>第五个、临界值、第六个超限项，及首项滑出后并列时的最早起点。</summary>
    #[test]
    fn strict_limit_and_equal_peaks() {
        let mut values = [0; 501];
        assert_eq!(
            scan(&values, 0),
            Worst {
                p99: 0,
                first: 1,
                above: 0
            }
        );
        values[1..6].fill(u64::MAX);
        values[6] = LIMIT_NS;
        assert_eq!(
            scan(&values[..500], 7),
            Worst {
                p99: LIMIT_NS,
                first: 8,
                above: 0
            }
        );
        values[500] = LIMIT_NS + 1;
        assert_eq!(
            scan(&values, 7),
            Worst {
                p99: LIMIT_NS + 1,
                first: 9,
                above: 1
            }
        );
        values[0] = LIMIT_NS + 1;
        assert_eq!(
            scan(&values, 7),
            Worst {
                p99: LIMIT_NS + 1,
                first: 8,
                above: 2
            }
        );
    }

    /// <summary>首项与末项相隔五百时不得拼窗。峰值跨固定段，滑出后旧纪录仍保留。</summary>
    #[test]
    fn expired_candidates_and_crossing_boundaries_match_sort() {
        let mut values = [0; 1511];
        values[0] = 100_000;
        values[496..501].fill(100_000);
        assert_eq!(scan(&values, 0).p99, 0);
        values[501] = 90_000;
        values[1200..1206].fill(70_000);
        assert_eq!(scan(&values, 0).first, 3);
        assert_eq!(scan(&values, 0), reference(&values, 0));
        for (i, value) in values.iter_mut().enumerate() {
            *value = ((i * 769 + i * i * 503) % 113) as u64 * 300;
        }
        for len in [500, 501, 599, 999, 1000, 1511] {
            assert_eq!(scan(&values[..len], 11), reference(&values[..len], 11));
        }
    }

    /// <summary>全轮有足量时，交集少一个人或一项都不能输出。交集不能借用窗外的慢项。</summary>
    #[test]
    fn short_reader_withholds_group_and_preserves_own_positions() {
        const N: usize = 520;
        let mut all = [0; READERS * N];
        let starts = std::array::from_fn(|i| i * N);
        let first = std::array::from_fn(|i| starts[i] + i + 6);
        for i in 0..READERS {
            all[starts[i]..starts[i] + 6].fill(u64::MAX);
            all[first[i] + 495..first[i] + 501].fill(i as u64 + 1);
        }
        let original = all;
        let whole = measure(&all, N, &starts, &[N; READERS]).unwrap();
        let mut counts = [501; READERS];
        let inside = measure(&all, N, &first, &counts).unwrap();
        for i in 0..READERS {
            assert_eq!(whole[i].p99, u64::MAX);
            assert_eq!(
                inside[i],
                Worst {
                    p99: i as u64 + 1,
                    first: i + 8,
                    above: 0
                }
            );
            counts[i] = 499;
            assert!(measure(&all, N, &first, &counts).is_none());
            counts[i] = 0;
            assert!(measure(&all, N, &first, &counts).is_none());
            counts[i] = 501;
        }
        assert_eq!(all, original);
    }

    /// <summary>最晚起步排除六个慢项，末项同刻也不作证。原地分组后仍保留全部原始值。</summary>
    #[test]
    fn reader_bursts_use_actual_intersection_before_partitioning() {
        use std::time::{Duration, Instant};
        let origin = Instant::now();
        let mut batches = Vec::new();
        let mut expected = Vec::new();
        for reader in 0..READERS {
            let shift = if reader + 1 == READERS { 6 } else { 0 };
            let mut batch = Vec::new();
            for i in 0..520 {
                let ns = match (reader, i) {
                    (0, 0..=5) => 50_000,
                    (0, 501..=506) => 42_000,
                    (1, 514..=519) => 41_000,
                    _ => 100,
                };
                let start = origin + Duration::from_nanos((i + shift) * 100_000);
                batch.push((start, start + Duration::from_nanos(ns)));
                expected.push(ns);
            }
            batches.push(batch);
        }
        let (mut merged, progress) = super::super::analyze(batches, 520);
        assert_eq!(merged, expected);
        let full = progress.whole.unwrap();
        let inside = progress.inside.unwrap();
        assert_eq!(
            full[0],
            Worst {
                p99: 50_000,
                first: 1,
                above: 15
            }
        );
        assert_eq!(
            inside[0],
            Worst {
                p99: 42_000,
                first: 8,
                above: 13
            }
        );
        assert_eq!(full[1].p99, 41_000);
        assert_eq!(inside[1].p99, 100);
        assert_eq!(inside[2].first, 7);
        assert_eq!(inside[READERS - 1].first, 1);
        assert!(progress.tails(&mut merged).is_some());
        merged.sort_unstable();
        expected.sort_unstable();
        assert_eq!(merged, expected);
    }
}
