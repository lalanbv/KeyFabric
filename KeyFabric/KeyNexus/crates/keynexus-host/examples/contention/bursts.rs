//! 从同一名读者的原序时延找出连续五百次准入的最差 p99，不跨读者拼窗。

use super::super::SHORT_SAMPLES as WIDTH;
use super::{LIMIT_NS, READERS, progress};
use std::time::Instant;

// 最近秩为 n − floor(n / 100)，五百项对应第六大。相同时每项都要计入。
const TOP: usize = WIDTH / 100 + 1;

/// <summary>首次位置按本人的原始采样序号从一开始，超限数按不同的窗口起点计。</summary>
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Worst {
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
fn measure(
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

/// <summary>本人首个最差窗内的同伴进展，以及该窗首个等于 p99 的操作内的见证人数。</summary>
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Witness {
    span_ns: u128,
    one: usize,
    five_hundred: usize,
    least: usize,
    item: usize,
    peers: usize,
}

/// <summary>两次二分只数完整落入 [start, end) 的项。先去掉穿过左界的项，空窗亦得零。</summary>
fn complete(batch: &[(Instant, Instant)], start: Instant, end: Instant) -> usize {
    let first = batch.partition_point(|&(begin, _)| begin < start);
    batch[first..].partition_point(|&(_, finish)| finish < end)
}

/// <summary>输入已按本人核对时序。窗口包含项间空档，单项则严格复用毫秒峰的见证定义。</summary>
fn witness(
    batches: &[Vec<(Instant, Instant)>],
    reader: usize,
    ns: &[u64],
    worst: Worst,
) -> Witness {
    let first = worst.first - 1;
    // 在同一人的未分组原序列中取首个相等项。并列时不根据见证人数挑选。
    let item = first
        + ns[first..first + WIDTH]
            .iter()
            .position(|&n| n == worst.p99)
            .expect("最近秩必须取自本人的最差窗");
    let batch = &batches[reader];
    let left = batch[first].0;
    let right = batch[first + WIDTH - 1].1;
    let (start, end) = batch[item];
    let mut result = Witness {
        span_ns: right.duration_since(left).as_nanos(),
        one: 0,
        five_hundred: 0,
        least: usize::MAX,
        item: item + 1,
        peers: progress::peers(batches, reader, start, end),
    };
    for (id, other) in batches.iter().enumerate() {
        if id != reader {
            let count = complete(other, left, right);
            result.one += usize::from(count > 0);
            result.five_hundred += usize::from(count >= WIDTH);
            result.least = result.least.min(count);
        }
    }
    debug_assert!(result.peers <= result.one);
    result
}

/// <summary>同一范围的原有统计和新增见证一起生成。任何人不足五百项时两者都缺证。</summary>
#[derive(Debug)]
pub(super) struct Group {
    worst: [Worst; READERS],
    witnesses: [Witness; READERS],
}

/// <summary>时刻与时延均按读者排列，交集的首窗位置也已换回本人原轮序号。</summary>
pub(super) fn analyze(
    ns: &[u64],
    batches: &[Vec<(Instant, Instant)>],
    first: &[usize; READERS],
    counts: &[usize; READERS],
) -> Option<Group> {
    let n = batches[0].len();
    let worst = measure(ns, n, first, counts)?;
    let witnesses = std::array::from_fn(|i| witness(batches, i, &ns[i * n..(i + 1) * n], worst[i]));
    Some(Group { worst, witnesses })
}

/// <summary>全轮和交集按同一读者顺序独立列出。缺证不能发布部分读者的结果。</summary>
pub(super) fn report(mode: &str, index: usize, scope: &str, data: &Option<Group>) {
    if let Some(Group {
        worst: rows,
        witnesses,
    }) = data
    {
        eprintln!(
            "同槽连续{WIDTH}（ns） 模式={mode} 场次={index} 范围={scope} 最差p99={:?} 首窗起项={:?} 超限窗={:?}",
            rows.map(|r| r.p99),
            rows.map(|r| r.first),
            rows.map(|r| r.above)
        );
        eprintln!(
            "同槽最差窗见证（ns） 模式={mode} 场次={index} 范围={scope} 跨度={:?} 同伴有项={:?} 同伴满{WIDTH}={:?} 同伴最少项={:?} 首个等值项={:?} 单项同伴={:?}",
            witnesses.map(|w| w.span_ns),
            witnesses.map(|w| w.one),
            witnesses.map(|w| w.five_hundred),
            witnesses.map(|w| w.least),
            witnesses.map(|w| w.item),
            witnesses.map(|w| w.peers)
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
    use std::time::Duration;

    /// <summary>穷举五个刻度上的三项合法时序与所有半开窗，逐项过滤对照两次二分。</summary>
    #[test]
    fn complete_matches_every_small_window() {
        let base = Instant::now();
        let ticks: [_; 5] = std::array::from_fn(|i| base + Duration::from_nanos(i as u64));
        let mut cases = 0;
        for mut code in 0..5usize.pow(6) {
            let t: [_; 6] = std::array::from_fn(|_| {
                let tick = ticks[code % 5];
                code /= 5;
                tick
            });
            if !t.is_sorted() {
                continue;
            }
            let batch = [(t[0], t[1]), (t[2], t[3]), (t[4], t[5])];
            for (i, &left) in ticks.iter().enumerate() {
                for &right in &ticks[i..] {
                    let expected = batch
                        .iter()
                        .filter(|&&(s, e)| left <= s && e < right)
                        .count();
                    assert_eq!(complete(&batch, left, right), expected);
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 3150);
    }

    /// <summary>六个相等毫秒项取首个，单项只见两人，整窗可见四人。右界同刻和本人均不得计入。</summary>
    #[test]
    fn tied_peak_and_window_have_distinct_witnesses() {
        let base = Instant::now();
        let at = |n| base + Duration::from_nanos(n);
        let right = at(998_000_000);
        let mut batches = vec![vec![(right, right); 500]; READERS];
        for (i, slot) in batches[0].iter_mut().enumerate() {
            let start = at(i as u64 * 2_000_000);
            *slot = (
                start,
                if i < 6 {
                    start + Duration::from_millis(1)
                } else {
                    start
                },
            );
        }
        batches[1].fill((base, base));
        batches[2].fill((at(1_000_000), at(1_000_000)));
        batches[2][0] = (base, at(1_000_000));
        batches[3][..499].fill((at(999_999), at(999_999)));
        batches[7][0] = (at(997_999_999), at(997_999_999));
        let (_, result) = super::super::analyze(batches, 500);
        assert!(result.inside.is_none());
        let group = result.whole.unwrap();
        assert_eq!(group.worst[0].p99, 1_000_000);
        assert_eq!(
            group.witnesses[0],
            Witness {
                span_ns: 998_000_000,
                one: 4,
                five_hundred: 2,
                least: 0,
                item: 1,
                peers: 2,
            }
        );
        assert_eq!(
            group.witnesses[1],
            Witness {
                span_ns: 0,
                one: 0,
                five_hundred: 0,
                least: 0,
                item: 1,
                peers: 0,
            }
        );
        assert_eq!(result.peak_peers, Some((0, 2)));
    }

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
        let full = progress.whole.as_ref().unwrap().worst;
        let inside = progress.inside.as_ref().unwrap().worst;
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
        // 交集内读者零的最差窗从第八项开始，首个等值项仍按本人原轮编号。
        let w = progress.inside.as_ref().unwrap().witnesses[0];
        assert_eq!(
            w,
            Witness {
                span_ns: 49_942_000,
                one: 7,
                five_hundred: 7,
                least: 500,
                item: 502,
                peers: 7,
            }
        );
        assert_eq!(progress.whole.as_ref().unwrap().witnesses[0].least, 493);
        assert!(progress.tails(&mut merged).is_some());
        merged.sort_unstable();
        expected.sort_unstable();
        assert_eq!(merged, expected);
    }
}
