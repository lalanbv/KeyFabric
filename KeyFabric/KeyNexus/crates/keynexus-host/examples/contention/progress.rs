//! 在同一轮的原时刻上核对最短等长前缀和单次停顿期间的其他读者进展。

use super::READERS;
use std::time::Instant;

/// <summary>短场全轮的计时区间交叠。每项仅记在本人名下，另保留无法证明正时长的项数。</summary>
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Overlap {
    pub(super) items: [usize; READERS],
    pub(super) peak: usize,
    pub(super) zero: usize,
}

/// <summary>输入已通过每人时序检查。只用原始时刻和固定游标，计时区间相交不代表同时执行。</summary>
pub(super) fn overlap(batches: &[Vec<(Instant, Instant)>]) -> Overlap {
    let mut result = Overlap::default();
    for (reader, batch) in batches.iter().enumerate() {
        // 对每名同伴只向前走。当前项之后的起点不会更早，已结束和零时长的项均可永久跳过。
        let mut cursor = [0; READERS];
        for &(start, end) in batch {
            if start == end {
                result.zero += 1;
                continue;
            }
            let mut active = 1;
            let mut shared = false;
            for (peer, other) in batches.iter().enumerate() {
                if reader == peer {
                    continue;
                }
                while let Some(&(a, b)) = other.get(cursor[peer]) {
                    if b <= start || a == b {
                        cursor[peer] += 1;
                        continue;
                    }
                    // 首个尚未结束的正时长项已足够判断。若它在右界或更晚才开始，后续也不相交。
                    shared |= a < end;
                    active += usize::from(a <= start);
                    break;
                }
            }
            result.items[reader] += usize::from(shared);
            // 同时在途数只会在某个起点增加。相同起点全部计入，恰好结束的项已排除。
            result.peak = result.peak.max(active);
        }
    }
    result
}

/// <summary>每名读者须在前缀共同窗内至少有目标数量的完整操作。没有这样的前缀时返回空。</summary>
pub(super) fn shortest(
    batches: &[Vec<(Instant, Instant)>],
    lower: Instant,
    target: usize,
) -> Option<usize> {
    assert!(target > 0);
    // 各前缀共享最晚首项起点。跳过左侧跨界项后，各人第 target 项都必须在右界之前完成。
    let mut latest = lower;
    for batch in batches {
        let first = batch.partition_point(|&(start, _)| start < lower);
        let &(_, finish) = batch.get(first..)?.get(target - 1)?;
        latest = latest.max(finish);
    }
    // 右界为各人前缀末项结束的最小值。每人都要再走到严格晚于 latest 的一项。
    // 同刻结束的所有项都跳过，最长的这段前缀是全员的最小可行长度。
    let mut required = 0;
    for batch in batches {
        let before = batch.partition_point(|&(_, end)| end <= latest);
        if before == batch.len() {
            return None;
        }
        required = required.max(before + 1);
    }
    Some(required)
}

/// <summary>在正交集内，求该读者完整操作不足目标数的最长整数纳秒子窗。输入仅含窗内完整项。</summary>
pub(super) fn longest_shortfall(
    items: &[(Instant, Instant)],
    lower: Instant,
    upper: Instant,
    target: usize,
) -> u128 {
    assert!(lower < upper && target > 0);
    let n = items.len();
    if n < target {
        return upper.duration_since(lower).as_nanos();
    }
    // 左闭右开。左端从共同窗起点开始时，右端最远可取第 target 项结束，恰好不含它。
    let mut longest = items[target - 1].1.duration_since(lower).as_nanos();
    // 左端只有越过某个起点才会减少完整项。越过第 i 项后，最早左端为其起点加 1 ns，
    // 右端可取第 i + target 项的结束。起点相同的一组只需最后一项，之前的候选不会更长。
    // 直接从跨度扣 1，避免构造超界时刻。同刻起止使跨度为零时没有正长候选。
    for (&(start, _), &(_, end)) in items.iter().zip(&items[target..]) {
        let width = end.duration_since(start).as_nanos().saturating_sub(1);
        longest = longest.max(width);
    }
    // 越过倒数第 target 项的起点后，即使一直延至右边界也凑不够目标数。
    let tail = upper.duration_since(items[n - target].0).as_nanos();
    longest.max(tail - 1)
}

/// <summary>仅统计在本次操作内至少完整执行一项的其他读者，同一人多次完成也只计一次。</summary>
pub(super) fn peers(
    batches: &[Vec<(Instant, Instant)>],
    reader: usize,
    start: Instant,
    end: Instant,
) -> usize {
    let mut count = 0;
    for (index, batch) in batches.iter().enumerate() {
        if index != reader {
            // 同一读者的起止非递减。首个未越过左界的候选若已触及右界，之后也不会命中。
            let first = batch.partition_point(|&(begin, _)| begin < start);
            count += usize::from(batch.get(first).is_some_and(|&(_, finish)| finish < end));
        }
    }
    debug_assert!(count < READERS);
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// <summary>独立枚举每个整数子窗，按原边界逐项计数。包含空轨迹、相等时刻及无正长缺证窗。</summary>
    #[test]
    fn longest_shortfall_matches_every_subwindow() {
        let base = Instant::now();
        let at = |n| base + Duration::from_nanos(n);
        for len in 0..=4 {
            // 同一条轨迹任意相邻端点可相等。四个时刻的全部非递减序列覆盖重复起点和跨项间隔。
            for mut code in 0..1_usize << (4 * len) {
                let mut times = [0; 8];
                for t in &mut times[..2 * len] {
                    *t = (code & 3) as u64;
                    code >>= 2;
                }
                if !times[..2 * len].is_sorted() {
                    continue;
                }
                let items: Vec<_> = times[..2 * len]
                    .chunks_exact(2)
                    .map(|p| (at(p[0]), at(p[1])))
                    .collect();
                for k in 1..=len + 1 {
                    let mut expected = 0;
                    for left in 0..4 {
                        for right in left + 1..=4 {
                            let count = items
                                .iter()
                                .filter(|&&(s, e)| at(left) <= s && e < at(right))
                                .count();
                            if count < k {
                                expected = expected.max(right - left);
                            }
                        }
                    }
                    assert_eq!(
                        longest_shortfall(&items, base, at(4), k),
                        u128::from(expected)
                    );
                }
            }
        }
    }

    /// <summary>刚满五百项、重复起点、跨越五百个起点和尾窗分别决定结果，右端同刻完成不作证。</summary>
    #[test]
    fn five_hundred_shortfall_keeps_exact_edges() {
        let base = Instant::now();
        let at = |n| base + Duration::from_nanos(n);
        let mut items = vec![(at(10), at(10)); 500];
        assert_eq!(longest_shortfall(&items[..499], base, at(30), 500), 30);
        assert_eq!(longest_shortfall(&items, base, at(30), 500), 19);
        assert_eq!(longest_shortfall(&items, base, at(20), 500), 10);
        items.extend([(at(50), at(51)); 500]);
        assert_eq!(longest_shortfall(&items, base, at(60), 500), 40);
    }

    /// <summary>逐对检查严格交叠，另在每个起点枚举全部在途项。保留零耗时项作为独立计数。</summary>
    fn direct_overlap(batches: &[Vec<(Instant, Instant)>]) -> Overlap {
        let mut result = Overlap::default();
        for (reader, batch) in batches.iter().enumerate() {
            for &(start, end) in batch {
                let hit = batches.iter().enumerate().any(|(peer, other)| {
                    peer != reader && other.iter().any(|&(a, b)| start.max(a) < end.min(b))
                });
                result.items[reader] += usize::from(hit);
                result.zero += usize::from(start == end);
                let count = batches
                    .iter()
                    .flatten()
                    .filter(|&&(a, b)| a <= start && start < b)
                    .count();
                result.peak = result.peak.max(count);
            }
        }
        result
    }

    /// <summary>长项包住多项只计一次，只有相接或零时长的同伴不能充数。</summary>
    #[test]
    fn nested_items_count_once_and_touching_ends_do_not_overlap() {
        let base = Instant::now();
        let at = |n| base + Duration::from_nanos(n);
        let mut batches = vec![vec![(at(3), at(3)); 3]; READERS];
        assert_eq!(overlap(&batches).peak, 0);
        batches[0] = vec![(at(0), at(1)), (at(1), at(9)), (at(9), at(10))];
        batches[1] = vec![(at(1), at(3)), (at(3), at(3)), (at(4), at(9))];
        assert_eq!(
            overlap(&batches),
            Overlap {
                items: [1, 2, 0, 0, 0, 0, 0, 0],
                peak: 2,
                zero: 19
            }
        );
    }

    /// <summary>逐个截短全部读者的轨迹，直接重算起止交集与完整项数，不使用二分或最晚完成公式。</summary>
    fn enumerate(batches: &[Vec<(Instant, Instant)>], target: usize) -> Option<usize> {
        (1..=batches[0].len()).find(|&n| {
            let lower = batches.iter().map(|b| b[0].0).max().unwrap();
            let upper = batches.iter().map(|b| b[n - 1].1).min().unwrap();
            batches.iter().all(|batch| {
                batch[..n]
                    .iter()
                    .filter(|&&(start, end)| lower <= start && end < upper)
                    .count()
                    >= target
            })
        })
    }

    /// <summary>穷举短轨迹的起步、零时长和间隔组合。每种目标都和逐前缀枚举比较。</summary>
    #[test]
    fn shortest_matches_all_small_prefixes() {
        let base = Instant::now();
        for bits in 0..1024 {
            let mut batches = Vec::new();
            for reader in 0..READERS {
                let bit = |i: usize| Duration::from_nanos(((bits >> i) & 1_usize) as u64);
                let mut time = base + bit(reader);
                let mut batch = Vec::new();
                for item in 0..5 {
                    let start = time + bit((reader + 2 * item) % 10);
                    time = start + bit((reader + 2 * item + 1) % 10);
                    batch.push((start, time));
                }
                batches.push(batch);
            }
            let lower = batches.iter().map(|b| b[0].0).max().unwrap();
            assert_eq!(
                overlap(&batches),
                direct_overlap(&batches),
                "交叠轨迹 {bits}"
            );
            for target in 1..=5 {
                assert_eq!(
                    shortest(&batches, lower, target),
                    enumerate(&batches, target),
                    "轨迹 {bits} 目标 {target}"
                );
            }
            for (reader, batch) in batches.iter().enumerate() {
                for &(start, end) in batch {
                    let expected = batches
                        .iter()
                        .enumerate()
                        .filter(|(i, other)| {
                            *i != reader && other.iter().any(|&(a, b)| start <= a && b < end)
                        })
                        .count();
                    assert_eq!(peers(&batches, reader, start, end), expected);
                }
            }
        }
    }
}
