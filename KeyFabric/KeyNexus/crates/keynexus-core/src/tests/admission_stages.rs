//! <summary>只为核心单元测试编译。对同一次合成准入取时，不能用另一笔快照代替锁区间。</summary>
use super::{make_slot, set_value, verified_for};
use crate::{AuthBuffer, BoundedPool, RuntimeGate};
use keynexus_types::{AdmissionRecord, limits::MAX_API_KEY_LEN};
use std::cell::Cell;
use std::cmp::Ordering;
use std::fmt::Write;
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

#[path = "../../../../Tests/support/contention.rs"]
mod contention;

const READERS: usize = 8;
// 与宿主 --contention-order 的两个预热量、两个样本量和四个独立进程次序一致。
const CASES: [(usize, usize); 4] = [(200, 500), (200, 10_000), (5_000, 500), (5_000, 10_000)];
const ORDERS: [[usize; 4]; 4] = [[0, 1, 3, 2], [1, 2, 0, 3], [2, 3, 1, 0], [3, 0, 2, 1]];

/// <summary>共享入口前、已持有、交付后仍持有、内层返回后。顺序与同笔校验共用。</summary>
#[derive(Clone, Copy)]
pub(crate) enum Point {
    BeforeShared,
    Holding,
    Copied,
    Returned,
}

/// <summary>每个线程只保存当前调用的四个标记及下一位置。</summary>
#[derive(Clone, Copy, Default)]
struct Marks {
    times: [Option<Instant>; 4],
    next: usize,
}

thread_local! {
    static ACTIVE: Cell<Option<Marks>> = const { Cell::new(None) };
}

/// <summary>未开启时不读钟。重复尝试或错序只记为失效，等离开状态锁和许可后再拒绝整组。</summary>
pub(crate) fn mark(point: Point) {
    if let Some(mut marks) = ACTIVE.get() {
        if marks.next == point as usize {
            marks.times[marks.next] = Some(Instant::now());
            marks.next += 1;
        } else {
            marks.next = usize::MAX;
        }
        ACTIVE.set(Some(marks));
    }
}

/// <summary>退出观测作用域时清空当前项。</summary>
struct Clear;

impl Drop for Clear {
    /// <summary>包括异常展开在内，每次调用均归还本线程的观测槽。</summary>
    fn drop(&mut self) {
        ACTIVE.set(None);
    }
}

/// <summary>一笔只接受一次完整共享路径，检查、写数组和排序均不进入整项计时。</summary>
fn capture<T>(call: impl FnOnce() -> T) -> (T, [Instant; 6]) {
    assert!(ACTIVE.get().is_none(), "禁止嵌套观测");
    let _clear = Clear;
    ACTIVE.set(Some(Marks::default()));
    let start = Instant::now();
    let result = call();
    let end = Instant::now();
    let marks = ACTIVE.take().unwrap();
    assert_eq!(marks.next, 4, "共享路径缺失或重复");
    let [before, holding, copied, returned] = marks.times.map(Option::unwrap);
    (result, [start, before, holding, copied, returned, end])
}

/// <summary>单个工作线程的会合时刻和按调用顺序保存的六个读数。</summary>
struct Reader {
    warmed: Instant,
    release: Instant,
    started: Instant,
    samples: Vec<[Instant; 6]>,
}

/// <summary>工作者已经全部回收才停止，任一工作者失败时也请求停止。</summary>
struct Stop<'a>(&'a RuntimeGate);

impl Drop for Stop<'_> {
    /// <summary>不等待或重试，成功路径还必须在返回前证实已排空。</summary>
    fn drop(&mut self) {
        self.0.request_stop();
    }
}

/// <summary>复用可关闭会合。同一槽在预热时完成首次观测，计时段只有八名普通读者。</summary>
fn measure(warmup: usize, count: usize) -> Vec<Reader> {
    let gate = RuntimeGate::new(64);
    let stop = Stop(&gate);
    let slot = Arc::new(make_slot(0x10, 0x20, 0x30, &gate));
    let dest = verified_for(&slot);
    let pattern = b"kf-prod-latency-bench-key-";
    let bytes: [u8; 256] = std::array::from_fn(|i| pattern[i % pattern.len()]);
    let reg = gate.register().unwrap();
    assert_eq!(set_value(&slot, &reg, &BoundedPool::new(8), &bytes), 1);
    drop(reg);
    let expected = AdmissionRecord {
        host_run_id: dest.host_run_id,
        slot_id: dest.slot_id,
        credential_rev: 1,
        len: bytes.len(),
    };
    let readers = contention::collect(READERS, |_| {
        let (gate, slot) = (&gate, &slot);
        let bytes = &bytes;
        move |round: &contention::Round| {
            let reg = gate.register().unwrap();
            let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
            let mut samples = Vec::with_capacity(count);
            for _ in 0..warmup {
                let record = slot.admit_auth_into(&reg, dest, None, &mut out).unwrap();
                assert!(record == expected && out.as_bytes() == bytes, "预热不符");
                out.clear();
            }
            let warmed = Instant::now();
            round.wait()?;
            let started = Instant::now();
            for _ in 0..count {
                let ((record, len), times) = capture(|| {
                    let record = slot.admit_auth_into(&reg, dest, None, &mut out).unwrap();
                    let written = black_box(out.as_bytes()).len();
                    black_box(record);
                    out.clear();
                    (record, written)
                });
                assert!(record == expected && len == expected.len && out.is_empty());
                samples.push(times);
            }
            Some(Reader {
                warmed,
                release: round.first_release().unwrap(),
                started,
                samples,
            })
        }
    });
    assert_eq!(gate.active_registrations(), 0);
    assert_eq!(gate.active_permits(), 0);
    drop(stop);
    assert!(gate.is_drained());
    readers
}

/// <summary>允许等刻，拒绝倒退和溢出。先逐项相减，再计算每列的最近秩。</summary>
fn ns(later: Instant, earlier: Instant) -> u64 {
    u64::try_from(later.checked_duration_since(earlier).unwrap().as_nanos()).unwrap()
}

/// <summary>原位排序只用回收后的临时列，不打乱同一项的时刻关联。</summary>
fn ranks(column: &mut [u64]) -> [u64; 4] {
    column.sort_unstable();
    [50, 95, 99, 100].map(|p| column[(column.len() * p).div_ceil(100) - 1])
}

/// <summary>仅按同笔五段归类。前五格分别统计唯一最长段，无法区分的并列单列。</summary>
fn longest(row: &[u64; 6]) -> usize {
    let mut at = 0;
    let mut tied = false;
    for i in 1..5 {
        // 只记录当前最大值的并列。后续出现更长的阶段时，先前的并列随之失效。
        match row[i + 1].cmp(&row[at + 1]) {
            Ordering::Greater => {
                at = i;
                tied = false;
            }
            Ordering::Equal => {
                tied = true;
            }
            Ordering::Less => {}
        }
    }
    if tied { 5 } else { at }
}

/// <summary>先保留第一笔最慢项的五段，再取各自的分位数。相同最大值不会拼成一笔。</summary>
fn describe(output: &mut String, samples: &[[u64; 6]]) {
    let mut peak = 0;
    for (i, row) in samples.iter().enumerate() {
        if row[0] > samples[peak][0] {
            peak = i;
        }
    }
    let mut column = Vec::with_capacity(samples.len());
    for (i, label) in ["整项", "锁前", "取锁", "持有", "归还", "收尾"]
        .iter()
        .enumerate()
    {
        column.clear();
        column.extend(samples.iter().map(|v| v[i]));
        write!(output, " {label}={:?}", ranks(&mut column)).unwrap();
    }
    let mut slow = [0_usize; 6];
    let mut ms = [0_usize; 6];
    for row in samples {
        if row[0] > 30_000 {
            let stage = longest(row);
            slow[stage] += 1;
            ms[stage] += usize::from(row[0] >= 1_000_000);
        }
    }
    writeln!(
        output,
        " 超过30000ns={slow:?} 毫秒={ms:?} 首峰={} 同笔={:?}",
        peak + 1,
        samples[peak]
    )
    .unwrap();
}

/// <summary>以最早预热结束为原点。只有每名读者都有完整操作落在半开交集内才有共同进展。</summary>
fn report(readers: &[Reader], count: usize) -> String {
    assert_eq!(readers.len(), READERS);
    assert!(count > 0 && readers.iter().all(|r| r.samples.len() == count));
    let origin = readers.iter().map(|r| r.warmed).min().unwrap();
    let release = readers[0].release;
    let lo = readers.iter().map(|r| r.samples[0][0]).max().unwrap();
    let hi = readers
        .iter()
        .map(|r| r.samples[count - 1][5])
        .min()
        .unwrap();
    let mut output = String::new();
    let mut all = Vec::with_capacity(READERS * count);
    let mut common = true;
    for (id, r) in readers.iter().enumerate() {
        assert!(r.warmed <= release && r.release == release && release <= r.started);
        let first = all.len();
        let mut previous = r.started;
        let mut complete = 0;
        for t in &r.samples {
            assert!(previous <= t[0], "本线程时刻倒退");
            previous = t[5];
            complete += usize::from(lo <= t[0] && t[5] < hi);
            let mut row = [0; 6];
            row[0] = ns(t[5], t[0]);
            for i in 1..6 {
                row[i] = ns(t[i], t[i - 1]);
            }
            assert_eq!(row[0], row[1..].iter().sum::<u64>());
            all.push(row);
        }
        common &= complete > 0;
        write!(
            output,
            "读者={} 预热完成={} 会合发布={} 起步={} 首项={} 末项={} 窗内={complete}",
            id + 1,
            ns(r.warmed, origin),
            ns(release, origin),
            ns(r.started, origin),
            ns(r.samples[0][0], origin),
            ns(previous, origin)
        )
        .unwrap();
        describe(&mut output, &all[first..]);
    }
    write!(output, "合池={} 共同进展={common}", all.len()).unwrap();
    describe(&mut output, &all);
    output
}

/// <summary>四场都验证通过才统一输出。保留无共同进展的原始全组统计。</summary>
fn run(order: usize) {
    let mut output = String::new();
    for (position, index) in ORDERS[order].into_iter().enumerate() {
        let (warmup, count) = CASES[index];
        let readers = measure(warmup, count);
        writeln!(
            output,
            "同笔探针（ns） 次序={order} 场次={} 每人预热={warmup} 每人样本={count}",
            position + 1
        )
        .unwrap();
        output.push_str(&report(&readers, count));
    }
    println!("\n{output}");
}

/// <summary>每个次序用单独的测试进程运行，常规回归只验证确定性条件。</summary>
macro_rules! order {
    ($name:ident, $number:literal) => {
        /// <summary>显式选择该次序的四个阶段场景。</summary>
        #[test]
        #[ignore = "独立运行同笔取时，不能用来判定发行"]
        fn $name() {
            run($number);
        }
    };
}

order!(order_0, 0);
order!(order_1, 1);
order!(order_2, 2);
order!(order_3, 3);

/// <summary>实测小场不限制调度。每项必须走已观测版本的实际共享入口。</summary>
#[test]
fn actual_shared_calls_cover_all_readers() {
    let readers = measure(2, 16);
    let text = report(&readers, 16);
    assert_eq!(text.matches("读者=").count(), READERS);
    assert_eq!(text.matches(" 同笔=").count(), READERS + 1);
    assert!(text.contains("合池=128 "));
}

/// <summary>重复、缺失、错序、嵌套及调用异常均拒绝，下一次观测可以独立重开。</summary>
#[test]
fn broken_marks_are_rejected_and_scope_recovers() {
    use Point::{BeforeShared, Copied, Holding, Returned};
    for points in [
        &[BeforeShared, Holding, Returned][..],
        &[BeforeShared, BeforeShared, Holding, Copied, Returned],
        &[BeforeShared, Copied, Holding, Returned],
        &[BeforeShared, Holding, Copied, Returned, Returned],
    ] {
        assert!(
            std::panic::catch_unwind(|| capture(|| {
                for p in points {
                    mark(*p);
                }
            }))
            .is_err()
        );
        assert!(ACTIVE.get().is_none());
    }
    assert!(std::panic::catch_unwind(|| capture(|| capture(|| ()))).is_err());
    assert!(std::panic::catch_unwind(|| capture(|| panic!("中断"))).is_err());
    let (_, times) = capture(|| {
        for p in [BeforeShared, Holding, Copied, Returned] {
            mark(p);
        }
    });
    assert!(times.windows(2).all(|t| t[0] <= t[1]));
    assert!(ACTIVE.get().is_none());
}

/// <summary>相同读数、正时长交集缺证、右端等刻、最慢同项及倒序都按实际边界判定。</summary>
#[test]
fn same_call_boundaries_are_not_percentile_differences() {
    use std::time::Duration;
    let origin = Instant::now();
    let row = |times: [u64; 6]| times.map(|t| origin + Duration::from_nanos(t));
    let mut readers: Vec<_> = (0..READERS)
        .map(|_| Reader {
            warmed: origin,
            release: origin,
            started: origin,
            samples: vec![row([0, 0, 2, 9, 9, 10]), row([10, 18, 19, 19, 19, 20])],
        })
        .collect();
    let text = report(&readers, 2);
    assert!(text.contains("共同进展=true"));
    assert_eq!(text.matches("窗内=1 ").count(), READERS);
    assert!(text.contains("首峰=1 同笔=[10, 0, 2, 7, 0, 1]"));
    readers[0].samples[0] = row([1, 1, 1, 1, 1, 1]);
    assert!(report(&readers, 2).contains("共同进展=false"));
    readers[1].samples[0] = row([0, 0, 2, 1, 9, 10]);
    assert!(std::panic::catch_unwind(|| report(&readers, 2)).is_err());
    assert_eq!(ranks(&mut [3, 0, 2, 1]), [1, 3, 3, 3]);
}

/// <summary>真实首次交付走独占发布，不能伪装成同笔共享样本。拒绝后不漏许可或影响下次观测。</summary>
#[test]
fn first_publication_is_not_a_shared_measurement() {
    let gate = RuntimeGate::new(1);
    let reg = gate.register().unwrap();
    let slot = make_slot(1, 2, 3, &gate);
    set_value(&slot, &reg, &BoundedPool::new(1), super::KEY_A);
    let read = || {
        let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
        let record = slot
            .admit_auth_into(&reg, verified_for(&slot), None, &mut out)
            .unwrap();
        assert!(out.as_bytes() == super::KEY_A);
        out.clear();
        record.credential_rev
    };
    let delivered = Cell::new(None);
    let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        capture(|| delivered.set(Some(read())))
    }));
    assert_eq!(delivered.get(), Some(1));
    assert!(first.is_err());
    assert!(ACTIVE.get().is_none());
    assert_eq!(gate.active_permits(), 0);
    assert_eq!(slot.pending_writers_for_test(), 0);
    assert!(!slot.observation_queued_for_test());
    assert_eq!(capture(read).0, 1);
    drop(reg);
    gate.request_stop();
    assert!(gate.is_drained());
}

/// <summary>长尾按整项取阈值。并列、等于候选值和恰满一毫秒分别核对。</summary>
#[test]
fn spike_stage_uses_same_row_and_preserves_ties() {
    // 首格是整项耗时，不参与五段比较。早期并列可被刷新，末段也可重新追平。
    assert_eq!(longest(&[17, 4, 4, 7, 1, 1]), 2);
    assert_eq!(longest(&[23, 4, 4, 7, 1, 7]), 5);
    assert_eq!(longest(&[15, 7, 1, 2, 2, 3]), 0);
    let mut out = String::new();
    describe(
        &mut out,
        &[
            [30_000, 30_000, 0, 0, 0, 0],
            [30_001, 0, 0, 0, 30_001, 0],
            [1_000_000, 0, 0, 500_000, 0, 500_000],
            [1_000_001, 1, 1, 999_999, 0, 0],
        ],
    );
    assert!(out.contains("超过30000ns=[0, 0, 1, 1, 0, 1] 毫秒=[0, 0, 1, 0, 0, 1] 首峰=4"));
}
