//! <summary>单独量测实际本地写竞争。用各读者看到的版本证明采样期间有共同的提交。</summary>
use super::{
    AuthBuffer, BoundedPool, ExitCode, Instant, LatencySummary, MAX_API_KEY_LEN, SecretInput,
    SlotStateKind, contention, elapsed_ns, make_slot_core, summarize,
};
use keynexus_types::RuntimeLifecycleState;

#[path = "write_window.rs"]
mod write_window;
pub(super) use write_window::report_window;

const READERS: usize = 8;
const ROUNDS: usize = 5;
const WARMUP: usize = 5_000;
const SAMPLES: usize = 50_000;

/// <summary>在整个 256 字节合成值中重复编码四个十六进制位。超出唯一编码范围即拒绝。</summary>
fn value(rev: u64) -> [u8; 256] {
    let [hi, lo] = u16::try_from(rev).expect("合成版本溢出").to_be_bytes();
    let tag = [hi >> 4, hi & 15, lo >> 4, lo & 15].map(|digit| b'A' + digit);
    let mut bytes = [0; 256];
    for chunk in bytes.chunks_exact_mut(tag.len()) {
        chunk.copy_from_slice(&tag);
    }
    bytes
}

/// <summary>核对本次交接的版本和完整内容。失败信息只报告原因，不打印缓冲区。</summary>
fn check_read(rev: u64, len: usize, bytes: &[u8]) {
    assert!(
        len == bytes.len() && bytes == value(rev),
        "准入内容与版本不一致"
    );
}

/// <summary>预热与计时段复用同一个操作。保留首末两次决定及原始耗时，归并留在全部线程退出后。</summary>
struct Trace {
    first: u64,
    last: u64,
    ns: Vec<u64>,
    // 只有独立诊断保存起止。原模式保留空向量，不分配时刻数组。
    clock: Vec<(Instant, Instant)>,
}

impl Trace {
    /// <summary>每个读者只能向前观察。唯一写入者必须每次精确推进一版。</summary>
    fn check_step(previous: u64, current: u64, writer: bool) {
        if writer {
            assert_eq!(current, previous + 1, "写入版本不连续");
        } else {
            assert!(current >= previous, "准入版本倒退");
        }
    }

    /// <summary>会合前结束所有预热。首个计时样本不得回到预热结束的槽版本之前。</summary>
    fn collect<const WINDOW: bool>(
        round: &contention::Round,
        writer: bool,
        warmup: usize,
        samples: usize,
        mut operation: impl FnMut() -> u64,
    ) -> Option<Self> {
        let mut ns = Vec::with_capacity(samples);
        let mut clock = Vec::with_capacity(if WINDOW { samples } else { 0 });
        let mut last = 1;
        let base = 1 + warmup as u64;
        for _ in 0..warmup {
            let rev = operation();
            Self::check_step(last, rev, writer);
            assert!(rev <= base);
            last = rev;
        }
        round.wait()?;
        last = base;
        let mut first = 0;
        for index in 0..samples {
            let start = Instant::now();
            let rev = operation();
            // 两种模式都只读两次时钟。编译期选择记录方式，存储不进入计时区间。
            if WINDOW {
                let end = Instant::now();
                let duration = end.checked_duration_since(start).expect("单项时钟倒退");
                ns.push(u64::try_from(duration.as_nanos()).expect("单项时长溢出"));
                clock.push((start, end));
            } else {
                ns.push(elapsed_ns(start));
            }
            Self::check_step(last, rev, writer);
            if index == 0 {
                first = rev;
            }
            last = rev;
        }
        Some(Self {
            first,
            last,
            ns,
            clock,
        })
    }
}

/// <summary>每轮新建一个槽和容量为一的写池。所有读写、清理和版本判定都使用实际宿主入口。</summary>
fn measure<const WINDOW: bool>(warmup: usize, samples: usize) -> Vec<Trace> {
    let (gate, slot, dest) = make_slot_core(Some(&value(1)));
    let pool = BoundedPool::new(1);
    let traces = contention::collect(READERS + 1, |index| {
        let (gate, slot, pool) = (&gate, &slot, &pool);
        move |round: &contention::Round| {
            let reg = gate.register().unwrap();
            if index == READERS {
                let mut rev = 1;
                return Trace::collect::<WINDOW>(round, true, warmup, samples, || {
                    let next = value(rev + 1);
                    let pending = slot
                        .prepare_local_set(rev, SecretInput::from_bytes(&next).unwrap(), pool)
                        .unwrap();
                    rev = slot.set_local(&reg, pending).unwrap();
                    rev
                });
            }
            let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
            Trace::collect::<WINDOW>(round, false, warmup, samples, || {
                let record = slot.admit_auth_into(&reg, dest, None, &mut out).unwrap();
                assert!(record.host_run_id == dest.host_run_id && record.slot_id == dest.slot_id);
                check_read(record.credential_rev, record.len, out.as_bytes());
                out.clear();
                record.credential_rev
            })
        }
    });
    // 收齐线程后再复核末次发布，不用额外读取补充任何读者的窗口。
    let end = 1 + warmup as u64 + samples as u64;
    assert_eq!(
        slot.state_and_credential_rev().unwrap(),
        (SlotStateKind::Baseline, Some(end))
    );
    {
        let reg = gate.register().unwrap();
        let mut out = AuthBuffer::<MAX_API_KEY_LEN>::new();
        let record = slot
            .admit_auth_into(&reg, dest, Some(end), &mut out)
            .unwrap();
        assert_eq!(record.credential_rev, end);
        check_read(end, record.len, out.as_bytes());
        out.clear();
    }
    assert_eq!(pool.in_use(), 0);
    assert_eq!(pool.peak_in_use(), 1);
    assert_eq!(pool.rejections(), 0);
    assert_eq!(gate.active_registrations(), 0);
    assert_eq!(gate.active_permits(), 0);
    gate.request_stop();
    assert_eq!(gate.lifecycle_state(), RuntimeLifecycleState::Stopped);
    traces
}

/// <summary>八读均在版本下界或之前开始，在上界或之后结束。只有严格正的区间才包含共同提交。</summary>
fn window(traces: &[Trace], warmup: usize, samples: usize) -> (u64, u64) {
    assert_eq!(traces.len(), READERS + 1);
    assert!(samples > 0 && traces.iter().all(|trace| trace.ns.len() == samples));
    let base = 1 + warmup as u64;
    let end = base + samples as u64;
    let writer = &traces[READERS];
    assert_eq!((writer.first, writer.last), (base + 1, end));
    let (mut lower, mut upper) = (base, end);
    for reader in &traces[..READERS] {
        assert!(base <= reader.first && reader.first <= reader.last && reader.last <= end);
        lower = lower.max(reader.first);
        upper = upper.min(reader.last);
    }
    (lower, upper)
}

/// <summary>各线程保留首末版本。读合池行保留共同区间的左开、右闭端点。</summary>
struct Row {
    first: u64,
    last: u64,
    timing: LatencySummary,
}

type RoundResult = Result<Vec<Row>, (u64, u64)>;

/// <summary>仅在一轮中归并读样本，所有工作线程均已退出。返回前释放本轮的原始数组。</summary>
fn finish(mut traces: Vec<Trace>, warmup: usize, samples: usize) -> RoundResult {
    let (lower, upper) = window(&traces, warmup, samples);
    if lower >= upper {
        return Err((lower, upper));
    }
    let mut merged = Vec::with_capacity(READERS * samples);
    let mut rows = Vec::with_capacity(READERS + 2);
    for (index, trace) in traces.iter_mut().enumerate() {
        if index < READERS {
            merged.extend_from_slice(&trace.ns);
        }
        rows.push(Row {
            first: trace.first,
            last: trace.last,
            timing: summarize(&mut trace.ns),
        });
    }
    rows.push(Row {
        first: lower,
        last: upper,
        timing: summarize(&mut merged),
    });
    Ok(rows)
}

/// <summary>先核对每轮，包括最后一轮。缺共同进展只保留诊断，禁止发布部分轮次分位数。</summary>
fn versions_valid(rounds: &[RoundResult]) -> bool {
    assert_eq!(rounds.len(), ROUNDS);
    let mut valid = true;
    for (index, result) in rounds.iter().enumerate() {
        if let Err((lower, upper)) = result {
            eprintln!(
                "第 {} 轮缺少共同提交，最大首版 {lower}，最小末版 {upper}",
                index + 1
            );
            valid = false;
        }
    }
    valid
}

/// <summary>所有样本均已回收。输出前检查整组的版本见证，保持原表格式。</summary>
fn publish(rounds: &[RoundResult], mut emit: impl FnMut(std::fmt::Arguments<'_>)) -> ExitCode {
    if !versions_valid(rounds) {
        return ExitCode::FAILURE;
    }
    emit(format_args!(
        "# 256 B 同槽写竞争 · 八读一写 · 每线程预热 {WARMUP}（ns，不判定发行）"
    ));
    emit(format_args!(
        "| 轮 | 角色 | 首版 | 末版 | 样本 | p50 | p95 | p99 | 最大 |"
    ));
    emit(format_args!("|---|---|---:|---:|---:|---:|---:|---:|---:|"));
    for (index, result) in rounds.iter().enumerate() {
        for (id, row) in result.as_ref().unwrap().iter().enumerate() {
            let role = match id {
                READERS => "写".to_owned(),
                id if id < READERS => format!("读{}", id + 1),
                _ => "读合池（共同区间）".to_owned(),
            };
            let timing = row.timing;
            emit(format_args!(
                "| {} | {role} | {} | {} | {} | {} | {} | {} | {} |",
                index + 1,
                row.first,
                row.last,
                timing.samples,
                timing.p50_ns,
                timing.p95_ns,
                timing.p99_ns,
                timing.max_ns
            ));
        }
    }
    ExitCode::SUCCESS
}

/// <summary>固定轮数和每线程工作量。先完成整组核验，再输出，不重试或补采。</summary>
pub(super) fn report() -> ExitCode {
    let rounds: Vec<_> = (0..ROUNDS)
        .map(|_| finish(measure::<false>(WARMUP, SAMPLES), WARMUP, SAMPLES))
        .collect();
    publish(&rounds, super::print_report_row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::catch_unwind;

    /// <summary>用可手算的九条轨迹核对版本和分位数。写入耗时故意大于所有读取耗时。</summary>
    fn fixture() -> Vec<Trace> {
        let mut traces: Vec<_> = (1..=READERS as u64)
            .map(|id| Trace {
                first: 2,
                last: 5,
                ns: vec![id, id, id],
                clock: Vec::new(),
            })
            .collect();
        traces[0].first = 3;
        traces[READERS - 1].last = 4;
        traces.push(Trace {
            first: 3,
            last: 5,
            ns: vec![101, 102, 103],
            clock: Vec::new(),
        });
        traces
    }

    /// <summary>允许只有一次共同提交。核对真实输出、逐线程计数、读合池与写分离。</summary>
    #[test]
    fn one_common_commit_is_enough_and_writes_are_separate() {
        let rounds: Vec<_> = (0..ROUNDS).map(|_| finish(fixture(), 1, 3)).collect();
        let mut lines = Vec::new();
        assert_eq!(
            publish(&rounds, |line| lines.push(line.to_string())),
            ExitCode::SUCCESS
        );
        assert_eq!(lines.len(), 3 + 10 * ROUNDS);
        for (index, rows) in lines[3..].chunks_exact(10).enumerate() {
            let i = index + 1;
            assert_eq!(
                rows[0],
                format!("| {i} | 读1 | 3 | 5 | 3 | 1 | 1 | 1 | 1 |")
            );
            assert_eq!(
                rows[7],
                format!("| {i} | 读8 | 2 | 4 | 3 | 8 | 8 | 8 | 8 |")
            );
            assert_eq!(
                rows[8],
                format!("| {i} | 写 | 3 | 5 | 3 | 102 | 103 | 103 | 103 |")
            );
            assert_eq!(
                rows[9],
                format!("| {i} | 读合池（共同区间） | 3 | 4 | 24 | 4 | 8 | 8 | 8 |")
            );
        }
    }

    /// <summary>首末相接、错开或一个读者未见写入时，即使只有末轮无效也不输出任何分位数。</summary>
    #[test]
    fn disjoint_or_stalled_readers_invalidate_all_rounds() {
        for (first, last, other_last) in [(4, 5, 4), (4, 5, 3), (3, 3, 4)] {
            let mut rounds: Vec<_> = (0..ROUNDS).map(|_| finish(fixture(), 1, 3)).collect();
            let mut broken = fixture();
            broken[0].first = first;
            broken[0].last = last;
            broken[READERS - 1].last = other_last;
            rounds[ROUNDS - 1] = finish(broken, 1, 3);
            assert_eq!(
                publish(&rounds, |_| panic!("不得发布部分数据")),
                ExitCode::FAILURE
            );
        }
    }

    /// <summary>线程、读写样本、预热边界及写入末版不匹配均为错误，不能当作无进展跳过。</summary>
    #[test]
    fn incomplete_or_out_of_range_traces_are_rejected() {
        for fault in 0..7 {
            let mut bad = fixture();
            match fault {
                0 => {
                    bad.pop();
                }
                1 => {
                    bad[0].ns.pop();
                }
                2 => {
                    bad[READERS].ns.pop();
                }
                3 => bad[1].first = 1,
                4 => bad[2].last = 6,
                5 => bad[READERS].first = 2,
                _ => bad[READERS].last = 4,
            }
            assert!(catch_unwind(|| finish(bad, 1, 3)).is_err());
        }
    }

    /// <summary>实际走过会合，覆盖预热回退、采样中途回退以及写入重复或跳版。</summary>
    #[test]
    fn intermediate_revisions_cannot_go_back_or_skip_writes() {
        for (writer, revisions) in [
            (false, [1, 1, 3, 4, 5]),
            (false, [1, 2, 4, 3, 5]),
            (true, [2, 3, 3, 4, 5]),
            (true, [2, 3, 5, 6, 7]),
        ] {
            let result = catch_unwind(|| {
                contention::collect(1, |_| {
                    let mut revisions = revisions.into_iter();
                    move |round: &contention::Round| {
                        Trace::collect::<false>(round, writer, 1, 4, || revisions.next().unwrap())
                    }
                })
            });
            assert!(result.is_err());
        }
    }

    /// <summary>同长度旧版本、错长度和尾字节不一致都必须被发现，编码不可绕回。</summary>
    #[test]
    fn reject_stale_or_partial_content() {
        let mut bytes = value(257);
        check_read(257, 256, &bytes);
        assert!(catch_unwind(|| check_read(1, 256, &bytes)).is_err());
        assert!(catch_unwind(|| check_read(257, 255, &bytes)).is_err());
        bytes[255] ^= 1;
        assert!(catch_unwind(|| check_read(257, 256, &bytes)).is_err());
        assert!(catch_unwind(|| value(65_536)).is_err());
    }

    /// <summary>小样本只验证同槽真实操作、终态和回收，不依赖调度器提供交错。</summary>
    #[test]
    fn real_slot_reaches_final_revision_and_drains() {
        let traces = measure::<false>(4, 16);
        assert!(traces.iter().all(|trace| trace.clock.capacity() == 0));
        let _ = window(&traces, 4, 16);
        let traces = measure::<true>(4, 16);
        assert!(traces.iter().all(|trace| trace.clock.len() == 16));
        let _ = window(&traces, 4, 16);
    }

    /// <summary>预热中断会关闭会合，回收登记和未提交准备项。原槽应能立即重新准备并提交。</summary>
    #[test]
    fn failed_writer_releases_waiters_and_preparation() {
        let (gate, slot, _) = make_slot_core(Some(&value(1)));
        let pool = BoundedPool::new(1);
        let prepare = || {
            slot.prepare_local_set(1, SecretInput::from_bytes(&value(2)).unwrap(), &pool)
                .unwrap()
        };
        let failed = catch_unwind(|| {
            contention::collect(READERS + 1, |index| {
                let gate = &gate;
                move |round: &contention::Round| {
                    let _reg = gate.register().unwrap();
                    if index == READERS {
                        let _pending = prepare();
                        panic!("写入中断");
                    }
                    round.wait()
                }
            })
        });
        assert_eq!(
            failed.unwrap_err().downcast_ref::<&str>(),
            Some(&"写入中断")
        );
        assert_eq!(gate.active_registrations(), 0);
        assert_eq!(pool.in_use(), 0);
        assert_eq!(
            slot.set_local(&gate.register().unwrap(), prepare())
                .unwrap(),
            2
        );
        assert_eq!(pool.in_use(), 0);
        gate.request_stop();
        assert_eq!(gate.lifecycle_state(), RuntimeLifecycleState::Stopped);
    }
}
