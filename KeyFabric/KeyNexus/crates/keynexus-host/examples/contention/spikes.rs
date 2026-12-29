//! 仅用于显式的控制过载毫秒项诊断。工作者独占轨迹，宿主只在回收后读取。
use super::{
    BenchmarkError, ControlLoadMode, ControlScenario, LOAD_START_TIMEOUT, LOAD_WORKER_LIMIT,
    LatencySummary, LoadWitness, LoadWorkerError, LoadWorkers, elapsed_ns, load, print_rounds,
};
use std::process::ExitCode;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const WIDTH: Duration = Duration::from_millis(1);
const WORKER_LIMIT: usize = 4096;
const HOST_LIMIT: usize = 1024;

/// <summary>原始场直接使用原有启动与计时函数，不建立逐项记录或另读时钟。</summary>
pub(super) trait Observe {
    /// <summary>两个工作者保持相同的连接池和业务结果判据。</summary>
    fn start(
        &mut self,
        load: &mut LoadWorkers,
        operation: impl FnMut() -> bool + Clone + Send + 'static,
    ) -> Result<(), LoadWorkerError> {
        load.start(operation)
    }
    /// <summary>正式计时只在这一处结束。调用前已完成受测操作。</summary>
    fn elapsed(&mut self, start: Instant, _index: usize) -> Result<u64, BenchmarkError> {
        Ok(elapsed_ns(start))
    }
    /// <summary>回收后、分段和排序前核对原序号。</summary>
    fn check(&mut self, _samples: &[u64]) -> Result<(), BenchmarkError> {
        Ok(())
    }
}
impl Observe for () {}

/// <summary>同一工作者的操作不可逆序。窗口不短于一毫秒时，只需要保留存在性。</summary>
#[derive(Default)]
struct History {
    entries: Vec<LoadWitness>,
    error: Option<&'static str>,
}
impl History {
    /// <summary>空的默认值只用于退出时移交所有权。活动工作者始终持有预留表。</summary>
    fn reserved() -> Self {
        Self {
            entries: Vec::with_capacity(WORKER_LIMIT),
            error: None,
        }
    }

    /// <summary>每笔只决定覆盖尾项或追加。达到容量时仍可安全覆盖，但不能截断记录。</summary>
    fn record(&mut self, z: LoadWitness) -> bool {
        let n = self.entries.len();
        if z.finished < z.started || self.entries.last().is_some_and(|y| y.finished > z.started) {
            self.error = Some("控制操作时钟倒退");
            return false;
        }
        // 连续 X、Y、Z 中，含 Y 却不含 X 和 Z 的窗口必须始于 X 开始之后，
        // 且止于 Z 结束或更早。若三项跨度不超过一毫秒，这样的窗口必短于一毫秒。
        if n >= 2 && z.finished.duration_since(self.entries[n - 2].started) <= WIDTH {
            self.entries[n - 1] = z;
        } else if n < WORKER_LIMIT {
            self.entries.push(z);
        } else {
            self.error = Some("控制操作记录已满");
            return false;
        }
        true
    }
    /// <summary>结束时刻同样单调，首个起点达标的操作若已越界，后续也无完整操作。</summary>
    /// <remarks>缺证时只需看左界两侧最近的调用。结束与右界同刻仍缺证。</remarks>
    /// <remarks>压缩时 X、Z 跨度不超过一毫秒。若移除的 Y 与窗口正交叠，且
    /// X 起点不早于左界，X 必在右界前完成。否则 Z 不早于左界开始，且在右界
    /// 前完成。故缺证窗口与任何被删除的 Y 都不可能有正时长交叠。</remarks>
    fn activity(&self, window: LoadWitness) -> Activity {
        assert!(window.finished.duration_since(window.started) >= WIDTH);
        let i = self.entries.partition_point(|v| v.started < window.started);
        let next = self.entries.get(i);
        if next.is_some_and(|v| v.is_within(window.started, window.finished)) {
            return Activity::Complete;
        }
        // 起点恰在左界的调用若不完整，则必然覆盖整个窗口。
        let prev = self.entries[..i].last();
        if prev.is_some_and(|v| v.finished >= window.finished)
            || next.is_some_and(|v| v.started == window.started)
        {
            return Activity::Cover;
        }
        match (
            prev.is_some_and(|v| v.finished > window.started),
            next.is_some_and(|v| v.started < window.finished),
        ) {
            (true, true) => Activity::Both,
            (true, false) => Activity::Left,
            (false, true) => Activity::Right,
            (false, false) => Activity::Gap,
        }
    }
}

/// <summary>完整操作是唯一的逐项见证。缺证时只描述正时长交叠的形状。</summary>
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Activity {
    Complete,
    Cover,
    Left,
    Right,
    Both,
    Gap,
}
impl Activity {
    /// <summary>两端表示两次不同调用。没有正交叠也不能据此断言线程停工。</summary>
    fn label(self) -> &'static str {
        match self {
            Self::Complete => "完整",
            Self::Cover => "单笔覆盖",
            Self::Left => "仅左端",
            Self::Right => "仅右端",
            Self::Both => "分占两端",
            Self::Gap => "无交叠",
        }
    }
}

/// <summary>线程退出时一次交还缓冲区。即使中途失败，所有工作者仍由原停止路径收回。</summary>
struct Worker {
    result: Arc<OnceLock<History>>,
    history: History,
}
impl Drop for Worker {
    /// <summary>每个槽只有一个写入者。析构不等待宿主，不在异常展开中报告第二个错误。</summary>
    fn drop(&mut self) {
        let _ = self.result.set(std::mem::take(&mut self.history));
    }
}
impl Worker {
    /// <summary>把实际操作完整包在时间对内。失败直接使工作者退出，不将失败计作进展。</summary>
    fn run(&mut self, operation: &mut impl FnMut() -> bool) -> bool {
        let started = Instant::now();
        if !operation() {
            return false;
        }
        self.history.record(LoadWitness {
            started,
            finished: Instant::now(),
        })
    }
}

struct Spike {
    index: usize,
    window: LoadWitness,
    activity: [Activity; LOAD_WORKER_LIMIT],
}
struct Capture {
    results: [Arc<OnceLock<History>>; LOAD_WORKER_LIMIT],
    spikes: Vec<Spike>,
    previous: Option<Instant>,
}
impl Capture {
    /// <summary>每轮独立分配，上一轮的控制活动不能作为下一轮的证据。</summary>
    fn new() -> Self {
        Self {
            results: std::array::from_fn(|_| Arc::new(OnceLock::new())),
            spikes: Vec::with_capacity(HOST_LIMIT),
            previous: None,
        }
    }
    /// <summary>只记录毫秒项，拒绝时钟倒退和溢出，不添加第二次结束读钟。</summary>
    fn append(&mut self, index: usize, w: LoadWitness) -> Result<u64, BenchmarkError> {
        let duration = w
            .finished
            .checked_duration_since(w.started)
            .filter(|_| self.previous.is_none_or(|p| p <= w.started))
            .ok_or(BenchmarkError::Observation("宿主单项时钟倒退"))?;
        self.previous = Some(w.finished);
        if duration >= WIDTH {
            if self.spikes.len() == HOST_LIMIT {
                return Err(BenchmarkError::Observation("宿主毫秒项记录已满"));
            }
            self.spikes.push(Spike {
                index,
                window: w,
                activity: [Activity::Gap; LOAD_WORKER_LIMIT],
            });
        }
        u64::try_from(duration.as_nanos()).map_err(|_| BenchmarkError::IncompleteRound)
    }
}

impl Observe for Capture {
    /// <summary>在启动前按人预留，采样循环不加锁、不等待另一条线程、不扩容。</summary>
    fn start(
        &mut self,
        load: &mut LoadWorkers,
        operation: impl FnMut() -> bool + Clone + Send + 'static,
    ) -> Result<(), LoadWorkerError> {
        let workers = self.results.each_ref().map(|slot| Worker {
            result: Arc::clone(slot),
            history: History::reserved(),
        });
        for mut worker in workers {
            let mut call = operation.clone();
            load.spawn(move || worker.run(&mut call))?;
        }
        load.wait_until_ready(LOAD_START_TIMEOUT)
    }
    /// <summary>用与原表相同的起止形成左闭右开区间，写表发生在计时结束之后。</summary>
    fn elapsed(&mut self, start: Instant, index: usize) -> Result<u64, BenchmarkError> {
        self.append(
            index,
            LoadWitness {
                started: start,
                finished: Instant::now(),
            },
        )
    }
    /// <summary>对照未排序的原表，防止缺行、序号错位、重复或只挑选部分并列峰值。</summary>
    fn check(&mut self, samples: &[u64]) -> Result<(), BenchmarkError> {
        let mut rows = self.spikes.iter_mut();
        for (i, &ns) in samples.iter().enumerate() {
            if Duration::from_nanos(ns) < WIDTH {
                continue;
            }
            let row = rows.next().ok_or(BenchmarkError::IncompleteRound)?;
            if row.index != i
                || row
                    .window
                    .finished
                    .duration_since(row.window.started)
                    .as_nanos()
                    != u128::from(ns)
            {
                return Err(BenchmarkError::IncompleteRound);
            }
            for (worker, slot) in self.results.iter().enumerate() {
                let history = slot.get().ok_or(BenchmarkError::IncompleteRound)?;
                row.activity[worker] = history.activity(row.window);
            }
        }
        if rows.next().is_some()
            || self.results.iter().any(|s| {
                s.get()
                    .is_none_or(|h| h.entries.is_empty() || h.error.is_some())
            })
        {
            return Err(BenchmarkError::IncompleteRound);
        }
        Ok(())
    }
}

/// <summary>本轮只保留宿主毫秒项，线程轨迹在回收并完成核对后立即释放。</summary>
struct Round {
    summary: LatencySummary,
    items: Vec<Spike>,
}
impl Round {
    /// <summary>段掩码与逐项掩码各自求值，不能互相补证。无毫秒项也明确打印零。</summary>
    fn emit(&self, name: &str, round: usize, mut emit: impl FnMut(std::fmt::Arguments<'_>)) {
        let p = self.summary.load_progress.expect("已通过过载核对");
        let mut counts = [0usize; 3];
        for x in &self.items {
            let segment = (0..load::SEGMENTS)
                .find(|&j| load::range(j, self.summary.samples).contains(&x.index))
                .expect("已核对序号");
            let covered = p.coverage.masks.iter().all(|m| m & (1 << segment) != 0);
            let [a, b] = x.activity.map(|v| u8::from(v == Activity::Complete));
            counts[usize::from(a + b)] += 1;
            emit(format_args!(
                "控制毫秒明细 场景={name} 轮={round} 序号={} 耗时ns={} 段={} 同段双见证={} 逐项见证={}{}",
                x.index,
                x.window
                    .finished
                    .duration_since(x.window.started)
                    .as_nanos(),
                segment + 1,
                u8::from(covered),
                a,
                b
            ));
            for (worker, activity) in x.activity.iter().enumerate() {
                if *activity != Activity::Complete {
                    emit(format_args!(
                        "控制毫秒边界 场景={name} 轮={round} 序号={} 线程={} 交叠={}",
                        x.index,
                        worker + 1,
                        activity.label()
                    ));
                }
            }
        }
        emit(format_args!(
            "控制毫秒汇总 场景={name} 轮={round} 毫秒项={} 无见证={} 单方={} 双方={}",
            self.items.len(),
            counts[0],
            counts[1],
            counts[2]
        ));
    }
}

/// <summary>只测两场过载。所有轮次成功后才打印结果，不在缺证、异常或耗尽时输出部分分位数。</summary>
pub(super) fn report() -> ExitCode {
    let mut scenes = Vec::new();
    for (name, scene) in [
        (
            "选择",
            ControlScenario::Selection(ControlLoadMode::Overloaded),
        ),
        ("急停", ControlScenario::Disarm),
    ] {
        let mut rounds = Vec::with_capacity(5);
        for number in 1..=5 {
            let mut probe = Capture::new();
            match scene.measure_with(false, 500, &mut probe) {
                Ok(summary) => rounds.push(Round {
                    summary,
                    items: probe.spikes,
                }),
                Err(error) => {
                    eprintln!("{name} 第 {number} 轮无效：{error}");
                    for (i, slot) in probe.results.iter().enumerate() {
                        if let Some(reason) = slot.get().and_then(|h| h.error) {
                            eprintln!("控制线程 {}：{reason}", i + 1);
                        }
                    }
                    return ExitCode::FAILURE;
                }
            }
        }
        scenes.push((name, rounds));
    }
    println!("# 控制毫秒项独立诊断（含额外计时，不判定发行）");
    println!("| 场景 | 轮 | 样本 | p50 | p95 | p99 | 最大 |");
    println!("|---|---:|---:|---:|---:|---:|---:|");
    for (name, rounds) in scenes {
        let summaries: Vec<_> = rounds.iter().map(|r| r.summary).collect();
        print_rounds(name, &summaries);
        for (i, r) in rounds.iter().enumerate() {
            r.emit(name, i + 1, |row| eprintln!("{row}"));
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::super::{LoadWindowProgress, summarize};
    use super::*;

    /// <summary>刻度为微秒，允许同刻操作和逆序反例。</summary>
    fn point(t: Instant, s: u64, e: u64) -> LoadWitness {
        LoadWitness {
            started: t + Duration::from_micros(s),
            finished: t + Duration::from_micros(e),
        }
    }

    /// <summary>同刻、连续覆盖、边界相接及跨界都与未压缩的逐笔查找一致。</summary>
    #[test]
    fn compression_matches_complete_intervals() {
        let t = Instant::now();
        let mut history = History::reserved();
        for mut code in 0..4096 {
            let mut cursor = 0;
            let mut all = [point(t, 0, 0); 6];
            history.entries.clear();
            for item in &mut all {
                let start = cursor + 250 * (code & 1);
                cursor = start + 250 * ((code >> 1) & 1);
                code >>= 2;
                *item = point(t, start, cursor);
                assert!(history.record(*item));
            }
            for left in (0..=3000).step_by(250) {
                for width in [1000, 1001, 1500] {
                    let w = point(t, left, left + width);
                    assert_eq!(
                        history.activity(w) == Activity::Complete,
                        all.iter()
                            .any(|x| w.started <= x.started && x.finished < w.finished)
                    );
                }
            }
        }
        history.entries.clear();
        for n in [0, 1, 1000] {
            assert!(history.record(point(t, n, n)));
        }
        assert_eq!(history.entries.len(), 2);
        assert_eq!(history.activity(point(t, 1, 1001)), Activity::Complete);
        assert_eq!(history.activity(point(t, 1001, 2001)), Activity::Gap);
    }

    /// <summary>直接看原表中所有与窗口相交的调用。覆盖同刻、相接、长操作和不同量级的窗口。</summary>
    #[test]
    fn missing_witness_keeps_exact_boundaries() {
        let t = Instant::now();
        let mut h = History::reserved();
        let mut seen = [false; 6];
        for mut code in 0..9_usize.pow(4) {
            let mut cursor = 0;
            let mut all = [point(t, 0, 0); 4];
            h.entries.clear();
            for v in &mut all {
                let start = cursor + [0, 250, 1250][code % 3];
                cursor = start + [0, 500, 1500][code / 3 % 3];
                code /= 9;
                *v = point(t, start, cursor);
                assert!(h.record(*v));
            }
            for left in (0..=cursor + 250).step_by(250) {
                for width in [1000, 1001, 1500] {
                    let w = point(t, left, left + width);
                    let expected = if all
                        .iter()
                        .any(|v| w.started <= v.started && v.finished < w.finished)
                    {
                        Activity::Complete
                    } else {
                        let mut overlap = all
                            .iter()
                            .filter(|v| v.started.max(w.started) < v.finished.min(w.finished));
                        match overlap.next() {
                            None => Activity::Gap,
                            Some(_) if overlap.next().is_some() => Activity::Both,
                            Some(x) if x.started > w.started => Activity::Right,
                            Some(x) if x.finished < w.finished => Activity::Left,
                            Some(_) => Activity::Cover,
                        }
                    };
                    assert_eq!(h.activity(w), expected);
                    seen[expected as usize] = true;
                }
            }
        }
        assert!(seen.into_iter().all(|v| v));
    }

    /// <summary>到达预留上限后可覆盖尾项，不能扩容或用失败项代替已有项。</summary>
    #[test]
    fn capacity_and_reversal_fail_closed() {
        let t = Instant::now();
        let mut h = History::reserved();
        let start = h.entries.as_ptr();
        for i in 0..WORKER_LIMIT as u64 {
            assert!(h.record(point(t, i * 600, i * 600)));
        }
        let last = (WORKER_LIMIT as u64 - 1) * 600;
        assert!(h.record(point(t, last + 1, last + 2)));
        assert!(!h.record(point(t, last + 1500, last + 1501)));
        assert_eq!(h.error, Some("控制操作记录已满"));
        assert_eq!(h.entries.as_ptr(), start);
        assert_eq!(h.entries.len(), WORKER_LIMIT);
        let mut probe = Capture::new();
        for i in 0..HOST_LIMIT {
            let x = i as u64 * 1000;
            assert_eq!(probe.append(i, point(t, x, x + 1000)).unwrap(), 1_000_000);
        }
        let x = HOST_LIMIT as u64 * 1000;
        assert!(probe.append(HOST_LIMIT, point(t, x, x + 1000)).is_err());
        assert_eq!(probe.spikes.len(), HOST_LIMIT);
        let mut probe = Capture::new();
        assert!(probe.append(0, point(t, 1, 0)).is_err());
        assert_eq!(probe.append(0, point(t, 0, 999)).unwrap(), 999_000);
        assert!(probe.append(1, point(t, 998, 1000)).is_err());
        let mut h = History::reserved();
        assert!(h.record(point(t, 0, 2)));
        assert!(!h.record(point(t, 1, 3)));
        assert_eq!(h.error, Some("控制操作时钟倒退"));
        assert!(!h.record(point(t, 5, 4)));
    }

    /// <summary>使用真实回收通道完成原始顺序复核。分段位图和逐项证据允许两个方向的不同。</summary>
    #[test]
    fn item_and_segment_are_independent() {
        let t = Instant::now();
        let mut p = Capture::new();
        for (slot, pairs) in p.results.iter().zip([
            [(0, 1000), (1000, 1999), (2000, 2001), (3100, 4200)],
            [(999, 1001), (1200, 1300), (1999, 3000), (3200, 3200)],
        ]) {
            let mut h = History::reserved();
            for (a, b) in pairs {
                assert!(h.record(point(t, a, b)));
            }
            assert!(slot.set(h).is_ok());
        }
        let mut ns = [0; 8];
        for (i, v) in ns.iter_mut().enumerate() {
            let x = i as u64 * 1000;
            *v = p
                .append(i, point(t, x, x + if i < 4 { 1000 } else { 400 }))
                .unwrap();
        }
        p.check(&ns).unwrap();
        let mut coverage = load::Coverage::default();
        coverage.masks = [1, 1];
        coverage.locate(&mut ns);
        let mut summary = summarize(&mut ns);
        summary.load_progress = Some(LoadWindowProgress {
            window_ns: 8_000_000,
            witness_offsets_ns: [(0, 1); 2],
            coverage,
        });
        let mut result = Round {
            summary,
            items: p.spikes,
        };
        let mut rows = Vec::new();
        result.emit("选择", 1, |row| rows.push(row.to_string()));
        assert_eq!(rows.len(), 9);
        for (row, expected) in rows.iter().zip([
            "段=1 同段双见证=1 逐项见证=00",
            "控制毫秒边界 场景=选择 轮=1 序号=0 线程=1 交叠=单笔覆盖",
            "控制毫秒边界 场景=选择 轮=1 序号=0 线程=2 交叠=仅右端",
            "段=2 同段双见证=0 逐项见证=11",
            "逐项见证=10",
            "控制毫秒边界 场景=选择 轮=1 序号=2 线程=2 交叠=单笔覆盖",
            "逐项见证=01",
            "控制毫秒边界 场景=选择 轮=1 序号=3 线程=1 交叠=仅右端",
            "毫秒项=4 无见证=1 单方=2 双方=1",
        ]) {
            assert!(row.ends_with(expected), "{row}");
        }
        result.items.clear();
        rows.clear();
        result.emit("急停", 2, |row| rows.push(row.to_string()));
        assert_eq!(
            rows,
            ["控制毫秒汇总 场景=急停 轮=2 毫秒项=0 无见证=0 单方=0 双方=0"]
        );
    }

    /// <summary>即使没有毫秒项也要求两份轨迹。并列项、缺行和错序按排序前原表验证。</summary>
    #[test]
    fn requires_both_histories_and_exact_host_rows() {
        let t = Instant::now();
        let mut p = Capture::new();
        assert!(p.check(&[1]).is_err());
        for slot in &p.results {
            let mut h = History::reserved();
            assert!(h.record(point(t, 0, 0)));
            assert!(slot.set(h).is_ok());
        }
        p.check(&[1]).unwrap();
        p.append(1, point(t, 1000, 2000)).unwrap();
        assert!(p.check(&[1]).is_err());
        assert!(p.check(&[1, 1_000_000, 1_000_000]).is_err());
        assert!(p.check(&[1, 1_000_001]).is_err());
        assert!(p.check(&[1_000_000, 1]).is_err());
    }

    /// <summary>就绪后的操作失败与异常展开均拒绝，所有自己的缓冲区都在 join 之前交还。</summary>
    #[test]
    fn failed_capture_reclaims_all_workers() {
        for unwind in [false, true] {
            let mut p = Capture::new();
            let mut load = LoadWorkers::default();
            let mut first = true;
            p.start(&mut load, move || {
                if std::mem::take(&mut first) {
                    return true;
                }
                assert!(!unwind, "受控工作者异常");
                false
            })
            .unwrap();
            let deadline = Instant::now() + LOAD_START_TIMEOUT;
            while load
                .workers
                .iter()
                .flatten()
                .any(|w| !w.handle.is_finished())
            {
                assert!(Instant::now() < deadline);
                std::thread::yield_now();
            }
            let result = load.stop();
            if unwind {
                assert!(matches!(result, Err(LoadWorkerError::WorkerPanicked)));
            } else {
                assert!(matches!(result, Err(LoadWorkerError::WorkerFailed)));
            }
            assert!(load.workers.iter().all(Option::is_none));
            for slot in p.results {
                assert_eq!(Arc::strong_count(&slot), 1);
                assert_eq!(slot.get().unwrap().entries.len(), 1);
            }
            load.stop().unwrap();
        }
    }
}
