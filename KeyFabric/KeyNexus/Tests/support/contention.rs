use std::panic::resume_unwind;
use std::sync::{Condvar, Mutex};
use std::thread;

/// <summary>仅在阶段边界会合；任一参与者退出后不再允许新的会合。</summary>
pub(super) struct Round {
    workers: usize,
    state: Mutex<Phase>,
    changed: Condvar,
}

#[derive(Default)]
struct Phase {
    generation: usize,
    arrived: usize,
    closed: bool,
    #[cfg(test)]
    first_release: Option<std::time::Instant>,
}

impl Round {
    /// <summary>先判断本阶段是否已完成，避免最后到达者正常退出时误取消刚被唤醒的同伴。</summary>
    pub(super) fn wait(&self) -> Option<()> {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return None;
        }
        let generation = state.generation;
        state.arrived += 1;
        if state.arrived == self.workers {
            // 仅单元测试保留最后一人到达、首次发布前的时刻。后续阶段不得覆盖。
            #[cfg(test)]
            if generation == 0 {
                state.first_release = Some(std::time::Instant::now());
            }
            state.arrived = 0;
            state.generation += 1;
            self.changed.notify_all();
        } else {
            while state.generation == generation && !state.closed {
                state = self.changed.wait(state).unwrap();
            }
        }
        (state.generation != generation).then_some(())
    }

    /// <summary>在采样结束后读取第一次成功会合的发布标记。取消的初始会合没有标记。</summary>
    #[cfg(test)]
    pub(super) fn first_release(&self) -> Option<std::time::Instant> {
        self.state.lock().unwrap().first_release
    }
}

/// <summary>创建中断或工作线程提前退出时，在作用域等待其余线程前关闭会合。</summary>
struct CloseOnExit<'round>(&'round Round);

impl Drop for CloseOnExit<'_> {
    /// <summary>同一把锁保护关闭与入睡条件，晚到的线程也能看到关闭。</summary>
    fn drop(&mut self) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !state.closed {
            state.closed = true;
            self.0.changed.notify_all();
        }
    }
}

/// <summary>按创建顺序收齐整轮结果；异常由作用域回收全部线程后向外传播，不发布部分样本。</summary>
pub(super) fn collect<Output: Send, Worker>(
    workers: usize,
    mut prepare: impl FnMut(usize) -> Worker,
) -> Vec<Output>
where
    Worker: FnOnce(&Round) -> Option<Output> + Send,
{
    assert!(workers > 0);
    let round = Round {
        workers,
        state: Mutex::new(Phase::default()),
        changed: Condvar::new(),
    };
    thread::scope(|scope| {
        let round = &round;
        let _launch = CloseOnExit(round);
        let mut handles = Vec::with_capacity(workers);
        for index in 0..workers {
            let worker = prepare(index);
            handles.push(scope.spawn(move || {
                let _participant = CloseOnExit(round);
                worker(round)
            }));
        }
        let mut outputs = Vec::with_capacity(workers);
        for handle in handles {
            match handle.join() {
                Ok(Some(output)) => outputs.push(output),
                Ok(None) => {}
                Err(failure) => resume_unwind(failure),
            }
        }
        assert_eq!(outputs.len(), workers, "拒绝不完整的量测轮次");
        outputs
    })
}

#[cfg(test)]
mod tests {
    use super::{Round, collect};
    use std::panic::catch_unwind;
    use std::sync::Arc;

    /// <summary>只创建部分线程就中断时，作用域必须先唤醒已创建的参与者，再传播启动错误。</summary>
    #[test]
    fn incomplete_launch_closes_waiters() {
        let owners = Arc::new(());
        let result = catch_unwind(|| {
            collect(3, |index| {
                if index == 2 {
                    panic!("launch");
                }
                let owner = Arc::clone(&owners);
                move |round: &Round| {
                    round.wait()?;
                    Some(owner)
                }
            })
        });
        assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&"launch"));
        assert_eq!(Arc::strong_count(&owners), 1);
    }

    /// <summary>最后一个句柄在预热、准入、快照预热或采样时失败，均不能留下等待者或产出部分样本。</summary>
    #[test]
    fn failure_at_each_phase_releases_every_participant() {
        for failure in 0..=3 {
            let owners = Arc::new(());
            let result = catch_unwind(|| {
                collect(4, |index| {
                    let owner = Arc::clone(&owners);
                    move |round: &Round| {
                        for phase in 0..=3 {
                            if index == 3 && phase == failure {
                                panic!("worker");
                            }
                            if phase < 3 {
                                round.wait()?;
                            }
                        }
                        Some(owner)
                    }
                })
            });
            assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&"worker"));
            assert_eq!(Arc::strong_count(&owners), 1);
        }
    }

    /// <summary>首个标记在所有预热结束之后，同一轮重复会合时不被后续阶段覆盖。</summary>
    #[test]
    fn first_release_is_shared_and_stable() {
        let times = collect(4, |_| {
            |round: &Round| {
                assert!(round.first_release().is_none());
                let before = std::time::Instant::now();
                round.wait()?;
                let after = std::time::Instant::now();
                let first = round.first_release().unwrap();
                assert!(before <= first && first <= after);
                round.wait()?;
                assert_eq!(round.first_release(), Some(first));
                Some(first)
            }
        });
        assert!(times.iter().all(|t| *t == times[0]));
    }

    /// <summary>已完成的会合不受随后离场影响，收集结果仍按创建顺序排列。</summary>
    #[test]
    fn completed_phases_keep_worker_order() {
        let samples = collect(8, |index| {
            move |round: &Round| {
                for _ in 0..32 {
                    round.wait()?;
                }
                Some(index)
            }
        });
        assert_eq!(samples, [0, 1, 2, 3, 4, 5, 6, 7]);
    }
}
