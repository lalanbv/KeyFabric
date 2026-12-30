#![forbid(unsafe_code)]

//! 直接编译门控实现，在测试的通知互斥量入口观察两门，并核对实际广播目标。无需用线程运行时长推断顺序。

use gate::{JointPermit, RuntimeGate};
use keynexus_types::{NexusError, ShutdownDeadline};

pub mod gate {
    include!("../src/gate.rs");

    impl RuntimeGate {
        /// <summary>仅在测试编译单元比较条件变量身份，不把门控内部字段暴露给产品调用方。</summary>
        pub(super) fn owns_notification(&self, target: &Condvar) -> bool {
            std::ptr::eq(&self.changed, target)
        }
    }
}

mod gate_sync {
    use super::RuntimeGate;
    use std::cell::RefCell;
    pub(super) use std::sync::atomic::{AtomicU64, AtomicUsize};
    use std::sync::{Arc, LockResult, MutexGuard, WaitTimeoutResult};
    use std::time::Duration;

    /// <summary>仅在当前测试线程释放联合守卫时记录每次取锁前的两份许可数和封闭状态，以及实际广播次数。</summary>
    pub(super) struct Observation {
        gates: [Arc<RuntimeGate>; 2],
        pub(super) snapshots: Vec<[(usize, bool); 2]>,
        // 按宿主、控制期分别计数，不要求两个独立门控按特定顺序广播。
        pub(super) broadcasts: [usize; 2],
        unrelated: bool,
    }

    thread_local! {
        // 仅显式参加等待的测试线程报告首次入睡点，持有真实等待锁时交接。
        static WAITING: RefCell<Option<std::sync::mpsc::Sender<()>>> = const { RefCell::new(None) };
        static OBSERVER: RefCell<Option<Observation>> = const { RefCell::new(None) };
    }

    /// <summary>观察窗口排除建门预热、发起停止和最终登记清理。</summary>
    pub(super) fn observe(
        host: &Arc<RuntimeGate>,
        control: &Arc<RuntimeGate>,
        release: impl FnOnce(),
    ) -> Observation {
        OBSERVER.set(Some(Observation {
            gates: [Arc::clone(host), Arc::clone(control)],
            snapshots: Vec::with_capacity(2),
            broadcasts: [0; 2],
            unrelated: false,
        }));
        release();
        // 异常展开期间只采集事实，退出析构并清理线程上记录后再断言，避免二次恐慌。
        let observed = OBSERVER.take().unwrap();
        assert!(!observed.unrelated, "联合许可通知了无关门控");
        observed
    }

    /// <summary>调用方为每个等待线程只安装一次。无论是否有虚假唤醒都只报告首次进入。</summary>
    pub(super) fn record_wait(tx: std::sync::mpsc::Sender<()>) {
        assert!(WAITING.replace(Some(tx)).is_none());
    }

    /// <summary>保留标准库等待与广播。在广播完成后按条件变量身份记账，取锁次数不能代替通知。</summary>
    pub(super) struct Condvar(std::sync::Condvar);

    impl Condvar {
        /// <summary>为每个门控创建独立的条件变量。</summary>
        pub(super) fn new() -> Self {
            Self(std::sync::Condvar::new())
        }

        /// <summary>将等待锁和原始超时交给标准库，原样返回结果。</summary>
        pub(super) fn wait_timeout<'a>(
            &self,
            guard: MutexGuard<'a, ()>,
            timeout: Duration,
        ) -> LockResult<(MutexGuard<'a, ()>, WaitTimeoutResult)> {
            if let Some(tx) = WAITING.take() {
                let _ = tx.send(());
            }
            self.0.wait_timeout(guard, timeout)
        }

        /// <summary>两侧状态相同也要分辨实际目标，不能让一侧重复广播抵消另一侧漏报。</summary>
        pub(super) fn notify_all(&self) {
            self.0.notify_all();
            OBSERVER.with_borrow_mut(|slot| {
                if let Some(observation) = slot {
                    if let Some(target) = observation
                        .gates
                        .iter()
                        .position(|gate| gate.owns_notification(self))
                    {
                        observation.broadcasts[target] += 1;
                    } else {
                        observation.unrelated = true;
                    }
                }
            });
        }
    }

    /// <summary>互斥量和条件变量仍使用标准库，观测只读门控原子状态。</summary>
    pub(super) struct Mutex<T>(std::sync::Mutex<T>);

    impl<T> Mutex<T> {
        /// <summary>构造实际的等待锁。</summary>
        pub(super) fn new(value: T) -> Self {
            Self(std::sync::Mutex::new(value))
        }

        /// <summary>在可能阻塞前取样，归还后才取样会漏掉第一侧等待时的另一份许可。</summary>
        pub(super) fn lock(&self) -> LockResult<MutexGuard<'_, T>> {
            OBSERVER.with_borrow_mut(|slot| {
                if let Some(observation) = slot {
                    let snapshot = observation
                        .gates
                        .each_ref()
                        .map(|gate| (gate.active_permits(), gate.is_sealed()));
                    observation.snapshots.push(snapshot);
                }
            });
            self.0.lock()
        }
    }
}

/// <summary>任一侧先停止、两侧都停止或都在服务，首次通知前必须已归还本次全部许可。</summary>
#[test]
fn both_counts_retire_before_either_notification_lock() {
    for (stop_host, stop_control) in [(false, false), (true, false), (false, true), (true, true)] {
        let host = RuntimeGate::new_partitioned(1, 1);
        let control = RuntimeGate::new(1);
        let h = host.register_control_linked().unwrap();
        let c = control.register().unwrap();
        let permits = JointPermit::acquire(&h, &c).unwrap();
        if stop_host {
            host.request_stop();
        }
        if stop_control {
            control.request_stop();
        }
        assert_eq!((host.active_permits(), control.active_permits()), (1, 1));
        assert!(!host.is_sealed() && !control.is_sealed());
        let observed = gate_sync::observe(&host, &control, || drop(permits));
        let expected = [usize::from(stop_host), usize::from(stop_control)];
        assert_eq!(
            observed.snapshots,
            vec![[(0, stop_host), (0, stop_control)]; expected.iter().sum()]
        );
        assert_eq!(observed.broadcasts, expected, "宿主、控制期的实际广播次数");
        for gate in [&host, &control] {
            assert_eq!(gate.active_permits(), 0);
            assert!(!gate.is_drained());
            gate.request_stop();
            assert!(gate.is_sealed());
        }
        drop((h, c));
        assert!(host.is_drained() && control.is_drained());
    }
}

/// <summary>异常展开只归还本次的两份，另一笔宿主提交继续阻止封闭，其登记仍阻止排空。</summary>
#[test]
fn unwinding_keeps_unrelated_permits_and_registrations() {
    let host = RuntimeGate::new_partitioned(1, 1);
    let control = RuntimeGate::new(1);
    let local = host.register().unwrap();
    let other = local.try_permit().unwrap();
    let h = host.register_control_linked().unwrap();
    let c = control.register().unwrap();
    let joint = JointPermit::acquire(&h, &c).unwrap();
    host.request_stop();
    control.request_stop();
    let observed = gate_sync::observe(&host, &control, || {
        let result = std::panic::catch_unwind(move || {
            let _joint = joint;
            panic!("模拟提交中止");
        });
        assert!(result.is_err());
    });
    assert_eq!(observed.snapshots, [[(1, false), (0, true)]]);
    assert_eq!(observed.broadcasts, [0, 1]);
    drop((h, c));
    assert!(control.is_drained());
    let now = ShutdownDeadline::from_millis(0);
    assert_eq!(host.wait_sealed(now), Err(NexusError::ShutdownTimeout));
    other.release();
    host.wait_sealed(now).unwrap();
    assert_eq!(host.wait_drained(now), Err(NexusError::ShutdownTimeout));
    local.finish();
    host.wait_drained(now).unwrap();
}

/// <summary>两门都有封闭与排空等待者。额外许可只阻止所属门封闭，额外登记也只阻止该门排空。</summary>
#[test]
fn joint_release_wakes_each_gate_at_its_own_boundary() {
    for retain_host in [false, true] {
        for unwind in [false, true] {
            check_waiters(retain_host, unwind);
        }
    }
}

/// <summary>等待线程持锁交接后才归还联合许可。每一阶段都等到对应的线程返回，下一次广播不能代为唤醒。</summary>
fn check_waiters(retain_host: bool, unwind: bool) {
    use std::sync::mpsc;
    use std::time::Duration;

    /// <summary>区分同一条件变量上的两种完成条件。</summary>
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Phase {
        Sealed,
        Drained,
    }

    let host = RuntimeGate::new_partitioned(1, 1);
    let control = RuntimeGate::new(2);
    let (waiting_tx, waiting) = mpsc::channel();
    let (done_tx, done) = mpsc::channel();
    let limit = Duration::from_secs(10);
    std::thread::scope(|scope| {
        let h = host.register_control_linked().unwrap();
        let c = control.register().unwrap();
        let (first, last) = if retain_host {
            (&control, &host)
        } else {
            (&host, &control)
        };
        let extra = last.register().unwrap();
        let other = extra.try_permit().unwrap();
        let joint = JointPermit::acquire(&h, &c).unwrap();
        host.request_stop();
        control.request_stop();
        for (retained, gate) in [(false, first), (true, last)] {
            for phase in [Phase::Sealed, Phase::Drained] {
                let ready = waiting_tx.clone();
                let completed = done_tx.clone();
                scope.spawn(move || {
                    gate_sync::record_wait(ready);
                    let deadline = ShutdownDeadline::from_millis(30_000);
                    let result = match phase {
                        Phase::Sealed => gate.wait_sealed(deadline),
                        Phase::Drained => gate.wait_drained(deadline),
                    };
                    // 集中在主线程断言，失败清理时被唤醒的线程只报告当时的状态。
                    let state = (gate.is_sealed(), gate.is_drained());
                    let _ = completed.send((retained, phase, result, state));
                });
            }
        }
        drop((waiting_tx, done_tx));
        for _ in 0..4 {
            waiting.recv_timeout(limit).unwrap();
        }
        let observed = gate_sync::observe(&host, &control, || {
            let result = std::panic::catch_unwind(move || {
                let _joint = joint;
                if unwind {
                    panic!("模拟两门均有等待者时中止提交");
                }
            });
            assert_eq!(result.is_err(), unwind);
        });
        // 按宿主、控制期的固定顺序，核对广播目标与进入通知锁前的实际计数。
        let (mut expected, snapshot) = if retain_host {
            ([0, 1], [(1, false), (0, true)])
        } else {
            ([1, 0], [(0, true), (1, false)])
        };
        assert_eq!(observed.broadcasts, expected);
        assert_eq!(observed.snapshots, [snapshot]);
        let expect_phase = |retained, phase| {
            // 收到结果前不推进下一阶段，封闭返回时登记必定还在。
            let state = (true, phase == Phase::Drained);
            assert_eq!(
                done.recv_timeout(limit).unwrap(),
                (retained, phase, Ok(()), state)
            );
        };
        expect_phase(false, Phase::Sealed);
        let (first_reg, last_reg) = if retain_host { (c, h) } else { (h, c) };
        first_reg.finish();
        expect_phase(false, Phase::Drained);
        assert!(first.is_drained() && !last.is_sealed());

        // 另一门尚有独立登记。先释放许可，只允许封闭方完成。
        let observed = gate_sync::observe(&host, &control, || other.release());
        expected.reverse();
        assert_eq!(observed.broadcasts, expected);
        assert_eq!(observed.snapshots, [[(0, true), (0, true)]]);
        expect_phase(true, Phase::Sealed);
        last_reg.finish();
        assert_eq!(last.active_registrations(), 1);
        assert!(!last.is_drained());
        extra.finish();
        expect_phase(true, Phase::Drained);
    });
    assert!(host.is_drained() && control.is_drained());
}
