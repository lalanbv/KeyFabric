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

        /// <summary>用等待者实际使用的互斥量识别门控，独立于条件变量的身份。</summary>
        pub(super) fn owns_wait_lock(&self, target: &Mutex<()>) -> bool {
            std::ptr::eq(&self.wait_lock, target)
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
        // 每次成功取锁对应紧接着的一次同门广播。分别统计总数会漏掉两把锁互换的情况。
        pending_lock: Option<usize>,
        mismatched: bool,
    }

    /// <summary>报告通道消费后仍保留该次观察，直到等待调用退出才允许再次安装。</summary>
    struct WaitReport {
        sender: Option<std::sync::mpsc::Sender<()>>,
    }

    thread_local! {
        // 仅显式参加等待的测试线程报告首次入睡点，持有真实等待锁时交接。
        static WAITING: RefCell<Option<WaitReport>> = const { RefCell::new(None) };
        static OBSERVER: RefCell<Option<Observation>> = const { RefCell::new(None) };
    }

    /// <summary>释放操作意外展开时也要撤销本线程的观察，避免留下门控引用。</summary>
    struct Scope;

    impl Drop for Scope {
        /// <summary>正常退出时记录已取走，异常退出时由作用域清理。</summary>
        fn drop(&mut self) {
            drop(OBSERVER.take());
        }
    }

    /// <summary>观察窗口排除建门预热、发起停止和最终登记清理。</summary>
    pub(super) fn observe(
        host: &Arc<RuntimeGate>,
        control: &Arc<RuntimeGate>,
        release: impl FnOnce(),
    ) -> Observation {
        OBSERVER.with_borrow_mut(|slot| {
            // 嵌套观察会覆盖外层的取锁记录，必须在写入前拒绝。
            assert!(slot.is_none(), "联合许可观察不能嵌套");
            *slot = Some(Observation {
                gates: [Arc::clone(host), Arc::clone(control)],
                snapshots: Vec::with_capacity(2),
                broadcasts: [0; 2],
                unrelated: false,
                pending_lock: None,
                mismatched: false,
            });
        });
        let _scope = Scope;
        release();
        // 异常展开期间只采集事实，退出析构并清理线程上记录后再断言，避免二次恐慌。
        let observed = OBSERVER.take().unwrap();
        assert!(!observed.unrelated, "联合许可通知了无关门控");
        assert!(
            !observed.mismatched && observed.pending_lock.is_none(),
            "每次广播前应取得对应门控的等待锁"
        );
        observed
    }

    /// <summary>调用方为每个等待线程只安装一次。无论是否有虚假唤醒都只报告首次进入。</summary>
    pub(super) fn record_wait<T>(tx: std::sync::mpsc::Sender<()>, wait: impl FnOnce() -> T) -> T {
        // 等待可能在进入条件变量前就返回或展开，不能把通道遗留给下次等待。
        struct WaitScope;
        impl Drop for WaitScope {
            /// <summary>若尚未报告首次进入，撤销未消费的通道。</summary>
            fn drop(&mut self) {
                drop(WAITING.take());
            }
        }
        WAITING.with_borrow_mut(|slot| {
            assert!(slot.is_none(), "等待观察不能嵌套");
            *slot = Some(WaitReport { sender: Some(tx) });
        });
        let _scope = WaitScope;
        wait()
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
            let ready = WAITING
                .with_borrow_mut(|slot| slot.as_mut().and_then(|report| report.sender.take()));
            if let Some(tx) = ready {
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
                        observation.mismatched |= observation.pending_lock.take() != Some(target);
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
    }

    impl Mutex<()> {
        /// <summary>在可能阻塞前取样，归还后才取样会漏掉第一侧等待时的另一份许可。</summary>
        pub(super) fn lock(&self) -> LockResult<MutexGuard<'_, ()>> {
            OBSERVER.with_borrow_mut(|slot| {
                if let Some(observation) = slot {
                    let snapshot = observation
                        .gates
                        .each_ref()
                        .map(|gate| (gate.active_permits(), gate.is_sealed()));
                    observation.snapshots.push(snapshot);
                }
            });
            // 先完成标准库取锁，不能用一次失败的尝试作为配对依据。等待期间不借用线程局部记录。
            let guard = self.0.lock()?;
            OBSERVER.with_borrow_mut(|slot| {
                if let Some(observation) = slot {
                    let source = observation
                        .gates
                        .iter()
                        .position(|gate| gate.owns_wait_lock(self));
                    observation.mismatched |=
                        source.is_none() || observation.pending_lock.is_some();
                    observation.pending_lock = source;
                }
            });
            Ok(guard)
        }
    }
}

/// <summary>未入睡就返回或展开都须释放报告通道。拒绝重复安装时不丢弃原有通道。</summary>
#[test]
fn wait_record_is_scoped_and_reports_only_the_first_wait() {
    use std::panic::catch_unwind;
    use std::sync::mpsc::{TryRecvError, channel};
    use std::time::Duration;

    for unwind in [false, true] {
        let (tx, rx) = channel();
        let result = catch_unwind(|| {
            gate_sync::record_wait(tx, || {
                if unwind {
                    panic!("模拟进入等待前退出");
                }
            });
        });
        assert_eq!(result.is_err(), unwind);
        assert_eq!(rx.try_recv(), Err(TryRecvError::Disconnected));
    }

    let (original, ready) = channel();
    let (nested, rejected) = channel();
    gate_sync::record_wait(original, || {
        assert!(catch_unwind(|| gate_sync::record_wait(nested, || {})).is_err());
        assert_eq!(rejected.try_recv(), Err(TryRecvError::Disconnected));
        let lock = gate_sync::Mutex::new(());
        let changed = gate_sync::Condvar::new();
        // 不依赖超时结果。两次都真实进入等待接口，通道只能接收一次。
        for _ in 0..2 {
            drop(
                changed
                    .wait_timeout(lock.lock().unwrap(), Duration::ZERO)
                    .unwrap(),
            );
        }
        // 就绪报告已经消费，外层作用域尚未退出。
        let (again, _) = channel();
        assert!(catch_unwind(|| gate_sync::record_wait(again, || {})).is_err());
    });
    assert_eq!(ready.try_recv(), Ok(()));
    assert_eq!(ready.try_recv(), Err(TryRecvError::Disconnected));
}

/// <summary>意外退出不能延长门控寿命，嵌套失败也不能清掉外层的通知记录。</summary>
#[test]
fn observation_survives_rejected_nesting_and_cleans_up_on_unwind() {
    use std::panic::catch_unwind;
    use std::sync::Arc;

    let host = RuntimeGate::new(1);
    let control = RuntimeGate::new(1);
    let aborted = catch_unwind(|| {
        gate_sync::observe(&host, &control, || panic!("模拟观察意外中止"));
    });
    assert!(aborted.is_err());
    assert_eq!(
        (Arc::strong_count(&host), Arc::strong_count(&control)),
        (1, 1)
    );

    let h = host.register().unwrap();
    let c = control.register().unwrap();
    let joint = JointPermit::acquire(&h, &c).unwrap();
    host.request_stop();
    let observed = gate_sync::observe(&host, &control, || {
        let nested = catch_unwind(|| gate_sync::observe(&host, &control, || {}));
        assert!(nested.is_err());
        drop(joint);
    });
    assert_eq!(observed.snapshots, [[(0, true), (0, false)]]);
    assert_eq!(observed.broadcasts, [1, 0]);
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

/// <summary>控制期另有旧许可时延后本门广播。双方都还有许可时，本次退出不应通知任何门。</summary>
#[test]
fn last_old_permit_controls_its_own_notification() {
    for keep_host in [false, true] {
        let host = RuntimeGate::new_partitioned(1, 1);
        let control = RuntimeGate::new(2);
        let local = host.register().unwrap();
        let other = control.register().unwrap();
        let old_host = keep_host.then(|| local.try_permit().unwrap());
        let old_control = other.try_permit().unwrap();
        let h = host.register_control_linked().unwrap();
        let c = control.register().unwrap();
        let joint = JointPermit::acquire(&h, &c).unwrap();
        host.request_stop();
        control.request_stop();

        let joint_exit = gate_sync::observe(&host, &control, || drop(joint));
        assert_eq!(joint_exit.broadcasts, [usize::from(!keep_host), 0]);
        assert_eq!(
            joint_exit.snapshots,
            vec![[(0, true), (1, false)]; usize::from(!keep_host)]
        );
        drop((h, c));
        assert_eq!(host.is_sealed(), !keep_host);
        assert!(!control.is_sealed());
        // 两门各自归还最后的旧许可。控制可以先封闭，不能等待宿主登记清理。
        let control_exit = gate_sync::observe(&host, &control, || old_control.release());
        assert_eq!(control_exit.broadcasts, [0, 1]);
        assert_eq!(
            control_exit.snapshots,
            [[(usize::from(keep_host), !keep_host), (0, true)]]
        );
        let host_exit = gate_sync::observe(&host, &control, || drop(old_host));
        assert_eq!(host_exit.broadcasts, [usize::from(keep_host), 0]);
        assert_eq!(
            host_exit.snapshots,
            vec![[(0, true), (0, true)]; usize::from(keep_host)]
        );
        assert!(host.is_sealed() && control.is_sealed());
        assert!(!host.is_drained() && !control.is_drained());
        drop((local, other));
        assert!(host.is_drained() && control.is_drained());
    }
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
                    let deadline = ShutdownDeadline::from_millis(30_000);
                    let result = gate_sync::record_wait(ready, || match phase {
                        Phase::Sealed => gate.wait_sealed(deadline),
                        Phase::Drained => gate.wait_drained(deadline),
                    });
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
