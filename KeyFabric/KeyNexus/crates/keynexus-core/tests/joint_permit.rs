#![forbid(unsafe_code)]

//! 直接编译门控实现，只在测试的通知互斥量入口观察两门。无需用线程运行时长推断顺序。

use gate::{JointPermit, RuntimeGate};
use keynexus_types::{NexusError, ShutdownDeadline};

#[path = "../src/gate.rs"]
pub mod gate;

mod gate_sync {
    use super::RuntimeGate;
    use std::cell::RefCell;
    pub(super) use std::sync::Condvar;
    pub(super) use std::sync::atomic::{AtomicU64, AtomicUsize};
    use std::sync::{Arc, LockResult, MutexGuard};

    /// <summary>仅在当前测试线程释放联合守卫时记录每次取锁前的两份许可数和封闭状态。</summary>
    struct Observation {
        gates: [Arc<RuntimeGate>; 2],
        snapshots: Vec<[(usize, bool); 2]>,
    }

    thread_local! {
        static OBSERVER: RefCell<Option<Observation>> = const { RefCell::new(None) };
    }

    /// <summary>观察窗口排除建门预热、发起停止和最终登记清理。</summary>
    pub(super) fn observe(
        host: &Arc<RuntimeGate>,
        control: &Arc<RuntimeGate>,
        release: impl FnOnce(),
    ) -> Vec<[(usize, bool); 2]> {
        OBSERVER.set(Some(Observation {
            gates: [Arc::clone(host), Arc::clone(control)],
            snapshots: Vec::with_capacity(2),
        }));
        release();
        OBSERVER.take().unwrap().snapshots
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
        let snapshots = gate_sync::observe(&host, &control, || drop(permits));
        let notifications = usize::from(stop_host) + usize::from(stop_control);
        assert_eq!(
            snapshots,
            vec![[(0, stop_host), (0, stop_control)]; notifications]
        );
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
    let snapshots = gate_sync::observe(&host, &control, || {
        let result = std::panic::catch_unwind(move || {
            let _joint = joint;
            panic!("模拟提交中止");
        });
        assert!(result.is_err());
    });
    assert_eq!(snapshots, [[(1, false), (0, true)]]);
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
