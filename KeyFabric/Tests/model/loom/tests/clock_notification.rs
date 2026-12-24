//! <summary>直接运行宿主的时钟通知代码，只把交接状态字与观测数据交给 Loom 调度。</summary>

use std::sync::Arc;

use loom::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use loom::thread;

#[path = "../../../../KeyNexus/crates/keynexus-core/src/clock/notification.rs"]
mod notification;
use notification::FaultNotification;

/// <summary>从初始状态检查有限事件的交错，不继承外部的时间、抢占或次数限制。</summary>
fn explore(scenario: impl Fn() + Send + Sync + 'static) {
    let mut model = loom::model::Builder::new();
    model.preemption_bound = None;
    model.max_duration = None;
    model.max_permutations = None;
    model.checkpoint_file = None;
    model.check(scenario);
}

/// <summary>安装与失信任意先后都必须通知一次。回调还须看到两方在交接前各自写下的值。</summary>
#[test]
fn handler_publication_races_with_first_clock_fault() {
    explore(|| {
        let notification = Arc::new(FaultNotification::default());
        let installed_data = Arc::new(AtomicBool::new(false));
        let fault_data = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let installing = thread::spawn({
            let other = Arc::clone(&notification);
            let observed = Arc::clone(&fault_data);
            let count = Arc::clone(&calls);
            move || {
                // 两个见证不自行建立同步，要求交接状态字发布另一线程的数据。
                installed_data.store(true, Ordering::Relaxed);
                assert!(other.install(Arc::new(move || {
                    assert!(installed_data.load(Ordering::Relaxed));
                    assert!(observed.load(Ordering::Relaxed));
                    count.fetch_add(1, Ordering::Relaxed);
                })));
            }
        });
        fault_data.store(true, Ordering::Relaxed);
        notification.latch();
        assert!(notification.is_faulted());
        installing.join().unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    });
}

/// <summary>两次故障相遇时既不能重复调用，也不能覆盖失信标记。</summary>
#[test]
fn concurrent_clock_faults_share_one_notification() {
    explore(|| {
        let notification = Arc::new(FaultNotification::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        assert!(notification.install(Arc::new(move || {
            count.fetch_add(1, Ordering::Relaxed);
        })));
        assert!(!notification.is_faulted());
        let other = Arc::clone(&notification);
        let reporting = thread::spawn(move || other.latch());
        notification.latch();
        reporting.join().unwrap();
        assert!(notification.is_faulted());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    });
}
