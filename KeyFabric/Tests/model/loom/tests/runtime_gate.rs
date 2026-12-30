//! G1：直接编译宿主门控实现，仅将门控状态、分组计数和等待通知交给 Loom 调度。

use std::sync::Arc;

use keynexus_types::{NexusError, RuntimeLifecycleState, ShutdownDeadline};
use loom::sync::mpsc;
use loom::thread;

use gate::{RuntimeGate, acquire_dual_permits};

mod gate_sync {
    pub(super) use loom::sync::atomic::{AtomicU64, AtomicUsize};
    pub(super) use loom::sync::{Condvar, Mutex};
}

#[path = "../../../../KeyNexus/crates/keynexus-core/src/gate.rs"]
pub mod gate;

/// <summary>从初始调度探索两或三线程、至多两次抢占，不以墙钟或运行次数截断搜索。</summary>
fn explore(scenario: impl Fn() + Send + Sync + 'static) {
    let mut model = loom::model::Builder::new();
    model.preemption_bound = Some(2);
    model.max_duration = None;
    model.max_permutations = None;
    model.checkpoint_file = None;
    model.check(scenario);
}

/// <summary>等全部参与者退出后再查分组，避免把尚未提交的临时预留当作泄漏。</summary>
fn assert_stopped(gate: &Arc<RuntimeGate>) {
    assert_eq!(gate.lifecycle_state(), RuntimeLifecycleState::Stopped);
    assert!(gate.is_stop_requested() && gate.is_sealed() && gate.is_drained());
    assert_eq!(gate.active_permits(), 0);
    assert_eq!(gate.active_registrations(), 0);
    assert_eq!(gate.active_local_registrations(), 0);
    assert_eq!(gate.active_control_linked_registrations(), 0);
    assert_eq!(gate.register().err(), Some(NexusError::RuntimeStopping));
    assert_eq!(
        gate.register_control_linked().err(),
        Some(NexusError::RuntimeStopping)
    );
}

/// <summary>控制登记与停止竞争时，本地登记始终有效，失败的预留必须归还。</summary>
#[test]
fn stop_races_with_partitioned_registration() {
    explore(|| {
        let gate = RuntimeGate::new_partitioned(1, 1);
        let local = gate.register().unwrap();
        let other = Arc::clone(&gate);
        let registering = thread::spawn(move || other.register_control_linked());
        gate.request_stop();
        assert_eq!(local.try_permit().err(), Some(NexusError::RuntimeStopping));
        assert!(!gate.is_drained());
        match registering.join().unwrap() {
            Ok(linked) => {
                assert_eq!(gate.active_registrations(), 2);
                assert_eq!(gate.active_control_linked_registrations(), 1);
                assert_eq!(linked.try_permit().err(), Some(NexusError::RuntimeStopping));
                linked.finish();
            }
            Err(error) => assert_eq!(error, NexusError::RuntimeStopping),
        }
        assert_eq!(gate.active_registrations(), 1);
        assert_eq!(gate.active_local_registrations(), 1);
        local.finish();
        assert_stopped(&gate);
    });
}

/// <summary>总容量仅一份，两组各有余量也只能提交一份，失败方的分组可再次使用。</summary>
#[test]
fn groups_compete_for_the_last_registration() {
    explore(|| {
        let gate = RuntimeGate::new(1);
        let other = Arc::clone(&gate);
        let registering = thread::spawn(move || other.register_control_linked());
        let local = gate.register();
        let linked = registering.join().unwrap();
        assert_eq!(gate.active_registrations(), 1);
        assert_eq!(
            gate.active_local_registrations(),
            usize::from(local.is_ok())
        );
        assert_eq!(
            gate.active_control_linked_registrations(),
            usize::from(linked.is_ok())
        );
        match (local, linked) {
            (Ok(held), Err(NexusError::CapacityExhausted)) => {
                drop(held);
                gate.register_control_linked().unwrap().finish();
            }
            (Err(NexusError::CapacityExhausted), Ok(held)) => {
                drop(held);
                gate.register().unwrap().finish();
            }
            _ => panic!("共享登记名额必须恰好授予一组"),
        }
        gate.request_stop();
        assert_stopped(&gate);
    });
}

/// <summary>停止先于许可归还，封闭和排空分别受最后许可与登记约束；等待者不能遗漏通知。</summary>
#[test]
fn waiter_observes_sealing_then_drain() {
    explore(|| {
        let gate = RuntimeGate::new(1);
        let registration = gate.register().unwrap();
        let permit = registration.try_permit().unwrap();
        gate.request_stop();
        assert!(!gate.is_sealed());
        let other = Arc::clone(&gate);
        let (sealed_sender, sealed_receiver) = mpsc::channel();
        let waiter = thread::spawn(move || {
            let deadline = ShutdownDeadline::from_millis(60_000);
            other.wait_sealed(deadline).unwrap();
            assert!(other.is_sealed());
            assert_eq!(other.active_permits(), 0);
            assert!(!other.is_drained());
            sealed_sender.send(()).unwrap();
            other.wait_drained(deadline).unwrap();
            assert!(other.is_drained());
        });
        permit.release();
        assert!(gate.is_sealed() && !gate.is_drained());
        // 等待者确认封闭后才能释放登记，防止排空通知掩盖封闭通知缺失。
        sealed_receiver.recv().unwrap();
        registration.finish();
        waiter.join().unwrap();
        assert_stopped(&gate);
    });
}

/// <summary>封闭与排空共用条件变量，两个等待者须分别等到自己的条件成立。</summary>
#[test]
fn separate_waiters_for_seal_and_drain() {
    explore(|| {
        let gate = RuntimeGate::new(1);
        let registration = gate.register().unwrap();
        let permit = registration.try_permit().unwrap();
        gate.request_stop();
        assert!(!gate.is_sealed());

        // 排空方可能先醒，此时还有登记，必须继续等待，且封闭方也要能收到通知。
        let draining = Arc::clone(&gate);
        let drain = thread::spawn(move || {
            let deadline = ShutdownDeadline::from_millis(60_000);
            draining.wait_drained(deadline).unwrap();
            assert!(draining.is_drained());
            assert_eq!(draining.active_registrations(), 0);
        });
        let sealing = Arc::clone(&gate);
        let seal = thread::spawn(move || {
            let deadline = ShutdownDeadline::from_millis(60_000);
            sealing.wait_sealed(deadline).unwrap();
            assert!(sealing.is_sealed() && !sealing.is_drained());
            assert_eq!(sealing.active_permits(), 0);
            assert_eq!(sealing.active_registrations(), 1);
        });

        permit.release();
        // 先确认封闭方已返回，避免最后登记归还时的广播掩盖只唤醒排空方的错误。
        seal.join().unwrap();
        assert!(gate.is_sealed() && !gate.is_drained());
        registration.finish();
        drain.join().unwrap();
        assert_stopped(&gate);
    });
}

/// <summary>停止控制期与双许可竞争，任何失败都须立即归还宿主许可且不妨碍本地决定。</summary>
#[test]
fn control_stop_never_strands_a_host_permit() {
    explore(|| {
        let host = RuntimeGate::new_partitioned(1, 1);
        let control = RuntimeGate::new(1);
        let linked = host.register_control_linked().unwrap();
        let remote = control.register().unwrap();
        let stopping = Arc::clone(&control);
        let worker = thread::spawn(move || stopping.request_stop());
        match acquire_dual_permits(&linked, &remote) {
            Ok((host_permit, control_permit)) => {
                assert!(!control.is_sealed());
                assert_eq!(host.active_permits(), 1);
                assert_eq!(control.active_permits(), 1);
                control_permit.release();
                host_permit.release();
            }
            Err(error) => assert_eq!(error, NexusError::RuntimeStopping),
        }
        assert_eq!(host.active_permits(), 0);
        worker.join().unwrap();
        assert_eq!(
            acquire_dual_permits(&linked, &remote).err(),
            Some(NexusError::RuntimeStopping)
        );
        assert_eq!(host.active_permits(), 0);
        assert!(control.is_sealed() && !control.is_drained());
        remote.finish();
        assert_stopped(&control);
        let local = host.register().unwrap();
        local.try_permit().unwrap().release();
        local.finish();
        linked.finish();
        host.request_stop();
        assert_stopped(&host);
    });
}

/// <summary>控制门已拒绝新许可。宿主封闭等待可插在首门取得与次门拒绝之间，回滚必须唤醒它。</summary>
#[test]
fn joint_rollback_wakes_the_stopping_host_before_cleanup() {
    explore(|| {
        let host = RuntimeGate::new_partitioned(1, 1);
        let control = RuntimeGate::new(1);
        let h = host.register_control_linked().unwrap();
        let c = control.register().unwrap();
        control.request_stop();
        let waiting = Arc::clone(&host);
        let waiter = thread::spawn(move || {
            waiting
                .wait_sealed(ShutdownDeadline::from_millis(60_000))
                .unwrap();
            assert!(waiting.is_sealed() && !waiting.is_drained());
            assert_eq!(waiting.active_permits(), 0);
            assert_eq!(waiting.active_control_linked_registrations(), 1);
        });

        // 宿主已停止时直接拒绝，否则控制门拒绝，取得的宿主许可须在返回前归还。
        assert_eq!(
            gate::JointPermit::acquire(&h, &c).err(),
            Some(NexusError::RuntimeStopping)
        );
        assert_eq!(host.active_permits(), 0);
        assert_eq!(control.active_permits(), 0);
        assert!(control.is_sealed() && !control.is_drained());
        // 加入前不重发停止、不归还登记，避免另一次广播掩盖回滚漏报。
        waiter.join().unwrap();
        assert!(host.is_sealed() && !host.is_drained());
        h.finish();
        c.finish();
        assert_stopped(&host);
        assert_stopped(&control);
    });
}

/// <summary>联合许可成功后，两个门应分别唤醒封闭等待者，原登记清理不能替代任一通知。</summary>
#[test]
fn joint_retirement_wakes_both_waiters_before_cleanup() {
    explore(|| {
        let host = RuntimeGate::new_partitioned(1, 1);
        let control = RuntimeGate::new(1);
        let h = host.register_control_linked().unwrap();
        let c = control.register().unwrap();
        let permit = gate::JointPermit::acquire(&h, &c).unwrap();
        host.request_stop();
        control.request_stop();
        let waiters = [Arc::clone(&host), Arc::clone(&control)].map(|gate| {
            thread::spawn(move || {
                gate.wait_sealed(ShutdownDeadline::from_millis(60_000))
                    .unwrap();
                // 两门各有自己的封闭点，不能要求另一门已在同一时刻完成。
                assert_eq!(gate.active_permits(), 0);
                assert_eq!(gate.active_registrations(), 1);
                assert!(gate.is_sealed() && !gate.is_drained());
            })
        });
        drop(permit);
        for waiter in waiters {
            waiter.join().unwrap();
        }

        // 两个等待者都已返回，才允许任意一份登记离开。
        h.finish();
        assert_stopped(&host);
        assert!(!control.is_drained());
        c.finish();
        assert_stopped(&control);
    });
}

/// <summary>两笔联合许可并发归还，各门的最后一份许可可能属于不同的提交。</summary>
#[test]
fn concurrent_joint_retirements_wake_each_last_gate() {
    for wait_host in [true, false] {
        explore(move || {
            let host = RuntimeGate::new_partitioned(1, 2);
            let control = RuntimeGate::new(2);
            let h = host.register_control_linked().unwrap();
            let c = control.register().unwrap();
            let permit = gate::JointPermit::acquire(&h, &c).unwrap();
            let other_h = host.register_control_linked().unwrap();
            let other_c = control.register().unwrap();

            // 先让第二笔取得两份许可。放行后不再约束两笔守卫的析构顺序。
            let (ready, prepared) = mpsc::channel();
            let (release, released) = mpsc::channel();
            let worker = thread::spawn(move || {
                let other = gate::JointPermit::acquire(&other_h, &other_c).unwrap();
                ready.send(()).unwrap();
                released.recv().unwrap();
                drop(other);
                (other_h, other_c)
            });
            prepared.recv().unwrap();
            host.request_stop();
            control.request_stop();
            for gate in [&host, &control] {
                assert_eq!(gate.active_permits(), 2);
                assert!(!gate.is_sealed());
            }

            // 每轮只等待一门，保持三个线程。分别检验两侧，不能靠另一侧的广播或登记清理唤醒。
            let watching = Arc::clone(if wait_host { &host } else { &control });
            let waiter = thread::spawn(move || {
                watching
                    .wait_sealed(ShutdownDeadline::from_millis(60_000))
                    .unwrap();
                assert!(watching.is_sealed() && !watching.is_drained());
                assert_eq!(watching.active_permits(), 0);
                assert_eq!(watching.active_registrations(), 2);
            });
            release.send(()).unwrap();
            drop(permit);
            let (other_h, other_c) = worker.join().unwrap();
            waiter.join().unwrap();

            // 归还第一对登记后，第二对仍独立阻止各自门控排空。
            h.finish();
            c.finish();
            for gate in [&host, &control] {
                assert!(gate.is_sealed() && !gate.is_drained());
                assert_eq!(gate.active_registrations(), 1);
            }
            other_c.finish();
            assert_stopped(&control);
            assert!(!host.is_drained());
            other_h.finish();
            assert_stopped(&host);
        });
    }
}
