//! <summary>在接入取时与提交之间请求停机，确认原代际无法再发布连接，仅用合成身份。</summary>

use super::*;
use keynexus_core::ClockSample;
use keynexus_host::wire::WirePhase;
use keynexus_types::limits::CONTROL_PREBIND_TIMEOUT_MS;
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(10);

/// <summary>显式通知先到、采样先报错后补通知、只有采样失败，以及单独的期限算术失败。</summary>
#[derive(Clone, Copy, Debug)]
enum ResumeFault {
    Early,
    Late,
    Missing,
    DeadlineOverflow,
}

/// <summary>旧控制期失信后，独立本地槽仍可完成一次交接与急停，急停后不能继续发送。</summary>
fn assert_local_survives_fault(host: &LocalNexusRuntime, slot_id: SlotId) {
    let admin = host.local_admin(slot_id).unwrap();
    let synthetic = b"synthetic-local-clock";
    admin
        .set_local(0, SecretInput::from_bytes(synthetic).unwrap())
        .unwrap();
    let admitter = host.request_admitter(slot_id).unwrap();
    let destination = keynexus_core::VerifiedDestinationRef {
        host_run_id: host.host_run_id(),
        slot_id,
        binding_id: admitter.binding_id(),
    };
    let mut output = AuthBuffer::<MAX_API_KEY_LEN>::new();
    admitter.admit_auth_into(destination, &mut output).unwrap();
    assert!(output.as_bytes() == synthetic);
    admin.block_and_disarm().unwrap();
    assert_eq!(admin.snapshot().unwrap().state, SlotStateKind::Blocked);
    assert_eq!(
        admitter.admit_auth_into(destination, &mut output).err(),
        Some(NexusError::NoCurrentValue)
    );
    assert!(output.is_empty());
}

/// <summary>恢复后首个决定必须拒绝旧期。已受理请求仍占用登记，清理后才能重开。</summary>
#[test]
fn first_decision_after_clock_fault_drains_only_the_original_epoch() {
    for fault in [
        ResumeFault::Early,
        ResumeFault::Late,
        ResumeFault::Missing,
        ResumeFault::DeadlineOverflow,
    ] {
        let (host, ctrl, clock, profile, managed, local) =
            start_host_and_control(1_000, public_full_policy());
        let (grant, id, _) = approve_and_bind(
            &ctrl,
            &profile,
            managed.slot_id,
            41,
            42,
            GrantCapabilities::empty(),
            60_000,
            false,
        );
        let request = ctrl
            .begin_bound_request(
                id,
                target_for(&ctrl, &profile, managed.slot_id),
                grant,
                None,
            )
            .unwrap();
        assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Serving);
        assert_eq!(ctrl.in_flight_bound_request_count(), 1);

        // 即使读数看似正常递增，失信也必须由适配输入同步传达，不能等事后通知。
        clock.advance(1);
        match fault {
            ResumeFault::Early => {
                ctrl.latch_clock_fault();
                assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Draining);
            }
            ResumeFault::Late | ResumeFault::Missing => clock.set_faulted(true),
            ResumeFault::DeadlineOverflow => clock.set_exact(u64::MAX),
        }
        assert_eq!(
            ctrl.accept_wire_connection().err(),
            Some(NexusError::ClockFault),
            "{fault:?}"
        );
        assert!(ctrl.is_clock_faulted());
        assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Draining);
        assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Serving);
        assert_local_survives_fault(&host, local.slot_id);

        // 迟到通知与重复通知只作用于原控制期。缺席时不注入任何补偿通知。
        if matches!(fault, ResumeFault::Early | ResumeFault::Late) {
            ctrl.latch_clock_fault();
            ctrl.latch_clock_fault();
        }
        clock.set_faulted(false);
        // 溢出用例不回拨时钟。其他用例恢复正常递增的样本，旧期仍须拒绝。
        clock.advance(1);
        assert_eq!(
            ctrl.accept_wire_connection().err(),
            Some(NexusError::ClockFault)
        );
        assert_eq!(
            host.stop_control(ShutdownDeadline::from_millis(0)),
            Err(NexusError::ShutdownTimeout)
        );
        assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Draining);
        assert_eq!(ctrl.active_registrations(), 1);
        assert_eq!(host.active_registrations(), 1);
        request.finish();
        host.stop_control(ShutdownDeadline::from_millis(500))
            .unwrap();
        assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Stopped);
        let marks = ctrl.resource_watermarks().unwrap();
        assert_eq!(marks.prebind_connections.in_use, 0);
        assert_eq!(marks.bound_connections.in_use, 0);
        assert_eq!(marks.in_flight_bound_requests, 0);
        assert_eq!(marks.control_registrations, 0);
        assert_eq!(host.active_registrations(), 0);

        let next = host
            .start_control(ControlStartConfig {
                clock: ManualClock::new(1_002),
                server_ca_der: vec![0x30, 0x82, 0x01, 0x05],
                server_leaf_sha256: CertFingerprint::from_bytes([0xf1; 32]),
                registry_label: None,
            })
            .unwrap();
        next.mark_listener_ready(next.control_runtime_id()).unwrap();
        assert_ne!(ctrl.control_runtime_id(), next.control_runtime_id());
        if matches!(fault, ResumeFault::Late) {
            ctrl.latch_clock_fault();
        }
        assert_eq!(
            ctrl.accept_wire_connection().err(),
            Some(NexusError::ClockFault)
        );
        assert!(!next.is_clock_faulted());
        let wire = next.accept_wire_connection().unwrap();
        assert_eq!(wire.phase(), WirePhase::Handshake);
        drop(wire);
        host.stop(ShutdownDeadline::from_millis(500)).unwrap();
        assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Stopped);
        assert_eq!(next.lifecycle_state(), RuntimeLifecycleState::Stopped);
        assert_eq!(next.active_registrations(), 0);
    }
}

/// <summary>选定一次取时，等另一线程发出停止请求后再交回有效读数。</summary>
struct PausedClock {
    pause: Mutex<Option<Pause>>,
}

/// <summary>跳过前置采样，仅在指定的决定点交接。等待有上限，避免测试失败后卡住下一轮。</summary>
struct Pause {
    skip: usize,
    entered: SyncSender<()>,
    resume: Receiver<()>,
}

impl PausedClock {
    /// <summary>在宿主与授权初始化完成后才安排暂停，排除初始化读数。</summary>
    fn pause_after(&self, skip: usize) -> (Receiver<()>, SyncSender<()>) {
        let (entered, waiting) = sync_channel(1);
        let (release, resume) = sync_channel(1);
        *self.pause.lock().unwrap() = Some(Pause {
            skip,
            entered,
            resume,
        });
        (waiting, release)
    }
}

impl MonotonicClock for PausedClock {
    /// <summary>等待时不持有夹具的互斥锁，允许其他线程取时或执行清理。</summary>
    fn sample(&self) -> Result<ClockSample, NexusError> {
        let mut state = self.pause.lock().unwrap();
        if let Some(pause) = state.as_mut() {
            if pause.skip > 0 {
                pause.skip -= 1;
            } else {
                let pause = state.take().unwrap();
                drop(state);
                pause.entered.send(()).unwrap();
                pause.resume.recv_timeout(WAIT).unwrap();
            }
        }
        Ok(ClockSample::exact(1_000))
    }
}

/// <summary>采样已开始才接到失信通知。即使适配器交回看似正常的旧读数，也不得发布连接。</summary>
#[test]
fn clock_fault_during_sample_discards_the_returned_reading() {
    let clock = Arc::new(PausedClock {
        pause: Mutex::new(None),
    });
    let (host, ctrl, _, _, _) = start_host_with_clock(public_full_policy(), clock.clone());
    let (waiting, release) = clock.pause_after(0);
    std::thread::scope(|scope| {
        let attempt = scope.spawn(|| ctrl.accept_connection());
        waiting.recv_timeout(WAIT).unwrap();
        ctrl.latch_clock_fault();
        let state = ctrl.lifecycle_state();
        let active = (host.active_registrations(), ctrl.active_registrations());
        let stop = host.stop_control(ShutdownDeadline::from_millis(0));
        release.send(()).unwrap();
        assert_eq!(attempt.join().unwrap(), Err(NexusError::ClockFault));
        assert_eq!(state, RuntimeLifecycleState::Draining);
        assert_eq!(active, (1, 1));
        assert_eq!(stop, Err(NexusError::ShutdownTimeout));
    });
    let marks = ctrl.resource_watermarks().unwrap();
    assert_eq!(marks.prebind_connections.in_use, 0);
    assert_eq!(marks.control_registrations, 0);
    assert_eq!(host.active_registrations(), 0);
    host.stop_control(ShutdownDeadline::from_millis(500))
        .unwrap();
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Stopped);
    assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Serving);
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>直接接入在采样期间持有两级登记。停机先到时不得把名额写回已清空的旧控制期。</summary>
#[test]
fn direct_accept_is_tracked_until_the_stopped_attempt_returns() {
    for stop_host in [false, true] {
        let clock = Arc::new(PausedClock {
            pause: Mutex::new(None),
        });
        let (host, ctrl, _, _, _) = start_host_with_clock(public_full_policy(), clock.clone());
        let (waiting, release) = clock.pause_after(0);
        std::thread::scope(|scope| {
            let attempt = scope.spawn(|| ctrl.accept_connection());
            waiting.recv_timeout(WAIT).unwrap();
            let active = (host.active_registrations(), ctrl.active_registrations());
            let deadline = ShutdownDeadline::from_millis(1);
            let stop = if stop_host {
                host.stop(deadline)
            } else {
                ctrl.stop(deadline)
            };
            release.send(()).unwrap();
            let result = attempt.join().unwrap();
            assert!(
                matches!(
                    result,
                    Err(NexusError::RuntimeStopping | NexusError::Unavailable)
                ),
                "stop={stop:?}, registrations={active:?}, result={result:?}"
            );
            assert_eq!(active, (1, 1));
            assert_eq!(stop, Err(NexusError::ShutdownTimeout));
        });
        assert_eq!(
            ctrl.resource_watermarks()
                .unwrap()
                .prebind_connections
                .in_use,
            0
        );
        assert_eq!(
            (host.active_registrations(), ctrl.active_registrations()),
            (0, 0)
        );
        host.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>握手前最后一次检查剩余时间时停止。未交付的连接由宿主直接清理，重开不继承旧记录。</summary>
#[test]
fn stop_before_wire_delivery_releases_the_unpublished_connection() {
    let clock = Arc::new(PausedClock {
        pause: Mutex::new(None),
    });
    let (host, ctrl, _, _, _) = start_host_with_clock(public_full_policy(), clock.clone());
    // 首次采样确定握手截止，第二次复核占位，第三次核对交给传输时的剩余预算。
    let (waiting, release) = clock.pause_after(2);
    std::thread::scope(|scope| {
        let attempt = scope.spawn(|| ctrl.accept_wire_connection());
        waiting.recv_timeout(WAIT).unwrap();
        let active = (host.active_registrations(), ctrl.active_registrations());
        ctrl.request_stop();
        release.send(()).unwrap();
        let result = attempt.join().unwrap();
        assert!(matches!(
            result,
            Err(NexusError::Unavailable | NexusError::RuntimeStopping)
        ));
        assert_eq!(active, (1, 1));
    });
    let marks = ctrl.resource_watermarks().unwrap();
    assert_eq!(
        (
            marks.prebind_connections.in_use,
            marks.control_registrations
        ),
        (0, 0)
    );
    assert_eq!(host.active_registrations(), 0);
    host.stop_control(ShutdownDeadline::from_millis(500))
        .unwrap();
    let next = host
        .start_control(ControlStartConfig {
            clock,
            server_ca_der: vec![0x30, 0x82, 0x01, 0x05],
            server_leaf_sha256: CertFingerprint::from_bytes([0xf1; 32]),
            registry_label: None,
        })
        .unwrap();
    next.mark_listener_ready(next.control_runtime_id()).unwrap();
    assert_ne!(ctrl.control_runtime_id(), next.control_runtime_id());
    assert_eq!(ctrl.accept_connection(), Err(NexusError::Unavailable));
    let wire = next.accept_wire_connection().unwrap();
    assert_eq!(wire.phase(), WirePhase::Handshake);
    drop(wire);
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>握手取时落后于停机时只关闭逻辑连接，释放物理连接之前名额和登记均要保留。</summary>
#[test]
fn stopped_handshake_cannot_enter_reading() {
    let clock = Arc::new(PausedClock {
        pause: Mutex::new(None),
    });
    let (host, ctrl, _, _, _) = start_host_with_clock(public_full_policy(), clock.clone());
    let mut wire = ctrl.accept_wire_connection().unwrap();
    let peer = peer_from_offer(&make_offer(ctrl.control_runtime_id(), 31, 32));
    let (waiting, release) = clock.pause_after(0);
    std::thread::scope(|scope| {
        let attempt = scope.spawn(|| wire.finish_handshake(peer));
        waiting.recv_timeout(WAIT).unwrap();
        let active = (host.active_registrations(), ctrl.active_registrations());
        ctrl.request_stop();
        release.send(()).unwrap();
        let result = attempt.join().unwrap();
        assert!(
            matches!(
                result,
                Err(NexusError::RuntimeStopping | NexusError::Unavailable)
            ),
            "result={result:?}"
        );
        assert_eq!(active, (1, 1));
    });
    assert_eq!(wire.phase(), WirePhase::Closed);
    assert_eq!(
        ctrl.resource_watermarks()
            .unwrap()
            .prebind_connections
            .in_use,
        1
    );
    assert_eq!(
        ctrl.stop(ShutdownDeadline::from_millis(1)),
        Err(NexusError::ShutdownTimeout)
    );
    drop(wire);
    ctrl.stop(ShutdownDeadline::from_millis(500)).unwrap();
    assert_eq!(
        ctrl.resource_watermarks()
            .unwrap()
            .prebind_connections
            .in_use,
        0
    );
    assert_eq!(
        (host.active_registrations(), ctrl.active_registrations()),
        (0, 0)
    );
}

/// <summary>已通过槽授权但尚未转池时封闭控制期，不得抢占已绑定名额。</summary>
#[test]
fn stop_before_bound_publication_retires_the_prebind() {
    let clock = Arc::new(PausedClock {
        pause: Mutex::new(None),
    });
    let (host, ctrl, profile, managed, _) =
        start_host_with_clock(public_full_policy(), clock.clone());
    let offer = make_offer(ctrl.control_runtime_id(), 51, 52);
    let peer = peer_from_offer(&offer);
    let pending = ctrl
        .import_pairing_offer(
            &profile,
            managed.slot_id,
            offer,
            GrantCapabilities::empty(),
            60_000,
            None,
        )
        .unwrap();
    let (_, material) = ctrl.approve_grant(&pending).unwrap();
    let target = target_for(&ctrl, &profile, managed.slot_id);
    let id = ctrl.accept_connection().unwrap();
    // 跳过旧连接清退和槽授权，停在转池的最终采样。
    let (waiting, release) = clock.pause_after(2);
    std::thread::scope(|scope| {
        let attempt =
            scope.spawn(|| ctrl.bind_target(id, Some(peer), target, material.approval.grant_id));
        waiting.recv_timeout(WAIT).unwrap();
        ctrl.request_stop();
        release.send(()).unwrap();
        let result = attempt.join().unwrap();
        assert!(
            matches!(
                result,
                Err(NexusError::RuntimeStopping | NexusError::Unavailable)
            ),
            "result={result:?}"
        );
    });
    let marks = ctrl.resource_watermarks().unwrap();
    assert_eq!(
        (
            marks.prebind_connections.in_use,
            marks.bound_connections.in_use
        ),
        (0, 0)
    );
    assert_eq!(ctrl.bound_connection_deadlines(id), None);
    assert_eq!(
        (host.active_registrations(), ctrl.active_registrations()),
        (0, 0)
    );
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>首个区间上界覆盖整个预绑定窗口时拒绝，不消费编号或占位，收窄后可重新接入。</summary>
#[test]
fn prebind_requires_a_provably_open_window() {
    let (_host, ctrl, clock, _, _, _) = start_host_and_control(1_000, public_full_policy());
    for delta in [CONTROL_PREBIND_TIMEOUT_MS, CONTROL_PREBIND_TIMEOUT_MS + 1] {
        clock.set_interval(1_000, 1_000 + delta).unwrap();
        assert_eq!(ctrl.accept_connection(), Err(NexusError::ConnectionClosed));
        assert_eq!(
            ctrl.resource_watermarks()
                .unwrap()
                .prebind_connections
                .in_use,
            0
        );
    }
    clock
        .set_interval(1_000, 1_000 + CONTROL_PREBIND_TIMEOUT_MS - 1)
        .unwrap();
    let id = ctrl.accept_connection().unwrap();
    assert_eq!(id, 1);
    ctrl.disconnect(id);
    assert!(!ctrl.is_clock_faulted());
}

/// <summary>按正常顺序读到短授权截止、原预绑定截止或合成异常。只对下一组读数生效。</summary>
#[derive(Default)]
struct ScriptClock(Mutex<std::collections::VecDeque<Option<u64>>>);

impl ScriptClock {
    /// <summary>在目标操作开始前安装读数，避免依赖初始化时调用时钟的次数。</summary>
    fn set(&self, samples: &[Option<u64>]) {
        *self.0.lock().unwrap() = samples.iter().copied().collect();
    }
}

impl MonotonicClock for ScriptClock {
    /// <summary>未安装脚本时从 1 秒开始。脚本的空值代表时钟实现意外展开。</summary>
    fn sample(&self) -> Result<ClockSample, NexusError> {
        let sample = self.0.lock().unwrap().pop_front().unwrap_or(Some(1_000));
        Ok(ClockSample::exact(
            sample.unwrap_or_else(|| panic!("合成连接取时异常")),
        ))
    }
}

/// <summary>初次取时不能抵扣锁等待。提交时达到原截止不得占位，提前一毫秒仍能接入。</summary>
#[test]
fn direct_accept_rechecks_the_original_deadline() {
    for end in [2_999, 3_000, 3_001] {
        let clock = Arc::new(ScriptClock::default());
        let (_host, ctrl, _, _, _) = start_host_with_clock(public_full_policy(), clock.clone());
        clock.set(&[Some(1_000), Some(end)]);
        let result = ctrl.accept_connection();
        if end < 3_000 {
            let id = result.unwrap();
            clock.set(&[Some(3_000)]);
            assert_eq!(ctrl.reap_expired_connections().unwrap(), (1, 0));
            ctrl.disconnect(id);
        } else {
            assert_eq!(result, Err(NexusError::ConnectionClosed));
        }
        assert_eq!(
            ctrl.resource_watermarks()
                .unwrap()
                .prebind_connections
                .in_use,
            0
        );
    }
}

/// <summary>生成一份比等待绑定窗口更短的合成授权。</summary>
fn short_grant(
    ctrl: &ControlRuntime,
    profile: &ProfileId,
    slot: SlotId,
) -> (VerifiedPeerIdentity, GrantId) {
    let offer = make_offer(ctrl.control_runtime_id(), 81, 82);
    let peer = peer_from_offer(&offer);
    let pending = ctrl
        .import_pairing_offer(
            profile,
            slot,
            offer,
            GrantCapabilities::empty(),
            1_000,
            None,
        )
        .unwrap();
    (
        peer,
        ctrl.approve_grant(&pending).unwrap().1.approval.grant_id,
    )
}

/// <summary>首次核验有效。仅在转池的最终读数推进时钟，验证截止等号、授权清退和计时起点。</summary>
#[test]
fn binding_uses_the_grant_at_publication() {
    for end in [1_999, 2_000, 2_001] {
        let clock = Arc::new(ScriptClock::default());
        let (host, ctrl, profile, managed, _) =
            start_host_with_clock(public_full_policy(), clock.clone());
        let (peer, grant) = short_grant(&ctrl, &profile, managed.slot_id);
        let target = target_for(&ctrl, &profile, managed.slot_id);
        let id = ctrl.accept_connection().unwrap();
        clock.set(&[Some(1_000), Some(1_000), Some(end)]);
        let result = ctrl.bind_target(id, Some(peer), target, grant);
        if end < 2_000 {
            result.unwrap();
            assert_eq!(
                ctrl.bound_connection_deadlines(id),
                Some((end + 60_000, end + 30_000))
            );
            ctrl.disconnect(id);
        } else {
            assert_eq!(result, Err(NexusError::Forbidden));
            assert_eq!(ctrl.bound_connection_deadlines(id), None);
            assert_eq!(ctrl.resource_watermarks().unwrap().grants.in_use, 0);
        }
        host.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>停机须在首次绑定采样之前就能观察到登记，不能绕过排空等待直接阻塞在协调锁。</summary>
#[test]
fn direct_binding_registers_before_the_first_sample() {
    let clock = Arc::new(PausedClock {
        pause: Mutex::new(None),
    });
    let (host, ctrl, profile, managed, _) =
        start_host_with_clock(public_full_policy(), clock.clone());
    let (peer, grant) = short_grant(&ctrl, &profile, managed.slot_id);
    let target = target_for(&ctrl, &profile, managed.slot_id);
    let id = ctrl.accept_connection().unwrap();
    let (waiting, release) = clock.pause_after(0);
    std::thread::scope(|scope| {
        let attempt = scope.spawn(|| ctrl.bind_target(id, Some(peer), target, grant));
        waiting.recv_timeout(WAIT).unwrap();
        let active = (host.active_registrations(), ctrl.active_registrations());
        let (tx, rx) = sync_channel(1);
        let control = &ctrl;
        scope.spawn(move || {
            tx.send(control.stop(ShutdownDeadline::from_millis(1)))
                .unwrap();
        });
        let result = rx.recv_timeout(Duration::from_secs(2));
        release.send(()).unwrap();
        let bound = attempt.join().unwrap();
        assert_eq!(active, (1, 1));
        assert_eq!(result.unwrap(), Err(NexusError::ShutdownTimeout));
        assert!(bound.is_err());
    });
    assert_eq!(
        ctrl.resource_watermarks()
            .unwrap()
            .prebind_connections
            .in_use,
        0
    );
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>握手或绑定取时异常后，撤回暂存，保留无关本地急停能力并允许完整排空。</summary>
#[test]
fn connection_clock_unwind_does_not_poison_shared_state() {
    for stage in 0..=3 {
        let clock = Arc::new(ScriptClock::default());
        let (host, ctrl, profile, managed, _) =
            start_host_with_clock(public_full_policy(), clock.clone());
        let (peer, grant) = short_grant(&ctrl, &profile, managed.slot_id);
        let target = target_for(&ctrl, &profile, managed.slot_id);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if stage == 0 {
                let mut wire = ctrl.accept_wire_connection().unwrap();
                clock.set(&[None]);
                let _ = wire.finish_handshake(peer);
            } else {
                let id = ctrl.accept_connection().unwrap();
                clock.set(&[Some(1_000), Some(1_000), None][3 - stage..]);
                let _ = ctrl.bind_target(id, Some(peer), target, grant);
            }
        }));
        assert_eq!(
            result.unwrap_err().downcast_ref::<&str>(),
            Some(&"合成连接取时异常")
        );
        let marks = ctrl.resource_watermarks().unwrap();
        assert!(ctrl.is_clock_faulted());
        assert_eq!(
            (
                marks.prebind_connections.in_use,
                marks.bound_connections.in_use,
                marks.control_registrations
            ),
            (0, 0, 0)
        );
        host.local_admin(managed.slot_id)
            .unwrap()
            .block_and_disarm()
            .unwrap();
        host.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>旧预绑定已经占位，绑定登记被停止拒绝时只退还该项，不触碰原有绑定。</summary>
#[test]
fn rejected_registration_releases_only_the_prebind() {
    let (host, ctrl, _, profile, managed, _) = start_host_and_control(1_000, public_full_policy());
    let (peer, grant) = short_grant(&ctrl, &profile, managed.slot_id);
    let target = target_for(&ctrl, &profile, managed.slot_id);
    let first = ctrl.accept_connection().unwrap();
    ctrl.bind_target(first, Some(peer), target.clone(), grant)
        .unwrap();
    let second = ctrl.accept_connection().unwrap();
    ctrl.request_stop();
    assert_eq!(
        ctrl.bind_target(second, Some(peer), target, grant),
        Err(NexusError::RuntimeStopping)
    );
    let marks = ctrl.resource_watermarks().unwrap();
    assert_eq!(
        (
            marks.prebind_connections.in_use,
            marks.bound_connections.in_use
        ),
        (0, 1)
    );
    assert!(ctrl.bound_connection_deadlines(first).is_some());
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
    assert_eq!(
        ctrl.resource_watermarks().unwrap().bound_connections.in_use,
        0
    );
}

/// <summary>重复绑定在授权复核中遇停机，停止优先于暂时忙碌，旧连接保留到正常清理。</summary>
#[test]
fn duplicate_binding_cannot_mask_a_stop_as_busy() {
    let clock = Arc::new(PausedClock {
        pause: Mutex::new(None),
    });
    let (host, ctrl, profile, managed, _) =
        start_host_with_clock(public_full_policy(), clock.clone());
    let (peer, grant) = short_grant(&ctrl, &profile, managed.slot_id);
    let target = target_for(&ctrl, &profile, managed.slot_id);
    let first = ctrl.accept_connection().unwrap();
    ctrl.bind_target(first, Some(peer), target.clone(), grant)
        .unwrap();
    let second = ctrl.accept_connection().unwrap();
    let (waiting, release) = clock.pause_after(1);
    std::thread::scope(|scope| {
        let attempt = scope.spawn(|| ctrl.bind_target(second, Some(peer), target, grant));
        waiting.recv_timeout(WAIT).unwrap();
        ctrl.request_stop();
        release.send(()).unwrap();
        assert!(matches!(
            attempt.join().unwrap(),
            Err(NexusError::RuntimeStopping | NexusError::Unavailable)
        ));
    });
    assert!(ctrl.bound_connection_deadlines(first).is_some());
    assert_eq!(
        ctrl.resource_watermarks()
            .unwrap()
            .prebind_connections
            .in_use,
        0
    );
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>预绑定入口、暂存复核和传输交付取时均可异常退出。任何阶段都不得遗留名额或登记。</summary>
#[test]
fn prebind_clock_unwind_releases_the_reservation() {
    for skip in 0..=2 {
        let clock = Arc::new(ScriptClock::default());
        let (host, ctrl, _, _, _) = start_host_with_clock(public_full_policy(), clock.clone());
        clock.set(&[Some(1_000), Some(1_000), None][2 - skip..]);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = ctrl.accept_wire_connection();
        }));
        assert_eq!(
            result.unwrap_err().downcast_ref::<&str>(),
            Some(&"合成连接取时异常")
        );
        let marks = ctrl.resource_watermarks().unwrap();
        assert!(ctrl.is_clock_faulted());
        assert_eq!(
            (
                marks.prebind_connections.in_use,
                marks.control_registrations,
                host.active_registrations()
            ),
            (0, 0, 0)
        );
        host.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>首帧解析前的超时检查也属于在途绑定。读数返回前停止，禁止继续解析或回复。</summary>
#[test]
fn first_frame_check_participates_in_drain() {
    let clock = Arc::new(PausedClock {
        pause: Mutex::new(None),
    });
    let (host, ctrl, _, _, _) = start_host_with_clock(public_full_policy(), clock.clone());
    let id = ctrl.accept_connection().unwrap();
    let (waiting, release) = clock.pause_after(0);
    std::thread::scope(|scope| {
        let attempt = scope.spawn(|| {
            matches!(
                ctrl.dispatch_wire_frame(id, None, &[]),
                keynexus_host::WireDispatchAction::CloseConnection
            )
        });
        waiting.recv_timeout(WAIT).unwrap();
        let active = (host.active_registrations(), ctrl.active_registrations());
        ctrl.request_stop();
        release.send(()).unwrap();
        assert!(attempt.join().unwrap());
        assert_eq!(active, (1, 1));
    });
    assert_eq!(ctrl.prebind_connection_count(), 0);
    assert_eq!(
        ctrl.resource_watermarks()
            .unwrap()
            .prebind_connections
            .in_use,
        0
    );
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>首帧检查在解析前展开，清退原占位后仍可检查水位并完成停机。</summary>
#[test]
fn first_frame_clock_unwind_cleans_up_before_propagation() {
    let clock = Arc::new(ScriptClock::default());
    let (host, ctrl, _, _, _) = start_host_with_clock(public_full_policy(), clock.clone());
    let id = ctrl.accept_connection().unwrap();
    clock.set(&[None]);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = ctrl.dispatch_wire_frame(id, None, &[]);
    }));
    assert_eq!(
        result.unwrap_err().downcast_ref::<&str>(),
        Some(&"合成连接取时异常")
    );
    let marks = ctrl.resource_watermarks().unwrap();
    assert_eq!(
        (
            marks.prebind_connections.in_use,
            marks.control_registrations,
            host.active_registrations()
        ),
        (0, 0, 0)
    );
    assert!(ctrl.is_clock_faulted());
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>显式回收没有连接对象代持登记，锁外取样返回前不得完成停机或开启下一期。</summary>
#[test]
fn reaper_is_tracked_until_the_clock_returns() {
    for (stop_host, fault) in [(false, false), (true, false), (false, true)] {
        let clock = Arc::new(PausedClock {
            pause: Mutex::new(None),
        });
        let (host, ctrl, _, _, local) = start_host_with_clock(public_full_policy(), clock.clone());
        let now = ShutdownDeadline::from_millis(0);
        let config = || ControlStartConfig {
            clock: ManualClock::new(1_000),
            server_ca_der: vec![0x30, 1],
            server_leaf_sha256: CertFingerprint::from_bytes([4; 32]),
            registry_label: None,
        };
        let (waiting, release) = clock.pause_after(0);
        std::thread::scope(|scope| {
            let attempt = scope.spawn(|| ctrl.reap_expired_connections());
            waiting.recv_timeout(WAIT).unwrap();
            let active = host.resource_watermarks().unwrap();
            let control_regs = ctrl.active_registrations();
            if fault {
                ctrl.latch_clock_fault();
            }
            let stop = if stop_host {
                host.stop(now)
            } else {
                host.stop_control(now)
            };
            let state = ctrl.lifecycle_state();
            let restart = host.start_control(config()).err();
            release.send(()).unwrap();
            let result = attempt.join().unwrap();
            assert_eq!(stop, Err(NexusError::ShutdownTimeout));
            assert_eq!(state, RuntimeLifecycleState::Draining);
            assert_eq!(active.host_local_registrations, 0);
            assert_eq!((active.host_control_registrations, control_regs), (1, 1));
            if fault {
                assert_eq!(result, Err(NexusError::ClockFault));
            } else {
                assert!(matches!(
                    result,
                    Err(NexusError::RuntimeStopping | NexusError::Unavailable)
                ));
            }
            if stop_host {
                assert_eq!(restart, Some(NexusError::RuntimeStopping));
                assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Draining);
            } else {
                assert_eq!(restart, Some(NexusError::Busy));
                assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Serving);
            }
        });
        assert_eq!(
            (host.active_registrations(), ctrl.active_registrations()),
            (0, 0)
        );
        if !stop_host {
            assert_local_survives_fault(&host, local.slot_id);
            host.stop_control(now).unwrap();
            let next = host.start_control(config()).unwrap();
            next.mark_listener_ready(next.control_runtime_id()).unwrap();
            assert_ne!(next.control_runtime_id(), ctrl.control_runtime_id());
            ctrl.latch_clock_fault();
            assert_eq!(next.reap_expired_connections(), Ok((0, 0)));
        }
        host.stop(now).unwrap();
        assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Stopped);
    }
}

/// <summary>仅在指定的一次取样中同步调用停机，避免构造期间触发或长期保留运行期引用。</summary>
#[derive(Default)]
struct ReaperClock(Mutex<Option<Box<dyn FnOnce() + Send>>>);

impl MonotonicClock for ReaperClock {
    /// <summary>调用前先归还夹具锁。返回恰好达到原连接截止的读数。</summary>
    fn sample(&self) -> Result<ClockSample, NexusError> {
        let action = self.0.lock().unwrap().take();
        if let Some(action) = action {
            action();
            return Ok(ClockSample::exact(1_000 + CONTROL_PREBIND_TIMEOUT_MS));
        }
        Ok(ClockSample::exact(1_000))
    }
}

/// <summary>一次性取时动作、指定读数和剩余取样次数。</summary>
type ScheduledSample = (Box<dyn FnOnce() + Send>, u64, usize);

/// <summary>只在指定的一次取时执行外部动作，并返回调用方指定的读数。</summary>
#[derive(Default)]
struct ConfigurableSampleClock(Mutex<Option<ScheduledSample>>);

impl ConfigurableSampleClock {
    /// <summary>安装一次性动作和读数，其余取样固定返回一秒。</summary>
    fn on_sample(&self, action: impl FnOnce() + Send + 'static, sample_ms: u64) {
        self.on_nth_sample(action, sample_ms, 1);
    }

    /// <summary>在第 N 次取样执行动作并返回指定读数，之前取样固定返回一秒。</summary>
    fn on_nth_sample(&self, action: impl FnOnce() + Send + 'static, sample_ms: u64, sample: usize) {
        assert!(sample > 0);
        *self.0.lock().unwrap() = Some((Box::new(action), sample_ms, sample));
    }
}

impl MonotonicClock for ConfigurableSampleClock {
    /// <summary>调用前先归还夹具锁，再执行动作并返回指定读数。</summary>
    fn sample(&self) -> Result<ClockSample, NexusError> {
        let scheduled = self.0.lock().unwrap().take();
        if let Some((action, sample_ms, mut remaining)) = scheduled {
            if remaining > 1 {
                remaining -= 1;
                *self.0.lock().unwrap() = Some((action, sample_ms, remaining));
                return Ok(ClockSample::exact(1_000));
            }
            action();
            return Ok(ClockSample::exact(sample_ms));
        }
        Ok(ClockSample::exact(1_000))
    }
}

/// <summary>只在下一次取时执行一次外部动作，其余读数固定为一秒，便于观察回调内的停机结果。</summary>
#[derive(Default)]
struct CallbackClock(Mutex<Option<Box<dyn FnOnce() + Send>>>);

impl CallbackClock {
    /// <summary>安装一次性取时动作。动作执行前释放夹具锁，避免回调查询同一夹具时自锁。</summary>
    fn on_sample(&self, action: impl FnOnce() + Send + 'static) {
        *self.0.lock().unwrap() = Some(Box::new(action));
    }
}

impl MonotonicClock for CallbackClock {
    /// <summary>取出并执行一次性动作，然后返回不影响普通截止判断的读数。</summary>
    fn sample(&self) -> Result<ClockSample, NexusError> {
        let action = self.0.lock().unwrap().take();
        if let Some(action) = action {
            action();
        }
        Ok(ClockSample::exact(1_000))
    }
}

/// <summary>在选定的下一次取时尝试三种同步停止。取时前后都不应改变外层操作的结果。</summary>
fn check_clock_stop<T>(
    clock: &CallbackClock,
    host: &Arc<LocalNexusRuntime>,
    ctrl: &ControlRuntime,
    operation: impl FnOnce() -> T,
) -> T {
    let parent = Arc::clone(host);
    let epoch = ctrl.clone();
    let (tx, rx) = sync_channel(1);
    clock.on_sample(move || {
        let now = ShutdownDeadline::from_millis(0);
        tx.send([epoch.stop(now), parent.stop_control(now), parent.stop(now)])
            .unwrap();
    });
    let result = operation();
    // 在锁外检查，漏调时钟也必须失败。避免断言展开污染被测协调锁或槽锁。
    assert_eq!(
        rx.try_recv().unwrap(),
        [Err(NexusError::CallbackReentrancy); 3]
    );
    assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Serving);
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Serving);
    result
}

/// <summary>直接受理、线协议受理、查时限及协调锁内的握手复核须使用同一宿主回调保护。</summary>
#[test]
fn connection_clock_rejects_self_drain_before_and_during_commit() {
    let clock = Arc::new(CallbackClock::default());
    let (host, ctrl, _, _, _) = start_host_with_clock(public_full_policy(), clock.clone());
    let host = Arc::new(host);
    let id = check_clock_stop(&clock, &host, &ctrl, || ctrl.accept_connection()).unwrap();
    ctrl.disconnect(id);
    let mut wire =
        check_clock_stop(&clock, &host, &ctrl, || ctrl.accept_wire_connection()).unwrap();
    assert!(check_clock_stop(&clock, &host, &ctrl, || wire.remaining_ms()).unwrap() > 0);
    let peer = peer_from_offer(&make_offer(ctrl.control_runtime_id(), 31, 32));
    check_clock_stop(&clock, &host, &ctrl, || wire.finish_handshake(peer)).unwrap();
    assert_eq!(wire.phase(), WirePhase::Reading);
    drop(wire);
    assert_eq!(
        (host.active_registrations(), ctrl.active_registrations()),
        (0, 0)
    );
    host.stop(ShutdownDeadline::from_millis(0)).unwrap();
}

/// <summary>本地管理经核心槽位时钟查询授权也要拒绝自等，不能先关停再等待持有中的槽锁。</summary>
#[test]
fn slot_clock_rejects_self_drain_without_losing_grants() {
    let clock = Arc::new(CallbackClock::default());
    let (host, ctrl, profile, managed, _) =
        start_host_with_clock(public_full_policy(), clock.clone());
    let host = Arc::new(host);
    let admin = host.local_admin(managed.slot_id).unwrap();
    let (grant, id, _) = approve_and_bind(
        &ctrl,
        &profile,
        managed.slot_id,
        63,
        64,
        GrantCapabilities::empty(),
        60_000,
        false,
    );
    let grants = check_clock_stop(&clock, &host, &ctrl, || admin.list_grants()).unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].grant_id, grant);
    ctrl.disconnect(id);
    host.stop_control(ShutdownDeadline::from_millis(0)).unwrap();
    assert!(admin.list_grants().unwrap().is_empty());
    host.stop(ShutdownDeadline::from_millis(0)).unwrap();
}

/// <summary>嵌套取时返回后外层宿主作用域仍生效，不能借内层操作同步等待自己。</summary>
#[test]
fn nested_clock_scopes_keep_outer_host_protected() {
    let clock = Arc::new(CallbackClock::default());
    let (host, ctrl, _, _, _) = start_host_with_clock(public_full_policy(), clock.clone());
    let host = Arc::new(host);
    let now = ShutdownDeadline::from_millis(0);
    let inner = ctrl.clone();
    let (tx, rx) = sync_channel(1);
    clock.on_sample(move || {
        let nested = inner.accept_connection().unwrap();
        tx.send(nested).unwrap();
        assert_eq!(inner.stop(now), Err(NexusError::CallbackReentrancy));
    });
    let outer = ctrl.accept_connection().unwrap();
    let nested = rx.recv_timeout(WAIT).unwrap();
    ctrl.disconnect(nested);
    ctrl.disconnect(outer);
    assert_eq!(
        (host.active_registrations(), ctrl.active_registrations()),
        (0, 0)
    );
    host.stop(now).unwrap();
}

/// <summary>回调可以停止无嵌套关系的另一宿主，但当前宿主仍受保护。</summary>
#[test]
fn clock_callback_can_stop_an_unrelated_host() {
    let clock = Arc::new(CallbackClock::default());
    let (outer, ctrl, _, _, _) = start_host_with_clock(public_full_policy(), clock.clone());
    let (inner, inner_ctrl, _, _, _) =
        start_host_with_clock(public_full_policy(), ManualClock::new(1_000));
    let outer = Arc::new(outer);
    let inner = Arc::new(inner);
    let now = ShutdownDeadline::from_millis(0);
    let parent = Arc::clone(&outer);
    let inner_check = Arc::clone(&inner);
    clock.on_sample(move || {
        inner.stop(now).unwrap();
        assert_eq!(parent.stop(now), Err(NexusError::CallbackReentrancy));
    });
    let id = ctrl.accept_connection().unwrap();
    ctrl.disconnect(id);
    assert_eq!(
        inner_check.lifecycle_state(),
        RuntimeLifecycleState::Stopped
    );
    assert_eq!(outer.lifecycle_state(), RuntimeLifecycleState::Serving);
    drop(inner_ctrl);
    outer.stop(now).unwrap();
}

/// <summary>回调只请求停止时不等待排空，外层受理按既有停止语义拒绝并归还登记。</summary>
#[test]
fn clock_callback_may_request_stop_without_waiting() {
    let clock = Arc::new(CallbackClock::default());
    let (host, ctrl, _, _, _) = start_host_with_clock(public_full_policy(), clock.clone());
    let host = Arc::new(host);
    let epoch = ctrl.clone();
    let (tx, rx) = sync_channel(1);
    clock.on_sample(move || {
        epoch.request_stop();
        tx.send(()).unwrap();
    });
    let result = ctrl.accept_connection();
    rx.recv_timeout(WAIT).unwrap();
    assert!(matches!(
        result,
        Err(NexusError::RuntimeStopping | NexusError::Unavailable)
    ));
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Draining);
    assert_eq!(
        (host.active_registrations(), ctrl.active_registrations()),
        (0, 0)
    );
    host.stop(ShutdownDeadline::from_millis(0)).unwrap();
}

/// <summary>绑定请求取时期间请求停止时，不得发布守卫、延长空闲期限或留下请求占位。</summary>
#[test]
fn bound_request_stop_during_sample_rejects_guard_and_preserves_watermarks() {
    let clock = Arc::new(ReaperClock::default());
    let (host, ctrl, profile, managed, _) =
        start_host_with_clock(public_full_policy(), clock.clone());
    let (grant, id, _) = approve_and_bind(
        &ctrl,
        &profile,
        managed.slot_id,
        65,
        66,
        GrantCapabilities::empty(),
        60_000,
        false,
    );
    let deadlines_before = ctrl.bound_connection_deadlines(id).unwrap();
    let epoch = ctrl.clone();
    *clock.0.lock().unwrap() = Some(Box::new(move || {
        epoch.request_stop();
    }));

    let result = ctrl.begin_bound_request(
        id,
        target_for(&ctrl, &profile, managed.slot_id),
        grant,
        None,
    );

    match result {
        Err(NexusError::RuntimeStopping | NexusError::Unavailable) => {}
        Err(error) => panic!("预期停止错误，实际为 {error:?}"),
        Ok(guard) => panic!(
            "停止后仍返回守卫 conn_id={}，期限 {deadlines_before:?} -> {:?}",
            guard.conn_id(),
            ctrl.bound_connection_deadlines(id)
        ),
    }
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Draining);
    assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Serving);
    assert_eq!(ctrl.bound_connection_deadlines(id), Some(deadlines_before));
    assert_eq!(ctrl.in_flight_bound_request_count(), 0);
    assert_eq!(ctrl.active_registrations(), 0);
    assert_eq!(host.active_registrations(), 0);
    let marks = ctrl.resource_watermarks().unwrap();
    assert_eq!(marks.bound_connections.in_use, 1);
    assert_eq!(marks.in_flight_bound_requests, 0);

    host.stop_control(ShutdownDeadline::from_millis(500))
        .unwrap();
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Stopped);
    assert_eq!(ctrl.active_registrations(), 0);
    assert_eq!(
        ctrl.resource_watermarks().unwrap().bound_connections.in_use,
        0
    );
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>停止与连接到期同时发生时，迟到的请求路径不得回收连接或改动资源水位。</summary>
#[test]
fn bound_request_stop_at_expiry_rejects_late_reap() {
    check_bound_request_stop_at_expiry(31_000);
    check_bound_request_stop_at_expiry(61_000);
}

/// <summary>分别在空闲期限和绝对期限边界复现停止先于回收，核对连接表、回收计数和池占用。</summary>
fn check_bound_request_stop_at_expiry(sample_ms: u64) {
    let clock = Arc::new(ConfigurableSampleClock::default());
    let (host, ctrl, profile, managed, _) =
        start_host_with_clock(public_full_policy(), clock.clone());
    let (grant, id, _) = approve_and_bind(
        &ctrl,
        &profile,
        managed.slot_id,
        69,
        70,
        GrantCapabilities::empty(),
        60_000,
        false,
    );
    let deadlines_before = ctrl.bound_connection_deadlines(id).unwrap();
    assert_eq!(deadlines_before, (61_000, 31_000));
    let marks_before = ctrl.resource_watermarks().unwrap();
    let epoch = ctrl.clone();
    clock.on_sample(
        move || {
            epoch.request_stop();
        },
        sample_ms,
    );

    let result = ctrl.begin_bound_request(
        id,
        target_for(&ctrl, &profile, managed.slot_id),
        grant,
        None,
    );

    match result {
        Err(NexusError::RuntimeStopping | NexusError::Unavailable) => {}
        Err(error) => panic!("sample_ms={sample_ms}，预期停止错误，实际为 {error:?}"),
        Ok(guard) => panic!(
            "sample_ms={sample_ms}，停止后仍返回守卫 conn_id={}",
            guard.conn_id()
        ),
    }
    assert_eq!(ctrl.bound_connection_deadlines(id), Some(deadlines_before));
    let marks_after = ctrl.resource_watermarks().unwrap();
    assert_eq!(
        marks_after.bound_timeouts_reaped,
        marks_before.bound_timeouts_reaped
    );
    assert_eq!(
        marks_after.prebind_timeouts_reaped,
        marks_before.prebind_timeouts_reaped
    );
    assert_eq!(marks_after.bound_connections.in_use, 1);
    assert_eq!(marks_after.in_flight_bound_requests, 0);
    assert_eq!(ctrl.active_registrations(), 0);
    assert_eq!(host.active_registrations(), 0);

    host.stop_control(ShutdownDeadline::from_millis(500))
        .unwrap();
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Stopped);
    assert_eq!(
        ctrl.resource_watermarks().unwrap().bound_connections.in_use,
        0
    );
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>停止后的操作只能清理自身暂存，旁观已绑定连接及其超时水位必须保持不变。</summary>
fn assert_late_reap_preserved(
    host: &LocalNexusRuntime,
    ctrl: &ControlRuntime,
    victim_id: u64,
    deadlines_before: (u64, u64),
    marks_before: &keynexus_types::ControlResourceWatermarks,
) {
    assert_eq!(
        ctrl.bound_connection_deadlines(victim_id),
        Some(deadlines_before),
        "停止先行时不得回收旁观连接"
    );
    let marks_after = ctrl.resource_watermarks().unwrap();
    assert_eq!(
        marks_after.bound_timeouts_reaped, marks_before.bound_timeouts_reaped,
        "停止后的旧读数不得增加绑定超时计数"
    );
    assert_eq!(
        marks_after.prebind_timeouts_reaped, marks_before.prebind_timeouts_reaped,
        "停止后的旧读数不得增加预绑定超时计数"
    );
    assert_eq!(marks_after.bound_connections.in_use, 1);
    assert_eq!(
        marks_after.in_flight_bound_requests,
        marks_before.in_flight_bound_requests
    );

    host.stop_control(ShutdownDeadline::from_millis(500))
        .unwrap();
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Stopped);
    assert_eq!(ctrl.active_registrations(), 0);
    assert_eq!(
        ctrl.resource_watermarks().unwrap().bound_connections.in_use,
        0
    );
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>构造已绑定连接上的合成线帧，不包含秘密数据。</summary>
fn bound_request_frame(
    target: &TargetAddress,
    grant_id: GrantId,
    request_id: u64,
    method: &str,
    params: &str,
) -> Vec<u8> {
    let body = format!(
        r#"{{"id":"{request_id}","method":"{method}","instanceId":"{}","epoch":"{}","profileId":"{}","slotId":"{}","grantId":"{}","params":{params}}}"#,
        target.instance_id.to_base64url(),
        target.epoch.to_base64url(),
        target.profile_id.as_str(),
        target.slot_id.to_base64url(),
        grant_id.to_base64url(),
    );
    keynexus_host::encode_frame_bytes(body.as_bytes()).unwrap()
}

/// <summary>直接接入的首次与提交取样都可能请求停止，两种位置均不得回收到期旁观连接。</summary>
#[test]
fn direct_accept_stop_at_expiry_rejects_late_reap() {
    for sample_number in [1, 2] {
        let clock = Arc::new(ConfigurableSampleClock::default());
        let (host, ctrl, profile, managed, _) =
            start_host_with_clock(public_full_policy(), clock.clone());
        let (_, victim, _) = approve_and_bind(
            &ctrl,
            &profile,
            managed.slot_id,
            73,
            74,
            GrantCapabilities::empty(),
            60_000,
            false,
        );
        let deadlines_before = ctrl.bound_connection_deadlines(victim).unwrap();
        let marks_before = ctrl.resource_watermarks().unwrap();
        let epoch = ctrl.clone();
        clock.on_nth_sample(
            move || {
                epoch.request_stop();
            },
            31_000,
            sample_number,
        );

        let result = ctrl.accept_connection();

        assert!(
            matches!(
                result,
                Err(NexusError::RuntimeStopping | NexusError::Unavailable)
            ),
            "sample_number={sample_number}，实际结果 {result:?}"
        );
        assert_late_reap_preserved(&host, &ctrl, victim, deadlines_before, &marks_before);
    }
}

/// <summary>分别在绑定首次与槽授权取样中请求停止，核对旁观连接和两类超时水位。</summary>
fn check_binding_stop_at_expiry(sample_number: usize) {
    let clock = Arc::new(ConfigurableSampleClock::default());
    let (host, ctrl, profile, managed, _) =
        start_host_with_clock(public_full_policy(), clock.clone());
    let (_, victim, _) = approve_and_bind(
        &ctrl,
        &profile,
        managed.slot_id,
        75,
        76,
        GrantCapabilities::empty(),
        60_000,
        false,
    );
    let (peer, grant) = short_grant(&ctrl, &profile, managed.slot_id);
    let candidate = ctrl.accept_connection().unwrap();
    let deadlines_before = ctrl.bound_connection_deadlines(victim).unwrap();
    let marks_before = ctrl.resource_watermarks().unwrap();
    let epoch = ctrl.clone();
    clock.on_nth_sample(
        move || {
            epoch.request_stop();
        },
        31_000,
        sample_number,
    );

    let result = ctrl.bind_target(
        candidate,
        Some(peer),
        target_for(&ctrl, &profile, managed.slot_id),
        grant,
    );

    assert!(
        matches!(
            &result,
            Err(NexusError::RuntimeStopping | NexusError::Unavailable)
        ),
        "实际结果 {:?}",
        result.err()
    );
    assert_late_reap_preserved(&host, &ctrl, victim, deadlines_before, &marks_before);
}

/// <summary>绑定首次取样请求停止时，不得先回收旁观连接或增加原预绑定超时计数。</summary>
#[test]
fn binding_stop_at_expiry_rejects_late_reap() {
    check_binding_stop_at_expiry(1);
}

/// <summary>槽内预检返回带停止的旧读数时，宿主协调器也不得迟到回收。</summary>
#[test]
fn binding_authorization_stop_at_expiry_rejects_late_reap() {
    check_binding_stop_at_expiry(2);
}

/// <summary>停止落在已收线帧的准入取时时，不得发布守卫、延长连接或执行请求。</summary>
#[test]
fn wire_request_stop_during_admission_sample_rejects_dispatch() {
    let clock = Arc::new(ConfigurableSampleClock::default());
    let (host, ctrl, profile, managed, _) =
        start_host_with_clock(public_full_policy(), clock.clone());
    let (grant, id, offer) = approve_and_bind(
        &ctrl,
        &profile,
        managed.slot_id,
        71,
        72,
        GrantCapabilities::empty(),
        60_000,
        false,
    );
    let target = target_for(&ctrl, &profile, managed.slot_id);
    let frame = bound_request_frame(&target, grant, 1, "GetSlot", "{}");
    let deadlines_before = ctrl.bound_connection_deadlines(id).unwrap();
    let epoch = ctrl.clone();
    // 直接派发先取收帧时刻；第二次取样才进入绑定请求准入。
    clock.on_nth_sample(
        move || {
            epoch.request_stop();
        },
        31_000,
        2,
    );

    let action = ctrl.dispatch_wire_frame(id, Some(peer_from_offer(&offer)), &frame);

    let reply = match action {
        keynexus_host::WireDispatchAction::SendFrame(reply) => reply,
        keynexus_host::WireDispatchAction::SendFrameAndClose(_)
        | keynexus_host::WireDispatchAction::PreparedGetKey { .. }
        | keynexus_host::WireDispatchAction::CloseConnection => {
            panic!("停止后的线帧不得执行、交接或关闭为其他结果")
        }
    };
    let reply = String::from_utf8_lossy(&reply);
    assert!(
        reply.contains(r#""code":"UNAVAILABLE""#),
        "实际应答 {reply}"
    );
    assert_eq!(ctrl.bound_connection_deadlines(id), Some(deadlines_before));
    assert_eq!(ctrl.in_flight_bound_request_count(), 0);
    assert_eq!(ctrl.active_registrations(), 0);
    assert_eq!(host.active_registrations(), 0);
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Draining);
    assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Serving);

    host.stop_control(ShutdownDeadline::from_millis(500))
        .unwrap();
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Stopped);
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>传输轮次取样请求停止时，只能关闭当前连接，不得回收另一条到期绑定。</summary>
#[test]
fn wire_turn_stop_at_expiry_rejects_late_reap() {
    let clock = Arc::new(ConfigurableSampleClock::default());
    let (host, ctrl, profile, managed, _) =
        start_host_with_clock(public_full_policy(), clock.clone());
    let (_, victim, _) = approve_and_bind(
        &ctrl,
        &profile,
        managed.slot_id,
        77,
        78,
        GrantCapabilities::empty(),
        60_000,
        false,
    );
    let (peer, grant) = short_grant(&ctrl, &profile, managed.slot_id);
    let target = target_for(&ctrl, &profile, managed.slot_id);
    let mut connection = ctrl.accept_wire_connection().unwrap();
    connection.finish_handshake(peer).unwrap();
    let bind = bound_request_frame(&target, grant, 1, "BindTarget", "{}");
    connection.receive(&bind).unwrap();
    let keynexus_host::WireDispatchAction::SendFrame(_) = connection.dispatch().unwrap() else {
        panic!("合成绑定应返回普通应答");
    };
    connection.finish_write().unwrap();
    let query = bound_request_frame(&target, grant, 2, "GetSlot", "{}");
    connection.receive(&query).unwrap();
    let deadlines_before = ctrl.bound_connection_deadlines(victim).unwrap();
    let marks_before = ctrl.resource_watermarks().unwrap();
    let epoch = ctrl.clone();
    // 派发先检查传输窗口；第二次取样才进入线协议轮次。
    clock.on_nth_sample(
        move || {
            epoch.request_stop();
        },
        31_000,
        2,
    );

    let result = connection.dispatch();

    assert!(
        matches!(
            &result,
            Err(NexusError::RuntimeStopping | NexusError::Unavailable)
        ),
        "实际结果 {:?}",
        result.err()
    );
    drop(connection);
    assert_late_reap_preserved(&host, &ctrl, victim, deadlines_before, &marks_before);
}

/// <summary>已有守卫的线协议提交取样请求停止时，不得回收旁观连接或改成关闭错误。</summary>
#[test]
fn guarded_claim_stop_at_expiry_rejects_late_reap() {
    let clock = Arc::new(ConfigurableSampleClock::default());
    let (host, ctrl, profile, managed, _) =
        start_host_with_clock(public_full_policy(), clock.clone());
    let (grant, victim, _) = approve_and_bind(
        &ctrl,
        &profile,
        managed.slot_id,
        79,
        80,
        GrantCapabilities::empty(),
        60_000,
        false,
    );
    let target = target_for(&ctrl, &profile, managed.slot_id);
    let deadlines_before = ctrl.bound_connection_deadlines(victim).unwrap();
    let marks_before = ctrl.resource_watermarks().unwrap();
    let guard = ctrl
        .begin_bound_request(victim, target.clone(), grant, None)
        .unwrap();
    let request = keynexus_host::decode_wire_request_frame(&bound_request_frame(
        &target, grant, 1, "GetSlot", "{}",
    ))
    .unwrap();
    let epoch = ctrl.clone();
    clock.on_sample(
        move || {
            epoch.request_stop();
        },
        31_000,
    );

    let action = ctrl.dispatch_wire_request_with_guard(&guard, request);

    let keynexus_host::WireDispatchAction::SendFrame(reply) = action else {
        panic!("停止错误不得改成因迟到回收而关闭");
    };
    assert!(
        String::from_utf8_lossy(&reply[4..]).contains(r#""code":"UNAVAILABLE""#),
        "实际应答 {}",
        String::from_utf8_lossy(&reply)
    );
    drop(guard);
    assert_late_reap_preserved(&host, &ctrl, victim, deadlines_before, &marks_before);
}

/// <summary>已有守卫通过提交取样后，方法内第二次取时请求停止，结果由已受理操作的后续栅栏与授权决定。</summary>
fn check_guarded_claim_stop_during_method_sample(
    capabilities: GrantCapabilities,
    expected_reply: &str,
) {
    let clock = Arc::new(ConfigurableSampleClock::default());
    let (host, ctrl, profile, managed, _) =
        start_host_with_clock(public_full_policy(), clock.clone());
    let (grant, victim, _) = approve_and_bind(
        &ctrl,
        &profile,
        managed.slot_id,
        81,
        82,
        capabilities,
        60_000,
        false,
    );
    let target = target_for(&ctrl, &profile, managed.slot_id);
    let deadlines_before = ctrl.bound_connection_deadlines(victim).unwrap();
    let marks_before = ctrl.resource_watermarks().unwrap();
    let guard = ctrl
        .begin_bound_request(victim, target.clone(), grant, None)
        .unwrap();
    let request = keynexus_host::decode_wire_request_frame(&bound_request_frame(
        &target, grant, 1, "GetSlot", "{}",
    ))
    .unwrap();
    let epoch = ctrl.clone();
    clock.on_nth_sample(
        move || {
            epoch.request_stop();
        },
        31_000,
        2,
    );

    let action = ctrl.dispatch_wire_request_with_guard(&guard, request);

    let keynexus_host::WireDispatchAction::SendFrame(reply) = action else {
        panic!("停止后的线帧不得关闭或交接为其他结果");
    };
    let reply = String::from_utf8_lossy(&reply);
    assert!(
        reply.contains(expected_reply),
        "预期应答包含 {expected_reply}，实际 {reply}"
    );
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Draining);
    assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Serving);
    drop(guard);
    assert!(matches!(
        ctrl.begin_bound_request(victim, target, grant, None),
        Err(NexusError::RuntimeStopping | NexusError::Unavailable)
    ));
    assert_late_reap_preserved(&host, &ctrl, victim, deadlines_before, &marks_before);
}

/// <summary>停止落在方法内取时后，无 inspect 的授权仍返回 FORBIDDEN，不把授权拒绝误报成停机。</summary>
#[test]
fn guarded_claim_stop_during_method_sample_keeps_authorization_denial() {
    check_guarded_claim_stop_during_method_sample(
        GrantCapabilities::empty(),
        r#""code":"FORBIDDEN""#,
    );
}

/// <summary>停止落在已取得双许可的方法内取时后，当前只读操作可完成；后续新请求仍被停止封闭。</summary>
#[test]
fn guarded_claim_stop_during_method_sample_finishes_permitted_read() {
    check_guarded_claim_stop_during_method_sample(
        GrantCapabilities {
            inspect: true,
            ..GrantCapabilities::empty()
        },
        r#""result""#,
    );
}

/// <summary>公平调度取时期间请求停止时，不得把守卫和载荷交给调用方，队列须保留到原期清理。</summary>
#[test]
fn scheduled_request_stop_during_sample_cannot_return_payload() {
    let clock = Arc::new(ReaperClock::default());
    let (host, ctrl, profile, managed, _) =
        start_host_with_clock(public_full_policy(), clock.clone());
    let (grant, id, _) = approve_and_bind(
        &ctrl,
        &profile,
        managed.slot_id,
        67,
        68,
        GrantCapabilities::empty(),
        60_000,
        false,
    );
    let target = target_for(&ctrl, &profile, managed.slot_id);
    let mut scheduler = keynexus_host::ControlFairScheduler::new();
    scheduler
        .enqueue(&ctrl, id, target, grant, None, "synthetic-job")
        .unwrap();
    let deadlines_before = ctrl.bound_connection_deadlines(id).unwrap();
    let epoch = ctrl.clone();
    *clock.0.lock().unwrap() = Some(Box::new(move || {
        epoch.request_stop();
    }));

    let result = scheduler.dequeue_next(&ctrl);

    match result {
        Err(NexusError::RuntimeStopping | NexusError::Unavailable) => {}
        Err(error) => panic!("预期停止错误，实际为 {error:?}"),
        Ok(Some((_guard, payload))) => panic!("停止后仍交出载荷 {payload:?}"),
        Ok(None) => panic!("停止错误不得被吞掉或改成空队列"),
    }
    assert_eq!(scheduler.pending_len(), 1);
    assert_eq!(ctrl.bound_connection_deadlines(id), Some(deadlines_before));
    assert_eq!(ctrl.in_flight_bound_request_count(), 0);
    assert_eq!(ctrl.active_registrations(), 0);
    assert_eq!(host.active_registrations(), 0);
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Draining);
    assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Serving);

    drop(scheduler);
    host.stop_control(ShutdownDeadline::from_millis(500))
        .unwrap();
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Stopped);
    assert_eq!(
        ctrl.resource_watermarks().unwrap().bound_connections.in_use,
        0
    );
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>取样回调不能同步等待自己。只请求停止则应成功，不能拿旧读数改动已封闭的连接表。</summary>
#[test]
fn reaper_rejects_self_drain_and_respects_nonblocking_stop() {
    for request_stop in [false, true] {
        let clock = Arc::new(ReaperClock::default());
        let (host, ctrl, _, _, _) = start_host_with_clock(public_full_policy(), clock.clone());
        let host = Arc::new(host);
        let now = ShutdownDeadline::from_millis(0);
        ctrl.accept_connection().unwrap();
        let parent = Arc::clone(&host);
        let epoch = ctrl.clone();
        *clock.0.lock().unwrap() = Some(Box::new(move || {
            assert_eq!(parent.stop(now), Err(NexusError::CallbackReentrancy));
            assert_eq!(epoch.stop(now), Err(NexusError::CallbackReentrancy));
            if request_stop {
                epoch.request_stop();
            }
        }));
        let result = ctrl.reap_expired_connections();
        if request_stop {
            assert!(matches!(
                result,
                Err(NexusError::RuntimeStopping | NexusError::Unavailable)
            ));
            assert_eq!(ctrl.prebind_connection_count(), 1);
            assert_eq!(
                ctrl.resource_watermarks().unwrap().prebind_timeouts_reaped,
                0
            );
        } else {
            assert_eq!(result, Ok((1, 0)));
            assert_eq!(
                ctrl.resource_watermarks().unwrap().prebind_timeouts_reaped,
                1
            );
        }
        host.stop(now).unwrap();
        assert_eq!(
            ctrl.resource_watermarks()
                .unwrap()
                .prebind_connections
                .in_use,
            0
        );
    }
}

/// <summary>主动回收取样展开时保留原异常，锁存控制期失信并归还双登记，后续停止负责最终清理。</summary>
#[test]
fn reaper_clock_unwind_drains_only_the_faulted_epoch() {
    let clock = Arc::new(ScriptClock::default());
    let (host, ctrl, _, _, local) = start_host_with_clock(public_full_policy(), clock.clone());
    ctrl.accept_connection().unwrap();
    clock.set(&[None]);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ctrl.reap_expired_connections()
    }));
    assert_eq!(
        result.unwrap_err().downcast_ref::<&str>(),
        Some(&"合成连接取时异常")
    );
    assert!(ctrl.is_clock_faulted());
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Draining);
    assert_eq!(ctrl.reap_expired_connections(), Err(NexusError::ClockFault));
    assert_eq!(
        (host.active_registrations(), ctrl.active_registrations()),
        (0, 0)
    );
    assert_eq!(ctrl.prebind_connection_count(), 1);
    assert_local_survives_fault(&host, local.slot_id);
    host.stop(ShutdownDeadline::from_millis(0)).unwrap();
    assert_eq!(
        ctrl.resource_watermarks()
            .unwrap()
            .prebind_connections
            .in_use,
        0
    );
}
