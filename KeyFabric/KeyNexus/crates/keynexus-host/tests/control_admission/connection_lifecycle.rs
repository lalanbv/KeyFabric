//! <summary>在接入取时与提交之间请求停机，确认原代际无法再发布连接，仅用合成身份。</summary>

use super::*;
use keynexus_core::ClockSample;
use keynexus_host::wire::WirePhase;
use keynexus_types::limits::CONTROL_PREBIND_TIMEOUT_MS;
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(10);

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
    // 首次采样确定握手截止，第二次采样核对交给传输时的剩余预算。
    let (waiting, release) = clock.pause_after(1);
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
