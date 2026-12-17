//! <summary>逐行建档的跨批容量、确认时限与退场。所有提议和凭证材料均为合成输入。</summary>

use super::*;
use keynexus_host::HostAuditSink;
use keynexus_types::{HostAuditAction, HostAuditEvent, OwnerId};
use std::sync::Mutex;

/// <summary>首行提交后只执行一次操作，可重入同一宿主，绝不在回调时占用测试互斥锁。</summary>
struct OnceAfterApproval<F>(Mutex<Option<F>>);

impl<F: FnOnce() + Send> HostAuditSink for OnceAfterApproval<F> {
    /// <summary>内存观察器不提供耐久审计。</summary>
    fn is_durable(&self) -> bool {
        false
    }

    /// <summary>已提交的首行不回滚。模拟下一行尚在等待前一行的通知结束。</summary>
    fn record(&self, event: &HostAuditEvent) -> Result<(), NexusError> {
        if event.action == HostAuditAction::ApproveGrant {
            let action = self.0.lock().unwrap().take();
            if let Some(action) = action {
                action();
            }
        }
        Ok(())
    }
}

/// <summary>监听可信审批事件，合成操作退出前始终由原审批任务持有两级登记。</summary>
fn after_first_row(host: &LocalNexusRuntime, action: impl FnOnce() + Send + 'static) {
    let sink = OnceAfterApproval(Mutex::new(Some(action)));
    host.set_host_audit_sink(Some(Arc::new(sink))).unwrap();
}

/// <summary>每行使用不同的提议、叶指纹和绑定，排除重复材料导致的拒绝。</summary>
fn row(ctrl: &ControlRuntime, profile: &ProfileId, seed: u8) -> ConfigTargetRowSpec {
    ConfigTargetRowSpec {
        profile_id: profile.clone(),
        setting_label: DisplayLabel::new("Synthetic").unwrap(),
        slot_label: None,
        binding: make_binding(seed, "https://onboard.example.test/v1"),
        access_policy: public_full_policy(),
        initial_models: vec![],
        offer: make_offer(ctrl.control_runtime_id(), seed, seed),
        capabilities: GrantCapabilities::empty(),
        grant_ttl_ms: 120_000,
        binding_disclosure: None,
    }
}

/// <summary>两个入口共用容量。八行可以同时存在，第九行拒绝，失败不消耗身份，退出后允许再次审批。</summary>
#[test]
fn concurrent_batches_share_eight_rows_and_release_their_reservations() {
    for outer in [6, 7, 8] {
        let (host, ctrl, _, profile, _, _) = start_host_and_control(1_000, public_full_policy());
        let rows = (0..outer).map(|i| row(&ctrl, &profile, i + 10)).collect();
        let nested = vec![row(&ctrl, &profile, 31), row(&ctrl, &profile, 32)];
        let result = Arc::new(Mutex::new(None));
        let output = result.clone();
        let inner = ctrl.clone();
        let retry = nested.clone();
        after_first_row(&host, move || {
            let result =
                inner.approve_config_targets_with_owner(nested, Some(OwnerId::from_bytes([9; 16])));
            *output.lock().unwrap() = Some(result);
        });
        let approved = ctrl.approve_config_targets(rows).unwrap();
        host.set_host_audit_sink(None).unwrap();
        assert!(approved.iter().all(Result::is_ok));
        let result = result.lock().unwrap().take().unwrap();
        if outer == 6 {
            assert!(result.unwrap().iter().all(Result::is_ok));
        } else {
            assert!(matches!(result, Err(NexusError::Busy)));
            assert_eq!(
                ctrl.resource_watermarks().unwrap().issued_grant_ids,
                usize::from(outer)
            );
            assert!(
                ctrl.approve_config_targets(retry)
                    .unwrap()
                    .iter()
                    .all(Result::is_ok)
            );
        }
        assert_eq!(ctrl.active_registrations(), 0);
        assert_eq!(
            ctrl.resource_watermarks().unwrap().used_offers,
            usize::from(outer) + 2
        );
    }
}

/// <summary>等待前一行计入本批确认窗口。不能为后续行续期，也不能消耗失败行的发布额度。</summary>
#[test]
fn later_rows_cannot_renew_the_confirmation_window() {
    for offset in [
        CONFIRMATION_WINDOW_MS - 1,
        CONFIRMATION_WINDOW_MS,
        CONFIRMATION_WINDOW_MS + 1,
    ] {
        let (host, ctrl, clock, profile, _, _) =
            start_host_and_control(1_000, public_full_policy());
        let before = host.resource_watermarks().unwrap().issued_slot_ids;
        let pending = row(&ctrl, &profile, 21);
        after_first_row(&host, move || {
            clock.advance(offset);
        });
        let results = ctrl
            .approve_config_targets(vec![row(&ctrl, &profile, 20), pending.clone()])
            .unwrap();
        host.set_host_audit_sink(None).unwrap();
        assert!(results[0].is_ok());
        if offset < CONFIRMATION_WINDOW_MS {
            let grant = results[1].as_ref().unwrap();
            let grants = host
                .local_admin(grant.slot_id)
                .unwrap()
                .list_grants()
                .unwrap();
            assert_eq!(grants[0].remaining_ms, pending.grant_ttl_ms);
        } else {
            assert_eq!(results[1].as_ref().err(), Some(&NexusError::Forbidden));
            assert_eq!(
                host.resource_watermarks().unwrap().issued_slot_ids,
                before + 1
            );
            let marks = ctrl.resource_watermarks().unwrap();
            assert_eq!(marks.issued_grant_ids, 1);
            assert_eq!(marks.used_offers, 1);
            assert_eq!(marks.used_client_leaves, 1);
            assert_eq!(marks.grants.in_use, 1);
            assert_eq!(ctrl.client_ca_der(&pending.offer.client_leaf_sha256), None);
            assert!(ctrl.approve_config_targets(vec![pending]).unwrap()[0].is_ok());
        }
        assert_eq!(ctrl.active_registrations(), 0);
    }
}

/// <summary>首行回调后只对下一次取时给出跨界区间。后续采样收窄，不能复活已过期的批次。</summary>
struct NarrowingClock {
    current: Arc<ManualClock>,
    crossing: std::sync::atomic::AtomicBool,
}

impl MonotonicClock for NarrowingClock {
    /// <summary>控制期的早期采样保持稳定，故意让同批第二行在提交点观测到截止。</summary>
    fn sample(&self) -> Result<keynexus_core::ClockSample, NexusError> {
        if self
            .crossing
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            let deadline = 1_000 + CONFIRMATION_WINDOW_MS;
            self.current.set_exact(deadline - 1);
            return keynexus_core::ClockSample::interval(deadline - 1, deadline);
        }
        self.current.sample()
    }
}

/// <summary>跨过截止后剩余行全部拒绝。撤下暂存设置并归还名额，新的可信审批仍可提交。</summary>
#[test]
fn deadline_crossing_stays_expired_when_the_interval_narrows() {
    let clock = Arc::new(NarrowingClock {
        current: ManualClock::new(1_000),
        crossing: std::sync::atomic::AtomicBool::new(false),
    });
    let (host, ctrl, profile, _, _) = start_host_with_clock(public_full_policy(), clock.clone());
    let before = host.list_settings(&profile).unwrap().len();
    after_first_row(&host, move || {
        clock
            .crossing
            .store(true, std::sync::atomic::Ordering::Release);
    });
    let rows = (20..23).map(|i| row(&ctrl, &profile, i)).collect();
    let result = ctrl.approve_config_targets(rows).unwrap();
    host.set_host_audit_sink(None).unwrap();
    assert!(matches!(
        &result[..],
        [
            Ok(_),
            Err(NexusError::Forbidden),
            Err(NexusError::Forbidden)
        ]
    ));
    assert_eq!(host.list_settings(&profile).unwrap().len(), before + 1);
    assert_eq!(ctrl.resource_watermarks().unwrap().issued_grant_ids, 1);
    assert!(!ctrl.is_clock_faulted());
    assert!(
        ctrl.approve_config_targets(vec![row(&ctrl, &profile, 22)])
            .unwrap()[0]
            .is_ok()
    );
}

/// <summary>审计回调在首行提交后请求停机，余行不能发布，同步排空须等原批次退出。</summary>
#[test]
fn stop_between_rows_prevents_publication_and_drains_the_batch() {
    let (host, ctrl, _, profile, _, _) = start_host_and_control(1_000, public_full_policy());
    let stopping = ctrl.clone();
    after_first_row(&host, move || {
        assert_eq!(stopping.active_registrations(), 1);
        stopping.request_stop();
        assert_eq!(stopping.lifecycle_state(), RuntimeLifecycleState::Draining);
    });
    let results = ctrl
        .approve_config_targets(vec![row(&ctrl, &profile, 21), row(&ctrl, &profile, 22)])
        .unwrap();
    host.set_host_audit_sink(None).unwrap();
    assert!(matches!(
        &results[..],
        [Ok(_), Err(NexusError::Unavailable)]
    ));
    assert_eq!(ctrl.active_registrations(), 0);
    assert_eq!(ctrl.resource_watermarks().unwrap().used_offers, 1);
    ctrl.stop(ShutdownDeadline::from_millis(500)).unwrap();
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Stopped);
}

/// <summary>外接审计在首行发布后展开，已提交身份不重用，未完成批次归还全部审核额度。</summary>
#[test]
fn unwinding_after_publication_releases_all_rows() {
    let (host, ctrl, _, profile, _, _) = start_host_and_control(1_000, public_full_policy());
    after_first_row(&host, || panic!("合成建档回调中断"));
    let approve = |first| {
        let rows = (first..first + 8)
            .map(|i| row(&ctrl, &profile, i))
            .collect();
        ctrl.approve_config_targets(rows)
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| approve(10)));
    host.set_host_audit_sink(None).unwrap();
    assert!(result.is_err());
    assert_eq!(ctrl.active_registrations(), 0);
    assert_eq!(ctrl.resource_watermarks().unwrap().issued_grant_ids, 1);
    assert!(approve(11).unwrap().iter().all(Result::is_ok));
    assert_eq!(ctrl.resource_watermarks().unwrap().used_offers, 9);
}

/// <summary>第二行最终采样失信时，首行保留，后续行不留空壳，控制期永久拒绝新批次。</summary>
#[test]
fn clock_failure_rolls_back_staged_rows_and_prevents_retry() {
    let (host, ctrl, clock, profile, _, _) = start_host_and_control(1_000, public_full_policy());
    let settings = host.list_settings(&profile).unwrap().len();
    let slots = host.resource_watermarks().unwrap().issued_slot_ids;
    let fault = clock.clone();
    after_first_row(&host, move || fault.set_faulted(true));
    let rows = (51..54).map(|seed| row(&ctrl, &profile, seed)).collect();
    let result = ctrl.approve_config_targets(rows).unwrap();
    host.set_host_audit_sink(None).unwrap();
    assert!(matches!(
        &result[..],
        [
            Ok(_),
            Err(NexusError::ClockFault),
            Err(NexusError::ClockFault)
        ]
    ));
    assert_eq!(host.list_settings(&profile).unwrap().len(), settings + 1);
    assert_eq!(
        host.resource_watermarks().unwrap().issued_slot_ids,
        slots + 1
    );
    let marks = ctrl.resource_watermarks().unwrap();
    assert_eq!(marks.used_offers, 1);
    assert_eq!(marks.used_client_leaves, 1);
    assert_eq!(marks.issued_grant_ids, 1);
    assert_eq!(marks.control_registrations, 0);
    clock.set_faulted(false);
    assert!(matches!(
        ctrl.approve_config_targets(vec![row(&ctrl, &profile, 52)]),
        Err(NexusError::ClockFault)
    ));
    ctrl.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>在已选的建档采样点异常退出，模拟时钟适配器未按约定返回错误。</summary>
struct PanickingClock(std::sync::atomic::AtomicBool);

impl MonotonicClock for PanickingClock {
    /// <summary>只在被明确触发时展开，其他读数正常，便于检查控制期是否永久失信。</summary>
    fn sample(&self) -> Result<keynexus_core::ClockSample, NexusError> {
        if self.0.swap(false, std::sync::atomic::Ordering::AcqRel) {
            panic!("合成建档采样异常");
        }
        Ok(keynexus_core::ClockSample::exact(1_000))
    }
}

/// <summary>时钟在首行发布后展开，下一行须撤回暂存，不能污染共享目录或影响无关槽的急停和排空。</summary>
#[test]
fn panicking_clock_retires_staged_row_before_unwinding() {
    for at_entry in [false, true] {
        let clock = Arc::new(PanickingClock(std::sync::atomic::AtomicBool::new(false)));
        let (host, ctrl, profile, local, _) =
            start_host_with_clock(public_full_policy(), clock.clone());
        let original = host.list_settings(&profile).unwrap().len();
        let slots = host.resource_watermarks().unwrap().issued_slot_ids;
        let fire = move || clock.0.store(true, std::sync::atomic::Ordering::Release);
        if at_entry {
            fire();
        } else {
            after_first_row(&host, fire);
        }
        let rows = (71..74).map(|seed| row(&ctrl, &profile, seed)).collect();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ctrl.approve_config_targets(rows)
        }));
        host.set_host_audit_sink(None).unwrap();
        assert_eq!(
            caught.unwrap_err().downcast_ref::<&str>(),
            Some(&"合成建档采样异常")
        );
        let published = usize::from(!at_entry);
        assert_eq!(
            host.list_settings(&profile).unwrap().len(),
            original + published
        );
        assert_eq!(
            host.resource_watermarks().unwrap().issued_slot_ids,
            slots + published
        );
        let marks = ctrl.resource_watermarks().unwrap();
        assert_eq!(marks.used_offers, published);
        assert_eq!(marks.issued_grant_ids, published);
        assert_eq!(marks.grants.in_use, published);
        assert_eq!(marks.control_registrations, 0);
        assert!(ctrl.is_clock_faulted());
        host.local_admin(local.slot_id)
            .unwrap()
            .block_and_disarm()
            .unwrap();
        ctrl.stop(ShutdownDeadline::from_millis(500)).unwrap();
        host.stop(ShutdownDeadline::from_millis(500)).unwrap();
    }
}

/// <summary>首批首行已提交但审计尚未退出。另一线程申请的第九行必须立即拒绝，不能排队后自动批准。</summary>
#[test]
fn separate_threads_cannot_exceed_the_host_review_budget() {
    use std::sync::mpsc::sync_channel;
    use std::time::Duration;

    let (host, ctrl, _, profile, _, _) = start_host_and_control(1_000, public_full_policy());
    let (entered, observed) = sync_channel(1);
    let (release, held) = sync_channel(1);
    after_first_row(&host, move || {
        entered.send(()).unwrap();
        held.recv_timeout(Duration::from_secs(10)).unwrap();
    });
    let first = (10..18).map(|i| row(&ctrl, &profile, i)).collect();
    let ninth = row(&ctrl, &profile, 19);
    std::thread::scope(|scope| {
        let first_result = scope.spawn(|| ctrl.approve_config_targets(first));
        observed.recv_timeout(Duration::from_secs(10)).unwrap();
        let overlap = ctrl.approve_config_targets(vec![ninth.clone()]);
        release.send(()).unwrap();
        assert!(matches!(overlap, Err(NexusError::Busy)));
        assert!(
            first_result
                .join()
                .unwrap()
                .unwrap()
                .iter()
                .all(Result::is_ok)
        );
    });
    host.set_host_audit_sink(None).unwrap();
    assert_eq!(
        ctrl.resource_watermarks().unwrap().used_offers,
        MAX_ONBOARDING_BATCH_ROWS
    );
    assert!(ctrl.approve_config_targets(vec![ninth]).unwrap()[0].is_ok());
    assert_eq!(ctrl.active_registrations(), 0);
}
