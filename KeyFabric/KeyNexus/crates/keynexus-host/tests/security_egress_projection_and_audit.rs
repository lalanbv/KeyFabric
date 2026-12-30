#![forbid(unsafe_code)]

//! Default-feature (local-only, no `control` required) integration tests covering:
//! 1. Two-stage setting projection (`Applied` / `PendingApply` / `NeedsRestart` / `Unknown`),
//!    concurrent build budget (`MAX_CONCURRENT_PROJECTION_BUILDS = 4`), and RT-04 bounded
//!    retired-projection pool (`MAX_RETIRED_PROJECTIONS = 8`) with `BlockAndDisarm` immunity.
//! 2. Egress IP-class enforcement (including IPv4-mapped IPv6), TLS/proxy boundary checks,
//!    redirect prohibition, and connection-pool policy epoch validation.
//! 3. Conversation migration proposal expiry (`deadline_ms`) and single-use conditional-send
//!    turn tickets (`21-conversation-continuity.md` §2 & §4).
//! 4. Bounded host audit ring (`MAX_HOST_AUDIT_EVENTS = 256`), failing audit sink resilience,
//!    watermark counters, and zero secret sentinel leakage.

#[path = "support/audit_sentinel.rs"]
mod audit_sentinel;
#[path = "support/blocking_audit_sink.rs"]
mod blocking_audit_sink;

#[path = "support/egress.rs"]
mod egress;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use blocking_audit_sink::BlockingRecordSink;
use keynexus_core::{AuthBuffer, SecretInput};
use keynexus_host::{
    DialedConnectionEvidence, HostAuditSink, LocalNexusRuntime, LocalSettingSpec, ModelSpec,
    NexusBuilder, RegisteredLocalSetting, SelectionSpec, VerifiedConnection,
};
use keynexus_types::limits::{
    MAX_API_KEY_LEN, MAX_CONCURRENT_PROJECTION_BUILDS, MAX_CONDITIONAL_TURN_TICKETS,
    MAX_HOST_AUDIT_EVENTS, MAX_RETIRED_PROJECTIONS,
};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, CatalogQueryScope,
    ConversationLeaf, ConversationTargetMode, DisplayLabel, EgressNetworkPolicy, EndpointId,
    HostAuditAction, HostAuditActor, HostAuditEvent, IntegrationLevel, MigrationContextPolicy,
    NexusError, OperationKind, ProbeKind, ProfileId, ProjectionApplyState, ProviderBinding,
    ProviderId, ProviderModelId, RouteAdapterId, RouteAliasDef, RouteAliasTarget, RouteDraft,
    RouteId, RouteLeafTarget, RouteMode, RuntimeLifecycleState, ShutdownDeadline, SlotAccessPolicy,
    TlsBoundary, VersionLabel,
};

struct ToggleAuditSink {
    durable: bool,
    fail: AtomicBool,
    calls: AtomicUsize,
    events: Mutex<Vec<HostAuditEvent>>,
}

impl ToggleAuditSink {
    fn new(durable: bool, fail: bool) -> Arc<Self> {
        Arc::new(Self {
            durable,
            fail: AtomicBool::new(fail),
            calls: AtomicUsize::new(0),
            events: Mutex::new(Vec::new()),
        })
    }
}

impl HostAuditSink for ToggleAuditSink {
    fn is_durable(&self) -> bool {
        self.durable
    }

    fn record(&self, event: &HostAuditEvent) -> Result<(), NexusError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return Err(NexusError::Unavailable);
        }
        self.events.lock().unwrap().push(*event);
        Ok(())
    }
}

/// <summary>模拟旧审计后端在析构中同步等待当前宿主，并保留实际返回值。</summary>
struct SelfStoppingDropSink {
    runtime: Arc<LocalNexusRuntime>,
    result: Arc<Mutex<Option<Result<(), NexusError>>>>,
}

impl HostAuditSink for SelfStoppingDropSink {
    /// <summary>本夹具不参与强制持久审计。</summary>
    fn is_durable(&self) -> bool {
        false
    }

    /// <summary>本夹具只验证析构，不产生审计事件。</summary>
    fn record(&self, _: &HostAuditEvent) -> Result<(), NexusError> {
        Ok(())
    }
}

impl Drop for SelfStoppingDropSink {
    /// <summary>记录同步停止是否越过当前配置操作的回调保护。</summary>
    fn drop(&mut self) {
        let result = self.runtime.stop(ShutdownDeadline::from_millis(500));
        *self.result.lock().unwrap() = Some(result);
    }
}

/// <summary>模拟旧审计后端析构尚未结束，由测试线程显式放行。</summary>
struct BlockingDropSink {
    started: mpsc::Sender<()>,
    release: Mutex<mpsc::Receiver<()>>,
    finished: Arc<AtomicBool>,
}

impl HostAuditSink for BlockingDropSink {
    /// <summary>本夹具不参与强制持久审计。</summary>
    fn is_durable(&self) -> bool {
        false
    }

    /// <summary>本夹具只验证析构，不产生审计事件。</summary>
    fn record(&self, _: &HostAuditEvent) -> Result<(), NexusError> {
        Ok(())
    }
}

impl Drop for BlockingDropSink {
    /// <summary>通知析构已开始，只有收到放行消息后才允许完成。</summary>
    fn drop(&mut self) {
        self.started.send(()).unwrap();
        let released = self
            .release
            .lock()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(30));
        assert!(released.is_ok(), "测试未及时放行审计后端析构");
        self.finished.store(true, Ordering::SeqCst);
    }
}

fn setup_two_settings(
    secret_a: &[u8],
    secret_b: &[u8],
) -> (
    LocalNexusRuntime,
    ProfileId,
    RegisteredLocalSetting,
    RegisteredLocalSetting,
) {
    let mut builder = NexusBuilder::new(ApplicationId::new("com.example.m2").unwrap());
    let profile = builder
        .register_profile(
            ProfileId::new("workspace").unwrap(),
            DisplayLabel::new("Workspace").unwrap(),
        )
        .unwrap();

    let reg_a = builder
        .register_local_setting(
            &profile,
            LocalSettingSpec {
                label: DisplayLabel::new("Setting A").unwrap(),
                slot_label: None,
                binding: ProviderBinding {
                    binding_id: BindingId::from_bytes([0x11; 16]),
                    provider_id: ProviderId::new("openai").unwrap(),
                    endpoint_id: EndpointId::new("ep-a").unwrap(),
                    destination: CanonicalDestination::parse_https("https://a.example.test/v1")
                        .unwrap(),
                    auth_mode: AuthMode::ApiKey,
                    allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                },
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("model-a").unwrap(),
                    label: DisplayLabel::new("Model A").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let reg_b = builder
        .register_local_setting(
            &profile,
            LocalSettingSpec {
                label: DisplayLabel::new("Setting B").unwrap(),
                slot_label: None,
                binding: ProviderBinding {
                    binding_id: BindingId::from_bytes([0x22; 16]),
                    provider_id: ProviderId::new("openai").unwrap(),
                    endpoint_id: EndpointId::new("ep-b").unwrap(),
                    destination: CanonicalDestination::parse_https("https://b.example.test/v1")
                        .unwrap(),
                    auth_mode: AuthMode::ApiKey,
                    allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                },
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("model-b").unwrap(),
                    label: DisplayLabel::new("Model B").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let started = builder.start_local().unwrap();
    let rt = started.runtime;
    rt.local_admin(reg_a.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(secret_a).unwrap())
        .unwrap();
    rt.local_admin(reg_b.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(secret_b).unwrap())
        .unwrap();
    (rt, profile, reg_a, reg_b)
}

/// <summary>替换后端时，旧后端析构不得同步完成当前宿主的停机。</summary>
#[test]
fn replacing_audit_sink_rejects_self_stop_in_old_sink_drop() {
    let (runtime, _, setting, _) = setup_two_settings(b"synthetic-drop-a", b"synthetic-drop-b");
    let runtime = Arc::new(runtime);
    let result = Arc::new(Mutex::new(None));
    runtime
        .set_host_audit_sink(Some(Arc::new(SelfStoppingDropSink {
            runtime: Arc::clone(&runtime),
            result: Arc::clone(&result),
        })))
        .unwrap();

    runtime.set_host_audit_sink(None).unwrap();

    assert_eq!(
        *result.lock().unwrap(),
        Some(Err(NexusError::CallbackReentrancy))
    );
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Serving);
    let admin = runtime.local_admin(setting.slot_id).unwrap();
    let rev = admin
        .set_local(
            admin.snapshot().unwrap().rev,
            SecretInput::from_bytes(b"synthetic-after-drop").unwrap(),
        )
        .unwrap();
    assert_eq!(admin.snapshot().unwrap().rev, rev);
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Stopped);
}

/// <summary>停止先行时，被拒绝的新后端析构同样不得同步等待当前宿主。</summary>
#[test]
fn rejected_audit_sink_rejects_self_stop_while_dropping_new_sink() {
    let (runtime, _, _, _) = setup_two_settings(b"synthetic-reject-a", b"synthetic-reject-b");
    let runtime = Arc::new(runtime);
    runtime.request_stop();
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Draining);
    let result = Arc::new(Mutex::new(None));
    let sink = Arc::new(SelfStoppingDropSink {
        runtime: Arc::clone(&runtime),
        result: Arc::clone(&result),
    });

    let install = runtime.set_host_audit_sink(Some(sink));
    let after_install = *result.lock().unwrap();
    let clear = runtime.set_host_audit_sink(None);
    let after_clear = *result.lock().unwrap();

    assert_eq!(install, Err(NexusError::RuntimeStopping));
    assert_eq!(clear, Err(NexusError::RuntimeStopping));
    assert_eq!(after_install, Some(Err(NexusError::CallbackReentrancy)));
    assert_eq!(after_clear, after_install);
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Draining);
    assert_eq!(runtime.active_registrations(), 0);
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Stopped);
}

/// <summary>旧后端析构未结束时，替换登记阻止并发停止提前进入 Stopped。</summary>
#[test]
fn audit_sink_drop_registration_keeps_concurrent_stop_draining() {
    use std::thread;
    use std::time::{Duration, Instant};

    let (runtime, _, _, _) = setup_two_settings(b"synthetic-block-a", b"synthetic-block-b");
    let runtime = Arc::new(runtime);
    let baseline = runtime.active_registrations();
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let finished = Arc::new(AtomicBool::new(false));
    runtime
        .set_host_audit_sink(Some(Arc::new(BlockingDropSink {
            started: started_tx,
            release: Mutex::new(release_rx),
            finished: Arc::clone(&finished),
        })))
        .unwrap();

    let setter_runtime = Arc::clone(&runtime);
    let setter = thread::spawn(move || setter_runtime.set_host_audit_sink(None));
    started_rx.recv_timeout(Duration::from_secs(30)).unwrap();

    let (stop_started_tx, stop_started_rx) = mpsc::channel();
    let stopper_runtime = Arc::clone(&runtime);
    let stopper = thread::spawn(move || {
        stop_started_tx.send(()).unwrap();
        stopper_runtime.stop(ShutdownDeadline::from_duration(Duration::from_secs(30)))
    });
    stop_started_rx
        .recv_timeout(Duration::from_secs(30))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while runtime.lifecycle_state() == RuntimeLifecycleState::Serving && Instant::now() < deadline {
        thread::yield_now();
    }
    let state_during_drop = runtime.lifecycle_state();
    let registrations_during_drop = runtime.active_registrations();
    let finished_during_drop = finished.load(Ordering::SeqCst);

    release_tx.send(()).unwrap();
    setter.join().unwrap().unwrap();
    stopper.join().unwrap().unwrap();

    assert_ne!(
        state_during_drop,
        RuntimeLifecycleState::Serving,
        "停止请求未被观察到"
    );
    assert_eq!(
        state_during_drop,
        RuntimeLifecycleState::Draining,
        "旧后端析构仍在执行时不得完成停机"
    );
    assert_eq!(
        registrations_during_drop,
        baseline + 1,
        "被接受的替换必须由宿主登记覆盖旧后端析构"
    );
    assert!(!finished_during_drop);
    assert!(finished.load(Ordering::SeqCst));
    assert_eq!(runtime.active_registrations(), 0);
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Stopped);
}

/// <summary>无登记急停关槽的审计写入未返回时，并发停止不得提前完成。</summary>
#[test]
fn direct_close_audit_registration_keeps_concurrent_stop_draining() {
    use std::thread;
    use std::time::{Duration, Instant};

    let (runtime, _, setting, _) =
        setup_two_settings(b"synthetic-close-block-a", b"synthetic-close-block-b");
    let runtime = Arc::new(runtime);
    let baseline = runtime.active_registrations();
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let sink = BlockingRecordSink::new(started_tx, release_rx);
    runtime.set_host_audit_sink(Some(sink.clone())).unwrap();

    let close_runtime = Arc::clone(&runtime);
    let admin = close_runtime.local_admin(setting.slot_id).unwrap();
    let closer = thread::spawn(move || admin.close_slot());
    started_rx.recv_timeout(Duration::from_secs(30)).unwrap();

    let (stop_started_tx, stop_started_rx) = mpsc::channel();
    let stopper_runtime = Arc::clone(&runtime);
    let stopper = thread::spawn(move || {
        stop_started_tx.send(()).unwrap();
        stopper_runtime.stop(ShutdownDeadline::from_duration(Duration::from_secs(30)))
    });
    stop_started_rx
        .recv_timeout(Duration::from_secs(30))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while runtime.lifecycle_state() == RuntimeLifecycleState::Serving && Instant::now() < deadline {
        thread::yield_now();
    }
    let state_during_record = runtime.lifecycle_state();
    let registrations_during_record = runtime.active_registrations();

    release_tx.send(()).unwrap();
    closer.join().unwrap().unwrap();
    stopper.join().unwrap().unwrap();

    assert_ne!(
        state_during_record,
        RuntimeLifecycleState::Serving,
        "停止请求未被观察到"
    );
    assert_eq!(
        state_during_record,
        RuntimeLifecycleState::Draining,
        "审计写入未返回时不得完成停机"
    );
    assert_eq!(
        registrations_during_record,
        baseline + 1,
        "无登记关槽必须在审计回调前补宿主登记"
    );
    assert_eq!(sink.calls(), 1);
    assert_eq!(runtime.active_registrations(), 0);
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Stopped);
}

/// <summary>停止先行时急停关槽仍成功，但只写本地环，不再调用外部后端。</summary>
#[test]
fn direct_close_after_stop_only_buffers_local_audit_event() {
    let (runtime, _, setting, _) =
        setup_two_settings(b"synthetic-close-stopped-a", b"synthetic-close-stopped-b");
    let sink = ToggleAuditSink::new(false, false);
    runtime.set_host_audit_sink(Some(sink.clone())).unwrap();

    runtime.request_stop();
    runtime
        .local_admin(setting.slot_id)
        .unwrap()
        .close_slot()
        .unwrap();

    assert_eq!(sink.calls.load(Ordering::SeqCst), 0);
    let events = runtime.drain_host_audit_events().unwrap();
    assert!(
        events
            .iter()
            .any(|event| event.action == HostAuditAction::CloseSlot)
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Stopped);
}

/// <summary>目录关槽沿用目录登记，不在普通审计回调前重复占用宿主名额。</summary>
#[test]
fn canonical_close_audit_reuses_the_existing_registration() {
    use std::thread;
    use std::time::Duration;

    let (runtime, profile, setting, _) = setup_two_settings(
        b"synthetic-canonical-close-a",
        b"synthetic-canonical-close-b",
    );
    let runtime = Arc::new(runtime);
    let baseline = runtime.active_registrations();
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let sink = BlockingRecordSink::new(started_tx, release_rx);
    runtime.set_host_audit_sink(Some(sink.clone())).unwrap();

    let close_runtime = Arc::clone(&runtime);
    let close_profile = profile.clone();
    let closer = thread::spawn(move || {
        close_runtime.close_canonical_slot(&close_profile, setting.slot_id, true)
    });
    started_rx.recv_timeout(Duration::from_secs(30)).unwrap();
    let registrations_during_record = runtime.active_registrations();

    release_tx.send(()).unwrap();
    closer.join().unwrap().unwrap();

    assert_eq!(registrations_during_record, baseline + 1);
    assert_eq!(sink.calls(), 1);
    assert_eq!(runtime.active_registrations(), 0);
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Stopped);
}

#[test]
fn two_stage_setting_projection_budgets_retired_pool_and_disarm_immunity() {
    let (rt, profile, reg_a, reg_b) = setup_two_settings(b"sk-proj-alpha", b"sk-proj-beta");

    let sel_rev_before = rt
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: reg_a.setting_id,
                model_entry_id: Some(reg_a.model_entry_ids[0]),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap()
        .selection_rev;

    // 1. Begin projection update on Setting A: Setting A enters PendingApply without changing
    //    selection_rev, blocks dispatch on A, while sibling Setting B remains Applied!
    let ticket_1 = rt
        .begin_setting_projection_update(&profile, reg_a.setting_id)
        .unwrap();
    let sel_snap = rt.selection_snapshot(&profile).unwrap();
    assert_eq!(sel_snap.selection_rev, sel_rev_before);
    let snap_a = rt.setting_snapshot(&profile, reg_a.setting_id).unwrap();
    assert!(matches!(
        snap_a.projection_state,
        ProjectionApplyState::PendingApply { .. }
    ));
    assert_eq!(
        rt.prepare_selected_dispatch(&profile).err(),
        Some(NexusError::Unavailable)
    );

    // Sibling B still works via conversation fixed leaf while A is PendingApply.
    let conv_b = rt
        .create_conversation(
            &profile,
            ConversationTargetMode::FixedLeaf(ConversationLeaf {
                setting_id: reg_b.setting_id,
                model_entry_id: reg_b.model_entry_ids[0],
                operation: OperationKind::OpenAiResponses,
            }),
        )
        .unwrap();
    let turn_b = rt.open_conversation_turn(conv_b).unwrap();
    let attempt_b = rt.prepare_turn_step(conv_b, turn_b.turn_id).unwrap();
    attempt_b.finish();
    rt.complete_conversation_turn(conv_b, turn_b.turn_id)
        .unwrap();

    // 2. Concurrent projection build budget = MAX_CONCURRENT_PROJECTION_BUILDS (4):
    //    ticket_1 already holds 1 slot; tickets 2..=4 succeed, 5th returns Busy!
    let ticket_2 = rt
        .begin_setting_projection_update(&profile, reg_a.setting_id)
        .unwrap();
    let ticket_3 = rt
        .begin_setting_projection_update(&profile, reg_b.setting_id)
        .unwrap();
    let ticket_4 = rt
        .begin_setting_projection_update(&profile, reg_b.setting_id)
        .unwrap();
    assert_eq!(
        rt.begin_setting_projection_update(&profile, reg_a.setting_id)
            .err(),
        Some(NexusError::Busy)
    );
    let wm = rt.resource_watermarks().unwrap();
    assert_eq!(
        wm.projection_builds.peak_in_use,
        MAX_CONCURRENT_PROJECTION_BUILDS
    );
    assert!(wm.projection_builds.rejections >= 1);

    // 3. Stale/superseded ticket_1 MUST be rejected with Conflict; latest ticket_2 publishes!
    assert_eq!(
        rt.publish_setting_projection(ticket_1),
        Err(NexusError::Conflict)
    );
    let applied_rev_a = rt.publish_setting_projection(ticket_2).unwrap();
    assert!(applied_rev_a > 0);
    // Clean up B's pending tickets (ticket_3 is stale, ticket_4 is latest).
    assert_eq!(
        rt.publish_setting_projection(ticket_3),
        Err(NexusError::Conflict)
    );
    rt.publish_setting_projection(ticket_4).unwrap();

    // Dispatch on Setting A works again now that it is Applied.
    let attempt_a = rt.prepare_selected_dispatch(&profile).unwrap();
    attempt_a.finish();

    // 4. NeedsRestart & Unknown explicitly block hot dispatch until re-published.
    rt.mark_setting_projection_needs_restart(&profile, reg_a.setting_id)
        .unwrap();
    assert!(matches!(
        rt.setting_snapshot(&profile, reg_a.setting_id)
            .unwrap()
            .projection_state,
        ProjectionApplyState::NeedsRestart { .. }
    ));
    assert_eq!(
        rt.prepare_selected_dispatch(&profile).err(),
        Some(NexusError::Unavailable)
    );

    rt.mark_setting_projection_unknown(&profile, reg_a.setting_id)
        .unwrap();
    assert_eq!(
        rt.setting_snapshot(&profile, reg_a.setting_id)
            .unwrap()
            .projection_state,
        ProjectionApplyState::Unknown
    );
    assert_eq!(
        rt.prepare_selected_dispatch(&profile).err(),
        Some(NexusError::Unavailable)
    );

    let recover_ticket = rt
        .begin_setting_projection_update(&profile, reg_a.setting_id)
        .unwrap();
    rt.publish_setting_projection(recover_ticket).unwrap();

    // 5. RT-04 retired-projection pool saturation (`MAX_RETIRED_PROJECTIONS = 8`):
    //    Pin 8 superseded projections via reader leases; the 9th publish MUST return Busy
    //    without blocking emergency BlockAndDisarm, and dropping one lease immediately unblocks it!
    let mut pinned_leases = Vec::new();
    for _ in 0..MAX_RETIRED_PROJECTIONS {
        let lease = rt
            .acquire_setting_projection_lease(&profile, reg_a.setting_id)
            .unwrap();
        let ticket = rt
            .begin_setting_projection_update(&profile, reg_a.setting_id)
            .unwrap();
        rt.publish_setting_projection(ticket).unwrap();
        pinned_leases.push(lease);
    }
    let ninth_lease = rt
        .acquire_setting_projection_lease(&profile, reg_a.setting_id)
        .unwrap();
    let ninth_ticket = rt
        .begin_setting_projection_update(&profile, reg_a.setting_id)
        .unwrap();
    assert_eq!(
        rt.publish_setting_projection(ninth_ticket),
        Err(NexusError::Busy)
    );
    let wm_retired = rt.resource_watermarks().unwrap();
    assert_eq!(
        wm_retired.retired_projections.peak_in_use,
        MAX_RETIRED_PROJECTIONS
    );
    assert!(wm_retired.retired_projections.rejections >= 1);

    // Emergency BlockAndDisarm on sibling B MUST still succeed even while retired pool is full!
    rt.local_admin(reg_b.slot_id)
        .unwrap()
        .block_and_disarm()
        .unwrap();

    // Dropping one retired lease frees a slot so a fresh publish succeeds immediately.
    drop(pinned_leases.pop());
    let tenth_ticket = rt
        .begin_setting_projection_update(&profile, reg_a.setting_id)
        .unwrap();
    rt.publish_setting_projection(tenth_ticket).unwrap();
    drop(ninth_lease);
    drop(pinned_leases);

    rt.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn egress_policy_blocks_mapped_ipv6_unapproved_proxy_redirects_and_stale_pool_epoch() {
    let (rt, profile, reg_a, _reg_b) = setup_two_settings(b"sk-egress-secret-1", b"sk-egress-2");
    rt.confirm_selection(
        0,
        SelectionSpec {
            profile_id: profile.clone(),
            setting_id: reg_a.setting_id,
            model_entry_id: Some(reg_a.model_entry_ids[0]),
            operation: OperationKind::OpenAiResponses,
        },
    )
    .unwrap();

    let attempt = rt.prepare_selected_dispatch(&profile).unwrap();
    let dest = CanonicalDestination::parse_https("https://a.example.test/v1").unwrap();
    let strict_policy = EgressNetworkPolicy::public_direct();

    let base_evidence = DialedConnectionEvidence {
        dialed_destination: dest.clone(),
        resolved_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        verified_tls_server_name: "a.example.test".to_string(),
        tls_chain_verified: true,
        tls_boundary: TlsBoundary::Direct,
        proxy_authority: None,
        followed_redirect: false,
        reused_from_pool: true,
        pool_policy_epoch: 7,
        current_policy_epoch: 7,
    };

    // Valid public direct connection succeeds.
    let ok_conn =
        VerifiedConnection::verify_with_egress_policy(&attempt, &base_evidence, &strict_policy)
            .unwrap();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let admitted = rt
        .admit_prepared_auth_into(&attempt, &ok_conn, &mut auth)
        .unwrap();
    assert_eq!(auth.as_bytes(), b"sk-egress-secret-1");
    assert_eq!(admitted.destination, dest);
    auth.clear();

    // IPv4-mapped IPv6 loopback / private / link-local MUST be rejected.
    for bad_ip in [
        IpAddr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("::ffff:10.0.0.1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("::ffff:169.254.169.254".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
    ] {
        let mut ev = base_evidence.clone();
        ev.resolved_ip = bad_ip;
        assert_eq!(
            VerifiedConnection::verify_with_egress_policy(&attempt, &ev, &strict_policy),
            Err(NexusError::DestinationMismatch)
        );
    }

    // Redirects MUST be rejected.
    let mut redirect_ev = base_evidence.clone();
    redirect_ev.followed_redirect = true;
    assert_eq!(
        VerifiedConnection::verify_with_egress_policy(&attempt, &redirect_ev, &strict_policy),
        Err(NexusError::DestinationMismatch)
    );

    // Stale connection pool policy epoch MUST be rejected.
    let mut stale_pool_ev = base_evidence.clone();
    stale_pool_ev.pool_policy_epoch = 6;
    stale_pool_ev.current_policy_epoch = 7;
    assert_eq!(
        VerifiedConnection::verify_with_egress_policy(&attempt, &stale_pool_ev, &strict_policy),
        Err(NexusError::DestinationMismatch)
    );

    // Unapproved proxy termination MUST be rejected; explicitly approved proxy tunnel succeeds.
    let mut proxy_ev = base_evidence.clone();
    proxy_ev.tls_boundary = TlsBoundary::ProxyTunnel;
    proxy_ev.proxy_authority = Some("proxy.corp.test:8443".to_string());
    assert_eq!(
        VerifiedConnection::verify_with_egress_policy(&attempt, &proxy_ev, &strict_policy),
        Err(NexusError::DestinationMismatch)
    );
    let proxy_policy = EgressNetworkPolicy {
        tls_boundary: TlsBoundary::ProxyTunnel,
        approved_proxy_authority: Some("proxy.corp.test:8443".to_string()),
        ..EgressNetworkPolicy::public_direct()
    };
    assert!(
        VerifiedConnection::verify_with_egress_policy(&attempt, &proxy_ev, &proxy_policy).is_ok()
    );

    attempt.finish();
    rt.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn migration_deadline_expiry_and_single_use_conditional_turn_ticket_fences() {
    let (rt, profile, reg_a, reg_b) = setup_two_settings(b"sk-turn-key-1", b"sk-turn-key-2");

    let leaf_a = ConversationLeaf {
        setting_id: reg_a.setting_id,
        model_entry_id: reg_a.model_entry_ids[0],
        operation: OperationKind::OpenAiResponses,
    };
    let leaf_b = ConversationLeaf {
        setting_id: reg_b.setting_id,
        model_entry_id: reg_b.model_entry_ids[0],
        operation: OperationKind::OpenAiResponses,
    };

    let conv = rt
        .create_conversation(&profile, ConversationTargetMode::FixedLeaf(leaf_a))
        .unwrap();

    // 1. Migration proposal with deadline: expired at now >= deadline_ms and cleared cleanly!
    let expired_proposal = rt
        .propose_conversation_switch_with_deadline(
            conv,
            ConversationTargetMode::FixedLeaf(leaf_b),
            MigrationContextPolicy::EmptyContext,
            false,
            Some(5_000),
        )
        .unwrap();
    assert_eq!(expired_proposal.deadline_ms, Some(5_000));
    assert_eq!(
        rt.apply_conversation_switch_at(conv, expired_proposal.proposal_id, 5_000),
        Err(NexusError::Forbidden)
    );
    assert!(
        rt.conversation_state(conv)
            .unwrap()
            .pending_proposal
            .is_none()
    );

    // Fresh proposal applied before deadline succeeds.
    let valid_proposal = rt
        .propose_conversation_switch_with_deadline(
            conv,
            ConversationTargetMode::FixedLeaf(leaf_b),
            MigrationContextPolicy::EmptyContext,
            false,
            Some(9_000),
        )
        .unwrap();
    rt.apply_conversation_switch_at(conv, valid_proposal.proposal_id, 8_999)
        .unwrap();

    // 2. Single-use conditional-send turn ticket (`21-conversation-continuity.md` §2):
    let turn = rt.open_conversation_turn(conv).unwrap();
    let ticket = rt
        .issue_conditional_turn_ticket(conv, turn.turn_id, 10_000, 500)
        .unwrap();
    assert_eq!(ticket.deadline_ms, 10_500);

    let dest_b = CanonicalDestination::parse_https("https://b.example.test/v1").unwrap();
    let evidence_b = DialedConnectionEvidence {
        dialed_destination: dest_b.clone(),
        resolved_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        verified_tls_server_name: "b.example.test".to_string(),
        tls_chain_verified: true,
        tls_boundary: TlsBoundary::Direct,
        proxy_authority: None,
        followed_redirect: false,
        reused_from_pool: false,
        pool_policy_epoch: 1,
        current_policy_epoch: 1,
    };
    let policy = EgressNetworkPolicy::public_direct();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();

    // First use before expiry admits exact key for Setting B.
    let admitted = rt
        .admit_conditional_turn_ticket_with_egress_into(
            &ticket,
            &evidence_b,
            &policy,
            10_200,
            &mut auth,
        )
        .unwrap();
    assert_eq!(auth.as_bytes(), b"sk-turn-key-2");
    assert_eq!(admitted.destination, dest_b);
    auth.clear();

    // Replaying the same ticket MUST fail closed with Forbidden and leave AuthBuffer empty!
    assert_eq!(
        rt.admit_conditional_turn_ticket_with_egress_into(
            &ticket,
            &evidence_b,
            &policy,
            10_201,
            &mut auth,
        ),
        Err(NexusError::Forbidden)
    );
    assert!(auth.as_bytes().is_empty());

    // Expired ticket MUST fail closed with Forbidden!
    let exp_ticket = rt
        .issue_conditional_turn_ticket(conv, turn.turn_id, 10_300, 100)
        .unwrap();
    assert_eq!(exp_ticket.deadline_ms, 10_400);
    assert_eq!(
        rt.admit_conditional_turn_ticket_with_egress_into(
            &exp_ticket,
            &evidence_b,
            &policy,
            10_400,
            &mut auth,
        ),
        Err(NexusError::Forbidden)
    );
    assert!(auth.as_bytes().is_empty());

    // Mid-turn key rotation MUST invalidate a previously issued conditional ticket!
    let rot_ticket = rt
        .issue_conditional_turn_ticket(conv, turn.turn_id, 10_400, 1_600)
        .unwrap();
    let cur_rev = rt
        .local_admin(reg_b.slot_id)
        .unwrap()
        .snapshot()
        .unwrap()
        .rev;
    rt.local_admin(reg_b.slot_id)
        .unwrap()
        .set_local(
            cur_rev,
            SecretInput::from_bytes(b"sk-turn-key-2-rotated").unwrap(),
        )
        .unwrap();
    assert!(
        rt.admit_conditional_turn_ticket_with_egress_into(
            &rot_ticket,
            &evidence_b,
            &policy,
            10_500,
            &mut auth,
        )
        .is_err()
    );
    assert!(auth.as_bytes().is_empty());

    assert_eq!(
        rt.complete_conversation_turn(conv, turn.turn_id),
        Err(NexusError::Forbidden)
    );
    assert!(matches!(
        rt.conversation_state(conv).unwrap().turn_state,
        keynexus_types::TurnState::Blocked {
            reason: keynexus_types::TurnBlockedReason::KeyRotated,
            ..
        }
    ));
    rt.acknowledge_blocked_turn_checkpoint(conv, None, false)
        .unwrap();
    rt.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>验证含轮换后缀的合成文本和字节列表都能命中，不匹配无关的事件摘要。</summary>
#[test]
fn audit_marker_detects_both_renderings_with_and_without_rotation_suffix() {
    let marker = "synthetic-audit-control-942";
    let other = "synthetic-audit-control-943";
    for suffix in ["", "-268"] {
        let value = format!("{marker}{suffix}");
        let text = format!("event({value:?})");
        let bytes = format!("event({:?})", value.as_bytes());
        assert!(audit_sentinel::contains_marker(&text, marker));
        assert!(audit_sentinel::contains_marker(&bytes, marker));
        assert!(!audit_sentinel::contains_marker(&text, other));
        assert!(!audit_sentinel::contains_marker(&bytes, other));
    }
}

#[test]
fn bounded_host_audit_ring_handles_failing_sink_overflow_and_zero_sentinel_leakage() {
    let marker = "synthetic-audit-ring-621";
    let (rt, _profile, reg_a, _reg_b) = setup_two_settings(marker.as_bytes(), b"sk-other");
    let admin = rt.local_admin(reg_a.slot_id).unwrap();

    // Failing sink MUST NOT block set_local, clear_local, or emergency block_and_disarm!
    let failing_sink = ToggleAuditSink::new(false, true);
    rt.set_host_audit_sink(Some(failing_sink.clone())).unwrap();

    // Generate > MAX_HOST_AUDIT_EVENTS (256) mutations to verify ring bounding & dropped counter.
    let mut rev = admin.snapshot().unwrap().rev;
    for index in 0..(MAX_HOST_AUDIT_EVENTS + 12) {
        let key = format!("{marker}-{index}");
        rev = admin
            .set_local(rev, SecretInput::from_bytes(key.as_bytes()).unwrap())
            .unwrap();
    }

    let before_disarm = rt.resource_watermarks().unwrap();
    assert_eq!(
        before_disarm.audit_sink_failures,
        MAX_HOST_AUDIT_EVENTS as u64 + 12
    );
    // Emergency BlockAndDisarm MUST succeed immediately even when sink fails!
    let disarm_rev = admin.block_and_disarm().unwrap();
    assert!(disarm_rev > rev);

    let wm = rt.resource_watermarks().unwrap();
    assert_eq!(
        wm.audit_dropped_events,
        before_disarm.audit_dropped_events + 1
    );
    assert_eq!(wm.audit_sink_failures, before_disarm.audit_sink_failures);

    let events = rt.drain_host_audit_events().unwrap();
    assert_eq!(events.len(), MAX_HOST_AUDIT_EVENTS);
    let last = events.last().unwrap();
    assert_eq!(last.action, HostAuditAction::BlockAndDisarm);
    assert_eq!(last.actor, HostAuditActor::Local);
    assert_eq!(last.slot_id, Some(reg_a.slot_id));

    // Debug representation of every audit event must NEVER contain the secret sentinel.
    let rendered = format!("{events:?}");
    assert!(!audit_sentinel::contains_marker(&rendered, marker));

    rt.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>覆盖后先按容量排出队首，再由旧接口接回余下批次；排出不改变丢弃计数。</summary>
#[test]
fn host_audit_batches_append_and_preserve_the_undrained_events() {
    let (runtime, _, first_setting, _) =
        setup_two_settings(b"synthetic-audit-a", b"synthetic-audit-b");
    let admin = runtime.local_admin(first_setting.slot_id).unwrap();
    runtime.drain_host_audit_events().unwrap();
    runtime
        .set_host_audit_sink(Some(ToggleAuditSink::new(false, true)))
        .unwrap();

    let prefix_rev = admin.block_and_disarm().unwrap();
    let mut batch = Vec::with_capacity(4);
    assert_eq!(runtime.drain_host_audit_events_into(&mut batch), Ok(1));
    let prefix = batch[0];
    assert_eq!(prefix.rev, Some(prefix_rev));

    let mut last_rev = prefix_rev;
    for _ in 0..=MAX_HOST_AUDIT_EVENTS {
        last_rev = admin.block_and_disarm().unwrap();
    }
    let before = runtime.resource_watermarks().unwrap();
    let mut no_room = Vec::new();
    assert_eq!(runtime.drain_host_audit_events_into(&mut no_room), Ok(0));
    let free = batch.capacity() - batch.len();
    assert_eq!(runtime.drain_host_audit_events_into(&mut batch), Ok(free));
    assert_eq!(batch[0], prefix);
    assert_eq!(runtime.drain_host_audit_events_into(&mut batch), Ok(0));

    let tail = runtime.drain_host_audit_events().unwrap();
    assert_eq!(tail.len(), MAX_HOST_AUDIT_EVENTS - free);
    let retained = batch[1..].iter().chain(&tail).map(|event| event.rev);
    assert!(retained.eq((prefix_rev + 2..=last_rev).map(Some)));
    batch.clear();
    assert_eq!(runtime.drain_host_audit_events_into(&mut batch), Ok(0));
    assert!(batch.is_empty());
    let after = runtime.resource_watermarks().unwrap();
    assert_eq!(after.audit_dropped_events, before.audit_dropped_events);
    assert_eq!(after.audit_sink_failures, before.audit_sink_failures);
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn non_applied_projection_blocks_catalog_probe_and_routes_and_cancelled_turn_prunes_tickets() {
    let (rt, profile, reg_a, _reg_b) = setup_two_settings(b"sk-proj-guard-a", b"sk-proj-guard-b");
    let binding_a = rt
        .setting_snapshot(&profile, reg_a.setting_id)
        .unwrap()
        .binding
        .unwrap();

    // Put Setting A into PendingApply: catalog refresh, probe, and route draft approval MUST all
    // fail closed with Unavailable (not just prepare_selected_dispatch).
    let pending_ticket = rt
        .begin_setting_projection_update(&profile, reg_a.setting_id)
        .unwrap();
    assert_eq!(
        rt.begin_catalog_refresh(
            &profile,
            reg_a.setting_id,
            CatalogQueryScope {
                operation: Some(OperationKind::OpenAiResponses),
                filter_prefix: None,
                public_reference_only: false,
            },
        )
        .err(),
        Some(NexusError::Unavailable)
    );
    assert_eq!(
        rt.begin_probe(
            &profile,
            reg_a.setting_id,
            ProbeKind::TestBaseUrl,
            None,
            None,
            false,
        )
        .err(),
        Some(NexusError::Unavailable)
    );
    let route_draft = RouteDraft {
        route_id: RouteId::from_bytes([0x51; 16]),
        profile_id: profile.clone(),
        adapter_id: RouteAdapterId::from_bytes([0x52; 16]),
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Aggregation,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("alias-a").unwrap(),
            target: RouteAliasTarget::Leaf(RouteLeafTarget {
                setting_id: reg_a.setting_id,
                model_entry_id: reg_a.model_entry_ids[0],
                binding_id: binding_a.binding_id,
                operation: OperationKind::OpenAiResponses,
                is_gateway_entry: false,
                opaque_downstream_accepted: false,
            }),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 2_048,
    };
    assert_eq!(
        rt.approve_route_draft(route_draft.clone(), 0, 0, 1_000, 10_000)
            .err(),
        Some(NexusError::Unavailable)
    );
    rt.publish_setting_projection(pending_ticket).unwrap();
    let approved = rt
        .approve_route_draft(route_draft, 0, 0, 1_000, 10_000)
        .unwrap();
    assert_eq!(approved.target_route_rev, 1);

    // NAT64 and 6to4 embedded loopback/link-local IPs MUST be rejected by public_direct policy.
    rt.confirm_selection(
        0,
        SelectionSpec {
            profile_id: profile.clone(),
            setting_id: reg_a.setting_id,
            model_entry_id: Some(reg_a.model_entry_ids[0]),
            operation: OperationKind::OpenAiResponses,
        },
    )
    .unwrap();
    let attempt = rt.prepare_selected_dispatch(&profile).unwrap();
    let strict = EgressNetworkPolicy::public_direct();
    for ip_str in [
        "64:ff9b::127.0.0.1",
        "64:ff9b::169.254.169.254",
        "2002:7f00:0001::1",
        "2001:0::1",
    ] {
        let ev = DialedConnectionEvidence {
            dialed_destination: attempt.destination().clone(),
            resolved_ip: ip_str.parse::<IpAddr>().unwrap(),
            verified_tls_server_name: "a.egress.test".to_string(),
            tls_chain_verified: true,
            tls_boundary: TlsBoundary::Direct,
            proxy_authority: None,
            followed_redirect: false,
            reused_from_pool: false,
            pool_policy_epoch: 1,
            current_policy_epoch: 1,
        };
        assert_eq!(
            VerifiedConnection::verify_with_egress_policy(&attempt, &ev, &strict),
            Err(NexusError::DestinationMismatch),
            "expected egress rejection for {ip_str}"
        );
    }
    attempt.finish();

    // Cancelling a turn MUST immediately prune its conditional tickets so bounded capacity is freed.
    let conv = rt
        .create_conversation(
            &profile,
            ConversationTargetMode::FixedLeaf(ConversationLeaf {
                setting_id: reg_a.setting_id,
                model_entry_id: reg_a.model_entry_ids[0],
                operation: OperationKind::OpenAiResponses,
            }),
        )
        .unwrap();
    let turn1 = rt.open_conversation_turn(conv).unwrap();
    for _ in 0..MAX_CONDITIONAL_TURN_TICKETS {
        rt.issue_conditional_turn_ticket(conv, turn1.turn_id, 10_000, 60_000)
            .unwrap();
    }
    assert_eq!(
        rt.issue_conditional_turn_ticket(conv, turn1.turn_id, 10_000, 60_000)
            .err(),
        Some(NexusError::CapacityExhausted)
    );
    rt.cancel_conversation_turn(conv, turn1.turn_id).unwrap();
    rt.acknowledge_blocked_turn_checkpoint(conv, None, true)
        .unwrap();

    // Immediately (at the exact same timestamp, well before 60_000ms TTL) a new turn can issue tickets!
    let turn2 = rt.open_conversation_turn(conv).unwrap();
    let fresh = rt
        .issue_conditional_turn_ticket(conv, turn2.turn_id, 10_000, 5_000)
        .unwrap();
    assert_eq!(fresh.turn_id, turn2.turn_id);
    rt.complete_conversation_turn(conv, turn2.turn_id).unwrap();

    rt.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn admission_observation_notifies_only_on_credential_rev_transition_and_local_policy_preview() {
    use std::time::Duration;

    let (rt, profile, reg_a, _reg_b) = setup_two_settings(b"sk-obs-v1", b"sk-obs-other");
    rt.confirm_selection(
        0,
        SelectionSpec {
            profile_id: profile.clone(),
            setting_id: reg_a.setting_id,
            model_entry_id: Some(reg_a.model_entry_ids[0]),
            operation: OperationKind::OpenAiResponses,
        },
    )
    .unwrap();

    let mut sub = rt.subscribe().unwrap();
    // Drain any prior seq; no pending change before first admission.
    assert_eq!(sub.wait_change(Duration::from_millis(5)), Ok(None));

    let dest = CanonicalDestination::parse_https("https://a.example.test/v1").unwrap();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();

    // 1. First admission of credential_rev=1 transitions last_admitted_credential_rev (None -> Some(1))
    //    and MUST wake subscribers (`15-visibility-getkey-sharing-hotreload.md` §通知与热更新)!
    let att1 = rt.prepare_selected_dispatch(&profile).unwrap();
    let conn1 = VerifiedConnection::verify_with_egress_policy(
        &att1,
        &crate::egress::synthetic_direct(&dest, "a.example.test"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let rec1 = rt
        .admit_prepared_auth_record_into(&att1, &conn1, &mut auth)
        .unwrap();
    assert_eq!(rec1.credential_rev, 1);
    auth.clear();
    att1.finish();
    assert!(matches!(
        sub.wait_change(Duration::from_millis(50)),
        Ok(Some(_))
    ));

    // 2. Second steady-state admission of the SAME credential_rev=1 MUST NOT queue a change wake!
    let att2 = rt.prepare_selected_dispatch(&profile).unwrap();
    let conn2 = VerifiedConnection::verify_with_egress_policy(
        &att2,
        &crate::egress::synthetic_direct(&dest, "a.example.test"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let rec2 = rt
        .admit_prepared_auth_record_into(&att2, &conn2, &mut auth)
        .unwrap();
    assert_eq!(rec2.credential_rev, 1);
    auth.clear();
    att2.finish();
    assert_eq!(sub.wait_change(Duration::from_millis(10)), Ok(None));

    // 3. Rotate key -> SetLocal wakes once, then FIRST admission of credential_rev=2 wakes once,
    //    and subsequent admission of credential_rev=2 stays silent!
    let admin = rt.local_admin(reg_a.slot_id).unwrap();
    let rev2 = admin
        .set_local(1, SecretInput::from_bytes(b"sk-obs-v2").unwrap())
        .unwrap();
    assert_eq!(rev2, 2);
    assert!(matches!(
        sub.wait_change(Duration::from_millis(50)),
        Ok(Some(_))
    ));

    let att3 = rt.prepare_selected_dispatch(&profile).unwrap();
    let conn3 = VerifiedConnection::verify_with_egress_policy(
        &att3,
        &crate::egress::synthetic_direct(&dest, "a.example.test"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    rt.admit_prepared_auth_record_into(&att3, &conn3, &mut auth)
        .unwrap();
    auth.clear();
    att3.finish();
    assert!(matches!(
        sub.wait_change(Duration::from_millis(50)),
        Ok(Some(_))
    ));

    let att4 = rt.prepare_selected_dispatch(&profile).unwrap();
    let conn4 = VerifiedConnection::verify_with_egress_policy(
        &att4,
        &crate::egress::synthetic_direct(&dest, "a.example.test"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    rt.admit_prepared_auth_record_into(&att4, &conn4, &mut auth)
        .unwrap();
    auth.clear();
    att4.finish();
    assert_eq!(sub.wait_change(Duration::from_millis(10)), Ok(None));

    // 4. Local-only policy change impact preview works cleanly with 0 grants and validates policy.
    let invalid_private_get_key = SlotAccessPolicy {
        visibility: keynexus_types::SlotVisibility::Private,
        discover: false,
        pair: true,
        inspect: true,
        preview_config: false,
        get_key: true,
        write_credential: false,
        write_config: false,
    };
    assert_eq!(
        admin.preview_policy_change_impact(invalid_private_get_key),
        Err(NexusError::InvalidPolicy)
    );
    let valid_public = SlotAccessPolicy {
        visibility: keynexus_types::SlotVisibility::Public,
        discover: true,
        pair: true,
        inspect: true,
        preview_config: true,
        get_key: true,
        write_credential: true,
        write_config: true,
    };
    let impact = admin.preview_policy_change_impact(valid_public).unwrap();
    assert_eq!(impact.slot_id, reg_a.slot_id);
    assert!(!impact.will_pause_external_writes);
    assert!(impact.external_writes_stay_paused);
    assert!(impact.affected_grants.is_empty());

    rt.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
