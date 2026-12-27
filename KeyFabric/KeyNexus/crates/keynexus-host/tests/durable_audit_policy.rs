#![forbid(unsafe_code)]

//! Control-feature integration tests for `05-security.md` §秘密生命周期与事件响应 #4:
//! - `KeyReadAuditEvent` and `HostAuditEvent` MUST NEVER contain `readId` or secret bytes.
//! - Organization durable-audit policy (`set_require_durable_audit_for_get_key(true)`) MUST
//!   fail closed on `approve_key_read` and `commit_get_key` when no durable sink is installed
//!   OR when a durable sink fails to persist at commit time (without silently degrading!).
//! - Local emergency `BlockAndDisarm` MUST NEVER fail or block even when durable audit is
//!   required and the sink is missing or failing.

#[path = "support/audit_sentinel.rs"]
mod audit_sentinel;
#[path = "support/blocking_audit_sink.rs"]
mod blocking_audit_sink;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use blocking_audit_sink::BlockingRecordSink;
use keynexus_core::{ManualClock, RevealBuffer, SecretInput};
use keynexus_host::{
    BindingDisclosureSpec, ControlRuntime, ControlStartConfig, HostAuditSink, LocalNexusRuntime,
    LocalSettingSpec, ModelSpec, NexusBuilder,
};
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingId, CanonicalDestination,
    CertFingerprint, DisplayLabel, EndpointId, GrantCapabilities, GrantId, HostAuditAction,
    HostAuditActor, HostAuditEvent, HostAuditOutcome, NexusError, OfferId, OperationKind, OwnerId,
    PairingOffer, ProfileId, ProviderBinding, ProviderId, ProviderModelId, RuntimeLifecycleState,
    ShutdownDeadline, SlotAccessPolicy, SlotId, SlotLabel, SlotVisibility, TargetAddress,
    TlsBoundary, VerifiedPeerIdentity, VersionLabel,
};

struct ConfigurableAuditSink {
    durable: bool,
    fail: AtomicBool,
    recorded: Mutex<Vec<HostAuditEvent>>,
}

impl ConfigurableAuditSink {
    fn new(durable: bool, fail: bool) -> Arc<Self> {
        Arc::new(Self {
            durable,
            fail: AtomicBool::new(fail),
            recorded: Mutex::new(Vec::new()),
        })
    }

    fn events(&self) -> Vec<HostAuditEvent> {
        self.recorded.lock().unwrap().clone()
    }
}

impl HostAuditSink for ConfigurableAuditSink {
    fn is_durable(&self) -> bool {
        self.durable
    }

    fn record(&self, event: &HostAuditEvent) -> Result<(), NexusError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(NexusError::Unavailable);
        }
        self.recorded.lock().unwrap().push(*event);
        Ok(())
    }
}

#[allow(clippy::type_complexity)]
fn setup_get_key_env(
    secret: &[u8],
) -> (
    LocalNexusRuntime,
    ControlRuntime,
    ProfileId,
    SlotId,
    TargetAddress,
    GrantId,
    u64,
    u64,
    u64,
) {
    let profile_id = ProfileId::new("audit-profile").unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("audit-host-app").unwrap())
        .display_name(DisplayLabel::new("Audit Host").unwrap())
        .application_version(VersionLabel::new("1.0.0").unwrap())
        .keynexus_sdk_version(VersionLabel::new("0.1.0").unwrap());
    builder
        .register_profile(profile_id.clone(), DisplayLabel::new("Main").unwrap())
        .unwrap();

    let policy = SlotAccessPolicy {
        visibility: SlotVisibility::Public,
        discover: true,
        pair: true,
        inspect: true,
        preview_config: false,
        get_key: true,
        write_credential: true,
        write_config: false,
    };
    builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Audit Setting").unwrap(),
                slot_label: Some(SlotLabel::new("Audit Slot").unwrap()),
                binding: ProviderBinding {
                    binding_id: BindingId::from_bytes([0x44; 16]),
                    provider_id: ProviderId::new("openai").unwrap(),
                    endpoint_id: EndpointId::new("ep-audit").unwrap(),
                    destination: CanonicalDestination::parse_https("https://audit.example.test/v1")
                        .unwrap(),
                    auth_mode: AuthMode::ApiKey,
                    allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                },
                access_policy: policy,
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("gpt-audit").unwrap(),
                    label: DisplayLabel::new("GPT Audit").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let started = builder.start_local().unwrap();
    let runtime = started.runtime;
    let slot_id = started.registered_settings[0].slot_id;
    let admin = runtime.local_admin(slot_id).unwrap();
    let cred_rev = admin
        .set_local(0, SecretInput::from_bytes(secret).unwrap())
        .unwrap();
    let policy_rev = admin.snapshot().unwrap().policy_rev;

    let clock = ManualClock::new(20_000);
    let control = runtime
        .start_control(ControlStartConfig {
            clock: Arc::clone(&clock) as Arc<dyn keynexus_core::MonotonicClock>,
            server_ca_der: vec![0x30, 0x82, 0x01, 0x0a],
            server_leaf_sha256: CertFingerprint::from_bytes([0xcc; 32]),
            registry_label: Some(DisplayLabel::new("Audit Host").unwrap()),
        })
        .unwrap();
    let ctrl_id = control.control_runtime_id();
    control.mark_listener_ready(ctrl_id).unwrap();

    let client_leaf = CertFingerprint::from_bytes([0x55; 32]);
    let offer = PairingOffer {
        offer_id: OfferId::from_bytes([0x66; 16]),
        instance_id: ctrl_id.instance_id,
        epoch: ctrl_id.epoch,
        client_ca_der: vec![0x30, 0x45, 0x66],
        client_leaf_sha256: client_leaf,
    };
    let caps = GrantCapabilities {
        inspect: true,
        write: true,
        renew: true,
        get_key: true,
        preview_config: false,
        edit_own_settings: false,
    };
    let disclosure = BindingDisclosureSpec {
        audience: "audit.example.test".to_string(),
        dialect: ProviderId::new("openai").unwrap(),
        api_version: Some(VersionLabel::new("2026-01").unwrap()),
        auth_scheme: AuthScheme::Bearer,
        scope: Some("inference".to_string()),
        tls_boundary: TlsBoundary::Direct,
    };
    let pending = control
        .import_pairing_offer(&profile_id, slot_id, offer, caps, 60_000, Some(disclosure))
        .unwrap();
    let (_slot_rev, material) = control
        .approve_grant_with_owner(&pending, Some(OwnerId::from_bytes([0x77; 16])))
        .unwrap();
    let grant_id = material.approval.grant_id;
    let target = TargetAddress {
        instance_id: ctrl_id.instance_id,
        epoch: ctrl_id.epoch,
        profile_id: profile_id.clone(),
        slot_id,
    };
    let peer = VerifiedPeerIdentity {
        instance_id: ctrl_id.instance_id,
        epoch: ctrl_id.epoch,
        client_leaf_sha256: client_leaf,
    };
    let conn_id = control.accept_connection().unwrap();
    control
        .bind_target(conn_id, Some(peer), target.clone(), grant_id)
        .unwrap();

    (
        runtime, control, profile_id, slot_id, target, grant_id, conn_id, policy_rev, cred_rev,
    )
}

/// <summary>模拟后端从持久性检查及记录回调中尝试等待当前控制期排空。</summary>
struct StoppingSink(ControlRuntime);

impl HostAuditSink for StoppingSink {
    /// <summary>同步等待必须立即拒绝，且不改变运行状态。</summary>
    fn is_durable(&self) -> bool {
        assert_eq!(
            self.0.stop(ShutdownDeadline::from_millis(0)),
            Err(NexusError::CallbackReentrancy)
        );
        true
    }

    /// <summary>返回事件写入时仍由取钥对象持有登记。</summary>
    fn record(&self, _: &HostAuditEvent) -> Result<(), NexusError> {
        assert_eq!(
            self.0.stop(ShutdownDeadline::from_millis(0)),
            Err(NexusError::CallbackReentrancy)
        );
        Ok(())
    }
}

/// <summary>回调内不能等待自身，返回后取钥和正常停机都应可用。</summary>
#[test]
fn audit_callbacks_cannot_drain_their_own_control_epoch() {
    let (runtime, control, profile, slot, target, grant, conn, policy, rev) =
        setup_get_key_env(b"synthetic-callback");
    runtime
        .set_host_audit_sink(Some(Arc::new(StoppingSink(control.clone()))))
        .unwrap();
    runtime.set_require_durable_audit_for_get_key(true);
    let token = control
        .approve_key_read(&profile, slot, grant, policy, rev)
        .unwrap();
    let prepared = control
        .commit_get_key(conn, &target, grant, token.read_id, rev)
        .unwrap();
    drop(prepared);
    runtime.set_host_audit_sink(None).unwrap();
    control.stop(ShutdownDeadline::from_millis(500)).unwrap();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>任何外接后端调用都立即使急停测试失败，无需依赖线程调度和超时。</summary>
struct UnexpectedEmergencySink;

impl HostAuditSink for UnexpectedEmergencySink {
    /// <summary>急停不得询问后端的持久性。</summary>
    fn is_durable(&self) -> bool {
        panic!("急停调用了后端的持久性检查")
    }

    /// <summary>急停不得调用外接后端写入。</summary>
    fn record(&self, _: &HostAuditEvent) -> Result<(), NexusError> {
        panic!("急停调用了后端的写入")
    }
}

/// <summary>强制持久审计时，急停仍撤销授权并只向本地审计环写入提交事件。</summary>
#[test]
fn emergency_disarm_buffers_commit_without_calling_the_sink() {
    let (runtime, control, _, slot, _, _, _, _, _) =
        setup_get_key_env(b"synthetic-emergency-audit");
    let admin = runtime.local_admin(slot).unwrap();
    assert_eq!(
        runtime
            .slot_dependency_summary(slot)
            .unwrap()
            .active_grant_count,
        1
    );
    runtime.drain_host_audit_events().unwrap();
    runtime.set_require_durable_audit_for_get_key(true);
    runtime
        .set_host_audit_sink(Some(Arc::new(UnexpectedEmergencySink)))
        .unwrap();

    let rev = admin.block_and_disarm().unwrap();
    assert_eq!(admin.snapshot().unwrap().rev, rev);
    assert_eq!(
        runtime
            .slot_dependency_summary(slot)
            .unwrap()
            .active_grant_count,
        0
    );
    let events = runtime.drain_host_audit_events().unwrap();
    assert_eq!(events.len(), 1);
    let event = events[0];
    assert_eq!(event.slot_id, Some(slot));
    assert_eq!(event.actor, HostAuditActor::Local);
    assert_eq!(event.action, HostAuditAction::BlockAndDisarm);
    assert_eq!(event.rev, Some(rev));
    assert_eq!(event.outcome, HostAuditOutcome::Ok);

    runtime.set_host_audit_sink(None).unwrap();
    control.stop(ShutdownDeadline::from_millis(500)).unwrap();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>无登记撤权的审计写入未返回时，并发停止只能保持排空。</summary>
#[test]
fn remove_grant_audit_registration_keeps_concurrent_stop_draining() {
    use std::thread;
    use std::time::{Duration, Instant};

    let (runtime, _, _, slot, _, grant, _, _, _) =
        setup_get_key_env(b"synthetic-remove-grant-block");
    let runtime = Arc::new(runtime);
    let baseline = runtime.active_registrations();
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let sink = BlockingRecordSink::new(started_tx, release_rx);
    runtime.set_host_audit_sink(Some(sink.clone())).unwrap();

    let revoke_runtime = Arc::clone(&runtime);
    let admin = revoke_runtime.local_admin(slot).unwrap();
    let revoker = thread::spawn(move || admin.remove_grant(grant));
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
    assert!(revoker.join().unwrap().unwrap().1);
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
        "无登记撤权必须在审计回调前补宿主登记"
    );
    assert_eq!(sink.calls(), 1);
    assert_eq!(runtime.active_registrations(), 0);
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Stopped);
}

/// <summary>停止先行时无时钟撤权仍成功，但不再向外部后端写入新事件。</summary>
#[test]
fn remove_grant_after_stop_only_buffers_local_audit_event() {
    let (runtime, _, _, slot, _, grant, _, _, _) =
        setup_get_key_env(b"synthetic-remove-grant-stopped");
    let sink = ConfigurableAuditSink::new(false, false);
    runtime.set_host_audit_sink(Some(sink.clone())).unwrap();

    runtime.request_stop();
    let (rev, removed) = runtime
        .local_admin(slot)
        .unwrap()
        .remove_grant(grant)
        .unwrap();

    assert!(removed);
    assert!(rev > 0);
    assert!(sink.events().is_empty());
    let events = runtime.drain_host_audit_events().unwrap();
    assert!(
        events
            .iter()
            .any(|event| event.action == HostAuditAction::RemoveGrant)
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Stopped);
}

/// <summary>部分排出只归还实际移出的名额，保留前缀并与一次性排空共享队列。</summary>
#[test]
fn audit_batch_preserves_order_and_only_releases_copied_events() {
    let (runtime, control, profile, slot, target, grant, conn, policy, first) =
        setup_get_key_env(b"synthetic-first");
    let admin = runtime.local_admin(slot).unwrap();
    let commit = |rev| {
        let token = control
            .approve_key_read(&profile, slot, grant, policy, rev)
            .unwrap();
        drop(
            control
                .commit_get_key(conn, &target, grant, token.read_id, rev)
                .unwrap(),
        );
    };
    let write = |key: &[u8]| {
        admin
            .set_local(
                admin.snapshot().unwrap().rev,
                SecretInput::from_bytes(key).unwrap(),
            )
            .unwrap()
    };
    let used = || {
        control
            .resource_watermarks()
            .unwrap()
            .key_read_audit_events
            .in_use
    };
    let mut batch = Vec::with_capacity(2);
    commit(first);
    assert_eq!(
        control
            .drain_key_read_audit_events_into(&mut batch)
            .unwrap(),
        1
    );
    let second = write(b"synthetic-second");
    commit(second);
    let third = write(b"synthetic-third");
    commit(third);
    assert_eq!(used(), 2);
    assert_eq!(
        control
            .drain_key_read_audit_events_into(&mut Vec::new())
            .unwrap(),
        0
    );
    assert_eq!(used(), 2);
    assert_eq!(
        control
            .drain_key_read_audit_events_into(&mut batch)
            .unwrap(),
        1
    );
    assert_eq!(
        control
            .drain_key_read_audit_events_into(&mut batch)
            .unwrap(),
        0
    );
    assert_eq!(used(), 1);
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0].credential_rev, first);
    assert_eq!(batch[1].credential_rev, second);
    let rest = control.drain_key_read_audit_events().unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].credential_rev, third);
    assert_eq!(used(), 0);
    batch.clear();
    assert_eq!(
        control
            .drain_key_read_audit_events_into(&mut batch)
            .unwrap(),
        0
    );
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn durable_audit_policy_fails_closed_on_get_key_never_leaks_read_id_and_never_blocks_disarm() {
    let marker = "synthetic-audit-durable-317";
    let secret = marker.as_bytes();
    let (runtime, control, profile_id, slot_id, target, grant_id, conn_id, policy_rev, cred_rev) =
        setup_get_key_env(secret);

    // 0. ApproveGrant audit event was emitted and SlotDependencySummary reflects 1 active grant.
    let initial_audit = runtime.drain_host_audit_events().unwrap();
    assert!(
        initial_audit
            .iter()
            .any(|e| e.action == HostAuditAction::ApproveGrant && e.slot_id == Some(slot_id))
    );
    let dep_summary = runtime.slot_dependency_summary(slot_id).unwrap();
    assert_eq!(dep_summary.active_grant_count, 1);

    // 1. Require durable audit with NO sink installed -> approve_key_read fails closed (Forbidden).
    runtime.set_require_durable_audit_for_get_key(true);
    assert_eq!(
        control.approve_key_read(&profile_id, slot_id, grant_id, policy_rev, cred_rev),
        Err(NexusError::Forbidden)
    );

    // 2. Non-durable sink installed -> STILL fails closed (Forbidden).
    let non_durable = ConfigurableAuditSink::new(false, false);
    runtime.set_host_audit_sink(Some(non_durable)).unwrap();
    assert_eq!(
        control.approve_key_read(&profile_id, slot_id, grant_id, policy_rev, cred_rev),
        Err(NexusError::Forbidden)
    );

    // 3. Durable sink installed, succeeds at approve_key_read, then FAILS during commit_get_key:
    //    commit_get_key MUST fail closed (Unavailable) without returning plaintext, and approval
    //    remains consumed (one-shot safety, never silent degradation!).
    let durable = ConfigurableAuditSink::new(true, false);
    runtime.set_host_audit_sink(Some(durable.clone())).unwrap();
    let approval_1 = control
        .approve_key_read(&profile_id, slot_id, grant_id, policy_rev, cred_rev)
        .unwrap();
    durable.fail.store(true, Ordering::SeqCst);
    assert_eq!(
        control
            .commit_get_key(conn_id, &target, grant_id, approval_1.read_id, cred_rev)
            .err(),
        Some(NexusError::Unavailable)
    );
    // Replaying the consumed read_id after recovering the sink MUST fail (Forbidden).
    durable.fail.store(false, Ordering::SeqCst);
    assert_eq!(
        control
            .commit_get_key(conn_id, &target, grant_id, approval_1.read_id, cred_rev)
            .err(),
        Some(NexusError::Forbidden)
    );

    // 4. With healthy durable sink, fresh approval + commit + handoff succeeds end-to-end!
    let approval_2 = control
        .approve_key_read(&profile_id, slot_id, grant_id, policy_rev, cred_rev)
        .unwrap();
    let read_id_2_b64 = approval_2.read_id.to_base64url();
    let read_id_2_dbg = format!("{:?}", approval_2.read_id);
    let mut prepared = control
        .commit_get_key(conn_id, &target, grant_id, approval_2.read_id, cred_rev)
        .unwrap();
    let mut reveal = RevealBuffer::<MAX_API_KEY_LEN>::new();
    let len = control
        .handoff_get_key(&target, &mut prepared, &mut reveal)
        .unwrap();
    assert!(&reveal.as_bytes()[..len] == secret);
    reveal.clear();
    drop(prepared);

    // 5. Verify BOTH KeyReadAuditEvent AND HostAuditEvent omit readId & secret bytes!
    let key_read_audits = control.drain_key_read_audit_events().unwrap();
    assert!(!key_read_audits.is_empty());
    let key_read_dbg = format!("{key_read_audits:?}");
    assert!(!key_read_dbg.contains("read_id"));
    assert!(!key_read_dbg.contains(&read_id_2_b64));
    assert!(!key_read_dbg.contains(&read_id_2_dbg));
    assert!(!audit_sentinel::contains_marker(&key_read_dbg, marker));

    let durable_events = durable.events();
    assert!(durable_events.iter().any(|e| {
        e.action == HostAuditAction::GetKeyPermittedReturn
            && e.actor == HostAuditActor::ControlGrant(grant_id)
            && e.slot_id == Some(slot_id)
            && e.credential_rev == Some(cred_rev)
    }));
    let host_audit_dbg = format!("{durable_events:?}");
    assert!(!host_audit_dbg.contains(&read_id_2_b64));
    assert!(!host_audit_dbg.contains(&read_id_2_dbg));
    assert!(!audit_sentinel::contains_marker(&host_audit_dbg, marker));

    // 6. Break the durable sink again: local emergency BlockAndDisarm MUST STILL SUCCEED!
    durable.fail.store(true, Ordering::SeqCst);
    runtime
        .local_admin(slot_id)
        .unwrap()
        .block_and_disarm()
        .unwrap();

    control.stop(ShutdownDeadline::from_millis(500)).unwrap();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
