#![forbid(unsafe_code)]

#[path = "support/egress.rs"]
mod egress;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use keynexus_core::{
    AuthBuffer, ClockSample, ManualClock, MonotonicClock, RevealBuffer, SecretInput,
};
use keynexus_host::{
    BindingDisclosureSpec, ControlFairScheduler, ControlRuntime, ControlStartConfig,
    LocalNexusRuntime, LocalSettingSpec, ModelSpec, NexusBuilder, RegisteredLocalSetting,
    SelectionSpec, VerifiedConnection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::{
    MAX_API_KEY_LEN, MAX_BOUND_CONNECTIONS, MAX_GRANTS_PER_INSTANCE, MAX_KEY_READ_AUDIT_EVENTS,
    MAX_PREBIND_CONNECTIONS, MAX_RECEIPTS_PER_GRANT, MAX_SLOTS_PER_HOST,
};
use keynexus_types::{
    AcquireMode, AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingId,
    CanonicalDestination, CertFingerprint, ControlRuntimeId, DisplayLabel, EndpointId,
    GrantCapabilities, GrantId, NexusError, OfferId, OperationKind, OperationOutcome,
    OperationQueryResult, PairingOffer, ProfileId, ProviderBinding, ProviderId, ProviderModelId,
    ShutdownDeadline, SlotAccessPolicy, SlotId, SlotLabel, SlotStateKind, SlotVisibility,
    TargetAddress, TlsBoundary, VerifiedPeerIdentity, VersionLabel,
};

fn make_binding(id_byte: u8, url: &str) -> ProviderBinding {
    ProviderBinding {
        binding_id: BindingId::from_bytes([id_byte; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        destination: CanonicalDestination::parse_https(url).unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
    }
}

fn make_disclosure(audience: &str) -> BindingDisclosureSpec {
    BindingDisclosureSpec {
        audience: audience.to_string(),
        dialect: ProviderId::new("openai").unwrap(),
        api_version: Some(VersionLabel::new("v1").unwrap()),
        auth_scheme: AuthScheme::Bearer,
        scope: Some("chat".to_string()),
        tls_boundary: TlsBoundary::Direct,
    }
}

fn make_offer(runtime: ControlRuntimeId, offer_byte: u8, leaf_byte: u8) -> PairingOffer {
    PairingOffer {
        offer_id: OfferId::from_bytes([offer_byte; 16]),
        instance_id: runtime.instance_id,
        epoch: runtime.epoch,
        client_ca_der: vec![0x30, 0x82, 0x01, offer_byte.max(1)],
        client_leaf_sha256: CertFingerprint::from_bytes([leaf_byte; 32]),
    }
}

fn peer_from_offer(offer: &PairingOffer) -> VerifiedPeerIdentity {
    VerifiedPeerIdentity {
        instance_id: offer.instance_id,
        epoch: offer.epoch,
        client_leaf_sha256: offer.client_leaf_sha256,
    }
}

fn target_for(ctrl: &ControlRuntime, profile_id: &ProfileId, slot_id: SlotId) -> TargetAddress {
    let rt = ctrl.control_runtime_id();
    TargetAddress {
        instance_id: rt.instance_id,
        epoch: rt.epoch,
        profile_id: profile_id.clone(),
        slot_id,
    }
}

fn public_full_policy() -> SlotAccessPolicy {
    SlotAccessPolicy {
        visibility: SlotVisibility::Public,
        discover: true,
        pair: true,
        inspect: true,
        preview_config: true,
        get_key: true,
        write_credential: true,
        write_config: true,
    }
}

fn start_g18_host(
    initial_ms: u64,
) -> (
    LocalNexusRuntime,
    ControlRuntime,
    Arc<ManualClock>,
    ProfileId,
    RegisteredLocalSetting,
    RegisteredLocalSetting,
    RegisteredLocalSetting,
) {
    let clock = ManualClock::new(initial_ms);
    let (host, ctrl, profile, a, b, local) = start_g18_with_clock(clock.clone());
    (host, ctrl, clock, profile, a, b, local)
}

/// <summary>共用同一组宿主、设置和授权上限，允许在调度取时的确定位置触发停止。</summary>
fn start_g18_with_clock(
    clock: Arc<dyn MonotonicClock>,
) -> (
    LocalNexusRuntime,
    ControlRuntime,
    ProfileId,
    RegisteredLocalSetting,
    RegisteredLocalSetting,
    RegisteredLocalSetting,
) {
    let mut builder = NexusBuilder::new(ApplicationId::new("g18-host").unwrap())
        .display_name(DisplayLabel::new("G18 Overload Host").unwrap())
        .application_version(VersionLabel::new("0.3.0").unwrap())
        .keynexus_sdk_version(VersionLabel::new("0.0.0-g18").unwrap());
    let profile_id = builder
        .register_profile(
            ProfileId::new("main").unwrap(),
            DisplayLabel::new("Main Profile").unwrap(),
        )
        .unwrap();

    let managed_a = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Managed A").unwrap(),
                slot_label: Some(SlotLabel::new("managed-a").unwrap()),
                binding: make_binding(0x11, "https://api-a.example.test/v1"),
                access_policy: public_full_policy(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("gpt-g18-a").unwrap(),
                    label: DisplayLabel::new("Model A").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let managed_b = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Managed B").unwrap(),
                slot_label: Some(SlotLabel::new("managed-b").unwrap()),
                binding: make_binding(0x22, "https://api-b.example.test/v1"),
                access_policy: public_full_policy(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("gpt-g18-b").unwrap(),
                    label: DisplayLabel::new("Model B").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let local_only = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Independent Local").unwrap(),
                slot_label: Some(SlotLabel::new("local-only").unwrap()),
                binding: make_binding(0x33, "https://local.example.test/v1"),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("local-g18").unwrap(),
                    label: DisplayLabel::new("Local Model").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let started = builder.start_local().unwrap();
    let ctrl = started
        .runtime
        .start_control(ControlStartConfig {
            clock,
            server_ca_der: vec![0x30, 0x82, 0x01, 0x05],
            server_leaf_sha256: CertFingerprint::from_bytes([0xf1; 32]),
            registry_label: Some(DisplayLabel::new("G18 Host").unwrap()),
        })
        .unwrap();
    ctrl.mark_listener_ready(ctrl.control_runtime_id()).unwrap();
    (
        started.runtime,
        ctrl,
        profile_id,
        managed_a,
        managed_b,
        local_only,
    )
}

fn approve_grant(
    ctrl: &ControlRuntime,
    profile_id: &ProfileId,
    slot_id: SlotId,
    seed: u8,
    caps: GrantCapabilities,
) -> (GrantId, PairingOffer) {
    let offer = make_offer(ctrl.control_runtime_id(), seed, seed);
    let pending = ctrl
        .import_pairing_offer(
            profile_id,
            slot_id,
            offer.clone(),
            caps,
            600_000,
            Some(make_disclosure("api.example.test")),
        )
        .unwrap();
    let (_slot_rev, material) = ctrl.approve_grant(&pending).unwrap();
    (material.approval.grant_id, offer)
}

fn bind_grant(
    ctrl: &ControlRuntime,
    profile_id: &ProfileId,
    slot_id: SlotId,
    grant_id: GrantId,
    offer: &PairingOffer,
) -> Result<u64, NexusError> {
    let conn = ctrl.accept_connection()?;
    let target = target_for(ctrl, profile_id, slot_id);
    match ctrl.bind_target(conn, Some(peer_from_offer(offer)), target, grant_id) {
        Ok(()) => Ok(conn),
        Err(err) => Err(err),
    }
}

#[test]
fn g18_prebind_and_bound_pool_exhaustion_isolates_ready_grants_and_preserves_authority() {
    let (runtime, ctrl, _clock, profile_id, managed_a, managed_b, _local_only) =
        start_g18_host(1_000);
    let caps = GrantCapabilities {
        inspect: true,
        write: true,
        renew: true,
        get_key: false,
        preview_config: false,
        edit_own_settings: false,
    };

    // Approve and bind 12 grants across two slots (6 each) to saturate MAX_BOUND_CONNECTIONS (12).
    let mut bound = Vec::new();
    for idx in 0..MAX_BOUND_CONNECTIONS {
        let slot_id = if idx < 6 {
            managed_a.slot_id
        } else {
            managed_b.slot_id
        };
        let seed = (idx as u8) + 1;
        let (grant_id, offer) = approve_grant(&ctrl, &profile_id, slot_id, seed, caps);
        let conn = bind_grant(&ctrl, &profile_id, slot_id, grant_id, &offer).unwrap();
        bound.push((slot_id, grant_id, offer, conn));
    }
    assert_eq!(ctrl.bound_connection_count(), MAX_BOUND_CONNECTIONS);

    // 13th grant is approved on managed_a (7th grant on slot <= MAX_GRANTS_PER_SLOT=8),
    // but binding fails with Busy because the 12-slot bound pool is full.
    let (extra_grant, extra_offer) = approve_grant(&ctrl, &profile_id, managed_a.slot_id, 50, caps);
    let err = bind_grant(
        &ctrl,
        &profile_id,
        managed_a.slot_id,
        extra_grant,
        &extra_offer,
    )
    .unwrap_err();
    assert_eq!(err, NexusError::Busy);
    // Grant is NOT revoked by bound pool saturation.
    let grants_a = runtime
        .local_admin(managed_a.slot_id)
        .unwrap()
        .list_grants()
        .unwrap();
    assert!(grants_a.iter().any(|g| g.grant_id == extra_grant));

    // Duplicate connection attempt for an already-bound grant returns Busy without evicting it.
    let (first_slot, first_grant, ref first_offer, first_conn) = bound[0];
    assert_eq!(
        bind_grant(&ctrl, &profile_id, first_slot, first_grant, first_offer).unwrap_err(),
        NexusError::Busy
    );
    let target0 = target_for(&ctrl, &profile_id, first_slot);
    assert!(ctrl.get_slot(first_conn, &target0, first_grant).is_ok());

    // Saturate the 4-slot pre-binding pool completely.
    let mut prebinds = Vec::new();
    for _ in 0..MAX_PREBIND_CONNECTIONS {
        prebinds.push(ctrl.accept_connection().unwrap());
    }
    assert_eq!(ctrl.prebind_connection_count(), MAX_PREBIND_CONNECTIONS);
    assert_eq!(
        ctrl.accept_connection().unwrap_err(),
        NexusError::ConnectionClosed
    );

    // Pre-binding saturation MUST NOT block already-bound grants from querying or writing.
    let admin_a = runtime.local_admin(managed_a.slot_id).unwrap();
    let rev = admin_a.snapshot().unwrap().rev;
    let rev = admin_a.allow_external(rev).unwrap();
    for (slot_id, grant_id, _, conn) in &bound {
        let target = target_for(&ctrl, &profile_id, *slot_id);
        let snap = ctrl.get_slot(*conn, &target, *grant_id).unwrap();
        assert_eq!(snap.slot_id, *slot_id);
    }
    let acq = ctrl
        .acquire(
            first_conn,
            &target0,
            first_grant,
            1,
            rev,
            AcquireMode::Unleased,
            60_000,
            SecretInput::from_bytes(b"kf-g18-key-under-prebind-pressure").unwrap(),
            Some(10_000),
        )
        .unwrap();
    assert!(matches!(
        acq,
        OperationQueryResult::Complete {
            outcome: OperationOutcome::Acquire { .. },
            ..
        }
    ));

    // Releasing one pre-binding and one bound connection lets the 13th grant bind immediately.
    ctrl.disconnect(prebinds.pop().unwrap());
    ctrl.disconnect(bound[11].3);
    let extra_conn = bind_grant(
        &ctrl,
        &profile_id,
        managed_a.slot_id,
        extra_grant,
        &extra_offer,
    )
    .unwrap();
    assert!(ctrl.get_slot(extra_conn, &target0, extra_grant).is_ok());

    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
}

#[test]
fn g18_fair_round_robin_scheduler_prevents_starvation_under_noisy_polling_and_full_receipt_pool() {
    let (runtime, ctrl, _clock, profile_id, managed_a, _managed_b, _local_only) =
        start_g18_host(5_000);
    let caps = GrantCapabilities {
        inspect: true,
        write: true,
        renew: true,
        get_key: false,
        preview_config: false,
        edit_own_settings: false,
    };

    let (grant_a, offer_a) = approve_grant(&ctrl, &profile_id, managed_a.slot_id, 1, caps);
    let (grant_b, offer_b) = approve_grant(&ctrl, &profile_id, managed_a.slot_id, 2, caps);
    let (grant_c, offer_c) = approve_grant(&ctrl, &profile_id, managed_a.slot_id, 3, caps);

    let conn_a = bind_grant(&ctrl, &profile_id, managed_a.slot_id, grant_a, &offer_a).unwrap();
    let conn_b = bind_grant(&ctrl, &profile_id, managed_a.slot_id, grant_b, &offer_b).unwrap();
    let conn_c = bind_grant(&ctrl, &profile_id, managed_a.slot_id, grant_c, &offer_c).unwrap();
    let target = target_for(&ctrl, &profile_id, managed_a.slot_id);

    let admin_a = runtime.local_admin(managed_a.slot_id).unwrap();
    let rev = admin_a.snapshot().unwrap().rev;
    let mut rev = admin_a.allow_external(rev).unwrap();

    // Fill grant A's 8-entry receipt pool completely using 1 Acquire + 7 Renews.
    let res = ctrl
        .acquire(
            conn_a,
            &target,
            grant_a,
            1,
            rev,
            AcquireMode::Unleased,
            60_000,
            SecretInput::from_bytes(b"kf-g18-grant-a-seed-key").unwrap(),
            Some(20_000),
        )
        .unwrap();
    let lease_a = match res {
        OperationQueryResult::Complete {
            outcome: OperationOutcome::Acquire { lease_id, rev: r },
            ..
        } => {
            rev = r;
            lease_id
        }
        other => panic!("unexpected acquire result: {other:?}"),
    };
    for seq in 2..=(MAX_RECEIPTS_PER_GRANT as u64) {
        let renew = ctrl
            .renew(
                conn_a,
                &target,
                grant_a,
                seq,
                rev,
                lease_a,
                60_000 + (seq as u32) * 1_000,
                Some(20_000),
            )
            .unwrap();
        match renew {
            OperationQueryResult::Complete {
                outcome: OperationOutcome::Renew { rev: r, .. },
                ..
            } => rev = r,
            other => panic!("unexpected renew result: {other:?}"),
        }
    }
    // 9th write from grant A returns Busy and MUST NOT consume seq=9.
    assert_eq!(
        ctrl.renew(
            conn_a,
            &target,
            grant_a,
            (MAX_RECEIPTS_PER_GRANT as u64) + 1,
            rev,
            lease_a,
            60_000,
            Some(20_000),
        )
        .unwrap_err(),
        NexusError::Busy
    );
    assert_eq!(
        ctrl.get_operation(
            conn_a,
            &target,
            grant_a,
            (MAX_RECEIPTS_PER_GRANT as u64) + 1,
        )
        .unwrap(),
        OperationQueryResult::NotSeen {
            seq: (MAX_RECEIPTS_PER_GRANT as u64) + 1,
        }
    );

    // Verify per-connection single in-flight request guard enforcement.
    let guard_a = ctrl
        .begin_bound_request(conn_a, target.clone(), grant_a, Some(20_000))
        .unwrap();
    assert_eq!(ctrl.in_flight_bound_request_count(), 1);
    assert_eq!(
        ctrl.begin_bound_request(conn_a, target.clone(), grant_a, Some(20_000))
            .err(),
        Some(NexusError::Busy)
    );
    // Another bound connection (B) is unaffected.
    let guard_b = ctrl
        .begin_bound_request(conn_b, target.clone(), grant_b, Some(20_000))
        .unwrap();
    assert_eq!(ctrl.in_flight_bound_request_count(), 2);
    guard_a.finish();
    guard_b.finish();
    assert_eq!(ctrl.in_flight_bound_request_count(), 0);

    // Run ControlFairScheduler: A continuously re-enqueues noisy polls/busy writes immediately
    // after each turn, while B and C perform queries and writes.
    #[derive(Debug)]
    enum Job {
        PollA,
        ReplaceB,
        PollC,
    }

    let mut sched = ControlFairScheduler::new();
    sched
        .enqueue(
            &ctrl,
            conn_a,
            target.clone(),
            grant_a,
            Some(20_000),
            Job::PollA,
        )
        .unwrap();
    // Duplicate enqueue for the same grant/connection while already queued is rejected with Busy.
    assert_eq!(
        sched
            .enqueue(
                &ctrl,
                conn_a,
                target.clone(),
                grant_a,
                Some(20_000),
                Job::PollA
            )
            .unwrap_err(),
        NexusError::Busy
    );
    sched
        .enqueue(
            &ctrl,
            conn_b,
            target.clone(),
            grant_b,
            Some(20_000),
            Job::ReplaceB,
        )
        .unwrap();
    sched
        .enqueue(
            &ctrl,
            conn_c,
            target.clone(),
            grant_c,
            Some(20_000),
            Job::PollC,
        )
        .unwrap();

    let mut order = Vec::new();
    let mut b_seq = 1u64;
    let mut b_lease = None;
    for _ in 0..9 {
        let (guard, job) = sched.dequeue_next(&ctrl).unwrap().expect("ready request");
        match job {
            Job::PollA => {
                order.push('A');
                let _ = ctrl
                    .get_slot(guard.conn_id(), guard.target(), guard.grant_id())
                    .unwrap();
                guard.finish();
                // Noisy grant A immediately re-enqueues after finishing.
                sched
                    .enqueue(
                        &ctrl,
                        conn_a,
                        target.clone(),
                        grant_a,
                        Some(20_000),
                        Job::PollA,
                    )
                    .unwrap();
            }
            Job::ReplaceB => {
                order.push('B');
                // Grant B succeeds in replacing A's lease, then rotating its own lease,
                // despite A's full receipt pool and continuous polling.
                let key = format!("kf-g18-grant-b-key-{b_seq}");
                if let Some(active_lease) = b_lease {
                    let out = ctrl
                        .rotate(
                            guard.conn_id(),
                            guard.target(),
                            guard.grant_id(),
                            b_seq,
                            rev,
                            active_lease,
                            SecretInput::from_bytes(key.as_bytes()).unwrap(),
                            guard.processing_deadline_ms(),
                        )
                        .unwrap();
                    match out {
                        OperationQueryResult::Complete {
                            outcome: OperationOutcome::Rotate { rev: r },
                            ..
                        } => rev = r,
                        other => panic!("unexpected B rotate: {other:?}"),
                    }
                } else {
                    let out = ctrl
                        .acquire(
                            guard.conn_id(),
                            guard.target(),
                            guard.grant_id(),
                            b_seq,
                            rev,
                            AcquireMode::Replace,
                            60_000,
                            SecretInput::from_bytes(key.as_bytes()).unwrap(),
                            guard.processing_deadline_ms(),
                        )
                        .unwrap();
                    match out {
                        OperationQueryResult::Complete {
                            outcome: OperationOutcome::Acquire { lease_id, rev: r },
                            ..
                        } => {
                            rev = r;
                            b_lease = Some(lease_id);
                        }
                        other => panic!("unexpected B replace: {other:?}"),
                    }
                }
                b_seq += 1;
                guard.finish();
                sched
                    .enqueue(
                        &ctrl,
                        conn_b,
                        target.clone(),
                        grant_b,
                        Some(20_000),
                        Job::ReplaceB,
                    )
                    .unwrap();
            }
            Job::PollC => {
                order.push('C');
                let snap = ctrl
                    .get_slot(guard.conn_id(), guard.target(), guard.grant_id())
                    .unwrap();
                assert_eq!(snap.rev, rev);
                guard.finish();
                sched
                    .enqueue(
                        &ctrl,
                        conn_c,
                        target.clone(),
                        grant_c,
                        Some(20_000),
                        Job::PollC,
                    )
                    .unwrap();
            }
        }
    }

    // Strict per-grant round-robin guarantees exact A, B, C interleaving with zero starvation.
    assert_eq!(order, vec!['A', 'B', 'C', 'A', 'B', 'C', 'A', 'B', 'C']);

    // Disconnecting C drops its queued entry cleanly on rotation without blocking A/B.
    ctrl.disconnect(conn_c);
    let (g1, _) = sched.dequeue_next(&ctrl).unwrap().unwrap();
    assert_eq!(g1.grant_id(), grant_a);
    g1.finish();
    let (g2, _) = sched.dequeue_next(&ctrl).unwrap().unwrap();
    assert_eq!(g2.grant_id(), grant_b);
    g2.finish();
    assert!(sched.dequeue_next(&ctrl).unwrap().is_none());
    assert_eq!(sched.disconnected_dropped_count(), 1);

    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
}

/// 记录双连接池满载、各授权持续就绪时的进程内轮转基线。
#[test]
#[ignore = "手动运行的 Release 性能量测，不使用托管时延作为门槛"]
fn g18_measure_ready_rotation_under_pool_pressure() {
    const ROUNDS: usize = 5;
    const WARMUP_ROTATIONS: usize = 100;
    const MEASURED_ROTATIONS: usize = 2_000;
    let warmup_count = WARMUP_ROTATIONS * MAX_BOUND_CONNECTIONS;
    let sample_count = MEASURED_ROTATIONS * MAX_BOUND_CONNECTIONS;

    println!(
        "G18 · {}/{} · 预绑定 {} · 就绪授权 {} · 每轮预热 {} 次轮转",
        std::env::consts::OS,
        std::env::consts::ARCH,
        MAX_PREBIND_CONNECTIONS,
        MAX_BOUND_CONNECTIONS,
        WARMUP_ROTATIONS,
    );
    println!(
        "| 轮 | 完成数 | 完成/秒 | p50 (μs) | p95 (μs) | p99 (μs) | 最大 (μs) | 每授权完成数（最少–最多） | 最大间隔（其他完成数） |"
    );
    println!("|---:|---:|---:|---:|---:|---:|---:|---:|---:|");

    for round in 1..=ROUNDS {
        let (runtime, ctrl, _clock, profile_id, managed_a, managed_b, _local_only) =
            start_g18_host(1_000);
        let mut scheduler = ControlFairScheduler::new();
        let mut ready = Vec::with_capacity(MAX_BOUND_CONNECTIONS);
        for index in 0..MAX_BOUND_CONNECTIONS {
            let slot_id = if index % 2 == 0 {
                managed_a.slot_id
            } else {
                managed_b.slot_id
            };
            let (grant_id, offer) = approve_grant(
                &ctrl,
                &profile_id,
                slot_id,
                u8::try_from(index + 1).unwrap(),
                GrantCapabilities {
                    inspect: true,
                    write: false,
                    renew: false,
                    get_key: false,
                    preview_config: false,
                    edit_own_settings: false,
                },
            );
            let conn_id = bind_grant(&ctrl, &profile_id, slot_id, grant_id, &offer).unwrap();
            ready.push((conn_id, target_for(&ctrl, &profile_id, slot_id), grant_id));
        }
        for _ in 0..MAX_PREBIND_CONNECTIONS {
            ctrl.accept_connection().unwrap();
        }
        assert_eq!(ctrl.prebind_connection_count(), MAX_PREBIND_CONNECTIONS);
        assert_eq!(ctrl.bound_connection_count(), MAX_BOUND_CONNECTIONS);
        let enqueue = |scheduler: &mut ControlFairScheduler<(usize, Instant)>, index: usize| {
            let (conn_id, target, grant_id) = &ready[index];
            scheduler
                .enqueue(
                    &ctrl,
                    *conn_id,
                    target.clone(),
                    *grant_id,
                    None,
                    (index, Instant::now()),
                )
                .unwrap();
        };
        for index in 0..ready.len() {
            enqueue(&mut scheduler, index);
        }

        let mut samples = Vec::with_capacity(sample_count);
        let mut completions = [0; MAX_BOUND_CONNECTIONS];
        let mut last_completion = [None; MAX_BOUND_CONNECTIONS];
        let mut max_gap = 0;
        let mut measurement_started = None;
        for turn in 0..(warmup_count + sample_count) {
            if turn == warmup_count {
                measurement_started = Some(Instant::now());
            }
            let (guard, (index, enqueued)) = scheduler.dequeue_next(&ctrl).unwrap().unwrap();
            let (_, target, grant_id) = &ready[index];
            assert_eq!(index, turn % ready.len());
            assert_eq!(guard.grant_id(), *grant_id);
            assert_eq!(
                ctrl.get_slot(guard.conn_id(), guard.target(), guard.grant_id())
                    .unwrap()
                    .slot_id,
                target.slot_id,
            );
            guard.finish();
            if turn >= warmup_count {
                samples.push(enqueued.elapsed());
                completions[index] += 1;
                if let Some(previous) = last_completion[index].replace(turn) {
                    max_gap = max_gap.max(turn - previous - 1);
                }
            }
            enqueue(&mut scheduler, index);
        }
        let measurement_time = measurement_started.unwrap().elapsed().as_secs_f64();
        assert!(measurement_time > 0.0);
        assert_eq!(samples.len(), sample_count);
        assert_eq!(completions, [MEASURED_ROTATIONS; MAX_BOUND_CONNECTIONS]);
        assert_eq!(max_gap, ready.len() - 1);
        while let Some((guard, _)) = scheduler.dequeue_next(&ctrl).unwrap() {
            guard.finish();
        }
        runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
        samples.sort_unstable();
        let percentile_us = |percent: usize| {
            samples[(percent * samples.len()).div_ceil(100) - 1].as_secs_f64() * 1_000_000.0
        };
        println!(
            "| {round} | {} | {:.0} | {:.2} | {:.2} | {:.2} | {:.2} | {}–{} | {max_gap} |",
            samples.len(),
            samples.len() as f64 / measurement_time,
            percentile_us(50),
            percentile_us(95),
            percentile_us(99),
            percentile_us(100),
            completions.iter().min().unwrap(),
            completions.iter().max().unwrap(),
        );
    }
}

/// <summary>峰值对照只跑固定轮数；当前驻留量采样另用分段持续负载。</summary>
enum ResourceMode {
    Baseline,
    FullControl,
    Residency { windows: usize, interval: Duration },
}

/// <summary>只取当前测试进程的驻留量，采样失败时不以零或历史峰值替代。</summary>
fn current_rss_kib() -> u64 {
    let output = std::process::Command::new("/bin/ps")
        .args(["-o", "rss=", "-p"])
        .arg(std::process::id().to_string())
        .output()
        .expect("无法启动 /bin/ps");
    assert!(output.status.success(), "读取当前 RSS 失败");
    let rss = std::str::from_utf8(&output.stdout)
        .unwrap()
        .trim()
        .parse::<u64>()
        .expect("需要一条以 KiB 为单位的 RSS 记录");
    assert!(rss > 0);
    rss
}

/// <summary>建立同样的本地目录，按所选模式观测进程内资源占用和退出。</summary>
fn measure_resource_reference(mode: ResourceMode) {
    const REFERENCE_SCANS: usize = 256;
    let mut builder = NexusBuilder::new(ApplicationId::new("g18-resources").unwrap());
    let profile = builder
        .register_profile(
            ProfileId::new("main").unwrap(),
            DisplayLabel::new("Resource reference").unwrap(),
        )
        .unwrap();
    let mut slots = Vec::with_capacity(MAX_SLOTS_PER_HOST);
    for index in 0..MAX_SLOTS_PER_HOST {
        let setting = builder
            .register_local_setting(
                &profile,
                LocalSettingSpec {
                    label: DisplayLabel::new(format!("Reference {index}")).unwrap(),
                    slot_label: None,
                    binding: make_binding(u8::try_from(index + 1).unwrap(), "https://ref.test/v1"),
                    access_policy: if index == 0 {
                        SlotAccessPolicy::private()
                    } else {
                        public_full_policy()
                    },
                    initial_models: Vec::new(),
                },
            )
            .unwrap();
        slots.push(setting.slot_id);
    }
    let runtime = builder.start_local().unwrap().runtime;
    let local_admin = runtime.local_admin(slots[0]).unwrap();
    let local_snapshot = local_admin.snapshot().unwrap();
    let scan_local = || {
        for slot_id in &slots {
            let snapshot = runtime.local_admin(*slot_id).unwrap().snapshot().unwrap();
            assert_eq!(snapshot.state, SlotStateKind::Blocked);
        }
    };
    let with_control = !matches!(mode, ResourceMode::Baseline);
    let sampling = matches!(mode, ResourceMode::Residency { .. });
    if sampling {
        for _ in 0..REFERENCE_SCANS {
            scan_local();
        }
        println!("本地预热后: {} KiB", current_rss_kib());
    }
    let check_capacity = |control: &ControlRuntime| {
        assert_eq!(control.bound_connection_count(), MAX_BOUND_CONNECTIONS);
        assert_eq!(control.prebind_connection_count(), MAX_PREBIND_CONNECTIONS);
        let mut grant_count = 0;
        for slot_id in &slots {
            grant_count += runtime
                .local_admin(*slot_id)
                .unwrap()
                .list_grants()
                .unwrap()
                .len();
        }
        assert_eq!(grant_count, MAX_GRANTS_PER_INSTANCE);
    };
    let mut bound = Vec::with_capacity(MAX_BOUND_CONNECTIONS);
    let control = if with_control {
        let control = runtime
            .start_control(ControlStartConfig {
                clock: ManualClock::new(1_000),
                server_ca_der: vec![0x30, 0x82, 0x01, 0x05],
                server_leaf_sha256: CertFingerprint::from_bytes([0xf1; 32]),
                registry_label: None,
            })
            .unwrap();
        control
            .mark_listener_ready(control.control_runtime_id())
            .unwrap();
        let managed_slots = &slots[1..];
        for index in 0..MAX_GRANTS_PER_INSTANCE {
            let slot_id = managed_slots[index % managed_slots.len()];
            let (grant, offer) = approve_grant(
                &control,
                &profile,
                slot_id,
                u8::try_from(index + 1).unwrap(),
                GrantCapabilities {
                    inspect: true,
                    write: false,
                    renew: false,
                    get_key: false,
                    preview_config: false,
                    edit_own_settings: false,
                },
            );
            if bound.len() < MAX_BOUND_CONNECTIONS {
                let conn_id = bind_grant(&control, &profile, slot_id, grant, &offer).unwrap();
                bound.push((conn_id, target_for(&control, &profile, slot_id), grant));
            }
        }
        for _ in 0..MAX_PREBIND_CONNECTIONS {
            control.accept_connection().unwrap();
        }
        check_capacity(&control);
        Some(control)
    } else {
        None
    };

    let scan = || {
        scan_local();
        if let Some(control) = &control {
            for (conn_id, target, grant_id) in &bound {
                let snapshot = control.get_slot(*conn_id, target, *grant_id).unwrap();
                assert_eq!(snapshot.slot_id, target.slot_id);
            }
        }
    };
    let scans = if let ResourceMode::Residency { windows, interval } = mode {
        let started = Instant::now();
        let mut previous = started;
        let mut total = 0;
        for window in 1..=windows {
            let start = Instant::now();
            let mut completed = 0;
            let mut max_gap = Duration::ZERO;
            while start.elapsed() < interval {
                scan();
                let now = Instant::now();
                max_gap = max_gap.max(now.duration_since(previous));
                previous = now;
                completed += 1;
                thread::sleep(Duration::from_millis(10));
            }
            assert!(completed > 0);
            total += completed;
            check_capacity(control.as_ref().unwrap());
            let rss = current_rss_kib();
            let sampled = Instant::now();
            max_gap = max_gap.max(sampled.duration_since(previous));
            println!(
                "满载 {window}/{windows} · 累计 {:.3} s · 本段 {completed} 轮 · 最长间隔 {:.3} ms · {rss} KiB",
                sampled.duration_since(started).as_secs_f64(),
                max_gap.as_secs_f64() * 1_000.0,
            );
        }
        total
    } else {
        for _ in 0..REFERENCE_SCANS {
            scan();
        }
        REFERENCE_SCANS
    };
    if let Some(control) = control {
        let started = Instant::now();
        runtime
            .stop_control(ShutdownDeadline::from_millis(2_000))
            .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(control.bound_connection_count(), 0);
        assert_eq!(control.prebind_connection_count(), 0);
        for slot_id in &slots {
            let admin = runtime.local_admin(*slot_id).unwrap();
            assert!(admin.list_grants().unwrap().is_empty());
        }
        let after = local_admin.snapshot().unwrap();
        assert_eq!(after.rev, local_snapshot.rev);
        assert_eq!(after.state, local_snapshot.state);
        println!("控制退场: {:.3} ms", elapsed.as_secs_f64() * 1_000.0);
    }
    let bound_count = bound.len();
    if sampling {
        drop(bound);
        scan_local();
        println!("控制退场并释放连接记录后: {} KiB", current_rss_kib());
    }
    let started = Instant::now();
    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
    let elapsed = started.elapsed();
    println!(
        "{} · 本地槽 {} · 本地读取 {} · 控制读取 {} · 宿主退场: {:.3} ms",
        if with_control {
            "满载控制"
        } else {
            "无控制"
        },
        slots.len(),
        scans * slots.len(),
        scans * bound_count,
        elapsed.as_secs_f64() * 1_000.0,
    );
}

/// <summary>供外部峰值 RSS 工具独立启动的无控制对照。</summary>
#[test]
#[ignore = "手动运行的 Release 资源量测"]
fn g18_measure_resource_baseline() {
    measure_resource_reference(ResourceMode::Baseline);
}

/// <summary>供外部峰值 RSS 工具独立启动的控制满载组。</summary>
#[test]
#[ignore = "手动运行的 Release 资源量测"]
fn g18_measure_resource_full_control() {
    measure_resource_reference(ResourceMode::FullControl);
}

/// <summary>在单独的测试进程内观察满载、停控及宿主对象全部释放后的当前 RSS。</summary>
#[test]
#[ignore = "手动运行的 Release 驻留内存分段采样，需 macOS 或 Linux 的 /bin/ps"]
fn g18_measure_resource_residency() {
    if !matches!(std::env::consts::OS, "macos" | "linux") {
        panic!("当前平台不支持本项 RSS 采样");
    }
    let (windows, seconds) = match std::env::var("KEYNEXUS_G18_RSS") {
        Err(std::env::VarError::NotPresent) => (5, 1),
        Ok(value) if value == "hour" => (60, 60),
        _ => panic!("KEYNEXUS_G18_RSS 只接受 hour；短测请移除此变量"),
    };
    measure_resource_reference(ResourceMode::Residency {
        windows,
        interval: Duration::from_secs(seconds),
    });
    println!("宿主释放后: {} KiB", current_rss_kib());
    thread::sleep(Duration::from_secs(5));
    println!("宿主释放并等待 5 s 后: {} KiB", current_rss_kib());
}

#[test]
fn g18_server_processing_deadline_preserves_seq_and_post_accept_lost_reply_recovers() {
    let (runtime, ctrl, clock, profile_id, managed_a, _managed_b, _local_only) =
        start_g18_host(10_000);
    let caps = GrantCapabilities {
        inspect: true,
        write: true,
        renew: true,
        get_key: false,
        preview_config: false,
        edit_own_settings: false,
    };

    let (grant_id, offer) = approve_grant(&ctrl, &profile_id, managed_a.slot_id, 11, caps);
    let conn1 = bind_grant(&ctrl, &profile_id, managed_a.slot_id, grant_id, &offer).unwrap();
    let target = target_for(&ctrl, &profile_id, managed_a.slot_id);

    let admin_a = runtime.local_admin(managed_a.slot_id).unwrap();
    let rev = admin_a.snapshot().unwrap().rev;
    let rev = admin_a.allow_external(rev).unwrap();

    // Enqueue a write with server processing deadline = 10_500 ms.
    let mut sched = ControlFairScheduler::new();
    sched
        .enqueue(
            &ctrl,
            conn1,
            target.clone(),
            grant_id,
            Some(10_500),
            "seq1-write",
        )
        .unwrap();

    // Advance conservative clock upper bound to exactly 10_500 ms (deadline reached).
    clock.set_interval(10_490, 10_500).unwrap();
    assert!(sched.dequeue_next(&ctrl).unwrap().is_none());
    assert_eq!(sched.expired_dropped_count(), 1);

    // Direct call at exact deadline boundary also rejects with Busy and preserves seq=1.
    assert_eq!(
        ctrl.acquire(
            conn1,
            &target,
            grant_id,
            1,
            rev,
            AcquireMode::Unleased,
            60_000,
            SecretInput::from_bytes(b"kf-g18-expired-write-key").unwrap(),
            Some(10_500),
        )
        .unwrap_err(),
        NexusError::Busy
    );
    assert_eq!(
        ctrl.get_operation(conn1, &target, grant_id, 1).unwrap(),
        OperationQueryResult::NotSeen { seq: 1 }
    );

    // Because seq=1 was never accepted, retrying seq=1 with a fresh deadline and DIFFERENT key succeeds!
    let acq = ctrl
        .acquire(
            conn1,
            &target,
            grant_id,
            1,
            rev,
            AcquireMode::Unleased,
            60_000,
            SecretInput::from_bytes(b"kf-g18-fresh-seq1-key").unwrap(),
            Some(12_000),
        )
        .unwrap();
    let (lease_id, rev2) = match acq {
        OperationQueryResult::Complete {
            outcome: OperationOutcome::Acquire { lease_id, rev },
            ..
        } => (lease_id, rev),
        other => panic!("expected Acquire outcome, got {other:?}"),
    };

    // Now accept seq=2 BEFORE deadline (latest = 10_500 < 12_000), then simulate lost reply + reconnect.
    let accepted = ctrl
        .rotate(
            conn1,
            &target,
            grant_id,
            2,
            rev2,
            lease_id,
            SecretInput::from_bytes(b"kf-g18-rotated-seq2-key").unwrap(),
            Some(12_000),
        )
        .unwrap();
    assert!(matches!(
        accepted,
        OperationQueryResult::Complete {
            outcome: OperationOutcome::Rotate { .. },
            ..
        }
    ));
    // Simulate transport drop before client received reply.
    ctrl.disconnect(conn1);

    // Reconnect and recover seq=2 via GetOperation; identical retry returns same receipt;
    // mutated retry returns SeqReuse.
    let conn2 = bind_grant(&ctrl, &profile_id, managed_a.slot_id, grant_id, &offer).unwrap();
    let recovered = ctrl.get_operation(conn2, &target, grant_id, 2).unwrap();
    assert_eq!(recovered, accepted);

    let idempotent = ctrl
        .rotate(
            conn2,
            &target,
            grant_id,
            2,
            rev2,
            lease_id,
            SecretInput::from_bytes(b"kf-g18-rotated-seq2-key").unwrap(),
            Some(12_000),
        )
        .unwrap();
    assert_eq!(idempotent, accepted);

    assert_eq!(
        ctrl.rotate(
            conn2,
            &target,
            grant_id,
            2,
            rev2,
            lease_id,
            SecretInput::from_bytes(b"kf-g18-mutated-seq2-key").unwrap(),
            Some(12_000),
        )
        .unwrap_err(),
        NexusError::SeqReuse
    );

    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
}

#[test]
fn g18_local_emergency_block_and_disarm_and_independent_local_admission_succeed_under_control_overload()
 {
    let (runtime, ctrl, _clock, profile_id, managed_a, _managed_b, local_only) =
        start_g18_host(20_000);
    let caps = GrantCapabilities {
        inspect: true,
        write: true,
        renew: true,
        get_key: true,
        preview_config: false,
        edit_own_settings: false,
    };

    // Provision independent local slot key.
    let local_admin = runtime.local_admin(local_only.slot_id).unwrap();
    let local_rev = local_admin.snapshot().unwrap().rev;
    local_admin
        .set_local(
            local_rev,
            SecretInput::from_bytes(b"kf-g18-independent-local-key").unwrap(),
        )
        .unwrap();
    let local_admitter = runtime.request_admitter(local_only.slot_id).unwrap();

    // Provision managed slot with active external lease.
    let managed_admin = runtime.local_admin(managed_a.slot_id).unwrap();
    let (grant_id, offer) = approve_grant(&ctrl, &profile_id, managed_a.slot_id, 21, caps);
    let conn = bind_grant(&ctrl, &profile_id, managed_a.slot_id, grant_id, &offer).unwrap();
    let target = target_for(&ctrl, &profile_id, managed_a.slot_id);

    let mrev = managed_admin.snapshot().unwrap().rev;
    let mrev = managed_admin.allow_external(mrev).unwrap();
    ctrl.acquire(
        conn,
        &target,
        grant_id,
        1,
        mrev,
        AcquireMode::Unleased,
        60_000,
        SecretInput::from_bytes(b"kf-g18-leased-secret-before-disarm").unwrap(),
        Some(40_000),
    )
    .unwrap();

    // Select managed_a so we can test dispatch admission before and after emergency disarm.
    let sel_rev = runtime
        .selection_snapshot(&profile_id)
        .unwrap()
        .selection_rev;
    runtime
        .confirm_selection(
            sel_rev,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: managed_a.setting_id,
                model_entry_id: Some(managed_a.model_entry_ids[0]),
                operation: OperationKind::OpenAiChatCompletions,
            },
        )
        .unwrap();

    // Fill the 128-entry GetKey audit pool so external GetKey is saturated (Busy without consuming approval).
    let snap_managed = managed_admin.snapshot().unwrap();
    let cred_rev = snap_managed.credential_rev.unwrap();
    for _ in 0..MAX_KEY_READ_AUDIT_EVENTS {
        let token = ctrl
            .approve_key_read(
                &profile_id,
                managed_a.slot_id,
                grant_id,
                snap_managed.policy_rev,
                cred_rev,
            )
            .unwrap();
        let mut prepared = ctrl
            .commit_get_key(conn, &target, grant_id, token.read_id, cred_rev)
            .unwrap();
        let mut reveal = RevealBuffer::<MAX_API_KEY_LEN>::new();
        ctrl.handoff_get_key(&target, &mut prepared, &mut reveal)
            .unwrap();
        reveal.clear();
    }
    let extra_token = ctrl
        .approve_key_read(
            &profile_id,
            managed_a.slot_id,
            grant_id,
            snap_managed.policy_rev,
            cred_rev,
        )
        .unwrap();
    assert_eq!(
        ctrl.commit_get_key(conn, &target, grant_id, extra_token.read_id, cred_rev)
            .err(),
        Some(NexusError::Busy)
    );

    // Saturate all 4 pre-binding slots to simulate handshake flood.
    let mut prebinds = Vec::new();
    for _ in 0..MAX_PREBIND_CONNECTIONS {
        prebinds.push(ctrl.accept_connection().unwrap());
    }

    // Spawn 4 background threads hammering control GetSlot and accept_connection under overload.
    let stop_flag = Arc::new(AtomicBool::new(false));
    let start_barrier = Arc::new(Barrier::new(5));
    let poll_ops = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();
    for _ in 0..4 {
        let ctrl_c = ctrl.clone();
        let target_c = target.clone();
        let stop_c = Arc::clone(&stop_flag);
        let barrier_c = Arc::clone(&start_barrier);
        let ops_c = Arc::clone(&poll_ops);
        workers.push(thread::spawn(move || {
            barrier_c.wait();
            while !stop_c.load(Ordering::Acquire) {
                let _ = ctrl_c.accept_connection();
                let _ = ctrl_c.get_slot(conn, &target_c, grant_id);
                ops_c.fetch_add(1, Ordering::Release);
            }
        }));
    }

    start_barrier.wait();
    // Ensure background overload threads are actively hammering control before testing local paths.
    while poll_ops.load(Ordering::Acquire) == 0 {
        thread::yield_now();
    }

    // While control is overloaded, independent local admission succeeds repeatedly.
    let local_dest = keynexus_core::VerifiedDestinationRef {
        host_run_id: runtime.host_run_id(),
        slot_id: local_only.slot_id,
        binding_id: local_admitter.binding_id(),
    };
    let mut auth_buf = AuthBuffer::<MAX_API_KEY_LEN>::new();
    for _ in 0..32 {
        let rec = local_admitter
            .admit_auth_into(local_dest, &mut auth_buf)
            .unwrap();
        assert_eq!(rec.len, b"kf-g18-independent-local-key".len());
        assert_eq!(auth_buf.as_bytes(), b"kf-g18-independent-local-key");
        auth_buf.clear();
    }

    // Prepare a managed dispatch right before emergency disarm, then submit BlockAndDisarm.
    let prepared_before = runtime.prepare_selected_dispatch(&profile_id).unwrap();

    // Emergency BlockAndDisarm commits immediately without waiting on control overload or audit pool.
    let disarmed_rev = managed_admin.block_and_disarm().unwrap();
    assert!(disarmed_rev > mrev);
    let snap_after = managed_admin.snapshot().unwrap();
    assert_eq!(snap_after.state, SlotStateKind::Blocked);
    assert!(managed_admin.list_grants().unwrap().is_empty());

    // Previously prepared attempt MUST fail admission after BlockAndDisarm and leave buffer empty.
    let vconn = VerifiedConnection::verify_with_egress_policy(
        &prepared_before,
        &crate::egress::synthetic_direct(
            &CanonicalDestination::parse_https("https://api-a.example.test/v1").unwrap(),
            "api-a.example.test",
        ),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let err = runtime
        .admit_prepared_auth_into(&prepared_before, &vconn, &mut auth_buf)
        .unwrap_err();
    assert_eq!(err, NexusError::NoCurrentValue);
    assert!(auth_buf.is_empty());
    drop(prepared_before);

    stop_flag.store(true, Ordering::Release);
    for w in workers {
        w.join().unwrap();
    }
    assert!(poll_ops.load(Ordering::Acquire) > 0);
    for c in prebinds {
        ctrl.disconnect(c);
    }

    // Independent local slot remains operational even after managed slot disarm and control stop.
    runtime
        .stop_control(ShutdownDeadline::from_millis(2_000))
        .unwrap();
    let rec = local_admitter
        .admit_auth_into(local_dest, &mut auth_buf)
        .unwrap();
    assert_eq!(rec.len, b"kf-g18-independent-local-key".len());
    auth_buf.clear();

    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
}

#[test]
fn g18_scheduler_prunes_reconnected_grant_and_preserves_queue_on_clock_fault() {
    let (runtime, ctrl, clock, profile_id, managed_a, _managed_b, _local_only) =
        start_g18_host(10_000);
    let caps = GrantCapabilities {
        inspect: true,
        write: true,
        renew: true,
        get_key: false,
        preview_config: false,
        edit_own_settings: false,
    };
    let target = target_for(&ctrl, &profile_id, managed_a.slot_id);
    let (grant_a, offer_a) = approve_grant(&ctrl, &profile_id, managed_a.slot_id, 41, caps);
    let conn_a1 = bind_grant(&ctrl, &profile_id, managed_a.slot_id, grant_a, &offer_a).unwrap();

    let mut sched = ControlFairScheduler::new();
    sched
        .enqueue(
            &ctrl,
            conn_a1,
            target.clone(),
            grant_a,
            Some(20_000),
            "stale-conn-job",
        )
        .unwrap();
    assert_eq!(sched.pending_len(), 1);

    // Disconnect conn_a1 and reconnect grant_a on a new conn_a2 without calling cancel_connection.
    // Enqueuing on conn_a2 must prune the stale conn_a1 entry instead of wedging grant_a with Busy.
    ctrl.disconnect(conn_a1);
    let conn_a2 = bind_grant(&ctrl, &profile_id, managed_a.slot_id, grant_a, &offer_a).unwrap();
    sched
        .enqueue(
            &ctrl,
            conn_a2,
            target.clone(),
            grant_a,
            Some(20_000),
            "fresh-conn-job",
        )
        .unwrap();
    assert_eq!(sched.disconnected_dropped_count(), 1);
    assert_eq!(sched.pending_len(), 1);

    // A clock fault during dequeue_next must return ClockFault without losing the queued payload.
    clock.set_faulted(true);
    let err = match sched.dequeue_next(&ctrl) {
        Err(err) => err,
        Ok(_) => panic!("expected ClockFault"),
    };
    assert_eq!(err, NexusError::ClockFault);
    assert_eq!(sched.pending_len(), 1);
    assert_eq!(sched.cancel_connection(conn_a2), Some("fresh-conn-job"));
    assert_eq!(sched.pending_len(), 0);

    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
}

/// <summary>只在指定的一次取时执行动作，锁外调用以免展开影响后续断言。</summary>
#[derive(Default)]
struct SchedulerClock(Mutex<Option<Box<dyn FnOnce() + Send>>>);

impl MonotonicClock for SchedulerClock {
    /// <summary>返回有效时间，区分停止、断开和时钟失信的结果。</summary>
    fn sample(&self) -> Result<ClockSample, NexusError> {
        let action = self.0.lock().unwrap().take();
        if let Some(action) = action {
            action();
        }
        Ok(ClockSample::exact(1_000))
    }
}

/// <summary>在已经绑定的合成控制连接上触发调度取时，省去传输和真实计时误差。</summary>
fn with_scheduler_clock(
    test: impl FnOnce(
        Arc<LocalNexusRuntime>,
        ControlRuntime,
        Arc<SchedulerClock>,
        u64,
        TargetAddress,
        GrantId,
    ),
) {
    let clock = Arc::new(SchedulerClock::default());
    let (host, ctrl, profile, a, _, _) = start_g18_with_clock(clock.clone());
    let host = Arc::new(host);
    let (grant, offer) = approve_grant(
        &ctrl,
        &profile,
        a.slot_id,
        61,
        GrantCapabilities {
            inspect: true,
            ..GrantCapabilities::empty()
        },
    );
    let conn = bind_grant(&ctrl, &profile, a.slot_id, grant, &offer).unwrap();
    let target = target_for(&ctrl, &profile, a.slot_id);
    test(host.clone(), ctrl.clone(), clock, conn, target, grant);
    assert_eq!(ctrl.in_flight_bound_request_count(), 0);
    host.stop(ShutdownDeadline::from_millis(0)).unwrap();
    assert_eq!(
        (host.active_registrations(), ctrl.active_registrations()),
        (0, 0)
    );
}

/// <summary>取时期间停止不能迟到接纳。两级登记只覆盖执行，不随排队的载荷保留。</summary>
#[test]
fn g18_scheduler_rejects_stop_during_enqueue_and_retains_head_on_dequeue() {
    for stop_host in [false, true] {
        for queued in [false, true] {
            with_scheduler_clock(|host, ctrl, clock, conn, target, grant| {
                let mut queue = ControlFairScheduler::new();
                if queued {
                    queue
                        .enqueue(&ctrl, conn, target.clone(), grant, Some(2_000), 7)
                        .unwrap();
                }
                let baseline = (host.active_registrations(), ctrl.active_registrations());
                let observed = Arc::new(Mutex::new(None));
                let capture = observed.clone();
                let h = host.clone();
                let c = ctrl.clone();
                *clock.0.lock().unwrap() = Some(Box::new(move || {
                    *capture.lock().unwrap() =
                        Some((h.active_registrations(), c.active_registrations()));
                    if stop_host {
                        h.request_stop();
                    } else {
                        c.request_stop();
                    }
                }));
                let result = if queued {
                    queue.dequeue_next(&ctrl).map(drop)
                } else {
                    queue.enqueue(&ctrl, conn, target, grant, Some(2_000), 7)
                };
                assert_eq!(result, Err(NexusError::Unavailable));
                assert_eq!(
                    *observed.lock().unwrap(),
                    Some((baseline.0 + 1, baseline.1 + 1))
                );
                assert_eq!(
                    (host.active_registrations(), ctrl.active_registrations()),
                    baseline
                );
                assert_eq!(queue.cancel_connection(conn), queued.then_some(7));
                assert_eq!(queue.expired_dropped_count(), 0);
                assert_eq!(queue.disconnected_dropped_count(), 0);
            });
        }
    }
}

/// <summary>时钟在协调锁外断开连接后，即使返回正常读数也不能为旧连接发布请求。</summary>
#[test]
fn g18_scheduler_rechecks_binding_after_clock_callback() {
    with_scheduler_clock(|_, ctrl, clock, conn, target, grant| {
        let mut queue = ControlFairScheduler::new();
        let c = ctrl.clone();
        *clock.0.lock().unwrap() = Some(Box::new(move || c.disconnect(conn)));
        assert_eq!(
            queue.enqueue(&ctrl, conn, target, grant, Some(2_000), 42),
            Err(NexusError::Forbidden)
        );
        assert_eq!(queue.pending_len(), 0);
    });
}

/// <summary>调度取时异常展开封闭本控制期。调用者仍可取回原载荷一次，无丢失或重复交付。</summary>
#[test]
fn g18_scheduler_keeps_payload_on_clock_unwind() {
    with_scheduler_clock(|_, ctrl, clock, conn, target, grant| {
        let mut queue = ControlFairScheduler::new();
        let payload = Arc::new(());
        queue
            .enqueue(&ctrl, conn, target, grant, Some(2_000), payload.clone())
            .unwrap();
        *clock.0.lock().unwrap() = Some(Box::new(|| panic!("合成调度时钟异常")));
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| queue.dequeue_next(&ctrl)));
        assert!(result.is_err());
        assert_eq!(queue.pending_len(), 1);
        assert_eq!(
            queue.dequeue_next(&ctrl).err(),
            Some(NexusError::ClockFault)
        );
        assert!(Arc::ptr_eq(
            &queue.cancel_connection(conn).unwrap(),
            &payload
        ));
        assert!(queue.cancel_connection(conn).is_none());
        assert_eq!(Arc::strong_count(&payload), 1);
    });
}

/// <summary>挂住调度取时，另一线程不能提前完成停止。回调退出后无需先取消队列即可排空。</summary>
#[test]
fn g18_scheduler_clock_blocks_shutdown_until_return() {
    use keynexus_types::RuntimeLifecycleState;
    use std::sync::mpsc::sync_channel;

    for stop_host in [false, true] {
        with_scheduler_clock(|host, ctrl, clock, conn, target, grant| {
            let mut queue = ControlFairScheduler::new();
            queue
                .enqueue(&ctrl, conn, target, grant, Some(2_000), 7)
                .unwrap();
            let (entered, started) = sync_channel(1);
            let (release, wait) = sync_channel(1);
            let timeout = Duration::from_secs(10);
            *clock.0.lock().unwrap() = Some(Box::new(move || {
                entered.send(()).unwrap();
                wait.recv_timeout(timeout).unwrap();
            }));
            thread::scope(|scope| {
                let caller = scope.spawn(|| queue.dequeue_next(&ctrl).map(drop));
                started.recv_timeout(timeout).unwrap();
                let now = ShutdownDeadline::from_millis(0);
                let stop = || {
                    if stop_host {
                        host.stop(now)
                    } else {
                        ctrl.stop(now)
                    }
                };
                let first_stop = stop();
                let during = ctrl.lifecycle_state();
                release.send(()).unwrap();
                let result = caller.join().unwrap();
                assert_eq!(first_stop, Err(NexusError::ShutdownTimeout));
                assert_eq!(during, RuntimeLifecycleState::Draining);
                assert_eq!(result, Err(NexusError::Unavailable));
                stop().unwrap();
                assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Stopped);
            });
            assert_eq!(queue.cancel_connection(conn), Some(7));
        });
    }
}
