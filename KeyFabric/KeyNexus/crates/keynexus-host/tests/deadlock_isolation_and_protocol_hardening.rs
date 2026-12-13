#![forbid(unsafe_code)]
#![cfg(feature = "control")]

//! Regression tests for A-track deadlock removal, 64+64 registration pool isolation,
//! zero-premature-ID-burn error priorities, local reveal 4096B invariant, lazy connection
//! reaping, clock-overflow latching, GetKey Priority-5 deadlines, wire `id` monotonicity
//! after `FORBIDDEN`, expired `RemoveModel` retries, and `BindingConfirmation` bounds.

use std::sync::{Arc, Barrier};
use std::thread;

use keynexus_core::{ControlClockGuard, ManualClock, RevealBuffer, RuntimeGate, SecretInput};
use keynexus_host::{
    BindingDisclosureSpec, ControlStartConfig, LocalNexusRuntime, LocalSettingSpec, ModelSpec,
    NexusBuilder, WireDispatchAction, encode_binding_confirmation_json,
};
use keynexus_types::limits::{
    CONTROL_BOUND_IDLE_TIMEOUT_MS, CONTROL_PREBIND_TIMEOUT_MS, MAX_API_KEY_LEN,
    MAX_PREBIND_CONNECTIONS, OPERATION_RETENTION_MS,
};
use keynexus_types::{
    AcquireMode, AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingConfirmation,
    BindingId, CanonicalDestination, CertFingerprint, ControlRuntimeId, DisplayLabel, EndpointId,
    GrantCapabilities, GrantId, ModelEntryId, NexusError, OfferId, OperationKind, OperationOutcome,
    OperationQueryResult, OwnerId, PairingOffer, ProbeKind, ProfileId, ProviderBinding, ProviderId,
    ProviderModelId, SettingChange, SlotAccessPolicy, SlotId, SlotVisibility, TargetAddress,
    TlsBoundary, VerifiedPeerIdentity,
};

fn public_full_policy() -> SlotAccessPolicy {
    SlotAccessPolicy {
        visibility: SlotVisibility::Public,
        discover: true,
        pair: true,
        inspect: true,
        write_credential: true,
        get_key: true,
        preview_config: true,
        write_config: true,
    }
}

fn make_binding(seed: u8, url: &str) -> ProviderBinding {
    ProviderBinding {
        binding_id: BindingId::from_bytes([seed; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("api").unwrap(),
        destination: CanonicalDestination::parse_https(url).unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
    }
}

fn start_host_and_control(
    initial_ms: u64,
    policy: SlotAccessPolicy,
) -> (
    Arc<LocalNexusRuntime>,
    keynexus_host::ControlRuntime,
    Arc<ManualClock>,
    ProfileId,
    keynexus_host::RegisteredLocalSetting,
) {
    let profile_id = ProfileId::new("default").unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("app.hardening").unwrap());
    builder
        .register_profile(profile_id.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();
    let setting = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Managed").unwrap(),
                slot_label: None,
                binding: make_binding(11, "https://api.example.com/v1"),
                access_policy: policy,
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("gpt-4.1").unwrap(),
                    label: DisplayLabel::new("GPT-4.1").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();
    let started = builder.start_local().unwrap();
    let runtime = Arc::new(started.runtime);
    let clock = ManualClock::new(initial_ms);
    let ctrl = runtime
        .start_control(ControlStartConfig {
            clock: clock.clone(),
            server_ca_der: vec![0x30, 0x82, 0x01, 0x0a],
            server_leaf_sha256: CertFingerprint::from_bytes([0xaa; 32]),
            registry_label: None,
        })
        .unwrap();
    ctrl.mark_listener_ready(ctrl.control_runtime_id()).unwrap();
    (runtime, ctrl, clock, profile_id, setting)
}

#[allow(clippy::too_many_arguments)]
fn approve_and_bind(
    ctrl: &keynexus_host::ControlRuntime,
    profile_id: &ProfileId,
    slot_id: SlotId,
    offer_seed: u8,
    leaf_seed: u8,
    caps: GrantCapabilities,
    owner: Option<OwnerId>,
    ttl_ms: u64,
) -> (GrantId, u64, VerifiedPeerIdentity, TargetAddress) {
    let rt_id = ctrl.control_runtime_id();
    let offer = PairingOffer {
        offer_id: OfferId::from_bytes([offer_seed; 16]),
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        client_ca_der: vec![0x30, 0x82, 0x01, offer_seed.max(1)],
        client_leaf_sha256: CertFingerprint::from_bytes([leaf_seed; 32]),
    };
    let disclosure = caps
        .requires_binding_confirmation()
        .then(|| BindingDisclosureSpec {
            audience: "api.example.com".to_string(),
            dialect: ProviderId::new("openai").unwrap(),
            api_version: None,
            auth_scheme: AuthScheme::Bearer,
            scope: None,
            tls_boundary: TlsBoundary::Direct,
        });
    let pending = ctrl
        .import_pairing_offer(profile_id, slot_id, offer, caps, ttl_ms, disclosure)
        .unwrap();
    let (_, material) = ctrl.approve_grant_with_owner(&pending, owner).unwrap();
    let grant_id = material.approval.grant_id;
    let target = TargetAddress {
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        profile_id: profile_id.clone(),
        slot_id,
    };
    let peer = VerifiedPeerIdentity {
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        client_leaf_sha256: CertFingerprint::from_bytes([leaf_seed; 32]),
    };
    let conn = ctrl.accept_connection().unwrap();
    ctrl.bind_target(conn, Some(peer), target.clone(), grant_id)
        .unwrap();
    (grant_id, conn, peer, target)
}

fn wire_frame(json: &str) -> Vec<u8> {
    let body = json.as_bytes();
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[test]
fn partitioned_runtime_gate_isolates_local_and_control_linked_pools() {
    let gate = RuntimeGate::new_partitioned(2, 2);

    // Exhaust the control-linked group completely.
    let c1 = gate.register_control_linked().unwrap();
    let c2 = gate.register_control_linked().unwrap();
    assert_eq!(
        gate.register_control_linked().err(),
        Some(NexusError::CapacityExhausted)
    );
    assert_eq!(gate.active_control_linked_registrations(), 2);
    assert_eq!(gate.active_local_registrations(), 0);
    assert_eq!(gate.active_registrations(), 2);

    // Local group remains completely unaffected and acquires its own full quota.
    let l1 = gate.register().unwrap();
    let l2 = gate.register().unwrap();
    assert_eq!(gate.register().err(), Some(NexusError::CapacityExhausted));
    assert_eq!(gate.active_local_registrations(), 2);
    assert_eq!(gate.active_registrations(), 4);

    // Shutdown waits for BOTH groups to finish.
    gate.request_stop();
    assert!(!gate.is_drained());
    drop(c1);
    drop(c2);
    assert_eq!(gate.active_control_linked_registrations(), 0);
    assert!(!gate.is_drained());
    drop(l1);
    drop(l2);
    assert_eq!(gate.active_local_registrations(), 0);
    assert!(gate.is_drained());
}

#[test]
fn concurrent_remove_grant_and_profile_verification_never_deadlocks() {
    let (runtime, ctrl, _clock, profile_id, setting) =
        start_host_and_control(10_000, public_full_policy());
    let admin = runtime.local_admin(setting.slot_id).unwrap();

    // Repeatedly approve a grant, grant it `use` on a shared setting, and race
    // `LocalSlotAdmin::remove_grant` against `begin_probe` (which acquires
    // `profile.inner -> active_control`). Before the lock-order fix this deadlocked.
    for round in 0..16u8 {
        let caps = GrantCapabilities {
            inspect: true,
            preview_config: true,
            ..GrantCapabilities::empty()
        };
        let (grant_id, conn, _peer, _target) = approve_and_bind(
            &ctrl,
            &profile_id,
            setting.slot_id,
            10 + round * 2,
            11 + round * 2,
            caps,
            None,
            60_000,
        );
        let rt_id = ctrl.control_runtime_id();
        runtime
            .approve_setting_binding_and_use(
                &profile_id,
                setting.setting_id,
                make_binding(11, "https://api.example.com/v1"),
                setting.slot_id,
                Some((rt_id, grant_id)),
            )
            .unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        let rt_clone = Arc::clone(&runtime);
        let p_clone = profile_id.clone();
        let sid = setting.setting_id;
        let verifier = thread::spawn(move || {
            b1.wait();
            for _ in 0..32 {
                if let Ok(ticket) =
                    rt_clone.begin_probe(&p_clone, sid, ProbeKind::TestBaseUrl, None, None, false)
                {
                    drop(ticket);
                }
            }
        });

        barrier.wait();
        let (_, removed) = admin.remove_grant(grant_id).unwrap();
        assert!(removed);
        verifier.join().unwrap();
        ctrl.disconnect(conn);
    }
}

#[test]
fn rejected_acquire_approve_grant_and_approve_key_read_never_burn_epoch_ids() {
    let (runtime, ctrl, _clock, profile_id, setting) =
        start_host_and_control(10_000, public_full_policy());
    let admin = runtime.local_admin(setting.slot_id).unwrap();
    let rt_id = ctrl.control_runtime_id();

    // 1. Rejected approve_grant (wrong rev / unknown confirmation) must not burn issued_grant_ids.
    let offer = PairingOffer {
        offer_id: OfferId::from_bytes([1; 16]),
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        client_ca_der: vec![0x30, 0x82, 0x01, 0x01],
        client_leaf_sha256: CertFingerprint::from_bytes([2; 32]),
    };
    let pending = ctrl
        .import_pairing_offer(
            &profile_id,
            setting.slot_id,
            offer,
            GrantCapabilities {
                inspect: true,
                ..GrantCapabilities::empty()
            },
            60_000,
            None,
        )
        .unwrap();
    // Advance slot rev so `pending` is stale.
    admin
        .set_local(0, SecretInput::from_bytes(b"synthetic-local-1").unwrap())
        .unwrap();
    let grants_before = ctrl.resource_watermarks().unwrap().issued_grant_ids;
    assert_eq!(ctrl.approve_grant(&pending), Err(NexusError::Forbidden));
    assert_eq!(
        ctrl.resource_watermarks().unwrap().issued_grant_ids,
        grants_before
    );

    // 2. Inspect-only grant sending rejected Acquire must not burn issued_lease_ids.
    let (inspect_grant, inspect_conn, _peer, target) = approve_and_bind(
        &ctrl,
        &profile_id,
        setting.slot_id,
        3,
        4,
        GrantCapabilities {
            inspect: true,
            ..GrantCapabilities::empty()
        },
        None,
        60_000,
    );
    let leases_before = ctrl.resource_watermarks().unwrap().issued_lease_ids;
    for _ in 0..10 {
        assert_eq!(
            ctrl.acquire(
                inspect_conn,
                &target,
                inspect_grant,
                1,
                2,
                AcquireMode::Unleased,
                15_000,
                SecretInput::from_bytes(b"synthetic-denied-acquire").unwrap(),
                None,
            ),
            Err(NexusError::Forbidden)
        );
    }
    assert_eq!(
        ctrl.resource_watermarks().unwrap().issued_lease_ids,
        leases_before
    );

    // 3. Writable grant hitting pause (Unavailable), SeqGap, CAS Conflict, and retained retry
    // must burn ZERO extra leaseIds (only 1 when Acquire actually commits).
    let (write_grant, write_conn, _peer, target) = approve_and_bind(
        &ctrl,
        &profile_id,
        setting.slot_id,
        5,
        6,
        GrantCapabilities {
            inspect: true,
            write: true,
            get_key: true,
            ..GrantCapabilities::empty()
        },
        None,
        60_000,
    );
    // Paused -> Unavailable (0 leaseIds burned).
    assert_eq!(
        ctrl.acquire(
            write_conn,
            &target,
            write_grant,
            1,
            3,
            AcquireMode::Unleased,
            15_000,
            SecretInput::from_bytes(b"synthetic-paused-key").unwrap(),
            None,
        ),
        Err(NexusError::Unavailable)
    );
    assert_eq!(ctrl.resource_watermarks().unwrap().issued_lease_ids, 0);

    let rev = admin.allow_external(admin.snapshot().unwrap().rev).unwrap();
    // SeqGap -> 0 leaseIds burned.
    assert_eq!(
        ctrl.acquire(
            write_conn,
            &target,
            write_grant,
            2,
            rev,
            AcquireMode::Unleased,
            15_000,
            SecretInput::from_bytes(b"synthetic-gap-key").unwrap(),
            None,
        ),
        Err(NexusError::SeqGap)
    );
    assert_eq!(ctrl.resource_watermarks().unwrap().issued_lease_ids, 0);

    // CAS Conflict -> consumes seq=1 but burns 0 leaseIds!
    assert_eq!(
        ctrl.acquire(
            write_conn,
            &target,
            write_grant,
            1,
            rev - 1,
            AcquireMode::Unleased,
            15_000,
            SecretInput::from_bytes(b"synthetic-conflict-key").unwrap(),
            None,
        ),
        Ok(OperationQueryResult::Complete {
            seq: 1,
            outcome: OperationOutcome::Conflict,
        })
    );
    assert_eq!(ctrl.resource_watermarks().unwrap().issued_lease_ids, 0);

    // Real Acquire commit -> burns exactly 1 leaseId; idempotent retry burns 0 more!
    let acq = ctrl
        .acquire(
            write_conn,
            &target,
            write_grant,
            2,
            rev,
            AcquireMode::Unleased,
            15_000,
            SecretInput::from_bytes(b"synthetic-real-lease-key").unwrap(),
            None,
        )
        .unwrap();
    assert_eq!(ctrl.resource_watermarks().unwrap().issued_lease_ids, 1);
    let acq_retry = ctrl
        .acquire(
            write_conn,
            &target,
            write_grant,
            2,
            rev,
            AcquireMode::Unleased,
            15_000,
            SecretInput::from_bytes(b"synthetic-real-lease-key").unwrap(),
            None,
        )
        .unwrap();
    assert_eq!(acq, acq_retry);
    assert_eq!(ctrl.resource_watermarks().unwrap().issued_lease_ids, 1);

    // 4. Rejected approve_key_read (wrong credential_rev / wrong policy_rev / busy) burns 0 readIds.
    let snap = admin.snapshot().unwrap();
    let cred_rev = snap.credential_rev.unwrap();
    assert_eq!(
        ctrl.approve_key_read(
            &profile_id,
            setting.slot_id,
            write_grant,
            snap.policy_rev,
            cred_rev + 99,
        ),
        Err(NexusError::Conflict)
    );
    assert_eq!(ctrl.resource_watermarks().unwrap().issued_read_ids, 0);
    let _token = ctrl
        .approve_key_read(
            &profile_id,
            setting.slot_id,
            write_grant,
            snap.policy_rev,
            cred_rev,
        )
        .unwrap();
    assert_eq!(ctrl.resource_watermarks().unwrap().issued_read_ids, 1);
    // Second concurrent approve_key_read returns Busy without burning another readId.
    assert_eq!(
        ctrl.approve_key_read(
            &profile_id,
            setting.slot_id,
            write_grant,
            snap.policy_rev,
            cred_rev,
        ),
        Err(NexusError::Busy)
    );
    assert_eq!(ctrl.resource_watermarks().unwrap().issued_read_ids, 1);
}

#[test]
fn local_get_key_requires_4096_bytes_upfront_without_touching_view_pool() {
    let (runtime, _ctrl, _clock, _profile_id, setting) =
        start_host_and_control(10_000, SlotAccessPolicy::private());
    let admin = runtime.local_admin(setting.slot_id).unwrap();
    admin
        .set_local(0, SecretInput::from_bytes(b"short-10b!").unwrap())
        .unwrap();

    // Even a 64-byte buffer larger than the 10-byte key must fail upfront with BufferTooSmall
    // and never reserve from `local_views`.
    let mut short_buf = RevealBuffer::<64>::new();
    assert_eq!(
        admin.get_key_into(1, &mut short_buf),
        Err(NexusError::BufferTooSmall)
    );
    assert!(short_buf.is_empty());
    assert_eq!(
        runtime
            .resource_watermarks()
            .unwrap()
            .local_views
            .peak_in_use,
        0
    );

    let mut full_buf = RevealBuffer::<MAX_API_KEY_LEN>::new();
    assert_eq!(admin.get_key_into(1, &mut full_buf), Ok(10));
    assert_eq!(full_buf.as_bytes(), b"short-10b!");
    assert_eq!(
        runtime
            .resource_watermarks()
            .unwrap()
            .local_views
            .peak_in_use,
        1
    );
}

#[test]
fn lazy_connection_reaping_and_clock_overflow_fault_latch() {
    let (_runtime, ctrl, clock, profile_id, setting) =
        start_host_and_control(10_000, public_full_policy());

    // Fill all 4 prebind slots; 5th is rejected while unexpired.
    for _ in 0..MAX_PREBIND_CONNECTIONS {
        ctrl.accept_connection().unwrap();
    }
    assert_eq!(ctrl.accept_connection(), Err(NexusError::ConnectionClosed));

    // Advance past 2s prebind timeout WITHOUT calling reap_expired_connections():
    // accept_connection() must lazily reap expired slots and succeed.
    clock.advance(CONTROL_PREBIND_TIMEOUT_MS);
    let fresh_prebind = ctrl.accept_connection().unwrap();
    ctrl.disconnect(fresh_prebind);

    // Bind a grant, advance past 30s idle timeout WITHOUT explicit reap:
    // the same grant must be able to reconnect & bind immediately.
    let (grant_id, _old_conn, peer, target) = approve_and_bind(
        &ctrl,
        &profile_id,
        setting.slot_id,
        21,
        22,
        GrantCapabilities {
            inspect: true,
            ..GrantCapabilities::empty()
        },
        None,
        120_000,
    );
    let c2 = ctrl.accept_connection().unwrap();
    assert_eq!(
        ctrl.bind_target(c2, Some(peer), target.clone(), grant_id),
        Err(NexusError::Busy)
    );
    clock.advance(CONTROL_BOUND_IDLE_TIMEOUT_MS);
    let c3 = ctrl.accept_connection().unwrap();
    assert_eq!(
        ctrl.bind_target(c3, Some(peer), target.clone(), grant_id),
        Ok(())
    );

    // Clock overflow on deadline_after must permanently latch ControlClockGuard.
    clock.set_exact(u64::MAX - 500);
    assert_eq!(ctrl.accept_connection(), Err(NexusError::ClockFault));
    // Even if clock goes back to normal, the one-shot fault latch stays tripped for this epoch.
    clock.set_exact(50_000);
    assert_eq!(ctrl.accept_connection(), Err(NexusError::ClockFault));

    // Verify ControlClockGuard::deadline_after directly latches on overflow.
    let c = ManualClock::new(u64::MAX - 10);
    let guard = ControlClockGuard::verify_and_new(c.clone()).unwrap();
    let sample = guard.sample_verified().unwrap();
    assert_eq!(
        guard.deadline_after(sample, 100),
        Err(NexusError::ClockFault)
    );
    assert!(guard.is_faulted());
    c.set_exact(100);
    assert_eq!(guard.sample_verified(), Err(NexusError::ClockFault));
}

#[test]
fn get_key_priority_4_precedes_expired_processing_deadline_and_busy_preserves_approval() {
    let (runtime, ctrl, clock, profile_id, setting) =
        start_host_and_control(10_000, public_full_policy());
    let admin = runtime.local_admin(setting.slot_id).unwrap();
    admin
        .set_local(
            0,
            SecretInput::from_bytes(b"synthetic-getkey-prio").unwrap(),
        )
        .unwrap();
    let (grant_id, conn, _peer, target) = approve_and_bind(
        &ctrl,
        &profile_id,
        setting.slot_id,
        31,
        32,
        GrantCapabilities {
            get_key: true,
            ..GrantCapabilities::empty()
        },
        None,
        60_000,
    );
    let snap = admin.snapshot().unwrap();
    let token = ctrl
        .approve_key_read(
            &profile_id,
            setting.slot_id,
            grant_id,
            snap.policy_rev,
            snap.credential_rev.unwrap(),
        )
        .unwrap();

    // Advance time to 15_000 so deadline 12_000 is expired (while approval valid until 40_000).
    clock.set_exact(15_000);

    // Priority 4 (wrong readId -> Forbidden) MUST beat Priority 5 (expired processing deadline -> Busy).
    assert_eq!(
        ctrl.commit_get_key_with_deadline(
            conn,
            &target,
            grant_id,
            keynexus_types::ReadId::from_bytes([0xff; 16]),
            token.expected_credential_rev,
            Some(12_000),
        )
        .err(),
        Some(NexusError::Forbidden)
    );

    // Priority 5 (valid readId + expired processing deadline -> Busy) MUST preserve the approval!
    assert_eq!(
        ctrl.commit_get_key_with_deadline(
            conn,
            &target,
            grant_id,
            token.read_id,
            token.expected_credential_rev,
            Some(12_000),
        )
        .err(),
        Some(NexusError::Busy)
    );

    // Retrying with a fresh deadline succeeds because the valid approval was preserved.
    let mut prepared = ctrl
        .commit_get_key_with_deadline(
            conn,
            &target,
            grant_id,
            token.read_id,
            token.expected_credential_rev,
            Some(17_000),
        )
        .unwrap();
    let mut out = RevealBuffer::<MAX_API_KEY_LEN>::new();
    let len = ctrl
        .handoff_get_key(&target, &mut prepared, &mut out)
        .unwrap();
    assert_eq!(&out.as_bytes()[..len], b"synthetic-getkey-prio");
}

#[test]
fn wire_request_id_cannot_be_reused_after_forbidden_and_expired_remove_model_returns_outcome_expired()
 {
    let (runtime, ctrl, clock, profile_id, setting) =
        start_host_and_control(10_000, public_full_policy());
    let owner = OwnerId::from_bytes([0x55; 16]);
    let caps = GrantCapabilities {
        inspect: true,
        preview_config: true,
        edit_own_settings: true,
        ..GrantCapabilities::empty()
    };
    let (grant_id, conn, peer, target) = approve_and_bind(
        &ctrl,
        &profile_id,
        setting.slot_id,
        41,
        42,
        caps,
        Some(owner),
        120_000,
    );

    // 1. Send wire request id="2" with a wrong grant -> FORBIDDEN on open connection.
    let wrong_grant = GrantId::from_bytes([0xee; 16]);
    let bad_req = format!(
        r#"{{"id":"2","method":"GetSlot","instanceId":"{}","epoch":"{}","profileId":"{}","slotId":"{}","grantId":"{}","params":{{}}}}"#,
        target.instance_id.to_base64url(),
        target.epoch.to_base64url(),
        target.profile_id.as_str(),
        target.slot_id.to_base64url(),
        wrong_grant.to_base64url(),
    );
    match ctrl.dispatch_wire_frame(conn, Some(peer), &wire_frame(&bad_req)) {
        WireDispatchAction::SendFrame(frame) => {
            let body = std::str::from_utf8(&frame[4..]).unwrap();
            assert!(body.contains(r#""code":"FORBIDDEN""#), "body={body}");
        }
        _ => panic!("expected SendFrame(FORBIDDEN)"),
    }
    // Reusing id="2" on the open connection must fail closed (`CloseConnection`).
    let reuse_req = format!(
        r#"{{"id":"2","method":"GetSlot","instanceId":"{}","epoch":"{}","profileId":"{}","slotId":"{}","grantId":"{}","params":{{}}}}"#,
        target.instance_id.to_base64url(),
        target.epoch.to_base64url(),
        target.profile_id.as_str(),
        target.slot_id.to_base64url(),
        grant_id.to_base64url(),
    );
    assert!(matches!(
        ctrl.dispatch_wire_frame(conn, Some(peer), &wire_frame(&reuse_req)),
        WireDispatchAction::CloseConnection
    ));

    // Reconnect and test expired UpdateOwnSetting(RemoveModel) retry -> OUTCOME_EXPIRED!
    let conn2 = ctrl.accept_connection().unwrap();
    ctrl.bind_target(conn2, Some(peer), target.clone(), grant_id)
        .unwrap();
    let slot_rev = runtime
        .local_admin(setting.slot_id)
        .unwrap()
        .snapshot()
        .unwrap()
        .rev;
    let created_id = match ctrl
        .create_setting(
            conn2,
            &target,
            grant_id,
            1,
            slot_rev,
            DisplayLabel::new("Owned Draft").unwrap(),
            None,
        )
        .unwrap()
    {
        OperationQueryResult::Complete {
            outcome: OperationOutcome::CreateSetting { setting_id, .. },
            ..
        } => setting_id,
        other => panic!("unexpected create: {other:?}"),
    };
    let added_model_id: ModelEntryId = match ctrl
        .update_own_setting(
            conn2,
            &target,
            grant_id,
            2,
            slot_rev,
            created_id,
            0,
            SettingChange::AddModel {
                provider_model_id: ProviderModelId::new("gpt-4o-mini").unwrap(),
                label: DisplayLabel::new("Mini").unwrap(),
                operations: AllowedOperations::single(OperationKind::OpenAiResponses),
            },
            None,
        )
        .unwrap()
    {
        OperationQueryResult::Complete {
            outcome:
                OperationOutcome::UpdateOwnSetting {
                    added_model_entry_id: Some(mid),
                    ..
                },
            ..
        } => mid,
        other => panic!("unexpected add_model: {other:?}"),
    };

    // seq=3 removes the model.
    assert!(matches!(
        ctrl.update_own_setting(
            conn2,
            &target,
            grant_id,
            3,
            slot_rev,
            created_id,
            1,
            SettingChange::RemoveModel {
                model_entry_id: added_model_id
            },
            None,
        ),
        Ok(OperationQueryResult::Complete {
            seq: 3,
            outcome: OperationOutcome::UpdateOwnSetting { setting_rev: 2, .. },
        })
    ));

    // Advance past 60s receipt retention; reconnect because bound connection lifetime is 60s.
    clock.advance(OPERATION_RETENTION_MS + 1_000);
    let conn3 = ctrl.accept_connection().unwrap();
    ctrl.bind_target(conn3, Some(peer), target.clone(), grant_id)
        .unwrap();

    // Retrying expired seq=3 (RemoveModel on already-removed model) must return OutcomeExpired,
    // NOT Forbidden!
    assert_eq!(
        ctrl.update_own_setting(
            conn3,
            &target,
            grant_id,
            3,
            slot_rev,
            created_id,
            1,
            SettingChange::RemoveModel {
                model_entry_id: added_model_id
            },
            None,
        ),
        Err(NexusError::OutcomeExpired)
    );
}

#[test]
fn binding_confirmation_enforces_1024_byte_base_url_and_bidi_rejection() {
    let rt_id = ControlRuntimeId {
        instance_id: keynexus_types::InstanceId::from_bytes([1; 16]),
        epoch: keynexus_types::EpochId::from_bytes([2; 16]),
    };
    let long_path = format!("https://api.example.com/{}", "a".repeat(1020));
    let dest = CanonicalDestination::parse_https(&long_path).unwrap();
    assert!(dest.canonical_url().len() > 1024);

    let bc = BindingConfirmation {
        offer_id: OfferId::from_bytes([3; 16]),
        instance_id: rt_id.instance_id,
        epoch: rt_id.epoch,
        profile_id: ProfileId::new("default").unwrap(),
        slot_id: SlotId::from_bytes([4; 16]),
        grant_id: GrantId::from_bytes([5; 16]),
        binding_id: BindingId::from_bytes([6; 16]),
        audience: "api.example.com".to_string(),
        base_url: dest,
        dialect: ProviderId::new("openai").unwrap(),
        api_version: None,
        auth_scheme: AuthScheme::Bearer,
        scope: None,
        tls_boundary: TlsBoundary::Direct,
        setting_id: None,
    };
    assert_eq!(bc.validate(), Err(NexusError::InvalidDestination));
    assert!(encode_binding_confirmation_json(&bc).is_err());

    // Bidi control in import_pairing_offer disclosure is rejected immediately at import time.
    let (_runtime, ctrl, _clock, profile_id, setting) =
        start_host_and_control(10_000, public_full_policy());
    let rt2 = ctrl.control_runtime_id();
    let offer = PairingOffer {
        offer_id: OfferId::from_bytes([7; 16]),
        instance_id: rt2.instance_id,
        epoch: rt2.epoch,
        client_ca_der: vec![0x30, 0x82, 0x01, 0x07],
        client_leaf_sha256: CertFingerprint::from_bytes([8; 32]),
    };
    assert_eq!(
        ctrl.import_pairing_offer(
            &profile_id,
            setting.slot_id,
            offer,
            GrantCapabilities {
                inspect: true,
                write: true,
                ..GrantCapabilities::empty()
            },
            60_000,
            Some(BindingDisclosureSpec {
                audience: "api.\u{202E}example.com".to_string(),
                dialect: ProviderId::new("openai").unwrap(),
                api_version: None,
                auth_scheme: AuthScheme::Bearer,
                scope: None,
                tls_boundary: TlsBoundary::Direct,
            }),
        ),
        Err(NexusError::InvalidArgument)
    );
}
