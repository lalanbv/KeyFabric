#![forbid(unsafe_code)]

#[path = "support/egress.rs"]
mod egress;

use std::sync::Arc;

#[path = "control_admission/connection_lifecycle.rs"]
mod connection_lifecycle;
#[path = "control_admission/onboarding.rs"]
mod onboarding;
#[path = "control_admission/pairing_confirmation.rs"]
mod pairing_confirmation;
#[path = "control_admission/transport_identity.rs"]
mod transport_identity;

use keynexus_core::{AuthBuffer, ManualClock, MonotonicClock, RevealBuffer, SecretInput};
use keynexus_host::{
    BindingDisclosureSpec, ConfigTargetRowSpec, ControlRuntime, ControlStartConfig,
    LocalNexusRuntime, LocalSettingSpec, ModelSpec, NexusBuilder, RegisteredLocalSetting,
    SelectionSpec, VerifiedConnection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::{
    CONFIRMATION_WINDOW_MS, KEY_READ_APPROVAL_WINDOW_MS, MAX_API_KEY_LEN, MAX_BOUND_CONNECTIONS,
    MAX_ONBOARDING_BATCH_ROWS, MAX_PREBIND_CONNECTIONS, OPERATION_RETENTION_MS,
};
use keynexus_types::{
    AcquireMode, AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingId,
    CanonicalDestination, CertFingerprint, ControlRuntimeId, DisplayLabel, EndpointId,
    GrantCapabilities, GrantId, LeaseProjection, NexusError, OfferId, OperationKind,
    OperationOutcome, OperationQueryResult, PairingOffer, ProfileId, ProviderBinding, ProviderId,
    ProviderModelId, RuntimeLifecycleState, ShutdownDeadline, SlotAccessPolicy, SlotId, SlotLabel,
    SlotStateKind, SlotVisibility, TargetAddress, TlsBoundary, VerifiedPeerIdentity, VersionLabel,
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

/// <summary>使用可手动推进的精确时钟启动宿主与控制期。</summary>
fn start_host_and_control(
    initial_ms: u64,
    policy: SlotAccessPolicy,
) -> (
    LocalNexusRuntime,
    ControlRuntime,
    Arc<ManualClock>,
    ProfileId,
    RegisteredLocalSetting,
    RegisteredLocalSetting,
) {
    let clock = ManualClock::new(initial_ms);
    let (host, control, profile, managed, local) = start_host_with_clock(policy, clock.clone());
    (host, control, clock, profile, managed, local)
}

/// <summary>共享宿主配置，允许用确定性时钟分别驱动配对预检和最终提交。</summary>
fn start_host_with_clock(
    policy: SlotAccessPolicy,
    clock: Arc<dyn MonotonicClock>,
) -> (
    LocalNexusRuntime,
    ControlRuntime,
    ProfileId,
    RegisteredLocalSetting,
    RegisteredLocalSetting,
) {
    let mut builder = NexusBuilder::new(ApplicationId::new("kf10-host").unwrap())
        .display_name(DisplayLabel::new("KF10 Reference Host").unwrap())
        .application_version(VersionLabel::new("0.2.0").unwrap())
        .keynexus_sdk_version(VersionLabel::new("0.0.0-kf10").unwrap());
    let profile_id = builder
        .register_profile(
            ProfileId::new("main").unwrap(),
            DisplayLabel::new("Main Profile").unwrap(),
        )
        .unwrap();

    let managed = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Managed Slot").unwrap(),
                slot_label: Some(SlotLabel::new("managed-primary").unwrap()),
                binding: make_binding(0x11, "https://api.example.test/v1"),
                access_policy: policy,
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("gpt-synthetic-1").unwrap(),
                    label: DisplayLabel::new("Synthetic 1").unwrap(),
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
                label: DisplayLabel::new("Private Local Slot").unwrap(),
                slot_label: Some(SlotLabel::new("private-local").unwrap()),
                binding: make_binding(0x22, "https://local.example.test/v1"),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("local-synthetic-1").unwrap(),
                    label: DisplayLabel::new("Local 1").unwrap(),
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
            server_leaf_sha256: CertFingerprint::from_bytes([0xf0; 32]),
            registry_label: Some(DisplayLabel::new("KF10 Candidate").unwrap()),
        })
        .unwrap();
    ctrl.mark_listener_ready(ctrl.control_runtime_id()).unwrap();
    (started.runtime, ctrl, profile_id, managed, local_only)
}

#[allow(clippy::too_many_arguments)]
fn approve_and_bind(
    ctrl: &ControlRuntime,
    profile_id: &ProfileId,
    slot_id: SlotId,
    offer_byte: u8,
    leaf_byte: u8,
    caps: GrantCapabilities,
    grant_ttl_ms: u64,
    with_binding: bool,
) -> (GrantId, u64, PairingOffer) {
    let offer = make_offer(ctrl.control_runtime_id(), offer_byte, leaf_byte);
    let disclosure = with_binding.then(|| make_disclosure("api.example.test"));
    let pending = ctrl
        .import_pairing_offer(
            profile_id,
            slot_id,
            offer.clone(),
            caps,
            grant_ttl_ms,
            disclosure,
        )
        .unwrap();
    let (_, material) = ctrl.approve_grant(&pending).unwrap();
    let grant_id = material.approval.grant_id;
    let conn = ctrl.accept_connection().unwrap();
    let target = target_for(ctrl, profile_id, slot_id);
    ctrl.bind_target(conn, Some(peer_from_offer(&offer)), target, grant_id)
        .unwrap();
    (grant_id, conn, offer)
}

/// <summary>只观察当前占用，不把历史峰值误作清理后剩余的登记。</summary>
fn slot_handoff_counts(host: &LocalNexusRuntime, ctrl: &ControlRuntime) -> (usize, usize, usize) {
    let marks = ctrl.resource_watermarks().unwrap();
    (
        host.active_registrations(),
        marks.control_registrations,
        marks.control_dispatch_attempts.in_use,
    )
}

/// <summary>本地交接仅持有宿主登记。控制期可以退出，但整个宿主仍须等待调用者结束交接。</summary>
#[test]
fn guarded_local_slot_tracks_only_the_host_until_cleanup() {
    let (host, ctrl, _clock, _profile, _managed, local) =
        start_host_and_control(1_000, public_full_policy());
    let synthetic = b"synthetic-local-handoff";
    let admin = host.local_admin(local.slot_id).unwrap();
    admin
        .set_local(0, SecretInput::from_bytes(synthetic).unwrap())
        .unwrap();
    let admitter = host.request_admitter(local.slot_id).unwrap();
    let destination = keynexus_core::VerifiedDestinationRef {
        host_run_id: host.host_run_id(),
        slot_id: local.slot_id,
        binding_id: admitter.binding_id(),
    };
    let mut output = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let (guard, _) = admitter
        .admit_auth_guarded_into(destination, Some(1), &mut output)
        .unwrap();
    assert!(output.as_bytes() == synthetic);
    assert_eq!(slot_handoff_counts(&host, &ctrl), (1, 0, 0));
    host.stop_control(ShutdownDeadline::from_millis(500))
        .unwrap();
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Stopped);
    assert_eq!(
        host.stop(ShutdownDeadline::from_millis(0)),
        Err(NexusError::ShutdownTimeout)
    );
    assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Draining);
    output.clear();
    assert!(output.is_empty());
    assert_eq!(slot_handoff_counts(&host, &ctrl), (1, 0, 0));
    drop(guard);
    host.stop(ShutdownDeadline::from_millis(500)).unwrap();
    assert_eq!(slot_handoff_counts(&host, &ctrl), (0, 0, 0));
    assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Stopped);
}

/// <summary>租用值交接期间，停止可先封闭新准入，但旧控制期与宿主均不能提前报告排空。</summary>
#[test]
fn guarded_leased_slot_keeps_both_registrations_until_cleanup() {
    for stop_host in [false, true] {
        let (host, ctrl, clock, profile, managed, _local) =
            start_host_and_control(1_000, public_full_policy());
        let admin = host.local_admin(managed.slot_id).unwrap();
        admin.allow_external(0).unwrap();
        let (grant, connection, _offer) = approve_and_bind(
            &ctrl,
            &profile,
            managed.slot_id,
            21,
            22,
            GrantCapabilities {
                inspect: true,
                write: true,
                ..GrantCapabilities::empty()
            },
            60_000,
            true,
        );
        let synthetic = b"synthetic-leased-handoff";
        let result = ctrl
            .acquire(
                connection,
                &target_for(&ctrl, &profile, managed.slot_id),
                grant,
                1,
                2,
                AcquireMode::Unleased,
                20_000,
                SecretInput::from_bytes(synthetic).unwrap(),
                None,
            )
            .unwrap();
        assert!(matches!(
            result,
            OperationQueryResult::Complete {
                seq: 1,
                outcome: OperationOutcome::Acquire { rev: 3, .. }
            }
        ));
        let admitter = host.request_admitter(managed.slot_id).unwrap();
        let destination = keynexus_core::VerifiedDestinationRef {
            host_run_id: host.host_run_id(),
            slot_id: managed.slot_id,
            binding_id: admitter.binding_id(),
        };
        let mut output = AuthBuffer::<MAX_API_KEY_LEN>::new();
        let mut retry = AuthBuffer::<MAX_API_KEY_LEN>::new();
        admitter.admit_auth_into(destination, &mut retry).unwrap();
        assert!(retry.as_bytes() == synthetic);
        assert!(matches!(
            admitter.admit_auth_guarded_into(destination, Some(2), &mut retry),
            Err(NexusError::Conflict)
        ));
        assert!(retry.is_empty());
        assert_eq!(slot_handoff_counts(&host, &ctrl), (0, 0, 0));

        let (guard, record) = admitter
            .admit_auth_guarded_into(destination, Some(3), &mut output)
            .unwrap();
        assert_eq!(record.credential_rev, 3);
        assert!(output.as_bytes() == synthetic);
        assert_eq!(slot_handoff_counts(&host, &ctrl), (1, 1, 1));
        let stop = |timeout| {
            let deadline = ShutdownDeadline::from_millis(timeout);
            if stop_host {
                host.stop(deadline)
            } else {
                host.stop_control(deadline)
            }
        };
        let restart = || {
            host.start_control(ControlStartConfig {
                clock: clock.clone(),
                server_ca_der: vec![0x30, 0x82, 0x01, 0x06],
                server_leaf_sha256: CertFingerprint::from_bytes([0xf2; 32]),
                registry_label: None,
            })
        };
        assert_eq!(stop(0), Err(NexusError::ShutdownTimeout));
        assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Draining);
        if !stop_host {
            assert!(matches!(restart(), Err(NexusError::Busy)));
        }
        let expected = if stop_host {
            NexusError::RuntimeStopping
        } else {
            NexusError::Unavailable
        };
        assert_eq!(
            admitter
                .admit_auth_guarded_into(destination, None, &mut retry)
                .err(),
            Some(expected)
        );
        assert!(retry.is_empty());
        output.clear();
        assert!(output.is_empty());
        assert_eq!(stop(0), Err(NexusError::ShutdownTimeout));
        assert_eq!(slot_handoff_counts(&host, &ctrl), (1, 1, 1));
        drop(guard);
        stop(500).unwrap();
        assert_eq!(slot_handoff_counts(&host, &ctrl), (0, 0, 0));
        assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Stopped);
        if !stop_host {
            assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Serving);
            let next = restart().unwrap();
            assert_ne!(next.control_runtime_id(), ctrl.control_runtime_id());
            next.mark_listener_ready(next.control_runtime_id()).unwrap();
            assert_eq!(admin.snapshot().unwrap().state, SlotStateKind::Blocked);
            assert_eq!(
                admitter
                    .admit_auth_guarded_into(destination, None, &mut retry)
                    .err(),
                Some(NexusError::NoCurrentValue)
            );
            assert!(retry.is_empty());
            assert_eq!(slot_handoff_counts(&host, &next), (0, 0, 0));
            host.stop(ShutdownDeadline::from_millis(500)).unwrap();
        }
        assert_eq!(host.lifecycle_state(), RuntimeLifecycleState::Stopped);
    }
}

#[test]
fn multi_grant_cas_replace_masking_and_targeted_revocation() {
    let (runtime, ctrl, _clock, profile_id, managed, _local) =
        start_host_and_control(1_000, public_full_policy());
    let admin = runtime.local_admin(managed.slot_id).unwrap();
    let target = target_for(&ctrl, &profile_id, managed.slot_id);

    // Step 1: Allow external writes and approve A (write+renew), B (write), C (inspect only).
    assert_eq!(admin.allow_external(0), Ok(1));

    let caps_a = GrantCapabilities {
        inspect: true,
        write: true,
        renew: true,
        ..GrantCapabilities::empty()
    };
    let caps_b = GrantCapabilities {
        inspect: true,
        write: true,
        ..GrantCapabilities::empty()
    };
    let caps_c = GrantCapabilities {
        inspect: true,
        ..GrantCapabilities::empty()
    };

    let (grant_a, conn_a, _) = approve_and_bind(
        &ctrl,
        &profile_id,
        managed.slot_id,
        1,
        11,
        caps_a,
        120_000,
        true,
    );
    let (grant_b, conn_b, _) = approve_and_bind(
        &ctrl,
        &profile_id,
        managed.slot_id,
        2,
        12,
        caps_b,
        120_000,
        true,
    );
    let (grant_c, conn_c, _) = approve_and_bind(
        &ctrl,
        &profile_id,
        managed.slot_id,
        3,
        13,
        caps_c,
        120_000,
        false,
    );

    // All three grants see shared rev == 4 (`allow_external` + 3 approvals).
    let snap_a = ctrl.get_slot(conn_a, &target, grant_a).unwrap();
    let snap_b = ctrl.get_slot(conn_b, &target, grant_b).unwrap();
    let snap_c = ctrl.get_slot(conn_c, &target, grant_c).unwrap();
    assert_eq!(snap_a.rev, 4);
    assert_eq!(snap_b.rev, 4);
    assert_eq!(snap_c.rev, 4);
    assert!(snap_c.external_writes_allowed);
    assert_eq!(snap_a.lease, None);

    // Step 2: A and B race on ifRev=4 with Acquire(Unleased). A wins, B gets accepted Conflict.
    let res_a = ctrl
        .acquire(
            conn_a,
            &target,
            grant_a,
            1,
            4,
            AcquireMode::Unleased,
            30_000,
            SecretInput::from_bytes(b"synthetic-key-a1").unwrap(),
            None,
        )
        .unwrap();
    let lease_a = match res_a {
        OperationQueryResult::Complete {
            seq: 1,
            outcome: OperationOutcome::Acquire { rev: 5, lease_id },
        } => lease_id,
        other => panic!("unexpected A acquire outcome: {other:?}"),
    };

    let res_b = ctrl
        .acquire(
            conn_b,
            &target,
            grant_b,
            1,
            4,
            AcquireMode::Unleased,
            30_000,
            SecretInput::from_bytes(b"synthetic-key-b1").unwrap(),
            None,
        )
        .unwrap();
    assert_eq!(
        res_b,
        OperationQueryResult::Complete {
            seq: 1,
            outcome: OperationOutcome::Conflict,
        }
    );

    // Lease masking: A sees SelfLease with leaseId, B and C see OtherLease without leaseId.
    let snap_a = ctrl.get_slot(conn_a, &target, grant_a).unwrap();
    let snap_b = ctrl.get_slot(conn_b, &target, grant_b).unwrap();
    let snap_c = ctrl.get_slot(conn_c, &target, grant_c).unwrap();
    assert_eq!(
        snap_a.lease,
        Some(LeaseProjection::SelfLease {
            lease_id: lease_a,
            remaining_ms: 30_000,
        })
    );
    assert_eq!(
        snap_b.lease,
        Some(LeaseProjection::OtherLease {
            remaining_ms: 30_000,
        })
    );
    assert_eq!(
        snap_c.lease,
        Some(LeaseProjection::OtherLease {
            remaining_ms: 30_000,
        })
    );

    // Holder A cannot Acquire(Replace) its own lease; must use Rotate.
    assert_eq!(
        ctrl.acquire(
            conn_a,
            &target,
            grant_a,
            2,
            5,
            AcquireMode::Replace,
            30_000,
            SecretInput::from_bytes(b"synthetic-key-a-self-replace").unwrap(),
            None,
        ),
        Ok(OperationQueryResult::Complete {
            seq: 2,
            outcome: OperationOutcome::Conflict,
        })
    );

    // Step 3: B refreshes to rev=5 and explicitly replaces A's active lease.
    let res_b2 = ctrl
        .acquire(
            conn_b,
            &target,
            grant_b,
            2,
            5,
            AcquireMode::Replace,
            30_000,
            SecretInput::from_bytes(b"synthetic-key-b2").unwrap(),
            None,
        )
        .unwrap();
    let lease_b = match res_b2 {
        OperationQueryResult::Complete {
            seq: 2,
            outcome: OperationOutcome::Acquire { rev: 6, lease_id },
        } => lease_id,
        other => panic!("unexpected B replace outcome: {other:?}"),
    };
    assert_ne!(lease_a, lease_b);

    // Step 4: A's late Rotate/Renew/Release with old lease_a fail with accepted Conflict even at current rev=6.
    assert_eq!(
        ctrl.rotate(
            conn_a,
            &target,
            grant_a,
            3,
            6,
            lease_a,
            SecretInput::from_bytes(b"synthetic-key-a-late").unwrap(),
            None,
        ),
        Ok(OperationQueryResult::Complete {
            seq: 3,
            outcome: OperationOutcome::Conflict,
        })
    );
    assert_eq!(
        ctrl.renew(conn_a, &target, grant_a, 4, 6, lease_a, 40_000, None),
        Ok(OperationQueryResult::Complete {
            seq: 4,
            outcome: OperationOutcome::Conflict,
        })
    );
    assert_eq!(
        ctrl.release(conn_a, &target, grant_a, 5, 6, lease_a, None),
        Ok(OperationQueryResult::Complete {
            seq: 5,
            outcome: OperationOutcome::Conflict,
        })
    );

    // Receipt isolation: A sees only A's seq=1, B sees B's seq=1 (Conflict), C is Forbidden.
    assert_eq!(
        ctrl.get_operation(conn_a, &target, grant_a, 1),
        Ok(OperationQueryResult::Complete {
            seq: 1,
            outcome: OperationOutcome::Acquire {
                rev: 5,
                lease_id: lease_a,
            },
        })
    );
    assert_eq!(
        ctrl.get_operation(conn_b, &target, grant_b, 1),
        Ok(OperationQueryResult::Complete {
            seq: 1,
            outcome: OperationOutcome::Conflict,
        })
    );
    assert_eq!(
        ctrl.get_operation(conn_c, &target, grant_c, 1),
        Err(NexusError::Forbidden)
    );

    // Trusted host lists all 3 grants with host-only display name; wire never exposes display names.
    admin
        .set_grant_host_display_name(grant_b, Some("Corp Manager".to_string()))
        .unwrap();
    let summaries = admin.list_grants().unwrap();
    assert_eq!(summaries.len(), 3);
    assert!(summaries.iter().any(|g| g.grant_id == grant_b
        && g.holds_active_lease
        && g.host_display_name.as_deref() == Some("Corp Manager")));

    // Step 5: Remove non-holder Grant A -> rev advances to 7, B's active lease & credentialRev=6 untouched.
    assert_eq!(admin.remove_grant(grant_a), Ok((7, true)));
    assert_eq!(
        ctrl.get_slot(conn_a, &target, grant_a),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        ctrl.get_operation(conn_a, &target, grant_a, 1),
        Err(NexusError::Forbidden)
    );
    let snap_b = ctrl.get_slot(conn_b, &target, grant_b).unwrap();
    assert_eq!(snap_b.rev, 7);
    assert_eq!(snap_b.state, SlotStateKind::Leased);
    assert_eq!(snap_b.credential_rev, Some(6));

    // Removing an unknown grant does NOT advance rev.
    assert_eq!(
        admin.remove_grant(GrantId::from_bytes([0xee; 16])),
        Ok((7, false))
    );

    // Step 6: Remove active lease holder Grant B -> rev advances to 8, value cleared & Blocked; C still inspects.
    assert_eq!(admin.remove_grant(grant_b), Ok((8, true)));
    let snap_c = ctrl.get_slot(conn_c, &target, grant_c).unwrap();
    assert_eq!(snap_c.rev, 8);
    assert_eq!(snap_c.state, SlotStateKind::Blocked);
    assert_eq!(snap_c.credential_rev, None);
    assert_eq!(snap_c.lease, None);
}

#[test]
fn receipt_pool_idempotency_seq_rules_pause_and_expiry() {
    let (runtime, ctrl, clock, profile_id, managed, _local) =
        start_host_and_control(1_000, public_full_policy());
    let admin = runtime.local_admin(managed.slot_id).unwrap();
    let target = target_for(&ctrl, &profile_id, managed.slot_id);

    assert_eq!(admin.allow_external(0), Ok(1));
    let caps = GrantCapabilities {
        inspect: true,
        write: true,
        renew: true,
        ..GrantCapabilities::empty()
    };
    let (grant_id, conn, _) = approve_and_bind(
        &ctrl,
        &profile_id,
        managed.slot_id,
        1,
        21,
        caps,
        300_000,
        true,
    );

    // GetOperation(1) before any write -> NotSeen; GetOperation(2) -> SeqGap.
    assert_eq!(
        ctrl.get_operation(conn, &target, grant_id, 1),
        Ok(OperationQueryResult::NotSeen { seq: 1 })
    );
    assert_eq!(
        ctrl.get_operation(conn, &target, grant_id, 2),
        Err(NexusError::SeqGap)
    );

    // Acquire seq=1 succeeds at rev=2 -> rev=3.
    let acq = ctrl
        .acquire(
            conn,
            &target,
            grant_id,
            1,
            2,
            AcquireMode::Unleased,
            40_000,
            SecretInput::from_bytes(b"synthetic-key-v1").unwrap(),
            None,
        )
        .unwrap();
    let lease_id = match acq {
        OperationQueryResult::Complete {
            seq: 1,
            outcome: OperationOutcome::Acquire { rev: 3, lease_id },
        } => lease_id,
        other => panic!("unexpected acquire: {other:?}"),
    };

    // PauseExternal: new writes return UNAVAILABLE without advancing seq,
    // while GetOperation AND equivalent replay of seq=1 still succeed!
    assert_eq!(admin.pause_external(3), Ok(4));
    assert_eq!(
        ctrl.rotate(
            conn,
            &target,
            grant_id,
            2,
            4,
            lease_id,
            SecretInput::from_bytes(b"synthetic-key-paused").unwrap(),
            None,
        ),
        Err(NexusError::Unavailable)
    );
    assert_eq!(
        ctrl.get_operation(conn, &target, grant_id, 2),
        Ok(OperationQueryResult::NotSeen { seq: 2 })
    );
    assert_eq!(
        ctrl.acquire(
            conn,
            &target,
            grant_id,
            1,
            2,
            AcquireMode::Unleased,
            40_000,
            SecretInput::from_bytes(b"synthetic-key-v1").unwrap(),
            None,
        ),
        Ok(acq)
    );
    // Changing ANY canonical parameter on seq=1 returns SEQ_REUSE.
    assert_eq!(
        ctrl.acquire(
            conn,
            &target,
            grant_id,
            1,
            2,
            AcquireMode::Unleased,
            40_000,
            SecretInput::from_bytes(b"synthetic-key-DIFFERENT").unwrap(),
            None,
        ),
        Err(NexusError::SeqReuse)
    );
    // Reusing seq=1 with a different method returns SEQ_REUSE.
    assert_eq!(
        ctrl.release(conn, &target, grant_id, 1, 2, lease_id, None),
        Err(NexusError::SeqReuse)
    );

    // Re-allow external writes (rev=5).
    assert_eq!(admin.allow_external(4), Ok(5));

    // Processing deadline already expired -> BUSY without advancing seq.
    assert_eq!(
        ctrl.rotate(
            conn,
            &target,
            grant_id,
            2,
            5,
            lease_id,
            SecretInput::from_bytes(b"synthetic-key-late-proc").unwrap(),
            Some(1_000),
        ),
        Err(NexusError::Busy)
    );
    assert_eq!(
        ctrl.get_operation(conn, &target, grant_id, 2),
        Ok(OperationQueryResult::NotSeen { seq: 2 })
    );

    // SeqGap on new write does not advance highWater.
    assert_eq!(
        ctrl.rotate(
            conn,
            &target,
            grant_id,
            3,
            5,
            lease_id,
            SecretInput::from_bytes(b"synthetic-key-gap").unwrap(),
            None,
        ),
        Err(NexusError::SeqGap)
    );

    // Fill remaining 7 receipt slots (seq 2..=8) within retention window.
    let mut rev = 5u64;
    for seq in 2..=8 {
        let res = ctrl
            .rotate(
                conn,
                &target,
                grant_id,
                seq,
                rev,
                lease_id,
                SecretInput::from_bytes(format!("synthetic-key-seq-{seq}").as_bytes()).unwrap(),
                None,
            )
            .unwrap();
        rev += 1;
        assert_eq!(
            res,
            OperationQueryResult::Complete {
                seq,
                outcome: OperationOutcome::Rotate { rev },
            }
        );
    }

    // 9th write while all 8 receipts are unexpired -> BUSY without advancing seq!
    assert_eq!(
        ctrl.rotate(
            conn,
            &target,
            grant_id,
            9,
            rev,
            lease_id,
            SecretInput::from_bytes(b"synthetic-key-seq-9").unwrap(),
            None,
        ),
        Err(NexusError::Busy)
    );
    assert_eq!(
        ctrl.get_operation(conn, &target, grant_id, 9),
        Ok(OperationQueryResult::NotSeen { seq: 9 })
    );

    // Advance past 60s retention window (lease also expires at 41_000 -> settles to Blocked, rev += 1).
    clock.advance(OPERATION_RETENTION_MS);
    assert_eq!(
        ctrl.get_operation(conn, &target, grant_id, 1),
        Ok(OperationQueryResult::OutcomeExpired { seq: 1 })
    );
    // Retrying expired seq=1 returns OutcomeExpired (never re-executes!).
    assert_eq!(
        ctrl.acquire(
            conn,
            &target,
            grant_id,
            1,
            2,
            AcquireMode::Unleased,
            40_000,
            SecretInput::from_bytes(b"synthetic-key-v1").unwrap(),
            None,
        ),
        Err(NexusError::OutcomeExpired)
    );

    // Now that expired receipts freed the pool, seq=9 succeeds on the settled Blocked slot!
    let snap = ctrl.get_slot(conn, &target, grant_id).unwrap();
    assert_eq!(snap.state, SlotStateKind::Blocked);
    let acq9 = ctrl
        .acquire(
            conn,
            &target,
            grant_id,
            9,
            snap.rev,
            AcquireMode::Unleased,
            20_000,
            SecretInput::from_bytes(b"synthetic-key-seq-9-ok").unwrap(),
            None,
        )
        .unwrap();
    assert!(matches!(
        acq9,
        OperationQueryResult::Complete {
            seq: 9,
            outcome: OperationOutcome::Acquire { .. }
        }
    ));

    // Tightening policy (removing write_credential) turns GetOperation into Forbidden (never leaks history).
    let read_only_policy = SlotAccessPolicy {
        write_credential: false,
        write_config: false,
        ..public_full_policy()
    };
    let cur_rev = admin.snapshot().unwrap().rev;
    admin.set_access_policy(cur_rev, read_only_policy).unwrap();
    assert_eq!(
        ctrl.get_operation(conn, &target, grant_id, 9),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        ctrl.get_operation(conn, &target, grant_id, 1),
        Err(NexusError::Forbidden)
    );
}

#[test]
fn pairing_rejects_an_unprovable_window_without_faulting_the_control_epoch() {
    let (runtime, ctrl, clock, profile_id, managed, _) =
        start_host_and_control(5_000, public_full_policy());
    let offer = make_offer(ctrl.control_runtime_id(), 1, 31);
    let caps = GrantCapabilities {
        inspect: true,
        ..GrantCapabilities::empty()
    };
    let import = || {
        ctrl.import_pairing_offer(
            &profile_id,
            managed.slot_id,
            offer.clone(),
            caps,
            60_000,
            None,
        )
    };
    clock
        .set_interval(5_000, 5_000 + CONFIRMATION_WINDOW_MS)
        .unwrap();
    assert_eq!(import(), Err(NexusError::Forbidden));
    clock.set_exact(5_000 + CONFIRMATION_WINDOW_MS);
    let pending = import().unwrap();
    assert_eq!(pending.deadline_ms, 5_000 + 2 * CONFIRMATION_WINDOW_MS);
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

#[test]
fn pairing_confirmation_limits_used_identities_redelivery_and_connection_pools() {
    let (runtime, ctrl, clock, profile_id, managed, _local) =
        start_host_and_control(5_000, public_full_policy());
    let admin = runtime.local_admin(managed.slot_id).unwrap();
    let rt_id = ctrl.control_runtime_id();

    // Public + discover + listener_ready => discovery candidate advertised.
    assert!(ctrl.discovery_candidate().is_some());

    // Wrong epoch offer is rejected with Forbidden.
    let wrong_epoch_offer = PairingOffer {
        epoch: keynexus_types::EpochId::from_bytes([0xee; 16]),
        ..make_offer(rt_id, 1, 31)
    };
    let inspect_caps = GrantCapabilities {
        inspect: true,
        ..GrantCapabilities::empty()
    };
    assert_eq!(
        ctrl.import_pairing_offer(
            &profile_id,
            managed.slot_id,
            wrong_epoch_offer,
            inspect_caps,
            60_000,
            None,
        ),
        Err(NexusError::Forbidden)
    );

    // Occupied confirmation window rejects second import with Busy while preserving first.
    let offer1 = make_offer(rt_id, 1, 31);
    let offer2 = make_offer(rt_id, 2, 32);
    let pending1 = ctrl
        .import_pairing_offer(
            &profile_id,
            managed.slot_id,
            offer1.clone(),
            inspect_caps,
            60_000,
            None,
        )
        .unwrap();
    assert_eq!(
        ctrl.import_pairing_offer(
            &profile_id,
            managed.slot_id,
            offer2.clone(),
            inspect_caps,
            60_000,
            None,
        ),
        Err(NexusError::Busy)
    );

    // Explicit cancel frees slot; 60s expiry also clears stale confirmation.
    assert_eq!(ctrl.cancel_pairing_confirmation(&pending1), Ok(true));
    let pending2 = ctrl
        .import_pairing_offer(
            &profile_id,
            managed.slot_id,
            offer2.clone(),
            inspect_caps,
            60_000,
            None,
        )
        .unwrap();
    clock.advance(CONFIRMATION_WINDOW_MS);
    assert_eq!(ctrl.approve_grant(&pending2), Err(NexusError::Forbidden));

    // Write capability without BindingConfirmation is Forbidden.
    let write_caps = GrantCapabilities {
        inspect: true,
        write: true,
        ..GrantCapabilities::empty()
    };
    let no_binding_pending = ctrl
        .import_pairing_offer(
            &profile_id,
            managed.slot_id,
            offer1.clone(),
            write_caps,
            60_000,
            None,
        )
        .unwrap();
    assert_eq!(
        ctrl.approve_grant(&no_binding_pending),
        Err(NexusError::Forbidden)
    );

    // Approve offer1 with valid BindingConfirmation and test lost-reply redelivery.
    let valid_pending = ctrl
        .import_pairing_offer(
            &profile_id,
            managed.slot_id,
            offer1.clone(),
            write_caps,
            60_000,
            Some(make_disclosure("api.example.test")),
        )
        .unwrap();
    let (rev, original_material) = ctrl.approve_grant(&valid_pending).unwrap();
    assert_eq!(rev, 1);
    assert!(original_material.binding_confirmation.is_some());
    let grant1 = original_material.approval.grant_id;

    // Lost-reply redelivery succeeds even when `pair` switch is later turned off!
    let no_pair_policy = SlotAccessPolicy {
        pair: false,
        ..public_full_policy()
    };
    admin.set_access_policy(1, no_pair_policy).unwrap();
    assert_eq!(
        ctrl.redeliver_grant_material(&profile_id, managed.slot_id, grant1),
        Ok(original_material.clone())
    );
    // Turning `pair` back on.
    admin.set_access_policy(2, public_full_policy()).unwrap();

    // Used-identity cap preserves original grant and blocks new approval without evicting used records.
    ctrl.set_max_used_identities_for_test(1).unwrap();
    let pending_cap = ctrl
        .import_pairing_offer(
            &profile_id,
            managed.slot_id,
            offer2.clone(),
            inspect_caps,
            60_000,
            None,
        )
        .unwrap();
    assert_eq!(
        ctrl.approve_grant(&pending_cap),
        Err(NexusError::LimitExceeded)
    );
    assert_eq!(
        ctrl.redeliver_grant_material(&profile_id, managed.slot_id, grant1),
        Ok(original_material)
    );
    ctrl.set_max_used_identities_for_test(2_048).unwrap();
    ctrl.cancel_pairing_confirmation(&pending_cap).unwrap();

    // Revoking grant1 still keeps offer1's offerId and clientLeafSha256 permanently used in this epoch!
    assert_eq!(admin.remove_grant(grant1), Ok((4, true)));
    assert_eq!(
        ctrl.redeliver_grant_material(&profile_id, managed.slot_id, grant1),
        Err(NexusError::Forbidden)
    );
    for reused in [
        make_offer(rt_id, 1, 99),  // reused offerId
        make_offer(rt_id, 99, 31), // reused clientLeafSha256
    ] {
        let p = ctrl
            .import_pairing_offer(
                &profile_id,
                managed.slot_id,
                reused,
                inspect_caps,
                60_000,
                None,
            )
            .unwrap();
        assert_eq!(ctrl.approve_grant(&p), Err(NexusError::Forbidden));
    }

    // Separate prebind (4) and bound (12) pools + non-BindTarget close + single bound conn per grant.
    let (grant2, bound_conn, offer_g2) = approve_and_bind(
        &ctrl,
        &profile_id,
        managed.slot_id,
        10,
        40,
        inspect_caps,
        60_000,
        false,
    );
    assert_eq!(ctrl.bound_connection_count(), 1);
    assert_eq!(ctrl.prebind_connection_count(), 0);

    // Fill all 4 prebind slots -> 5th returns ConnectionClosed.
    let mut prebinds = Vec::new();
    for _ in 0..MAX_PREBIND_CONNECTIONS {
        prebinds.push(ctrl.accept_connection().unwrap());
    }
    assert_eq!(ctrl.accept_connection(), Err(NexusError::ConnectionClosed));

    // Rejecting non-BindTarget first request releases its prebind slot.
    assert_eq!(
        ctrl.reject_non_bind_first_request(prebinds[0]),
        NexusError::ConnectionClosed
    );
    assert_eq!(ctrl.prebind_connection_count(), MAX_PREBIND_CONNECTIONS - 1);

    // Duplicate bound connection for same grant returns Busy without evicting original bound_conn.
    let dup_conn = ctrl.accept_connection().unwrap();
    let target = target_for(&ctrl, &profile_id, managed.slot_id);
    assert_eq!(
        ctrl.bind_target(
            dup_conn,
            Some(peer_from_offer(&offer_g2)),
            target.clone(),
            grant2
        ),
        Err(NexusError::Busy)
    );
    // Original bound_conn still works!
    assert!(ctrl.get_slot(bound_conn, &target, grant2).is_ok());

    // Disconnect releases bound slot without revoking grant2.
    ctrl.disconnect(bound_conn);
    assert_eq!(ctrl.bound_connection_count(), 0);
    let reconnect = ctrl.accept_connection().unwrap();
    ctrl.bind_target(
        reconnect,
        Some(peer_from_offer(&offer_g2)),
        target.clone(),
        grant2,
    )
    .unwrap();
    assert!(ctrl.get_slot(reconnect, &target, grant2).is_ok());

    // Clean up remaining prebinds and verify bound cap constant sanity.
    for c in &prebinds[1..] {
        ctrl.disconnect(*c);
    }
    assert_eq!(MAX_BOUND_CONNECTIONS, 12);
}

#[test]
fn per_row_onboarding_partial_failure_leaves_uncommitted_rows_clean() {
    let (runtime, ctrl, _clock, profile_id, managed, _local) =
        start_host_and_control(1_000, public_full_policy());
    let rt_id = ctrl.control_runtime_id();

    // Confirm an initial selection before onboarding and ensure onboarding NEVER alters selection.
    let initial_sel = runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: managed.setting_id,
                model_entry_id: Some(managed.model_entry_ids[0]),
                operation: OperationKind::OpenAiChatCompletions,
            },
        )
        .unwrap();
    let before_count = runtime.list_settings(&profile_id).unwrap().len();

    let write_caps = GrantCapabilities {
        inspect: true,
        write: true,
        ..GrantCapabilities::empty()
    };

    // Row 0: valid, 0 initial models.
    let row0 = ConfigTargetRowSpec {
        profile_id: profile_id.clone(),
        setting_label: DisplayLabel::new("Onboard Zero Models").unwrap(),
        slot_label: Some(SlotLabel::new("onboard-0").unwrap()),
        binding: make_binding(0x51, "https://onboard0.example.test/v1"),
        access_policy: public_full_policy(),
        initial_models: vec![],
        offer: make_offer(rt_id, 51, 61),
        capabilities: write_caps,
        grant_ttl_ms: 60_000,
        binding_disclosure: Some(make_disclosure("onboard0.example.test")),
    };
    // Row 1: invalid (missing BindingConfirmation for write).
    let row1_bad = ConfigTargetRowSpec {
        profile_id: profile_id.clone(),
        setting_label: DisplayLabel::new("Onboard Missing Binding").unwrap(),
        slot_label: Some(SlotLabel::new("onboard-1").unwrap()),
        binding: make_binding(0x52, "https://onboard1.example.test/v1"),
        access_policy: public_full_policy(),
        initial_models: vec![],
        offer: make_offer(rt_id, 52, 62),
        capabilities: write_caps,
        grant_ttl_ms: 60_000,
        binding_disclosure: None,
    };
    // Row 2: valid, 2 initial models.
    let row2 = ConfigTargetRowSpec {
        profile_id: profile_id.clone(),
        setting_label: DisplayLabel::new("Onboard Two Models").unwrap(),
        slot_label: Some(SlotLabel::new("onboard-2").unwrap()),
        binding: make_binding(0x53, "https://onboard2.example.test/v1"),
        access_policy: public_full_policy(),
        initial_models: vec![
            ModelSpec {
                provider_model_id: ProviderModelId::new("m-alpha").unwrap(),
                label: DisplayLabel::new("Alpha").unwrap(),
                operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
                enabled: true,
            },
            ModelSpec {
                provider_model_id: ProviderModelId::new("m-beta").unwrap(),
                label: DisplayLabel::new("Beta").unwrap(),
                operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
                enabled: true,
            },
        ],
        offer: make_offer(rt_id, 53, 63),
        capabilities: write_caps,
        grant_ttl_ms: 60_000,
        binding_disclosure: Some(make_disclosure("onboard2.example.test")),
    };

    let rejected_leaf = row1_bad.offer.client_leaf_sha256;
    let results = ctrl
        .approve_config_targets(vec![row0.clone(), row1_bad, row2.clone()])
        .unwrap();
    assert_eq!(results.len(), 3);
    let ok0 = results[0].as_ref().unwrap();
    assert_eq!(results[1], Err(NexusError::Forbidden));
    let ok2 = results[2].as_ref().unwrap();

    // 仅已提交行可用于握手，失败行不能留下可查询的根证书。
    for row in [&row0, &row2] {
        assert_eq!(
            ctrl.client_ca_der(&row.offer.client_leaf_sha256).as_deref(),
            Some(row.offer.client_ca_der.as_slice())
        );
    }
    assert_eq!(ctrl.client_ca_der(&rejected_leaf), None);

    // Only 2 new settings were published; failed row 1 left zero residue.
    assert_eq!(
        runtime.list_settings(&profile_id).unwrap().len(),
        before_count + 2
    );
    assert_eq!(ok0.model_entry_ids.len(), 0);
    assert_eq!(ok2.model_entry_ids.len(), 2);
    assert_eq!(
        ok0.material
            .binding_confirmation
            .as_ref()
            .unwrap()
            .setting_id,
        Some(ok0.setting_id)
    );
    assert_eq!(
        ok2.material
            .binding_confirmation
            .as_ref()
            .unwrap()
            .setting_id,
        Some(ok2.setting_id)
    );

    // Failed row 1's offerId & leaf were NOT marked used and can succeed once fixed!
    let row1_fixed = ConfigTargetRowSpec {
        profile_id: profile_id.clone(),
        setting_label: DisplayLabel::new("Onboard Fixed").unwrap(),
        slot_label: Some(SlotLabel::new("onboard-1-fixed").unwrap()),
        binding: make_binding(0x52, "https://onboard1.example.test/v1"),
        access_policy: public_full_policy(),
        initial_models: vec![],
        offer: make_offer(rt_id, 52, 62),
        capabilities: write_caps,
        grant_ttl_ms: 60_000,
        binding_disclosure: Some(make_disclosure("onboard1.example.test")),
    };
    let fixed_res = ctrl.approve_config_targets(vec![row1_fixed]).unwrap();
    assert!(fixed_res[0].is_ok());

    // Batch > 8 rows is rejected with LimitExceeded.
    let too_many: Vec<ConfigTargetRowSpec> = (0..=MAX_ONBOARDING_BATCH_ROWS)
        .map(|_| row0.clone())
        .collect();
    assert_eq!(
        ctrl.approve_config_targets(too_many),
        Err(NexusError::LimitExceeded)
    );

    // User selection was never modified by onboarding.
    assert_eq!(
        runtime.selection_snapshot(&profile_id).unwrap(),
        initial_sel
    );
}

#[test]
fn dedicated_get_key_double_fence_audit_and_invalidation() {
    let (runtime, ctrl, clock, profile_id, managed, local_only) =
        start_host_and_control(10_000, public_full_policy());
    let admin = runtime.local_admin(managed.slot_id).unwrap();
    let target = target_for(&ctrl, &profile_id, managed.slot_id);

    // Set a local baseline secret (rev=1, credentialRev=1) and allow external writes (rev=2).
    assert_eq!(
        admin.set_local(
            0,
            SecretInput::from_bytes(b"synthetic-getkey-secret-1").unwrap()
        ),
        Ok(1)
    );
    assert_eq!(admin.allow_external(1), Ok(2));

    // Approve a grant with ONLY `get_key` (no `inspect`!) — must succeed per protocol!
    let get_key_only = GrantCapabilities {
        get_key: true,
        ..GrantCapabilities::empty()
    };
    let (grant_gk, conn_gk, _) = approve_and_bind(
        &ctrl,
        &profile_id,
        managed.slot_id,
        70,
        80,
        get_key_only,
        100_000,
        true,
    );
    // And a write+renew grant to test lease-deadline cap & non-extension on Renew.
    let write_renew = GrantCapabilities {
        inspect: true,
        write: true,
        renew: true,
        ..GrantCapabilities::empty()
    };
    let (grant_wr, conn_wr, _) = approve_and_bind(
        &ctrl,
        &profile_id,
        managed.slot_id,
        71,
        81,
        write_renew,
        100_000,
        true,
    );

    // Private slot never permits ApproveKeyRead.
    assert_eq!(
        ctrl.approve_key_read(&profile_id, local_only.slot_id, grant_gk, 0, 1),
        Err(NexusError::Forbidden)
    );

    // Approve single-use GetKey on public slot at rev=4 (policy_rev=0, credential_rev=1).
    let token = ctrl
        .approve_key_read(&profile_id, managed.slot_id, grant_gk, 0, 1)
        .unwrap();
    // Max 1 pending approval per grant.
    assert_eq!(
        ctrl.approve_key_read(&profile_id, managed.slot_id, grant_gk, 0, 1),
        Err(NexusError::Busy)
    );

    // Wrong readId or wrong expectedCredentialRev -> Forbidden without consuming approval!
    assert_eq!(
        ctrl.commit_get_key(
            conn_gk,
            &target,
            grant_gk,
            keynexus_types::ReadId::from_bytes([0x99; 16]),
            1,
        )
        .err(),
        Some(NexusError::Forbidden)
    );
    assert_eq!(
        ctrl.commit_get_key(conn_gk, &target, grant_gk, token.read_id, 2)
            .err(),
        Some(NexusError::Forbidden)
    );

    // Commit first fence -> consumes approval, records audit, preserves rev & lastAdmittedCredentialRev!
    let rev_before = admin.snapshot().unwrap().rev;
    let mut prepared = ctrl
        .commit_get_key(conn_gk, &target, grant_gk, token.read_id, 1)
        .unwrap();
    assert_eq!(admin.snapshot().unwrap().rev, rev_before);
    assert_eq!(admin.snapshot().unwrap().last_admitted_credential_rev, None);
    // Approval is single-use: replaying commit returns Forbidden.
    assert_eq!(
        ctrl.commit_get_key(conn_gk, &target, grant_gk, token.read_id, 1)
            .err(),
        Some(NexusError::Forbidden)
    );

    // Second send-admission fence succeeds into dedicated RevealBuffer.
    let mut out = RevealBuffer::<MAX_API_KEY_LEN>::new();
    let len = ctrl
        .handoff_get_key(&target, &mut prepared, &mut out)
        .unwrap();
    assert_eq!(out.as_bytes(), b"synthetic-getkey-secret-1");
    assert_eq!(len, b"synthetic-getkey-secret-1".len());
    out.clear();
    // Prepared read cannot be handed off twice.
    assert_eq!(
        ctrl.handoff_get_key(&target, &mut prepared, &mut out),
        Err(NexusError::ConnectionClosed)
    );
    // Verify "permitted return" audit event was recorded WITHOUT leaking `readId` (`05-security.md` §4).
    let audits = ctrl.drain_key_read_audit_events().unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].grant_id, grant_gk);
    assert_eq!(audits[0].credential_rev, 1);
    assert!(
        !format!("{audits:?}").contains(&token.read_id.to_base64url()),
        "KeyReadAuditEvent MUST NOT record readId (05-security.md §4)"
    );

    // Reconnect conn_gk (previous double-handoff failure closed it).
    let conn_gk = ctrl.accept_connection().unwrap();
    let offer_gk = make_offer(ctrl.control_runtime_id(), 70, 80);
    ctrl.bind_target(
        conn_gk,
        Some(peer_from_offer(&offer_gk)),
        target.clone(),
        grant_gk,
    )
    .unwrap();

    // Acquire a 15s lease via grant_wr (smaller than 30s approval window!), then approve GetKey.
    let snap = admin.snapshot().unwrap();
    let acq = ctrl
        .acquire(
            conn_wr,
            &target,
            grant_wr,
            1,
            snap.rev,
            AcquireMode::Unleased,
            15_000,
            SecretInput::from_bytes(b"synthetic-leased-for-getkey").unwrap(),
            None,
        )
        .unwrap();
    let (leased_rev, lease_id) = match acq {
        OperationQueryResult::Complete {
            outcome: OperationOutcome::Acquire { rev, lease_id },
            ..
        } => (rev, lease_id),
        other => panic!("unexpected: {other:?}"),
    };
    let tok2 = ctrl
        .approve_key_read(
            &profile_id,
            managed.slot_id,
            grant_gk,
            snap.policy_rev,
            leased_rev,
        )
        .unwrap();
    let mut prep2 = ctrl
        .commit_get_key(conn_gk, &target, grant_gk, tok2.read_id, leased_rev)
        .unwrap();

    // Renew lease to +60s BEFORE second fence: original approval deadline (now+15s) MUST NOT extend!
    ctrl.renew(
        conn_wr, &target, grant_wr, 2, leased_rev, lease_id, 60_000, None,
    )
    .unwrap();
    clock.advance(15_000);
    const { assert!(15_000 < KEY_READ_APPROVAL_WINDOW_MS) };
    assert_eq!(
        ctrl.handoff_get_key(&target, &mut prep2, &mut out),
        Err(NexusError::ConnectionClosed)
    );
    assert!(out.is_empty());
    // Connection was closed and approval stays consumed.
    assert_eq!(ctrl.bound_connection_count(), 1); // only conn_wr remains

    // Test org-policy invalidation between first commit and second handoff fence.
    let conn_gk2 = ctrl.accept_connection().unwrap();
    ctrl.bind_target(
        conn_gk2,
        Some(peer_from_offer(&offer_gk)),
        target.clone(),
        grant_gk,
    )
    .unwrap();
    let tok3 = ctrl
        .approve_key_read(
            &profile_id,
            managed.slot_id,
            grant_gk,
            snap.policy_rev,
            leased_rev,
        )
        .unwrap();
    let mut prep3 = ctrl
        .commit_get_key(conn_gk2, &target, grant_gk, tok3.read_id, leased_rev)
        .unwrap();
    admin.set_organization_allows(false).unwrap();
    assert_eq!(
        ctrl.handoff_get_key(&target, &mut prep3, &mut out),
        Err(NexusError::ConnectionClosed)
    );
    assert!(out.is_empty());
}

#[test]
fn clock_intervals_fault_latch_leased_dispatch_and_control_stop_reopen() {
    let (runtime, ctrl, clock, profile_id, managed, local_only) =
        start_host_and_control(1_000, public_full_policy());
    let admin = runtime.local_admin(managed.slot_id).unwrap();
    let local_admin = runtime.local_admin(local_only.slot_id).unwrap();
    let target = target_for(&ctrl, &profile_id, managed.slot_id);

    // Put a local Baseline key on local_only slot to prove control faults/stops never hurt local Baseline.
    assert_eq!(
        local_admin.set_local(
            0,
            SecretInput::from_bytes(b"synthetic-local-baseline").unwrap()
        ),
        Ok(1)
    );

    assert_eq!(admin.allow_external(0), Ok(1));
    let caps = GrantCapabilities {
        inspect: true,
        write: true,
        ..GrantCapabilities::empty()
    };
    let (grant_holder, conn_holder, _) = approve_and_bind(
        &ctrl,
        &profile_id,
        managed.slot_id,
        90,
        91,
        caps,
        60_000,
        true,
    );
    let (_grant_short, _conn_short, _) = approve_and_bind(
        &ctrl,
        &profile_id,
        managed.slot_id,
        92,
        93,
        caps,
        5_000,
        true,
    );

    // Interval clock [1000, 1050]: Acquire with ttl=1000ms has conservative remaining 950ms < 1000ms -> Conflict!
    clock.set_interval(1_000, 1_050).unwrap();
    assert_eq!(
        ctrl.acquire(
            conn_holder,
            &target,
            grant_holder,
            1,
            3,
            AcquireMode::Unleased,
            1_000,
            SecretInput::from_bytes(b"synthetic-too-short").unwrap(),
            None,
        ),
        Ok(OperationQueryResult::Complete {
            seq: 1,
            outcome: OperationOutcome::Conflict,
        })
    );

    // Acquire with ttl=20_000ms succeeds (deadline = 1000 + 20000 = 21000, remaining = 19950 >= 1000).
    let acq = ctrl
        .acquire(
            conn_holder,
            &target,
            grant_holder,
            2,
            3,
            AcquireMode::Unleased,
            20_000,
            SecretInput::from_bytes(b"synthetic-leased-dispatch-key").unwrap(),
            None,
        )
        .unwrap();
    assert!(matches!(
        acq,
        OperationQueryResult::Complete {
            seq: 2,
            outcome: OperationOutcome::Acquire { rev: 4, .. }
        }
    ));

    // Advance past non-holder short grant expiry (6_000): active lease stays alive!
    clock.set_exact(7_000);
    let snap = ctrl.get_slot(conn_holder, &target, grant_holder).unwrap();
    assert_eq!(snap.state, SlotStateKind::Leased);
    assert_eq!(snap.credential_rev, Some(4));

    // Select managed slot and perform verified dispatch admission on Leased value!
    let sel = runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: managed.setting_id,
                model_entry_id: Some(managed.model_entry_ids[0]),
                operation: OperationKind::OpenAiChatCompletions,
            },
        )
        .unwrap();
    let mut attempt = runtime.prepare_selected_dispatch(&profile_id).unwrap();
    assert!(attempt.holds_control_resources());
    let conn = VerifiedConnection::verify_with_egress_policy(
        &attempt,
        &crate::egress::synthetic_direct(
            attempt.destination(),
            attempt.destination().tls_server_name(),
        ),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let admitted = runtime
        .admit_prepared_auth_into(&attempt, &conn, &mut auth)
        .unwrap();
    assert_eq!(admitted.admission.credential_rev, 4);
    assert_eq!(auth.as_bytes(), b"synthetic-leased-dispatch-key");
    auth.clear();
    assert_eq!(
        admin.snapshot().unwrap().last_admitted_credential_rev,
        Some(4)
    );

    // RT-05: Control stop times out while attempt holds control registration,
    // then succeeds immediately once `attempt.release_control_resources()` is called
    // EVEN WHILE `attempt` still holds its host registration for the ongoing stream!
    assert_eq!(
        runtime.stop_control(ShutdownDeadline::from_millis(20)),
        Err(NexusError::ShutdownTimeout)
    );
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Draining);
    // Cannot start a new control epoch while old one is still Draining.
    assert_eq!(
        runtime
            .start_control(ControlStartConfig {
                clock: clock.clone(),
                server_ca_der: vec![0x30, 0x82, 0x01, 0x05],
                server_leaf_sha256: CertFingerprint::from_bytes([0xf1; 32]),
                registry_label: None,
            })
            .err(),
        Some(NexusError::Busy)
    );

    attempt.release_control_resources();
    assert!(!attempt.holds_control_resources());
    runtime
        .stop_control(ShutdownDeadline::from_millis(500))
        .unwrap();
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Stopped);
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Serving);
    assert_eq!(runtime.active_registrations(), 1); // host stream still tracked!
    attempt.finish();

    // After control stop: managed slot is Blocked with monotonic rev, local_only Baseline & selection preserved!
    let managed_after = admin.snapshot().unwrap();
    assert_eq!(managed_after.state, SlotStateKind::Blocked);
    assert!(managed_after.rev > 4);
    assert!(!managed_after.external_writes_allowed);
    assert_eq!(
        local_admin.snapshot().unwrap().state,
        SlotStateKind::Baseline
    );
    assert_eq!(runtime.selection_snapshot(&profile_id).unwrap(), sel);

    // Reopen a brand-new control epoch: fresh (instanceId, epoch), monotonic slot rev preserved!
    let ctrl2 = runtime
        .start_control(ControlStartConfig {
            clock: clock.clone(),
            server_ca_der: vec![0x30, 0x82, 0x01, 0x06],
            server_leaf_sha256: CertFingerprint::from_bytes([0xf2; 32]),
            registry_label: None,
        })
        .unwrap();
    assert_ne!(ctrl2.control_runtime_id(), ctrl.control_runtime_id());
    ctrl2
        .mark_listener_ready(ctrl2.control_runtime_id())
        .unwrap();
    // Stale runtime ID cannot mark listener ready.
    assert_eq!(
        ctrl2.mark_listener_ready(ctrl.control_runtime_id()),
        Err(NexusError::Unavailable)
    );

    // Clock fault latch blocks control ops, while local Baseline admission & BlockAndDisarm keep working!
    ctrl2.latch_clock_fault();
    assert!(ctrl2.is_clock_faulted());
    assert_eq!(ctrl2.accept_connection(), Err(NexusError::ClockFault));

    let sel_local = runtime
        .confirm_selection(
            sel.selection_rev,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: local_only.setting_id,
                model_entry_id: Some(local_only.model_entry_ids[0]),
                operation: OperationKind::OpenAiChatCompletions,
            },
        )
        .unwrap();
    assert!(sel_local.selected.is_some());
    let local_attempt = runtime.prepare_selected_dispatch(&profile_id).unwrap();
    assert!(!local_attempt.holds_control_resources());
    let local_conn = VerifiedConnection::verify_with_egress_policy(
        &local_attempt,
        &crate::egress::synthetic_direct(
            local_attempt.destination(),
            local_attempt.destination().tls_server_name(),
        ),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let local_admitted = runtime
        .admit_prepared_auth_into(&local_attempt, &local_conn, &mut auth)
        .unwrap();
    assert_eq!(local_admitted.admission.credential_rev, 1);
    assert_eq!(auth.as_bytes(), b"synthetic-local-baseline");
    auth.clear();
    local_attempt.finish();

    // Emergency BlockAndDisarm works even with a faulted control clock!
    assert!(admin.block_and_disarm().is_ok());
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Stopped);
}

#[test]
fn set_local_on_leased_slot_ends_lease_pauses_external_and_keeps_valid_grants() {
    let (runtime, ctrl, _clock, profile_id, managed, _local) =
        start_host_and_control(1_000, public_full_policy());
    let admin = runtime.local_admin(managed.slot_id).unwrap();
    let target = target_for(&ctrl, &profile_id, managed.slot_id);

    assert_eq!(admin.allow_external(0), Ok(1));
    let caps = GrantCapabilities {
        inspect: true,
        write: true,
        ..GrantCapabilities::empty()
    };
    let (grant_id, conn, _) = approve_and_bind(
        &ctrl,
        &profile_id,
        managed.slot_id,
        1,
        101,
        caps,
        60_000,
        true,
    );

    let acq = ctrl
        .acquire(
            conn,
            &target,
            grant_id,
            1,
            2,
            AcquireMode::Unleased,
            30_000,
            SecretInput::from_bytes(b"synthetic-external-key").unwrap(),
            None,
        )
        .unwrap();
    assert!(matches!(
        acq,
        OperationQueryResult::Complete {
            seq: 1,
            outcome: OperationOutcome::Acquire { rev: 3, .. }
        }
    ));

    // ClearLocal must reject Leased with Conflict (`04-protocol.md` §3).
    assert_eq!(admin.clear_local(3), Err(NexusError::Conflict));

    // SetLocal ends active lease, pauses external writes, transitions to Baseline, and preserves grant + receipts!
    assert_eq!(
        admin.set_local(
            3,
            SecretInput::from_bytes(b"synthetic-local-takeover").unwrap()
        ),
        Ok(4)
    );
    let snap = ctrl.get_slot(conn, &target, grant_id).unwrap();
    assert_eq!(snap.state, SlotStateKind::Baseline);
    assert_eq!(snap.rev, 4);
    assert_eq!(snap.credential_rev, Some(4));
    assert!(!snap.external_writes_allowed);
    assert_eq!(snap.lease, None);

    // Grant remains valid and can query its historical receipt even while paused!
    assert_eq!(ctrl.get_operation(conn, &target, grant_id, 1), Ok(acq));
}

#[test]
fn organization_policy_blocks_external_credential_writes_and_notifies_subscribers() {
    let (runtime, ctrl, _clock, profile_id, managed, _local_only) =
        start_host_and_control(10_000, public_full_policy());
    let admin = runtime.local_admin(managed.slot_id).unwrap();
    let target = target_for(&ctrl, &profile_id, managed.slot_id);
    let mut sub = runtime.subscribe().unwrap();

    assert_eq!(admin.allow_external(0), Ok(1));
    assert!(
        sub.wait_change(std::time::Duration::from_millis(50))
            .unwrap()
            .is_some()
    );

    let caps = GrantCapabilities {
        inspect: true,
        write: true,
        renew: true,
        ..GrantCapabilities::empty()
    };
    let (grant_id, conn, _) = approve_and_bind(
        &ctrl,
        &profile_id,
        managed.slot_id,
        71,
        72,
        caps,
        60_000,
        true,
    );
    assert!(
        sub.wait_change(std::time::Duration::from_millis(50))
            .unwrap()
            .is_some()
    );

    // Acquire a lease while org allows, then disable org policy.
    let acq = ctrl
        .acquire(
            conn,
            &target,
            grant_id,
            1,
            2,
            AcquireMode::Unleased,
            30_000,
            SecretInput::from_bytes(b"synthetic-org-allowed-key").unwrap(),
            None,
        )
        .unwrap();
    let lease_id = match acq {
        OperationQueryResult::Complete {
            outcome: OperationOutcome::Acquire { lease_id, rev: 3 },
            ..
        } => lease_id,
        other => panic!("unexpected acquire outcome: {other:?}"),
    };
    assert!(
        sub.wait_change(std::time::Duration::from_millis(50))
            .unwrap()
            .is_some()
    );

    // Disabling org policy closes external_writes_allowed (advancing rev 3 -> 4), notifies
    // subscribers, and rejects GetSlot & external credential writes with Forbidden without advancing seq.
    admin.set_organization_allows(false).unwrap();
    assert!(!admin.snapshot().unwrap().external_writes_allowed);
    assert_eq!(admin.snapshot().unwrap().rev, 4);
    assert!(
        sub.wait_change(std::time::Duration::from_millis(50))
            .unwrap()
            .is_some()
    );

    assert_eq!(
        ctrl.get_slot(conn, &target, grant_id),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        ctrl.rotate(
            conn,
            &target,
            grant_id,
            2,
            4,
            lease_id,
            SecretInput::from_bytes(b"synthetic-org-blocked-rotate").unwrap(),
            None,
        ),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        ctrl.renew(conn, &target, grant_id, 2, 4, lease_id, 45_000, None),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        ctrl.release(conn, &target, grant_id, 2, 4, lease_id, None),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        ctrl.get_operation(conn, &target, grant_id, 2),
        Err(NexusError::Forbidden)
    );

    // Re-enabling org policy restores GetSlot/GetOperation while keeping external writes safely
    // paused until the trusted host explicitly re-enables them (`04-protocol.md` §3).
    admin.set_organization_allows(true).unwrap();
    let snap = ctrl.get_slot(conn, &target, grant_id).unwrap();
    assert!(!snap.external_writes_allowed);
    assert_eq!(
        ctrl.get_operation(conn, &target, grant_id, 2),
        Ok(OperationQueryResult::NotSeen { seq: 2 })
    );
    assert_eq!(
        ctrl.release(conn, &target, grant_id, 2, 4, lease_id, None),
        Err(NexusError::Unavailable)
    );
    assert_eq!(admin.allow_external(4), Ok(5));
    assert!(matches!(
        ctrl.release(conn, &target, grant_id, 2, 5, lease_id, None),
        Ok(OperationQueryResult::Complete {
            seq: 2,
            outcome: OperationOutcome::Release { rev: 6 },
        })
    ));

    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

/// <summary>组织禁止必须同时撤销待消费批准和已提交但未发送的读取，重新允许后须重新批准。</summary>
#[test]
fn organization_reenable_invalidates_both_key_read_stages() {
    for open in [false, true] {
        let (host, ctrl, _clock, profile, managed, _) =
            start_host_and_control(10_000, public_full_policy());
        let slot = managed.slot_id;
        let admin = host.local_admin(slot).unwrap();
        let target = target_for(&ctrl, &profile, slot);
        let secret = b"synthetic-organization-getkey";
        admin
            .set_local(0, SecretInput::from_bytes(secret).unwrap())
            .unwrap();
        if open {
            admin.allow_external(1).unwrap();
        }
        let (grant, conn, offer) = approve_and_bind(
            &ctrl,
            &profile,
            slot,
            70,
            80,
            GrantCapabilities {
                get_key: true,
                ..GrantCapabilities::empty()
            },
            100_000,
            true,
        );
        let approve = || {
            ctrl.approve_key_read(&profile, slot, grant, 0, 1)
                .unwrap()
                .read_id
        };
        let consumed = approve();
        let mut prepared = ctrl
            .commit_get_key(conn, &target, grant, consumed, 1)
            .unwrap();
        let pending = approve();
        let before = admin.snapshot().unwrap();
        admin.set_organization_allows(false).unwrap();
        admin.set_organization_allows(false).unwrap();
        admin.set_organization_allows(true).unwrap();
        let after = admin.snapshot().unwrap();
        assert_eq!(after.rev, before.rev + u64::from(open));
        assert_eq!(after.credential_rev, before.credential_rev);
        assert_eq!(after.policy_rev, before.policy_rev);
        assert!(!after.external_writes_allowed);

        // 在关闭原连接或签发新批准前单独核对旧批准，避免把其他状态变化当作失效原因。
        assert_eq!(
            ctrl.commit_get_key(conn, &target, grant, pending, 1).err(),
            Some(NexusError::Forbidden)
        );

        // 即使公开版本全部不变，旧应答也不能交接。审计只记录曾经准许返回。
        let mut out = RevealBuffer::<MAX_API_KEY_LEN>::new();
        assert_eq!(
            ctrl.handoff_get_key(&target, &mut prepared, &mut out),
            Err(NexusError::ConnectionClosed)
        );
        assert!(out.as_bytes().is_empty());
        assert!(!prepared.is_available());
        assert_eq!(ctrl.drain_key_read_audit_events().unwrap().len(), 1);

        // 同一授权重新绑定。迟到的两个旧编号均不能消费新批准。
        let next = ctrl.accept_connection().unwrap();
        ctrl.bind_target(next, Some(peer_from_offer(&offer)), target.clone(), grant)
            .unwrap();
        let fresh = approve();
        for stale in [consumed, pending] {
            assert_eq!(
                ctrl.commit_get_key(next, &target, grant, stale, 1).err(),
                Some(NexusError::Forbidden)
            );
        }
        let mut current = ctrl.commit_get_key(next, &target, grant, fresh, 1).unwrap();
        ctrl.handoff_get_key(&target, &mut current, &mut out)
            .unwrap();
        assert_eq!(out.as_bytes(), secret);
        out.clear();
    }
}
