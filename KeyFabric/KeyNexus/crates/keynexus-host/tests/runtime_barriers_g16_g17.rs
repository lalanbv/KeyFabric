#![forbid(unsafe_code)]

#[path = "support/egress.rs"]
mod egress;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use keynexus_core::{AuthBuffer, ManualClock, RevealBuffer, SecretInput};
use keynexus_host::{
    BindingDisclosureSpec, ControlRuntime, ControlStartConfig, LocalNexusRuntime, LocalSettingSpec,
    ModelSpec, NexusBuilder, RegisteredLocalSetting, SelectionSpec, VerifiedConnection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{
    AcquireMode, AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingId,
    CanonicalDestination, CertFingerprint, ControlRuntimeId, DisplayLabel, EndpointId,
    GrantCapabilities, GrantId, NexusError, OfferId, OperationKind, OperationOutcome,
    OperationQueryResult, OwnerId, PairingOffer, ProfileId, ProviderBinding, ProviderId,
    ProviderModelId, RuntimeLifecycleState, SettingChange, ShutdownDeadline, SlotAccessPolicy,
    SlotId, SlotLabel, SlotVisibility, TargetAddress, TlsBoundary, VerifiedPeerIdentity,
    VersionLabel,
};

fn make_binding(seed: u8, url: &str) -> ProviderBinding {
    ProviderBinding {
        binding_id: BindingId::from_bytes([seed; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        destination: CanonicalDestination::parse_https(url).unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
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

fn make_offer(runtime: ControlRuntimeId, seed: u8) -> PairingOffer {
    PairingOffer {
        offer_id: OfferId::from_bytes([seed; 16]),
        instance_id: runtime.instance_id,
        epoch: runtime.epoch,
        client_ca_der: vec![0x30, 0x82, 0x01, seed.max(1)],
        client_leaf_sha256: CertFingerprint::from_bytes([seed; 32]),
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

fn start_runtime_with_control(
    initial_ms: u64,
) -> (
    LocalNexusRuntime,
    ControlRuntime,
    Arc<ManualClock>,
    ProfileId,
    RegisteredLocalSetting,
    RegisteredLocalSetting,
    ProviderBinding,
) {
    let binding_shared = make_binding(0x11, "https://shared.barrier.test/v1");
    let binding_local = make_binding(0x22, "https://local.barrier.test/v1");
    let mut builder = NexusBuilder::new(ApplicationId::new("g16-g17-host").unwrap())
        .display_name(DisplayLabel::new("G16/G17 Barrier Host").unwrap());
    let profile_id = builder
        .register_profile(
            ProfileId::new("main").unwrap(),
            DisplayLabel::new("Main").unwrap(),
        )
        .unwrap();

    let shared = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Shared Managed").unwrap(),
                slot_label: Some(SlotLabel::new("shared-slot").unwrap()),
                binding: binding_shared.clone(),
                access_policy: public_full_policy(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("gpt-barrier").unwrap(),
                    label: DisplayLabel::new("Barrier Model").unwrap(),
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
                slot_label: Some(SlotLabel::new("local-slot").unwrap()),
                binding: binding_local,
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("local-barrier").unwrap(),
                    label: DisplayLabel::new("Local Model").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let runtime = builder.start_local().unwrap().runtime;
    let clock = ManualClock::new(initial_ms);
    let ctrl = runtime
        .start_control(ControlStartConfig {
            clock: clock.clone(),
            server_ca_der: vec![0x30, 0x82, 0x01, 0x05],
            server_leaf_sha256: CertFingerprint::from_bytes([0xf2; 32]),
            registry_label: Some(DisplayLabel::new("G16 Control").unwrap()),
        })
        .unwrap();
    ctrl.mark_listener_ready(ctrl.control_runtime_id()).unwrap();
    (
        runtime,
        ctrl,
        clock,
        profile_id,
        shared,
        local_only,
        binding_shared,
    )
}

fn approve_and_bind_with_owner(
    ctrl: &ControlRuntime,
    profile_id: &ProfileId,
    slot_id: SlotId,
    seed: u8,
    owner_id: OwnerId,
) -> (GrantId, u64, PairingOffer) {
    let offer = make_offer(ctrl.control_runtime_id(), seed);
    let pending = ctrl
        .import_pairing_offer(
            profile_id,
            slot_id,
            offer.clone(),
            GrantCapabilities {
                inspect: true,
                write: true,
                renew: true,
                get_key: true,
                preview_config: true,
                edit_own_settings: true,
            },
            600_000,
            Some(BindingDisclosureSpec {
                audience: "shared.barrier.test".to_string(),
                dialect: ProviderId::new("openai").unwrap(),
                api_version: Some(VersionLabel::new("v1").unwrap()),
                auth_scheme: AuthScheme::Bearer,
                scope: Some("chat".to_string()),
                tls_boundary: TlsBoundary::Direct,
            }),
        )
        .unwrap();
    let (_rev, material) = ctrl
        .approve_grant_with_owner(&pending, Some(owner_id))
        .unwrap();
    let grant_id = material.approval.grant_id;
    let conn = ctrl.accept_connection().unwrap();
    let target = target_for(ctrl, profile_id, slot_id);
    ctrl.bind_target(conn, Some(peer_from_offer(&offer)), target, grant_id)
        .unwrap();
    (grant_id, conn, offer)
}

#[test]
fn g16_get_key_double_fence_barrier_interleavings_with_private_rotate_revoke_and_stop_control() {
    #[derive(Clone, Copy)]
    enum Interleaving {
        SwitchPrivateFirst,
        RotateFirst,
        RevokeGrantFirst,
        StopControlFirst,
        HandoffBeforePrivate,
    }

    for mode in [
        Interleaving::SwitchPrivateFirst,
        Interleaving::RotateFirst,
        Interleaving::RevokeGrantFirst,
        Interleaving::StopControlFirst,
        Interleaving::HandoffBeforePrivate,
    ] {
        let (runtime, ctrl, _clock, profile_id, shared, _local_only, _) =
            start_runtime_with_control(10_000);
        let (grant_id, conn, _offer) = approve_and_bind_with_owner(
            &ctrl,
            &profile_id,
            shared.slot_id,
            1,
            OwnerId::from_bytes([0xa1; 16]),
        );
        let target = target_for(&ctrl, &profile_id, shared.slot_id);
        let admin = runtime.local_admin(shared.slot_id).unwrap();
        let rev = admin.snapshot().unwrap().rev;
        let rev = admin.allow_external(rev).unwrap();
        let acq = ctrl
            .acquire(
                conn,
                &target,
                grant_id,
                1,
                rev,
                AcquireMode::Unleased,
                60_000,
                SecretInput::from_bytes(b"kf-g16-double-fence-secret-v1").unwrap(),
                Some(30_000),
            )
            .unwrap();
        let (lease_id, leased_rev) = match acq {
            OperationQueryResult::Complete {
                outcome: OperationOutcome::Acquire { lease_id, rev },
                ..
            } => (lease_id, rev),
            other => panic!("unexpected acquire: {other:?}"),
        };

        let snap = admin.snapshot().unwrap();
        let cred_rev = snap.credential_rev.unwrap();
        let token = ctrl
            .approve_key_read(
                &profile_id,
                shared.slot_id,
                grant_id,
                snap.policy_rev,
                cred_rev,
            )
            .unwrap();

        let b_after_commit = Arc::new(Barrier::new(2));
        let b_after_action = Arc::new(Barrier::new(2));

        let ctrl_t = ctrl.clone();
        let target_t = target.clone();
        let b1 = Arc::clone(&b_after_commit);
        let b2 = Arc::clone(&b_after_action);

        let reader = thread::spawn(move || {
            let mut prepared = ctrl_t
                .commit_get_key(conn, &target_t, grant_id, token.read_id, cred_rev)
                .unwrap();
            let mut reveal = RevealBuffer::<MAX_API_KEY_LEN>::new();
            match mode {
                Interleaving::HandoffBeforePrivate => {
                    let res = ctrl_t.handoff_get_key(&target_t, &mut prepared, &mut reveal);
                    assert!(res.is_ok());
                    assert_eq!(reveal.as_bytes(), b"kf-g16-double-fence-secret-v1");
                    reveal.clear();
                    drop(prepared);
                    b1.wait();
                    b2.wait();
                }
                _ => {
                    // Pause strictly between first commit fence (approval consumed) and second handoff fence.
                    b1.wait();
                    b2.wait();
                    let err = ctrl_t
                        .handoff_get_key(&target_t, &mut prepared, &mut reveal)
                        .unwrap_err();
                    assert!(
                        matches!(
                            err,
                            NexusError::ConnectionClosed
                                | NexusError::RuntimeStopping
                                | NexusError::RuntimeDraining
                                | NexusError::RuntimeStopped
                                | NexusError::Forbidden
                        ),
                        "unexpected handoff error: {err:?}"
                    );
                    assert!(
                        reveal.is_empty(),
                        "failed GetKey handoff MUST clear RevealBuffer"
                    );
                    drop(prepared);
                }
            }
        });

        b_after_commit.wait();
        match mode {
            Interleaving::SwitchPrivateFirst | Interleaving::HandoffBeforePrivate => {
                let current_rev = admin.snapshot().unwrap().rev;
                admin
                    .set_access_policy(current_rev, SlotAccessPolicy::private())
                    .unwrap();
                b_after_action.wait();
            }
            Interleaving::RotateFirst => {
                ctrl.rotate(
                    conn,
                    &target,
                    grant_id,
                    2,
                    leased_rev,
                    lease_id,
                    SecretInput::from_bytes(b"kf-g16-double-fence-secret-v2").unwrap(),
                    Some(30_000),
                )
                .unwrap();
                b_after_action.wait();
            }
            Interleaving::RevokeGrantFirst => {
                admin.remove_grant(grant_id).unwrap();
                b_after_action.wait();
            }
            Interleaving::StopControlFirst => {
                ctrl.request_stop();
                b_after_action.wait();
            }
        }

        reader.join().unwrap();
        // Approval remains consumed even when second fence rejected delivery.
        if matches!(
            mode,
            Interleaving::SwitchPrivateFirst | Interleaving::RotateFirst
        ) {
            assert_ne!(
                ctrl.commit_get_key(conn, &target, grant_id, token.read_id, cred_rev)
                    .err(),
                None
            );
        }
        runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
    }
}

#[test]
fn g16_stop_control_completes_while_handed_off_stream_stays_alive_but_host_stop_waits() {
    let (runtime, ctrl, clock, profile_id, shared, local_only, _) =
        start_runtime_with_control(10_000);
    let first_ctrl_id = ctrl.control_runtime_id();

    // Provision independent local slot and leased managed slot.
    let local_admin = runtime.local_admin(local_only.slot_id).unwrap();
    local_admin
        .set_local(
            0,
            SecretInput::from_bytes(b"kf-g16-independent-local").unwrap(),
        )
        .unwrap();
    let local_admitter = runtime.request_admitter(local_only.slot_id).unwrap();
    let local_dest = keynexus_core::VerifiedDestinationRef {
        host_run_id: runtime.host_run_id(),
        slot_id: local_only.slot_id,
        binding_id: local_admitter.binding_id(),
    };

    let (grant_id, conn, _offer) = approve_and_bind_with_owner(
        &ctrl,
        &profile_id,
        shared.slot_id,
        5,
        OwnerId::from_bytes([0xb5; 16]),
    );
    let target = target_for(&ctrl, &profile_id, shared.slot_id);
    let shared_admin = runtime.local_admin(shared.slot_id).unwrap();
    let rev = shared_admin.snapshot().unwrap().rev;
    let rev = shared_admin.allow_external(rev).unwrap();
    ctrl.acquire(
        conn,
        &target,
        grant_id,
        1,
        rev,
        AcquireMode::Unleased,
        60_000,
        SecretInput::from_bytes(b"kf-g16-leased-stream-key").unwrap(),
        Some(30_000),
    )
    .unwrap();

    // Select shared slot, admit auth into transient buffer, then clear buffer while keeping
    // AdmittedDispatch alive to represent an in-flight handed-off HTTP/SSE stream.
    let sel_rev = runtime
        .selection_snapshot(&profile_id)
        .unwrap()
        .selection_rev;
    runtime
        .confirm_selection(
            sel_rev,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: shared.setting_id,
                model_entry_id: Some(shared.model_entry_ids[0]),
                operation: OperationKind::OpenAiChatCompletions,
            },
        )
        .unwrap();
    let mut prepared = runtime.prepare_selected_dispatch(&profile_id).unwrap();
    let vconn = VerifiedConnection::verify_with_egress_policy(
        &prepared,
        &crate::egress::synthetic_direct(
            &CanonicalDestination::parse_https("https://shared.barrier.test/v1").unwrap(),
            "shared.barrier.test",
        ),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let mut auth_buf = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let _admitted = runtime
        .admit_prepared_auth_into(&prepared, &vconn, &mut auth_buf)
        .unwrap();
    assert_eq!(auth_buf.as_bytes(), b"kf-g16-leased-stream-key");
    auth_buf.clear();
    // Release control resources after auth handoff while keeping `prepared` alive to retain
    // the host registration for the remainder of the business stream (G16).
    assert!(prepared.holds_control_resources());
    prepared.release_control_resources();
    assert!(!prepared.holds_control_resources());

    let ext_cb = runtime.register_external_callback_handle().unwrap();

    // Stopping control MUST succeed immediately without waiting for the already handed-off stream
    // or external host callback, and MUST allow reopening a brand new control epoch!
    runtime
        .stop_control(ShutdownDeadline::from_millis(500))
        .unwrap();
    assert_eq!(ctrl.lifecycle_state(), RuntimeLifecycleState::Stopped);

    // Independent local slot keeps admitting seamlessly across control stop & reopen.
    local_admitter
        .admit_auth_into(local_dest, &mut auth_buf)
        .unwrap();
    assert_eq!(auth_buf.as_bytes(), b"kf-g16-independent-local");
    auth_buf.clear();

    let ctrl2 = runtime
        .start_control(ControlStartConfig {
            clock,
            server_ca_der: vec![0x30, 0x82, 0x01, 0x06],
            server_leaf_sha256: CertFingerprint::from_bytes([0xf9; 32]),
            registry_label: Some(DisplayLabel::new("G16 Reopened").unwrap()),
        })
        .unwrap();
    assert_ne!(ctrl2.control_runtime_id().epoch, first_ctrl_id.epoch);
    assert_ne!(
        ctrl2.control_runtime_id().instance_id,
        first_ctrl_id.instance_id
    );

    // Host stop MUST stay Draining while EITHER the handed-off stream OR callback handle lives.
    assert_eq!(
        runtime.stop(ShutdownDeadline::from_millis(25)),
        Err(NexusError::ShutdownTimeout)
    );
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Draining);

    // Dropping the handed-off stream (`prepared`) still leaves the external callback registered -> Draining.
    drop(prepared);
    assert_eq!(
        runtime.stop(ShutdownDeadline::from_millis(25)),
        Err(NexusError::ShutdownTimeout)
    );
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Draining);

    // Once external callback unregisters, host stop completes cleanly to Stopped.
    ext_cb.unregister();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Stopped);
}

#[test]
fn g16_concurrent_admission_vs_emergency_block_and_disarm_barrier_race() {
    let mut builder = NexusBuilder::new(ApplicationId::new("g16-race-host").unwrap());
    let profile_id = builder
        .register_profile(
            ProfileId::new("main").unwrap(),
            DisplayLabel::new("Main").unwrap(),
        )
        .unwrap();
    let setting = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Race Slot").unwrap(),
                slot_label: None,
                binding: make_binding(0x31, "https://race.barrier.test/v1"),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![],
            },
        )
        .unwrap();
    let runtime = builder.start_local().unwrap().runtime;
    let admin = runtime.local_admin(setting.slot_id).unwrap();
    admin
        .set_local(0, SecretInput::from_bytes(b"kf-g16-race-secret").unwrap())
        .unwrap();

    let barrier = Arc::new(Barrier::new(9));
    let disarmed_completed = Arc::new(AtomicBool::new(false));
    let pre_disarm_admissions = Arc::new(AtomicUsize::new(0));
    let post_disarm_leaks = Arc::new(AtomicUsize::new(0));
    let post_disarm_rejections = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for _ in 0..8 {
        let admitter = runtime.request_admitter(setting.slot_id).unwrap();
        let dest = keynexus_core::VerifiedDestinationRef {
            host_run_id: runtime.host_run_id(),
            slot_id: setting.slot_id,
            binding_id: admitter.binding_id(),
        };
        let b = Arc::clone(&barrier);
        let done = Arc::clone(&disarmed_completed);
        let pre_ok = Arc::clone(&pre_disarm_admissions);
        let leaks = Arc::clone(&post_disarm_leaks);
        let rejects = Arc::clone(&post_disarm_rejections);
        handles.push(thread::spawn(move || {
            let mut buf = AuthBuffer::<MAX_API_KEY_LEN>::new();
            b.wait();
            // Phase 1: actively race admission against `block_and_disarm()` until disarm completes.
            // Yield periodically so the main thread is never starved on low-vCPU CI runners.
            let mut iters = 0usize;
            loop {
                let started_after_disarm = done.load(Ordering::Acquire);
                match admitter.admit_auth_into(dest, &mut buf) {
                    Ok(_) => {
                        assert_eq!(buf.as_bytes(), b"kf-g16-race-secret");
                        buf.clear();
                        if started_after_disarm {
                            leaks.fetch_add(1, Ordering::Relaxed);
                        } else {
                            pre_ok.fetch_add(1, Ordering::Release);
                        }
                    }
                    Err(err) => {
                        assert_eq!(err, NexusError::NoCurrentValue);
                        assert!(buf.is_empty());
                        if started_after_disarm {
                            rejects.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                if started_after_disarm {
                    break;
                }
                iters = iters.wrapping_add(1);
                if iters % 64 == 0 {
                    thread::yield_now();
                }
            }
            // Phase 2: deterministic post-disarm verification batch on every worker thread.
            for _ in 0..200 {
                match admitter.admit_auth_into(dest, &mut buf) {
                    Ok(_) => {
                        buf.clear();
                        leaks.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(err) => {
                        assert_eq!(err, NexusError::NoCurrentValue);
                        assert!(buf.is_empty());
                        rejects.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }

    barrier.wait();
    // Wait until workers are actively admitting so `block_and_disarm()` races real traffic.
    while pre_disarm_admissions.load(Ordering::Acquire) == 0 {
        thread::yield_now();
    }
    admin.block_and_disarm().unwrap();
    disarmed_completed.store(true, Ordering::Release);

    for h in handles {
        h.join().unwrap();
    }

    assert!(pre_disarm_admissions.load(Ordering::Acquire) > 0);
    assert_eq!(
        post_disarm_leaks.load(Ordering::Relaxed),
        0,
        "NO admission started after block_and_disarm() may ever observe the disarmed key"
    );
    assert!(post_disarm_rejections.load(Ordering::Relaxed) >= 8 * 200);
    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
}

#[test]
fn g17_empty_slot_clear_fences_late_set_shared_use_revocation_isolates_sibling_and_host_block_sticks()
 {
    let (runtime, ctrl, _clock, profile_id, shared, local_only, binding_shared) =
        start_runtime_with_control(50_000);

    // Part 1: On an empty Blocked slot, concurrent ClearLocal advances rev 0 -> 1 so a late
    // SetLocal prepared against rev=0 is rejected with Conflict (G17).
    let local_admin = runtime.local_admin(local_only.slot_id).unwrap();
    let b_prep = Arc::new(Barrier::new(2));
    let b_clear_done = Arc::new(Barrier::new(2));
    let admin_t = runtime.local_admin(local_only.slot_id).unwrap();
    let b1 = Arc::clone(&b_prep);
    let b2 = Arc::clone(&b_clear_done);
    let late_writer = thread::spawn(move || {
        let observed_rev = admin_t.snapshot().unwrap().rev;
        assert_eq!(observed_rev, 0);
        b1.wait();
        b2.wait();
        admin_t.set_local(
            observed_rev,
            SecretInput::from_bytes(b"kf-g17-late-set-must-conflict").unwrap(),
        )
    });
    b_prep.wait();
    let rev1 = local_admin.clear_local(0).unwrap();
    assert_eq!(rev1, 1);
    b_clear_done.wait();
    assert_eq!(late_writer.join().unwrap(), Err(NexusError::Conflict));

    // Part 2: Grant A and Grant B share `shared.slot_id`. Grant B holds the active lease.
    // Setting A is created by Grant A and approved with GrantDependent(grant_a) `use`.
    // Revoking Grant A MUST NOT change `credentialRev`, MUST block Setting A immediately,
    // and MUST leave Grant B's lease and independent local `shared` setting operational.
    let (grant_a, conn_a, _) = approve_and_bind_with_owner(
        &ctrl,
        &profile_id,
        shared.slot_id,
        10,
        OwnerId::from_bytes([0xc1; 16]),
    );
    let (grant_b, conn_b, _) = approve_and_bind_with_owner(
        &ctrl,
        &profile_id,
        shared.slot_id,
        11,
        OwnerId::from_bytes([0xc2; 16]),
    );
    let target = target_for(&ctrl, &profile_id, shared.slot_id);
    let shared_admin = runtime.local_admin(shared.slot_id).unwrap();
    let rev = shared_admin.snapshot().unwrap().rev;
    let rev = shared_admin.allow_external(rev).unwrap();

    // Grant B acquires active lease on the canonical slot.
    let acq_b = ctrl
        .acquire(
            conn_b,
            &target,
            grant_b,
            1,
            rev,
            AcquireMode::Unleased,
            60_000,
            SecretInput::from_bytes(b"kf-g17-grant-b-leased-key").unwrap(),
            Some(80_000),
        )
        .unwrap();
    let rev_after_b = match acq_b {
        OperationQueryResult::Complete {
            outcome: OperationOutcome::Acquire { rev, .. },
            ..
        } => rev,
        other => panic!("unexpected acquire B: {other:?}"),
    };
    let cred_rev_before = shared_admin.snapshot().unwrap().credential_rev.unwrap();

    // Grant A creates its own setting, adds a model, and host approves GrantDependent `use`.
    let created_a = ctrl
        .create_setting(
            conn_a,
            &target,
            grant_a,
            1,
            rev_after_b,
            DisplayLabel::new("Grant A Shared Ref").unwrap(),
            Some(80_000),
        )
        .unwrap();
    let (setting_a, setting_a_rev) = match created_a {
        OperationQueryResult::Complete {
            outcome:
                OperationOutcome::CreateSetting {
                    setting_id,
                    setting_rev,
                },
            ..
        } => (setting_id, setting_rev),
        other => panic!("unexpected create_setting: {other:?}"),
    };
    let added = ctrl
        .update_own_setting(
            conn_a,
            &target,
            grant_a,
            2,
            rev_after_b,
            setting_a,
            setting_a_rev,
            SettingChange::AddModel {
                provider_model_id: ProviderModelId::new("gpt-stick").unwrap(),
                label: DisplayLabel::new("Sticky Model").unwrap(),
                operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
            },
            Some(80_000),
        )
        .unwrap();
    let (model_a_id, setting_a_rev) = match added {
        OperationQueryResult::Complete {
            outcome:
                OperationOutcome::UpdateOwnSetting {
                    setting_rev,
                    added_model_entry_id: Some(mid),
                    ..
                },
            ..
        } => (mid, setting_rev),
        other => panic!("unexpected add model: {other:?}"),
    };
    runtime
        .approve_setting_binding_and_use(
            &profile_id,
            setting_a,
            binding_shared.clone(),
            shared.slot_id,
            Some((ctrl.control_runtime_id(), grant_a)),
        )
        .unwrap();

    // Part 3: Host blocks real model `gpt-stick` for dispatch on `setting_a`.
    // Grant A deletes and re-adds `gpt-stick` with a new ModelEntryId -> MUST stay host-blocked!
    runtime
        .set_host_model_block(
            &profile_id,
            setting_a,
            ProviderModelId::new("gpt-stick").unwrap(),
            OperationKind::OpenAiChatCompletions,
            true,
        )
        .unwrap();
    let rm = ctrl
        .update_own_setting(
            conn_a,
            &target,
            grant_a,
            3,
            rev_after_b,
            setting_a,
            setting_a_rev,
            SettingChange::RemoveModel {
                model_entry_id: model_a_id,
            },
            Some(80_000),
        )
        .unwrap();
    let setting_a_rev = match rm {
        OperationQueryResult::Complete {
            outcome: OperationOutcome::UpdateOwnSetting { setting_rev, .. },
            ..
        } => setting_rev,
        other => panic!("unexpected remove model: {other:?}"),
    };
    let readded = ctrl
        .update_own_setting(
            conn_a,
            &target,
            grant_a,
            4,
            rev_after_b,
            setting_a,
            setting_a_rev,
            SettingChange::AddModel {
                provider_model_id: ProviderModelId::new("gpt-stick").unwrap(),
                label: DisplayLabel::new("Re-added Sticky Model").unwrap(),
                operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
            },
            Some(80_000),
        )
        .unwrap();
    let new_model_a_id = match readded {
        OperationQueryResult::Complete {
            outcome:
                OperationOutcome::UpdateOwnSetting {
                    added_model_entry_id: Some(mid),
                    ..
                },
            ..
        } => mid,
        other => panic!("unexpected re-add model: {other:?}"),
    };
    let sel_rev = runtime
        .selection_snapshot(&profile_id)
        .unwrap()
        .selection_rev;
    runtime
        .confirm_selection(
            sel_rev,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: setting_a,
                model_entry_id: Some(new_model_a_id),
                operation: OperationKind::OpenAiChatCompletions,
            },
        )
        .unwrap();
    assert_eq!(
        runtime.prepare_selected_dispatch(&profile_id).err(),
        Some(NexusError::ModelDisabled)
    );

    // Unblock host model so `setting_a` can prepare an attempt right before Grant A is revoked.
    runtime
        .set_host_model_block(
            &profile_id,
            setting_a,
            ProviderModelId::new("gpt-stick").unwrap(),
            OperationKind::OpenAiChatCompletions,
            false,
        )
        .unwrap();
    let prepared_a = runtime.prepare_selected_dispatch(&profile_id).unwrap();
    let vconn_a = VerifiedConnection::verify_with_egress_policy(
        &prepared_a,
        &crate::egress::synthetic_direct(
            &CanonicalDestination::parse_https("https://shared.barrier.test/v1").unwrap(),
            "shared.barrier.test",
        ),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();

    // Revoke Grant A: credentialRev MUST NOT change (Grant B still holds lease),
    // yet Grant A's prepared attempt MUST be rejected at admission!
    shared_admin.remove_grant(grant_a).unwrap();
    assert_eq!(
        shared_admin.snapshot().unwrap().credential_rev,
        Some(cred_rev_before)
    );
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    assert_eq!(
        runtime
            .admit_prepared_auth_into(&prepared_a, &vconn_a, &mut auth)
            .unwrap_err(),
        NexusError::Forbidden
    );
    assert!(auth.is_empty());
    drop(prepared_a);

    // Sibling independent local setting (`shared`) referencing the same slot keeps admitting Grant B's key!
    let sel_rev = runtime
        .selection_snapshot(&profile_id)
        .unwrap()
        .selection_rev;
    runtime
        .confirm_selection(
            sel_rev,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: shared.setting_id,
                model_entry_id: Some(shared.model_entry_ids[0]),
                operation: OperationKind::OpenAiChatCompletions,
            },
        )
        .unwrap();
    let prepared_b = runtime.prepare_selected_dispatch(&profile_id).unwrap();
    let vconn_b = VerifiedConnection::verify_with_egress_policy(
        &prepared_b,
        &crate::egress::synthetic_direct(
            &CanonicalDestination::parse_https("https://shared.barrier.test/v1").unwrap(),
            "shared.barrier.test",
        ),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let admitted_b = runtime
        .admit_prepared_auth_into(&prepared_b, &vconn_b, &mut auth)
        .unwrap();
    assert_eq!(auth.as_bytes(), b"kf-g17-grant-b-leased-key");
    assert_eq!(admitted_b.admission.credential_rev, cred_rev_before);
    auth.clear();
    drop(admitted_b);
    drop(prepared_b);

    runtime.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
}
