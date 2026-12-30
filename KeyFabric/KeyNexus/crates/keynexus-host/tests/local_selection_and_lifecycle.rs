#![forbid(unsafe_code)]

#[path = "support/egress.rs"]
mod egress;

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use keynexus_core::{AuthBuffer, RevealBuffer, SecretInput};
use keynexus_host::{LocalSettingSpec, ModelSpec, NexusBuilder, SelectionSpec, VerifiedConnection};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_LOCAL_ATTEMPTS};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, DisplayLabel,
    EndpointId, NexusError, OperationKind, ProfileId, ProviderBinding, ProviderId, ProviderModelId,
    RuntimeLifecycleState, ShutdownDeadline, SlotAccessPolicy, SlotStateKind, VersionLabel,
};

fn make_binding(id_byte: u8, url: &str) -> ProviderBinding {
    ProviderBinding {
        binding_id: BindingId::from_bytes([id_byte; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("local-endpoint").unwrap(),
        destination: CanonicalDestination::parse_https(url).unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::from_slice(&[
            OperationKind::OpenAiResponses,
            OperationKind::OpenAiChatCompletions,
        ]),
    }
}

fn build_two_config_host(
    url_a: &str,
    url_b: &str,
) -> (keynexus_host::StartedLocalNexus, ProfileId) {
    let mut builder = NexusBuilder::new(ApplicationId::new("keynexus.ref-host").unwrap())
        .application_version(VersionLabel::new("0.1.0+i1").unwrap());
    let profile = builder
        .register_profile(
            ProfileId::new("default").unwrap(),
            DisplayLabel::new("Default Profile").unwrap(),
        )
        .unwrap();

    // Config A: zero models initially.
    builder
        .register_local_setting(
            &profile,
            LocalSettingSpec {
                label: DisplayLabel::new("Zero-Model Config").unwrap(),
                slot_label: None,
                binding: make_binding(0xA1, url_a),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![],
            },
        )
        .unwrap();

    // Config B: two models sharing one slot.
    builder
        .register_local_setting(
            &profile,
            LocalSettingSpec {
                label: DisplayLabel::new("Multi-Model Config").unwrap(),
                slot_label: None,
                binding: make_binding(0xB2, url_b),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![
                    ModelSpec {
                        provider_model_id: ProviderModelId::new("gpt-4.1-mini").unwrap(),
                        label: DisplayLabel::new("Fast").unwrap(),
                        operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                        enabled: true,
                    },
                    ModelSpec {
                        provider_model_id: ProviderModelId::new("gpt-4.1-pro").unwrap(),
                        label: DisplayLabel::new("Pro").unwrap(),
                        operations: AllowedOperations::from_slice(&[
                            OperationKind::OpenAiResponses,
                            OperationKind::OpenAiChatCompletions,
                        ]),
                        enabled: true,
                    },
                ],
            },
        )
        .unwrap();

    let started = builder.start_local().unwrap();
    (started, profile)
}

#[test]
fn renaming_keeps_dispatch_live_while_disable_and_host_block_preserve_selection() {
    let (started, profile) =
        build_two_config_host("https://localhost:18443/v1", "https://localhost:18443/v1");
    let runtime = started.runtime;
    let cfg_b = &started.registered_settings[1];
    let model_fast = cfg_b.model_entry_ids[0];
    let admin_b = runtime.local_admin(cfg_b.slot_id).unwrap();

    assert_eq!(
        admin_b.set_local(0, SecretInput::from_bytes(b"synthetic-key-b-001").unwrap()),
        Ok(1)
    );
    // Local-only runtime never allows external writes.
    assert_eq!(admin_b.allow_external(1), Err(NexusError::Unavailable));

    let sel = runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: cfg_b.setting_id,
                model_entry_id: Some(model_fast),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();
    assert_eq!(sel.selection_rev, 1);

    // Rename setting and model: setting_rev advances, dispatch_rev stays 0, existing attempt still admits!
    let attempt = runtime.prepare_selected_dispatch(&profile).unwrap();
    assert_eq!(attempt.dispatch_rev(), 0);
    assert_eq!(
        runtime.rename_setting(
            &profile,
            cfg_b.setting_id,
            0,
            DisplayLabel::new("Multi-Model Renamed").unwrap()
        ),
        Ok(1)
    );
    assert_eq!(
        runtime.rename_model(
            &profile,
            cfg_b.setting_id,
            1,
            model_fast,
            DisplayLabel::new("Fast Renamed").unwrap()
        ),
        Ok(2)
    );
    let snap = runtime
        .setting_snapshot(&profile, cfg_b.setting_id)
        .unwrap();
    assert_eq!(snap.setting_rev, 2);
    assert_eq!(snap.dispatch_rev, 0);

    let verified = VerifiedConnection::verify_with_egress_policy(
        &attempt,
        &crate::egress::synthetic_direct(attempt.destination(), "localhost"),
        &EgressNetworkPolicy::loopback_direct(),
    )
    .unwrap();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let admitted = runtime
        .admit_prepared_auth_into(&attempt, &verified, &mut auth)
        .unwrap();
    assert_eq!(admitted.provider_model_id.as_str(), "gpt-4.1-mini");
    assert_eq!(auth.as_bytes(), b"synthetic-key-b-001");
    auth.clear();
    attempt.finish();

    // Disable model: selection stays intact, new dispatch is blocked.
    assert_eq!(
        runtime.set_model_enabled(&profile, cfg_b.setting_id, 2, model_fast, false),
        Ok(3)
    );
    let sel_after_disable = runtime.selection_snapshot(&profile).unwrap();
    assert_eq!(sel_after_disable.selection_rev, 1);
    assert_eq!(
        sel_after_disable.selected.as_ref().unwrap().model_entry_id,
        model_fast
    );
    assert!(matches!(
        runtime.prepare_selected_dispatch(&profile),
        Err(NexusError::ModelDisabled)
    ));

    // Re-enable model, then apply an independent host-level block by (binding, providerModelId, op).
    assert_eq!(
        runtime.set_model_enabled(&profile, cfg_b.setting_id, 3, model_fast, true),
        Ok(4)
    );
    runtime
        .set_host_model_block(
            &profile,
            cfg_b.setting_id,
            ProviderModelId::new("gpt-4.1-mini").unwrap(),
            OperationKind::OpenAiResponses,
            true,
        )
        .unwrap();
    assert!(matches!(
        runtime.prepare_selected_dispatch(&profile),
        Err(NexusError::ModelDisabled)
    ));

    // G17: Deleting and re-adding the same providerModelId does NOT bypass the host block!
    assert_eq!(
        runtime.remove_model(&profile, cfg_b.setting_id, 4, model_fast),
        Ok(5)
    );
    let (readded_id, new_rev) = runtime
        .add_model(
            &profile,
            cfg_b.setting_id,
            5,
            ModelSpec {
                provider_model_id: ProviderModelId::new("gpt-4.1-mini").unwrap(),
                label: DisplayLabel::new("Fast Recreated").unwrap(),
                operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                enabled: true,
            },
        )
        .unwrap();
    assert_ne!(readded_id, model_fast);
    assert_eq!(new_rev, 6);
    runtime
        .confirm_selection(
            1,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: cfg_b.setting_id,
                model_entry_id: Some(readded_id),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();
    assert!(matches!(
        runtime.prepare_selected_dispatch(&profile),
        Err(NexusError::ModelDisabled)
    ));

    // Lifting the host block restores dispatch.
    runtime
        .set_host_model_block(
            &profile,
            cfg_b.setting_id,
            ProviderModelId::new("gpt-4.1-mini").unwrap(),
            OperationKind::OpenAiResponses,
            false,
        )
        .unwrap();
    let ok_attempt = runtime.prepare_selected_dispatch(&profile).unwrap();
    ok_attempt.finish();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn shutdown_drains_in_flight_attempts_rejects_reentrancy_and_reopen_starts_clean() {
    let (started, profile) =
        build_two_config_host("https://localhost:18443/v1", "https://localhost:18443/v1");
    let runtime = Arc::new(started.runtime);
    let cfg_b = &started.registered_settings[1];
    let model_fast = cfg_b.model_entry_ids[0];

    let admin_b = runtime.local_admin(cfg_b.slot_id).unwrap();
    let mut sub = runtime.subscribe().unwrap();
    let initial_seq = sub.last_seen_seq();

    assert_eq!(
        admin_b.set_local(0, SecretInput::from_bytes(b"synthetic-key-drain").unwrap()),
        Ok(1)
    );
    let observed = sub.wait_change(Duration::from_millis(100)).unwrap();
    assert!(observed.unwrap() > initial_seq);

    runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: cfg_b.setting_id,
                model_entry_id: Some(model_fast),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();

    // Reentrant stop from a callback fails immediately without deadlocking or closing runtime.
    let reentrant =
        runtime.enter_callback_scope(|| runtime.stop(ShutdownDeadline::from_millis(50)));
    assert_eq!(reentrant, Err(NexusError::CallbackReentrancy));
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Serving);

    // Hold an in-flight attempt across shutdown timeout.
    let in_flight = runtime.prepare_selected_dispatch(&profile).unwrap();
    let verified_old = VerifiedConnection::verify_with_egress_policy(
        &in_flight,
        &crate::egress::synthetic_direct(in_flight.destination(), "localhost"),
        &EgressNetworkPolicy::loopback_direct(),
    )
    .unwrap();

    let sub_handle = thread::spawn(move || {
        // Drain any already-coalesced watermark, then observe shutdown notification.
        let _ = sub.wait_change(Duration::from_millis(50));
        sub.wait_change(Duration::from_secs(2))
    });

    assert_eq!(
        runtime.stop(ShutdownDeadline::from_millis(25)),
        Err(NexusError::ShutdownTimeout)
    );
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Draining);
    assert!(matches!(
        runtime.prepare_selected_dispatch(&profile),
        Err(NexusError::RuntimeStopping)
    ));
    assert_eq!(sub_handle.join().unwrap(), Err(NexusError::RuntimeStopping));

    // Once the in-flight attempt finishes cleanup, retrying stop reaches Stopped and clears keys.
    let old_host_run_id = runtime.host_run_id();
    let stale_attempt_host_id = in_flight.host_run_id();
    assert_eq!(old_host_run_id, stale_attempt_host_id);
    in_flight.finish();
    assert_eq!(runtime.stop(ShutdownDeadline::from_millis(500)), Ok(()));
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Stopped);

    let snap_after_stop = admin_b.snapshot().unwrap();
    assert_eq!(snap_after_stop.state, SlotStateKind::Blocked);
    assert_eq!(snap_after_stop.credential_rev, None);

    // Stateless reopen creates a new HostRunId and starts with clean empty slots.
    let (reopened, profile2) =
        build_two_config_host("https://localhost:18443/v1", "https://localhost:18443/v1");
    assert_ne!(reopened.runtime.host_run_id(), old_host_run_id);
    let cfg_b2 = &reopened.registered_settings[1];
    let admin_b2 = reopened.runtime.local_admin(cfg_b2.slot_id).unwrap();
    assert_eq!(admin_b2.snapshot().unwrap().state, SlotStateKind::Blocked);
    assert_eq!(admin_b2.snapshot().unwrap().rev, 0);

    let mut reveal = RevealBuffer::<MAX_API_KEY_LEN>::new();
    assert_eq!(
        admin_b2.get_key_into(1, &mut reveal),
        Err(NexusError::NoCurrentValue)
    );
    assert!(reveal.is_empty());

    // Old runtime's verified connection cannot be admitted on the reopened runtime.
    reopened
        .runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile2.clone(),
                setting_id: cfg_b2.setting_id,
                model_entry_id: Some(cfg_b2.model_entry_ids[0]),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();
    let new_attempt = reopened
        .runtime
        .prepare_selected_dispatch(&profile2)
        .unwrap();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    assert_eq!(
        reopened
            .runtime
            .admit_prepared_auth_into(&new_attempt, &verified_old, &mut auth),
        Err(NexusError::WrongTarget)
    );
    assert!(auth.is_empty());
    new_attempt.finish();
    reopened
        .runtime
        .stop(ShutdownDeadline::from_millis(500))
        .unwrap();
}

#[test]
fn cancelled_attempt_selection_change_and_host_snapshots_protect_secret_sentinel() {
    let (started, profile) =
        build_two_config_host("https://localhost:18443/v1", "https://localhost:18443/v1");
    let runtime = started.runtime;
    let cfg_b = &started.registered_settings[1];
    let model_fast = cfg_b.model_entry_ids[0];
    let model_pro = cfg_b.model_entry_ids[1];
    let admin_b = runtime.local_admin(cfg_b.slot_id).unwrap();

    let sentinel = "SENTINEL-HOST-KF09-DO-NOT-LEAK";
    assert_eq!(
        admin_b.set_local(0, SecretInput::from_bytes(sentinel.as_bytes()).unwrap()),
        Ok(1)
    );
    runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: cfg_b.setting_id,
                model_entry_id: Some(model_fast),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();

    // 1. Cancelled attempt is rejected at admission and leaves AuthBuffer zeroed.
    let cancelled = runtime.prepare_selected_dispatch(&profile).unwrap();
    let verified = VerifiedConnection::verify_with_egress_policy(
        &cancelled,
        &crate::egress::synthetic_direct(cancelled.destination(), "localhost"),
        &EgressNetworkPolicy::loopback_direct(),
    )
    .unwrap();
    cancelled.cancel();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    assert_eq!(
        runtime.admit_prepared_auth_into(&cancelled, &verified, &mut auth),
        Err(NexusError::Forbidden)
    );
    assert!(auth.is_empty());
    cancelled.finish();

    // 2. Selection change between prepare and admission rejects the stale attempt (no key+model mixup).
    let stale_attempt = runtime.prepare_selected_dispatch(&profile).unwrap();
    let stale_verified = VerifiedConnection::verify_with_egress_policy(
        &stale_attempt,
        &crate::egress::synthetic_direct(stale_attempt.destination(), "localhost"),
        &EgressNetworkPolicy::loopback_direct(),
    )
    .unwrap();
    runtime
        .confirm_selection(
            1,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: cfg_b.setting_id,
                model_entry_id: Some(model_pro),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();
    assert_eq!(
        runtime.admit_prepared_auth_into(&stale_attempt, &stale_verified, &mut auth),
        Err(NexusError::Conflict)
    );
    assert!(auth.is_empty());
    stale_attempt.finish();

    // 3. No host snapshot or error debug output may ever contain the secret sentinel.
    let all_debug = format!(
        "{:?} {:?} {:?}",
        runtime.list_settings(&profile).unwrap(),
        runtime.selection_snapshot(&profile).unwrap(),
        admin_b.snapshot().unwrap(),
    );
    assert!(!all_debug.contains(sentinel));

    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn retry_keeps_its_original_revision_at_admission() {
    let (started, profile) =
        build_two_config_host("https://localhost:18443/v1", "https://localhost:18443/v1");
    let runtime = started.runtime;
    let setting = &started.registered_settings[1];
    let admin = runtime.local_admin(setting.slot_id).unwrap();
    let first_rev = admin
        .set_local(0, SecretInput::from_bytes(b"synthetic-first").unwrap())
        .unwrap();
    runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: setting.setting_id,
                model_entry_id: Some(setting.model_entry_ids[0]),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();

    let initial = runtime.prepare_selected_dispatch(&profile).unwrap();
    let conn = VerifiedConnection::verify_with_egress_policy(
        &initial,
        &crate::egress::synthetic_direct(initial.destination(), "localhost"),
        &EgressNetworkPolicy::loopback_direct(),
    )
    .unwrap();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    runtime
        .admit_prepared_auth_into(&initial, &conn, &mut auth)
        .unwrap();
    let retry = runtime.reprepare_retry(&initial, first_rev).unwrap();
    let conn = VerifiedConnection::verify_with_egress_policy(
        &retry,
        &crate::egress::synthetic_direct(retry.destination(), "localhost"),
        &EgressNetworkPolicy::loopback_direct(),
    )
    .unwrap();
    let new_rev = admin
        .set_local(
            first_rev,
            SecretInput::from_bytes(b"synthetic-next").unwrap(),
        )
        .unwrap();
    assert_eq!(
        runtime.admit_prepared_auth_into(&retry, &conn, &mut auth),
        Err(NexusError::Conflict)
    );
    assert!(auth.is_empty());
    assert_eq!(
        runtime.admit_prepared_auth_with_rev_into(&retry, &conn, Some(new_rev), &mut auth),
        Err(NexusError::Conflict)
    );
    assert!(auth.is_empty());
    assert!(matches!(
        runtime.reprepare_retry(&initial, new_rev),
        Err(NexusError::Conflict)
    ));
    assert_eq!(
        admin.snapshot().unwrap().last_admitted_credential_rev,
        Some(first_rev)
    );
}

#[test]
fn dispatch_capacity_counts_concurrent_attempts_not_lifetime_requests() {
    let (started, profile) =
        build_two_config_host("https://localhost:18443/v1", "https://localhost:18443/v1");
    let runtime = started.runtime;
    let setting = &started.registered_settings[1];
    runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile.clone(),
                setting_id: setting.setting_id,
                model_entry_id: Some(setting.model_entry_ids[0]),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();

    let mut ids = std::collections::HashSet::new();
    for _ in 0..5000 {
        let attempt = runtime.prepare_selected_dispatch(&profile).unwrap();
        assert!(ids.insert(attempt.attempt_id()));
        attempt.finish();
    }
    let in_flight: Vec<_> = (0..MAX_LOCAL_ATTEMPTS)
        .map(|_| runtime.prepare_selected_dispatch(&profile).unwrap())
        .collect();
    assert!(matches!(
        runtime.prepare_selected_dispatch(&profile),
        Err(NexusError::CapacityExhausted)
    ));
    drop(in_flight);
    let attempt = runtime.prepare_selected_dispatch(&profile).unwrap();
    attempt.finish();
    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}

#[test]
fn subscription_zero_timeout_returns_none_immediately_without_changes() {
    let (started, _profile) =
        build_two_config_host("https://localhost:18443/v1", "https://localhost:18443/v1");
    let runtime = started.runtime;
    let mut sub = runtime.subscribe().unwrap();

    assert_eq!(sub.wait_change(Duration::ZERO), Ok(None));

    let admin = runtime
        .local_admin(started.registered_settings[0].slot_id)
        .unwrap();
    admin
        .set_local(0, SecretInput::from_bytes(b"synthetic-sub-key").unwrap())
        .unwrap();
    assert!(sub.wait_change(Duration::ZERO).unwrap().is_some());
    assert_eq!(sub.wait_change(Duration::ZERO), Ok(None));

    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
