#![forbid(unsafe_code)]

#[path = "support/egress.rs"]
mod egress;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use keynexus_core::{AuthBuffer, SecretInput, VerifiedDestinationRef};
use keynexus_host::{
    HostPluginAdapter, LocalNexusRuntime, LocalSettingSpec, ModelSpec, NexusBuilder,
    PluginAdmissionOutcome, PluginAdmissionRequest, PluginCancellationToken, SelectionSpec,
    VerifiedConnection, compile_route_projection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, DisplayLabel,
    EndpointId, IntegrationLevel, NexusError, OperationKind, ProfileId, ProviderBinding,
    ProviderId, ProviderModelId, RouteAdapterId, RouteAliasDef, RouteAliasTarget, RouteDraft,
    RouteId, RouteLeafTarget, RouteMode, RuntimeLifecycleState, ShutdownDeadline, SlotAccessPolicy,
    SlotId, VersionLabel,
};

fn test_binding(seed: u8, url: &str) -> ProviderBinding {
    ProviderBinding {
        binding_id: BindingId::from_bytes([seed; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        destination: CanonicalDestination::parse_https(url).unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
    }
}

struct MockPlugin {
    level: IntegrationLevel,
    proves_boundary: bool,
    calls: AtomicUsize,
    expected_key: Vec<u8>,
}

impl HostPluginAdapter for MockPlugin {
    fn integration_level(&self) -> IntegrationLevel {
        self.level
    }

    fn proves_verified_request_boundary(&self) -> bool {
        self.proves_boundary
    }

    fn send_with_admitted_auth(
        &self,
        request: &PluginAdmissionRequest,
        auth_bytes: &[u8],
        cancel: &PluginCancellationToken<'_>,
    ) -> Result<PluginAdmissionOutcome, NexusError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(request.auth_mode, AuthMode::ApiKey);
        assert_eq!(auth_bytes, self.expected_key.as_slice());
        if cancel.is_cancelled() {
            return Ok(PluginAdmissionOutcome::Cancelled);
        }
        Ok(PluginAdmissionOutcome::Delivered)
    }
}

struct ReentrantStopPlugin {
    runtime: Arc<LocalNexusRuntime>,
}

impl ReentrantStopPlugin {
    fn assert_stop_is_rejected(&self) {
        assert_eq!(
            self.runtime.stop(ShutdownDeadline::from_millis(0)),
            Err(NexusError::CallbackReentrancy)
        );
    }
}

impl HostPluginAdapter for ReentrantStopPlugin {
    fn integration_level(&self) -> IntegrationLevel {
        self.assert_stop_is_rejected();
        IntegrationLevel::NexusHost
    }

    fn proves_verified_request_boundary(&self) -> bool {
        self.assert_stop_is_rejected();
        true
    }

    fn send_with_admitted_auth(
        &self,
        _request: &PluginAdmissionRequest,
        _auth_bytes: &[u8],
        _cancel: &PluginCancellationToken<'_>,
    ) -> Result<PluginAdmissionOutcome, NexusError> {
        self.assert_stop_is_rejected();
        Ok(PluginAdmissionOutcome::Delivered)
    }
}

/// <summary>在确认已经收到合成认证后触发展开，用于验证回调与尝试各自的清理边界。</summary>
struct UnwindingSendPlugin;

impl HostPluginAdapter for UnwindingSendPlugin {
    /// <summary>夹具代表实际请求边界已核验的宿主插件。</summary>
    fn integration_level(&self) -> IntegrationLevel {
        IntegrationLevel::NexusHost
    }

    /// <summary>让宿主走正常的准备与准入路径。</summary>
    fn proves_verified_request_boundary(&self) -> bool {
        true
    }

    /// <summary>收到准入结果后触发可识别的展开，区分准备、准入与回调内部的失败。</summary>
    fn send_with_admitted_auth(
        &self,
        request: &PluginAdmissionRequest,
        auth_bytes: &[u8],
        cancel: &PluginCancellationToken<'_>,
    ) -> Result<PluginAdmissionOutcome, NexusError> {
        assert_eq!(request.credential_rev, 1);
        assert_eq!(auth_bytes, b"kf_synth_plugin_key");
        assert!(!cancel.is_cancelled());
        panic!("synthetic plugin unwind");
    }
}

#[test]
fn request_admitter_enforces_binding_rev_and_runtime_stop() {
    let mut builder = NexusBuilder::new(ApplicationId::new("admitter-app").unwrap());
    let p1 = ProfileId::new("default").unwrap();
    builder
        .register_profile(p1.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();
    let binding = test_binding(1, "https://admit.example.com/v1");
    let reg = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Local").unwrap(),
                slot_label: None,
                binding: binding.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: Vec::new(),
            },
        )
        .unwrap();

    let runtime = builder.start_local().unwrap().runtime;
    runtime
        .local_admin(reg.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"kf_synth_admitter_v1").unwrap())
        .unwrap();

    let admitter = runtime.request_admitter(reg.slot_id).unwrap();
    assert_eq!(admitter.slot_id(), reg.slot_id);
    assert_eq!(admitter.binding_id(), binding.binding_id);
    assert_eq!(admitter.auth_mode(), AuthMode::ApiKey);

    let good_ref = VerifiedDestinationRef {
        host_run_id: runtime.host_run_id(),
        slot_id: reg.slot_id,
        binding_id: binding.binding_id,
    };
    let mut buf = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let rec = admitter.admit_auth_into(good_ref, &mut buf).unwrap();
    assert_eq!(rec.credential_rev, 1);
    assert_eq!(buf.as_bytes(), b"kf_synth_admitter_v1");

    // Wrong binding clears buffer and fails with DestinationMismatch.
    let bad_binding = VerifiedDestinationRef {
        binding_id: BindingId::from_bytes([0xff; 16]),
        ..good_ref
    };
    assert_eq!(
        admitter.admit_auth_into(bad_binding, &mut buf),
        Err(NexusError::DestinationMismatch)
    );
    assert!(buf.is_empty());

    // Wrong slot fails with WrongTarget.
    let bad_slot = VerifiedDestinationRef {
        slot_id: SlotId::from_bytes([0xee; 16]),
        ..good_ref
    };
    assert_eq!(
        admitter.admit_auth_into(bad_slot, &mut buf),
        Err(NexusError::WrongTarget)
    );
    assert!(buf.is_empty());

    // Stale expected_credential_rev fails with Conflict.
    assert_eq!(
        admitter.admit_auth_with_rev_into(good_ref, 99, &mut buf),
        Err(NexusError::Conflict)
    );
    assert!(buf.is_empty());

    // Exact expected_credential_rev succeeds.
    let rec2 = admitter
        .admit_auth_with_rev_into(good_ref, 1, &mut buf)
        .unwrap();
    assert_eq!(rec2.credential_rev, 1);
    buf.clear();

    // After stop, admitter rejects admission.
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
    assert_eq!(
        admitter.admit_auth_into(good_ref, &mut buf),
        Err(NexusError::RuntimeStopping)
    );
    assert!(buf.is_empty());
}

#[test]
fn host_plugin_enforces_boundary_downgrade_transient_buffer_and_reentrancy() {
    let mut builder = NexusBuilder::new(ApplicationId::new("plugin-app").unwrap());
    let p1 = ProfileId::new("default").unwrap();
    builder
        .register_profile(p1.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();
    let binding = test_binding(2, "https://plugin.example.com/v1");
    let reg = builder
        .register_local_setting(
            &p1,
            LocalSettingSpec {
                label: DisplayLabel::new("Plugin Setting").unwrap(),
                slot_label: None,
                binding: binding.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("gpt-plugin").unwrap(),
                    label: DisplayLabel::new("GPT Plugin").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let runtime = Arc::new(builder.start_local().unwrap().runtime);
    runtime
        .local_admin(reg.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"kf_synth_plugin_key").unwrap())
        .unwrap();
    runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: p1.clone(),
                setting_id: reg.setting_id,
                model_entry_id: Some(reg.model_entry_ids[0]),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();

    // 1. Unverified plugin falsely claiming NexusHost is rejected BEFORE admission.
    let fake_nexus = MockPlugin {
        level: IntegrationLevel::NexusHost,
        proves_boundary: false,
        calls: AtomicUsize::new(0),
        expected_key: b"kf_synth_plugin_key".to_vec(),
    };
    let bridge_plugin = MockPlugin {
        level: IntegrationLevel::Bridge,
        proves_boundary: false,
        calls: AtomicUsize::new(0),
        expected_key: b"kf_synth_plugin_key".to_vec(),
    };
    let attempt = runtime.prepare_selected_dispatch(&p1).unwrap();
    let conn = VerifiedConnection::verify_with_egress_policy(
        &attempt,
        &crate::egress::synthetic_direct(&binding.destination, "plugin.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    assert_eq!(
        runtime.execute_plugin_dispatch::<MAX_API_KEY_LEN>(&fake_nexus, &attempt, &conn),
        Err(NexusError::Forbidden)
    );
    assert_eq!(
        runtime.execute_plugin_dispatch::<MAX_API_KEY_LEN>(&bridge_plugin, &attempt, &conn),
        Err(NexusError::Forbidden)
    );
    assert_eq!(fake_nexus.calls.load(Ordering::SeqCst), 0);
    assert_eq!(bridge_plugin.calls.load(Ordering::SeqCst), 0);

    // 2. Verified NexusHost plugin succeeds on the same still-unadmitted attempt.
    let good_plugin = MockPlugin {
        level: IntegrationLevel::NexusHost,
        proves_boundary: true,
        calls: AtomicUsize::new(0),
        expected_key: b"kf_synth_plugin_key".to_vec(),
    };
    let (admitted, outcome) = runtime
        .execute_plugin_dispatch::<MAX_API_KEY_LEN>(&good_plugin, &attempt, &conn)
        .unwrap();
    assert_eq!(admitted.admission.credential_rev, 1);
    assert_eq!(outcome, PluginAdmissionOutcome::Delivered);
    assert_eq!(good_plugin.calls.load(Ordering::SeqCst), 1);
    attempt.finish();

    // 3. Verified RouteEgress plugin works through execute_plugin_route_dispatch.
    let route_id = RouteId::from_bytes([0x61; 16]);
    let leaf = RouteLeafTarget {
        setting_id: reg.setting_id,
        model_entry_id: reg.model_entry_ids[0],
        binding_id: binding.binding_id,
        operation: OperationKind::OpenAiResponses,
        is_gateway_entry: false,
        opaque_downstream_accepted: false,
    };
    let draft = RouteDraft {
        route_id,
        profile_id: p1.clone(),
        adapter_id: RouteAdapterId::from_bytes([0x62; 16]),
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Direct,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("gpt-plugin").unwrap(),
            target: RouteAliasTarget::Leaf(leaf),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: Vec::new(),
        uninterpreted_semantics: Vec::new(),
        pure_preference_only: false,
        estimated_projection_bytes: 256,
    };
    let ticket = runtime
        .approve_route_draft(draft.clone(), 0, 0, 1_000, 5_000)
        .unwrap();
    let prep = compile_route_projection(&draft).unwrap();
    runtime
        .publish_route_projection(ticket, prep, 1_100)
        .unwrap();
    let route_attempt = runtime
        .prepare_route_attempt(
            &p1,
            route_id,
            Some(&ProviderModelId::new("gpt-plugin").unwrap()),
            leaf,
        )
        .unwrap();
    let route_conn = VerifiedConnection::verify_route_with_egress_policy(
        &route_attempt,
        &crate::egress::synthetic_direct(&binding.destination, "plugin.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let route_plugin = MockPlugin {
        level: IntegrationLevel::RouteEgress,
        proves_boundary: true,
        calls: AtomicUsize::new(0),
        expected_key: b"kf_synth_plugin_key".to_vec(),
    };
    let (_admitted_r, outcome_r) = runtime
        .execute_plugin_route_dispatch::<MAX_API_KEY_LEN>(
            &route_plugin,
            &route_attempt,
            &route_conn,
        )
        .unwrap();
    assert_eq!(outcome_r, PluginAdmissionOutcome::Delivered);
    route_attempt.finish();

    // 4. Neither the plugin descriptor nor the send callback can drain its own host.
    let reentrant_attempt = runtime.prepare_selected_dispatch(&p1).unwrap();
    let reentrant_conn = VerifiedConnection::verify_with_egress_policy(
        &reentrant_attempt,
        &crate::egress::synthetic_direct(&binding.destination, "plugin.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let reentrant_plugin = ReentrantStopPlugin {
        runtime: Arc::clone(&runtime),
    };
    let (_adm, outcome) = runtime
        .execute_plugin_dispatch::<MAX_API_KEY_LEN>(
            &reentrant_plugin,
            &reentrant_attempt,
            &reentrant_conn,
        )
        .unwrap();
    assert_eq!(outcome, PluginAdmissionOutcome::Delivered);
    runtime.request_stop();
    // The existing attempt keeps a registration, but no new plugin call starts after stop.
    assert!(matches!(
        runtime.execute_plugin_dispatch::<MAX_API_KEY_LEN>(
            &reentrant_plugin,
            &reentrant_attempt,
            &reentrant_conn,
        ),
        Err(NexusError::RuntimeStopping)
    ));
    reentrant_attempt.finish();

    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}

/// <summary>发送回调展开不会复用已准入的尝试，也不会替尝试所有者完成排空。</summary>
#[test]
fn plugin_unwind_consumes_admission_and_restores_the_callback_scope() {
    let mut builder = NexusBuilder::new(ApplicationId::new("plugin-unwind").unwrap());
    let profile = ProfileId::new("default").unwrap();
    builder
        .register_profile(profile.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();
    let binding = test_binding(3, "https://plugin.example.com/v1");
    let setting = builder
        .register_local_setting(
            &profile,
            LocalSettingSpec {
                label: DisplayLabel::new("Plugin Setting").unwrap(),
                slot_label: None,
                binding: binding.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("gpt-plugin").unwrap(),
                    label: DisplayLabel::new("Plugin model").unwrap(),
                    operations: binding.allowed_operations,
                    enabled: true,
                }],
            },
        )
        .unwrap();
    let runtime = builder.start_local().unwrap().runtime;
    runtime
        .local_admin(setting.slot_id)
        .unwrap()
        .set_local(0, SecretInput::from_bytes(b"kf_synth_plugin_key").unwrap())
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
    let attempt = runtime.prepare_selected_dispatch(&profile).unwrap();
    let connection = VerifiedConnection::verify_with_egress_policy(
        &attempt,
        &crate::egress::synthetic_direct(&binding.destination, "plugin.example.com"),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        runtime.execute_plugin_dispatch::<MAX_API_KEY_LEN>(
            &UnwindingSendPlugin,
            &attempt,
            &connection,
        )
    }));
    assert_eq!(
        unwind.unwrap_err().downcast_ref::<&str>(),
        Some(&"synthetic plugin unwind")
    );

    let other = MockPlugin {
        level: IntegrationLevel::NexusHost,
        proves_boundary: true,
        calls: AtomicUsize::new(0),
        expected_key: b"kf_synth_plugin_key".to_vec(),
    };
    assert_eq!(
        runtime.execute_plugin_dispatch::<MAX_API_KEY_LEN>(&other, &attempt, &connection),
        Err(NexusError::AlreadyExists)
    );
    assert_eq!(other.calls.load(Ordering::SeqCst), 0);
    assert_eq!(runtime.active_registrations(), 1);
    assert_eq!(
        runtime.stop(ShutdownDeadline::from_millis(0)),
        Err(NexusError::ShutdownTimeout)
    );
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Draining);
    attempt.finish();
    runtime.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
    assert_eq!(runtime.lifecycle_state(), RuntimeLifecycleState::Stopped);
}

#[test]
fn external_callback_handle_blocks_unload_until_unregistered_and_guards_reentrancy() {
    let mut b1 = NexusBuilder::new(ApplicationId::new("ffi-host-1").unwrap());
    let p1 = ProfileId::new("default").unwrap();
    b1.register_profile(p1.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();
    let rt1 = b1.start_local().unwrap().runtime;

    let mut b2 = NexusBuilder::new(ApplicationId::new("ffi-host-2").unwrap());
    b2.register_profile(p1, DisplayLabel::new("Default").unwrap())
        .unwrap();
    let rt2 = b2.start_local().unwrap().runtime;

    let cb = rt1.register_external_callback_handle().unwrap();
    assert_eq!(cb.host_run_id(), rt1.host_run_id());
    assert!(!cb.is_runtime_stopping());

    // Cross-runtime invoke is rejected.
    assert_eq!(cb.invoke(&rt2, || 1), Err(NexusError::WrongTarget));

    // Reentrant stop inside callback returns CallbackReentrancy without deadlocking.
    let inner_res = cb
        .invoke(&rt1, || rt1.stop(ShutdownDeadline::from_millis(25)))
        .unwrap();
    assert_eq!(inner_res, Err(NexusError::CallbackReentrancy));

    // While callback handle is registered, runtime.stop stays Draining (cannot unload/Stopped).
    assert_eq!(
        rt1.stop(ShutdownDeadline::from_millis(25)),
        Err(NexusError::ShutdownTimeout)
    );
    assert_eq!(rt1.lifecycle_state(), RuntimeLifecycleState::Draining);
    assert!(cb.is_runtime_stopping());

    // Unregistering releases the last registration so stop transitions cleanly to Stopped.
    cb.unregister();
    rt1.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
    assert_eq!(rt1.lifecycle_state(), RuntimeLifecycleState::Stopped);

    // New callback registration after Stopped is rejected.
    assert!(matches!(
        rt1.register_external_callback_handle(),
        Err(NexusError::RuntimeStopping)
    ));

    rt2.stop(ShutdownDeadline::from_millis(1_000)).unwrap();
}
