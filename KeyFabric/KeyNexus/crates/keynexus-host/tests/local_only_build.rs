//! Verifies default local-only `keynexus-host` builds (`12-rust-sdk.md` §1, `04-protocol.md` §5):
//! - Runs complete local slot, multi-config, selection, `RequestAdmitter`, `keynexus-plugin-api`
//!   versioned boundary, and `HostResourceWatermarks` checks without enabling the `control` feature.
//! - Confirms `LocalSlotAdmin::allow_external` returns `NexusError::Unavailable` when the
//!   `control` feature is not enabled.

#[path = "support/egress.rs"]
mod egress;

use std::time::Duration;

use keynexus_core::{AuthBuffer, RevealBuffer, SecretInput, VerifiedDestinationRef};
use keynexus_host::{
    HostPluginAdapter, LocalSettingSpec, ModelSpec, NexusBuilder, PLUGIN_API_VERSION,
    PluginAdmissionOutcome, PluginAdmissionRequest, PluginCancellationToken, SelectionSpec,
    VerifiedConnection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::{MAX_API_KEY_LEN, MAX_LOCAL_ATTEMPTS, MAX_SLOTS_PER_HOST};
use keynexus_types::{
    AllowedOperations, ApplicationId, AuthMode, BindingId, CanonicalDestination, DisplayLabel,
    EndpointId, IntegrationLevel, NexusError, OperationKind, ProfileId, ProviderBinding,
    ProviderId, ProviderModelId, ShutdownDeadline, SlotAccessPolicy,
};

struct VersionedLocalPlugin {
    api_version: u32,
}

impl HostPluginAdapter for VersionedLocalPlugin {
    fn plugin_api_version(&self) -> u32 {
        self.api_version
    }

    fn integration_level(&self) -> IntegrationLevel {
        IntegrationLevel::NexusHost
    }

    fn proves_verified_request_boundary(&self) -> bool {
        true
    }

    fn send_with_admitted_auth(
        &self,
        _request: &PluginAdmissionRequest,
        auth_bytes: &[u8],
        cancel: &PluginCancellationToken<'_>,
    ) -> Result<PluginAdmissionOutcome, NexusError> {
        assert!(!auth_bytes.is_empty());
        if cancel.is_cancelled() {
            Ok(PluginAdmissionOutcome::Cancelled)
        } else {
            Ok(PluginAdmissionOutcome::Delivered)
        }
    }
}

#[test]
fn local_only_host_lifecycle_plugin_version_and_watermarks() {
    let profile_id = ProfileId::new("local-default").unwrap();
    let mut builder = NexusBuilder::new(ApplicationId::new("local-only-app").unwrap())
        .display_name(DisplayLabel::new("Local Only Host").unwrap());
    builder
        .register_profile(profile_id.clone(), DisplayLabel::new("Default").unwrap())
        .unwrap();

    let dest = CanonicalDestination::parse_https("https://api.example.test/v1").unwrap();
    let binding = ProviderBinding {
        binding_id: BindingId::from_bytes([0x11; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("primary").unwrap(),
        destination: dest.clone(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
    };
    builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Local Primary").unwrap(),
                slot_label: None,
                binding: binding.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("gpt-local-1").unwrap(),
                    label: DisplayLabel::new("Local Model").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiResponses),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let started = builder.start_local().unwrap();
    let runtime = started.runtime;
    let reg = &started.registered_settings[0];
    let admin = runtime.local_admin(reg.slot_id).unwrap();

    // Without the `control` feature, `allow_external` must fail with `Unavailable` (`04-protocol.md` §5).
    #[cfg(not(feature = "control"))]
    assert_eq!(admin.allow_external(0), Err(NexusError::Unavailable));

    let sentinel = b"sk-local-only-sentinel-9876543210";
    let rev = admin
        .set_local(0, SecretInput::from_bytes(sentinel).unwrap())
        .unwrap();
    assert_eq!(rev, 1);

    // Local reveal works in local-only builds.
    let mut reveal = RevealBuffer::<MAX_API_KEY_LEN>::new();
    let reveal_len = admin.get_key_into(rev, &mut reveal).unwrap();
    assert_eq!(reveal_len, sentinel.len());
    assert_eq!(reveal.as_bytes(), sentinel);
    reveal.clear();

    let mut sub = runtime.subscribe().unwrap();

    // Select model & dispatch through RequestAdmitter + versioned plugin API.
    let sel_snap = runtime
        .confirm_selection(
            0,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: reg.setting_id,
                model_entry_id: Some(reg.model_entry_ids[0]),
                operation: OperationKind::OpenAiResponses,
            },
        )
        .unwrap();
    assert_eq!(sel_snap.selection_rev, 1);
    assert!(
        sub.wait_change(Duration::from_millis(10))
            .unwrap()
            .is_some()
    );

    let attempt = runtime.prepare_selected_dispatch(&profile_id).unwrap();
    let conn = VerifiedConnection::verify_with_egress_policy(
        &attempt,
        &crate::egress::synthetic_direct(&dest, dest.tls_server_name()),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();

    // Plugin API version mismatch is rejected before admission.
    let bad_plugin = VersionedLocalPlugin {
        api_version: PLUGIN_API_VERSION + 1,
    };
    assert_eq!(
        runtime.execute_plugin_dispatch::<MAX_API_KEY_LEN>(&bad_plugin, &attempt, &conn),
        Err(NexusError::InvalidArgument)
    );

    // Matching plugin API version succeeds.
    let good_plugin = VersionedLocalPlugin {
        api_version: PLUGIN_API_VERSION,
    };
    let (admitted, outcome) = runtime
        .execute_plugin_dispatch::<MAX_API_KEY_LEN>(&good_plugin, &attempt, &conn)
        .unwrap();
    assert_eq!(admitted.admission.credential_rev, rev);
    assert_eq!(outcome, PluginAdmissionOutcome::Delivered);

    // Direct single-slot RequestAdmitter also works.
    let admitter = runtime.request_admitter(reg.slot_id).unwrap();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let rec = admitter
        .admit_auth_into(
            VerifiedDestinationRef {
                host_run_id: runtime.host_run_id(),
                slot_id: reg.slot_id,
                binding_id: binding.binding_id,
            },
            &mut auth,
        )
        .unwrap();
    assert_eq!(rec.credential_rev, rev);
    assert_eq!(auth.as_bytes(), sentinel);
    auth.clear();

    // Verify HostResourceWatermarks reflect peak usage and contain zero secrets.
    let wm = runtime.resource_watermarks().unwrap();
    assert_eq!(wm.slots_active, 1);
    assert_eq!(wm.slots_capacity, MAX_SLOTS_PER_HOST);
    assert_eq!(wm.local_attempts.capacity, MAX_LOCAL_ATTEMPTS);
    assert_eq!(wm.local_attempts.in_use, 1);
    assert!(wm.local_attempts.peak_in_use >= 1);
    assert!(wm.local_write_preparations.peak_in_use >= 1);
    assert!(wm.local_views.peak_in_use >= 1);
    assert_eq!(wm.subscriptions_active, 1);
    let wm_debug = format!("{wm:?}");
    assert!(!wm_debug.contains("sk-local-only-sentinel"));

    drop(attempt);
    drop(sub);

    let wm_after = runtime.resource_watermarks().unwrap();
    assert_eq!(wm_after.local_attempts.in_use, 0);
    assert_eq!(wm_after.subscriptions_active, 0);
    assert!(wm_after.local_attempts.peak_in_use >= 1);

    runtime.stop(ShutdownDeadline::from_millis(500)).unwrap();
}
