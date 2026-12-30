#![forbid(unsafe_code)]

#[path = "support/egress.rs"]
mod egress;

use std::fmt::Debug;
use std::sync::Arc;
use std::time::Duration;

use keynexus_core::{AuthBuffer, ManualClock, RevealBuffer, SecretInput};
use keynexus_host::{
    BindingDisclosureSpec, ControlStartConfig, HostPluginAdapter, InMemoryPersistenceBackend,
    LocalPersistenceManager, LocalSettingSpec, ModelSpec, NexusBuilder, PluginAdmissionOutcome,
    PluginAdmissionRequest, PluginCancellationToken, SelectionSpec, VerifiedConnection,
    compile_route_projection,
};
use keynexus_types::EgressNetworkPolicy;
use keynexus_types::limits::MAX_API_KEY_LEN;
use keynexus_types::{
    AcquireMode, AllowedOperations, ApplicationId, AuthMode, AuthScheme, BindingId,
    CanonicalDestination, CatalogModelItem, CatalogPageDraft, CatalogQueryScope, CertFingerprint,
    DisplayLabel, EndpointId, GrantCapabilities, IntegrationLevel, NexusError, OfferId,
    OperationKind, PairingOffer, ProbeKind, ProbeResultCode, ProfileId, ProviderBinding,
    ProviderId, ProviderModelId, RouteAdapterId, RouteAliasDef, RouteAliasTarget, RouteDraft,
    RouteId, RouteLeafTarget, RouteMode, ShutdownDeadline, SlotAccessPolicy, SlotLabel,
    SlotVisibility, TargetAddress, TlsBoundary, VerifiedPeerIdentity, VersionLabel,
};

const SENTINEL_LOCAL: &str = "kf-sentinel-local-secret-8f4d2c9a7b1e305f";
const SENTINEL_LEASED: &str = "kf-sentinel-leased-secret-1c7a9e3b5d2f804a";
const SENTINEL_SUBSTRINGS: &[&str] = &[
    SENTINEL_LOCAL,
    SENTINEL_LEASED,
    "8f4d2c9a7b1e305f",
    "1c7a9e3b5d2f804a",
    "sentinel-local-secret",
    "sentinel-leased-secret",
];

/// <summary>只报告固定检查阶段，不在断言失败时打印命中串或待检文本。</summary>
fn assert_no_sentinel(label: &'static str, text: &str) {
    for needle in SENTINEL_SUBSTRINGS {
        assert!(!text.contains(needle), "G4: sentinel detected in {label}");
    }
}

/// <summary>核对调试表示，失败诊断只允许使用静态标签。</summary>
fn assert_debug_no_sentinel<T: Debug>(label: &'static str, value: &T) {
    let formatted = format!("{value:?}");
    assert_no_sentinel(label, &formatted);
}

/// <summary>逐字节核对合成值，不让断言格式化任一侧的字节或长度。</summary>
fn assert_secret_matches(label: &'static str, actual: &[u8], expected: &[u8]) {
    assert!(actual == expected, "G4: credential mismatch in {label}");
}

/// <summary>故意触发两类失败，要求诊断严格等于固定文本，不只排除某一种编码。</summary>
#[test]
fn g4_failure_messages_only_identify_the_check() {
    let detected = std::panic::catch_unwind(|| {
        assert_no_sentinel("snapshot", &format!("prefix:{SENTINEL_LOCAL}:suffix"));
    });
    let mismatch = std::panic::catch_unwind(|| {
        assert_secret_matches(
            "plugin",
            SENTINEL_LEASED.as_bytes(),
            SENTINEL_LOCAL.as_bytes(),
        );
    });
    for (result, expected) in [
        (detected, "G4: sentinel detected in snapshot"),
        (mismatch, "G4: credential mismatch in plugin"),
    ] {
        let failure = result.expect_err("G4: check did not reject synthetic mismatch");
        let message = failure
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| failure.downcast_ref::<&str>().copied());
        assert!(message == Some(expected), "G4: unexpected diagnostic");
    }
}

struct AuditingPlugin {
    expected_secret: &'static [u8],
}

impl HostPluginAdapter for AuditingPlugin {
    fn integration_level(&self) -> IntegrationLevel {
        IntegrationLevel::NexusHost
    }

    fn proves_verified_request_boundary(&self) -> bool {
        true
    }

    fn send_with_admitted_auth(
        &self,
        request: &PluginAdmissionRequest,
        auth_bytes: &[u8],
        cancel: &PluginCancellationToken<'_>,
    ) -> Result<PluginAdmissionOutcome, NexusError> {
        assert!(!cancel.is_cancelled());
        assert_debug_no_sentinel("PluginAdmissionRequest", request);
        assert_secret_matches("plugin", auth_bytes, self.expected_secret);
        Ok(PluginAdmissionOutcome::Delivered)
    }
}

#[test]
fn g4_secret_sentinel_never_leaks_across_snapshots_errors_control_catalog_routing_and_persistence()
{
    let mut builder = NexusBuilder::new(ApplicationId::new("g4-sentinel-host").unwrap())
        .display_name(DisplayLabel::new("G4 Sentinel Host").unwrap())
        .application_version(VersionLabel::new("0.4.0").unwrap())
        .keynexus_sdk_version(VersionLabel::new("0.0.0-g4").unwrap());
    let profile_id = builder
        .register_profile(
            ProfileId::new("main").unwrap(),
            DisplayLabel::new("Main Profile").unwrap(),
        )
        .unwrap();

    let binding_local = ProviderBinding {
        binding_id: BindingId::from_bytes([0x41; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("local").unwrap(),
        destination: CanonicalDestination::parse_https("https://local.sentinel.test/v1").unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
    };
    let binding_managed = ProviderBinding {
        binding_id: BindingId::from_bytes([0x42; 16]),
        provider_id: ProviderId::new("openai").unwrap(),
        endpoint_id: EndpointId::new("managed").unwrap(),
        destination: CanonicalDestination::parse_https("https://managed.sentinel.test/v1").unwrap(),
        auth_mode: AuthMode::ApiKey,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
    };

    let local_reg = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Local Sentinel Setting").unwrap(),
                slot_label: Some(SlotLabel::new("local-sentinel").unwrap()),
                binding: binding_local.clone(),
                access_policy: SlotAccessPolicy::private(),
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("gpt-sentinel").unwrap(),
                    label: DisplayLabel::new("Sentinel Model").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let managed_reg = builder
        .register_local_setting(
            &profile_id,
            LocalSettingSpec {
                label: DisplayLabel::new("Managed Sentinel Setting").unwrap(),
                slot_label: Some(SlotLabel::new("managed-sentinel").unwrap()),
                binding: binding_managed,
                access_policy: SlotAccessPolicy {
                    visibility: SlotVisibility::Public,
                    discover: true,
                    pair: true,
                    inspect: true,
                    preview_config: true,
                    get_key: true,
                    write_credential: true,
                    write_config: true,
                },
                initial_models: vec![ModelSpec {
                    provider_model_id: ProviderModelId::new("gpt-managed-sentinel").unwrap(),
                    label: DisplayLabel::new("Managed Model").unwrap(),
                    operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
                    enabled: true,
                }],
            },
        )
        .unwrap();

    let started = builder.start_local().unwrap();
    let runtime = started.runtime;
    let mut subscription = runtime.subscribe().unwrap();

    // 1. Local Baseline set, snapshots, selection, plugin dispatch, and short-buffer failures.
    let local_admin = runtime.local_admin(local_reg.slot_id).unwrap();
    let local_rev = local_admin.snapshot().unwrap().rev;
    let _local_rev = local_admin
        .set_local(
            local_rev,
            SecretInput::from_bytes(SENTINEL_LOCAL.as_bytes()).unwrap(),
        )
        .unwrap();

    assert_debug_no_sentinel("Local SlotSnapshot", &local_admin.snapshot().unwrap());
    assert_debug_no_sentinel(
        "SettingSnapshots",
        &runtime.list_settings(&profile_id).unwrap(),
    );

    let sel_rev = runtime
        .selection_snapshot(&profile_id)
        .unwrap()
        .selection_rev;
    let sel_snap = runtime
        .confirm_selection(
            sel_rev,
            SelectionSpec {
                profile_id: profile_id.clone(),
                setting_id: local_reg.setting_id,
                model_entry_id: Some(local_reg.model_entry_ids[0]),
                operation: OperationKind::OpenAiChatCompletions,
            },
        )
        .unwrap();
    assert_debug_no_sentinel("SelectionSnapshot", &sel_snap);

    // Authorized plugin dispatch receives exact bytes transiently; outcome is non-secret.
    let prepared = runtime.prepare_selected_dispatch(&profile_id).unwrap();
    let vconn = VerifiedConnection::verify_with_egress_policy(
        &prepared,
        &crate::egress::synthetic_direct(
            &CanonicalDestination::parse_https("https://local.sentinel.test/v1").unwrap(),
            "local.sentinel.test",
        ),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let plugin = AuditingPlugin {
        expected_secret: SENTINEL_LOCAL.as_bytes(),
    };
    let outcome = runtime
        .execute_plugin_dispatch::<MAX_API_KEY_LEN>(&plugin, &prepared, &vconn)
        .unwrap();
    assert_debug_no_sentinel("PluginAdmissionOutcome", &outcome);
    drop(prepared);

    // Short AuthBuffer failure clears output and leaks nothing in error Debug/Display.
    let mut short_auth = AuthBuffer::<8>::new();
    let admitter = runtime.request_admitter(local_reg.slot_id).unwrap();
    let dest_ref = keynexus_core::VerifiedDestinationRef {
        host_run_id: runtime.host_run_id(),
        slot_id: local_reg.slot_id,
        binding_id: admitter.binding_id(),
    };
    let err = admitter
        .admit_auth_into(dest_ref, &mut short_auth)
        .unwrap_err();
    assert_eq!(err, NexusError::BufferTooSmall);
    assert!(short_auth.is_empty());
    assert_debug_no_sentinel("BufferTooSmall Debug", &err);
    assert_no_sentinel("BufferTooSmall Display", &err.to_string());

    // Local RevealBuffer succeeds on matching rev and clears on failure/clear.
    let cred_rev = local_admin.snapshot().unwrap().credential_rev.unwrap();
    let mut reveal = RevealBuffer::<MAX_API_KEY_LEN>::new();
    local_admin.get_key_into(cred_rev, &mut reveal).unwrap();
    assert_secret_matches("local view", reveal.as_bytes(), SENTINEL_LOCAL.as_bytes());
    reveal.clear();
    assert!(reveal.is_empty());

    let mut short_reveal = RevealBuffer::<8>::new();
    let err = local_admin
        .get_key_into(cred_rev, &mut short_reveal)
        .unwrap_err();
    assert_eq!(err, NexusError::BufferTooSmall);
    assert!(short_reveal.is_empty());

    // 2. Catalog refresh and Probe evidence never embed secrets.
    let mut catalog_ticket = runtime
        .begin_catalog_refresh(
            &profile_id,
            local_reg.setting_id,
            CatalogQueryScope::authenticated(Some(OperationKind::OpenAiChatCompletions)),
        )
        .unwrap();
    let catalog_attempt = runtime
        .prepare_catalog_page_attempt(&catalog_ticket, None)
        .unwrap();
    let cat_vconn = VerifiedConnection::verify_catalog_page_with_egress_policy(
        &catalog_attempt,
        &crate::egress::synthetic_direct(
            &CanonicalDestination::parse_https("https://local.sentinel.test/v1").unwrap(),
            "local.sentinel.test",
        ),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    let mut auth = AuthBuffer::<MAX_API_KEY_LEN>::new();
    let cat_rec = runtime
        .admit_catalog_page_auth_into(&catalog_attempt, &cat_vconn, &mut auth)
        .unwrap();
    assert_secret_matches("catalog", auth.as_bytes(), SENTINEL_LOCAL.as_bytes());
    auth.clear();
    assert!(auth.is_empty());
    assert_debug_no_sentinel("Catalog AdmissionRecord", &cat_rec);
    catalog_attempt.finish();

    let draft = CatalogPageDraft {
        page_index: 0,
        items: vec![CatalogModelItem {
            provider_model_id: ProviderModelId::new("gpt-sentinel").unwrap(),
            display_label: Some(DisplayLabel::new("Sentinel Model").unwrap()),
            candidate_operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
            estimated_bytes: 64,
        }],
        decoded_bytes: 64,
        next_page_token: None,
        truncated: false,
    };
    let cat_snap = runtime
        .commit_catalog_refresh_page(&mut catalog_ticket, draft, true)
        .unwrap();
    drop(catalog_ticket);
    assert_debug_no_sentinel("CatalogSnapshot", &cat_snap);

    let probe_ticket = runtime
        .begin_probe(
            &profile_id,
            local_reg.setting_id,
            ProbeKind::TestAuthentication,
            Some(OperationKind::OpenAiChatCompletions),
            None,
            false,
        )
        .unwrap();
    let probe_attempt = runtime.prepare_probe_attempt(&probe_ticket).unwrap();
    let probe_vconn = VerifiedConnection::verify_probe_with_egress_policy(
        &probe_attempt,
        &crate::egress::synthetic_direct(
            &CanonicalDestination::parse_https("https://local.sentinel.test/v1").unwrap(),
            "local.sentinel.test",
        ),
        &EgressNetworkPolicy::public_direct(),
    )
    .unwrap();
    runtime
        .admit_probe_auth_into(&probe_attempt, &probe_vconn, &mut auth)
        .unwrap();
    assert_secret_matches("probe", auth.as_bytes(), SENTINEL_LOCAL.as_bytes());
    auth.clear();
    probe_attempt.finish();
    let probe_ev = runtime
        .commit_probe_evidence(probe_ticket, ProbeResultCode::Verified, 12)
        .unwrap();
    assert_debug_no_sentinel("ProbeEvidence", &probe_ev);
    assert_debug_no_sentinel(
        "Stored ProbeEvidences",
        &runtime
            .probe_evidences(&profile_id, local_reg.setting_id)
            .unwrap(),
    );

    // 3. Routing projection draft, ticket, receipt, and snapshot contain zero secret material.
    let route_draft = RouteDraft {
        route_id: RouteId::from_bytes([0x55; 16]),
        profile_id: profile_id.clone(),
        adapter_id: RouteAdapterId::from_bytes([0x66; 16]),
        source_version: VersionLabel::new("1.0.0").unwrap(),
        mode: RouteMode::Direct,
        verification_level: IntegrationLevel::RouteEgress,
        allowed_operations: AllowedOperations::single(OperationKind::OpenAiChatCompletions),
        aliases: vec![RouteAliasDef {
            wire_model_id: ProviderModelId::new("gpt-sentinel").unwrap(),
            target: RouteAliasTarget::Leaf(RouteLeafTarget {
                setting_id: local_reg.setting_id,
                model_entry_id: local_reg.model_entry_ids[0],
                binding_id: binding_local.binding_id,
                operation: OperationKind::OpenAiChatCompletions,
                is_gateway_entry: false,
                opaque_downstream_accepted: false,
            }),
            is_explicit_default: false,
            enabled: true,
        }],
        groups: vec![],
        uninterpreted_semantics: vec![],
        pure_preference_only: false,
        estimated_projection_bytes: 512,
    };
    let ticket = runtime
        .approve_route_draft(route_draft.clone(), 0, 0, 100, 60_000)
        .unwrap();
    let compiled = compile_route_projection(&route_draft).unwrap();
    assert_debug_no_sentinel("RouteProjectionTicket", &ticket);
    assert_debug_no_sentinel("PreparedRouteProjection", &compiled);
    let route_id = ticket.route_id;
    let receipt = runtime
        .publish_route_projection(ticket, compiled, 150)
        .unwrap();
    assert_debug_no_sentinel("RouteInstallReceipt", &receipt);
    assert_debug_no_sentinel(
        "RouteProjectionSnapshot",
        &runtime
            .route_projection_snapshot(&profile_id, route_id)
            .unwrap(),
    );

    // 4. Local persistence metadata and recovery reports never contain raw secret bytes.
    let backend = Arc::new(InMemoryPersistenceBackend::new());
    let persistence = LocalPersistenceManager::new(Arc::clone(&backend), Arc::clone(&backend));
    let save_out = persistence
        .save_local_credential(
            &runtime,
            &profile_id,
            local_reg.setting_id,
            SecretInput::from_bytes(SENTINEL_LOCAL.as_bytes()).unwrap(),
        )
        .unwrap();
    assert_debug_no_sentinel("PersistenceStageOutcome", &save_out);
    let disable_out = persistence
        .disable_saved_entry(&runtime, &profile_id, local_reg.setting_id)
        .unwrap();
    assert_debug_no_sentinel("Disable PersistenceStageOutcome", &disable_out);
    let enable_out = persistence
        .enable_saved_entry(&runtime, &profile_id, local_reg.setting_id)
        .unwrap();
    assert_debug_no_sentinel("Enable PersistenceStageOutcome", &enable_out);
    // Re-apply saved local credential cleanly after disable/enable.
    let local_rev = local_admin.snapshot().unwrap().rev;
    let local_rev = local_admin
        .set_local(
            local_rev,
            SecretInput::from_bytes(SENTINEL_LOCAL.as_bytes()).unwrap(),
        )
        .unwrap();

    // 5. Control plane leased sentinel: Acquire, GetSlot, GetOperation, Settings, GetKey audit.
    let clock = ManualClock::new(10_000);
    let ctrl = runtime
        .start_control(ControlStartConfig {
            clock: clock.clone(),
            server_ca_der: vec![0x30, 0x82, 0x01, 0x05],
            server_leaf_sha256: CertFingerprint::from_bytes([0xf5; 32]),
            registry_label: Some(DisplayLabel::new("G4 Control").unwrap()),
        })
        .unwrap();
    ctrl.mark_listener_ready(ctrl.control_runtime_id()).unwrap();
    assert_debug_no_sentinel("RegistryCandidate", &ctrl.discovery_candidate());

    let offer = PairingOffer {
        offer_id: OfferId::from_bytes([0x71; 16]),
        instance_id: ctrl.control_runtime_id().instance_id,
        epoch: ctrl.control_runtime_id().epoch,
        client_ca_der: vec![0x30, 0x82, 0x01, 0x71],
        client_leaf_sha256: CertFingerprint::from_bytes([0x72; 32]),
    };
    let pending = ctrl
        .import_pairing_offer(
            &profile_id,
            managed_reg.slot_id,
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
                audience: "managed.sentinel.test".to_string(),
                dialect: ProviderId::new("openai").unwrap(),
                api_version: Some(VersionLabel::new("v1").unwrap()),
                auth_scheme: AuthScheme::Bearer,
                scope: Some("chat".to_string()),
                tls_boundary: TlsBoundary::Direct,
            }),
        )
        .unwrap();
    assert_debug_no_sentinel("PendingPairingConfirmation", &pending);
    let (_rev, material) = ctrl.approve_grant(&pending).unwrap();
    assert_debug_no_sentinel("ApprovedGrantMaterial", &material);
    let grant_id = material.approval.grant_id;

    let conn = ctrl.accept_connection().unwrap();
    let target = TargetAddress {
        instance_id: ctrl.control_runtime_id().instance_id,
        epoch: ctrl.control_runtime_id().epoch,
        profile_id: profile_id.clone(),
        slot_id: managed_reg.slot_id,
    };
    let peer = VerifiedPeerIdentity {
        instance_id: offer.instance_id,
        epoch: offer.epoch,
        client_leaf_sha256: offer.client_leaf_sha256,
    };
    ctrl.bind_target(conn, Some(peer), target.clone(), grant_id)
        .unwrap();

    let managed_admin = runtime.local_admin(managed_reg.slot_id).unwrap();
    let mrev = managed_admin.snapshot().unwrap().rev;
    let mrev = managed_admin.allow_external(mrev).unwrap();
    let acq = ctrl
        .acquire(
            conn,
            &target,
            grant_id,
            1,
            mrev,
            AcquireMode::Unleased,
            60_000,
            SecretInput::from_bytes(SENTINEL_LEASED.as_bytes()).unwrap(),
            Some(20_000),
        )
        .unwrap();
    assert_debug_no_sentinel("Acquire OperationQueryResult", &acq);
    assert_debug_no_sentinel(
        "ExternalSlotSnapshot",
        &ctrl.get_slot(conn, &target, grant_id).unwrap(),
    );
    assert_debug_no_sentinel(
        "GetOperation Result",
        &ctrl.get_operation(conn, &target, grant_id, 1).unwrap(),
    );
    assert_debug_no_sentinel(
        "ListSettings Page",
        &ctrl
            .list_settings(conn, &target, grant_id, None, 16)
            .unwrap(),
    );
    // Without explicit view ACL, preview_config is Forbidden (non-secret error).
    let preview_err = ctrl
        .preview_config(conn, &target, grant_id, managed_reg.setting_id)
        .unwrap_err();
    assert_eq!(preview_err, NexusError::Forbidden);
    assert_debug_no_sentinel("PreviewConfig Forbidden", &preview_err);
    assert_no_sentinel("PreviewConfig Forbidden Display", &preview_err.to_string());

    // Grant explicit view ACL, then verify ExternalSettingProjection leaks nothing.
    runtime
        .set_setting_object_acl(
            &profile_id,
            ctrl.control_runtime_id(),
            grant_id,
            managed_reg.setting_id,
            keynexus_types::SettingObjectAcl {
                can_view: true,
                can_copy: false,
            },
        )
        .unwrap();
    assert_debug_no_sentinel(
        "PreviewConfig",
        &ctrl
            .preview_config(conn, &target, grant_id, managed_reg.setting_id)
            .unwrap(),
    );
    assert_debug_no_sentinel("GrantSummaries", &managed_admin.list_grants().unwrap());

    // External GetKey delivers exact sentinel only into RevealBuffer; audit event is non-secret.
    let msnap = managed_admin.snapshot().unwrap();
    let mcred_rev = msnap.credential_rev.unwrap();
    let gk_token = ctrl
        .approve_key_read(
            &profile_id,
            managed_reg.slot_id,
            grant_id,
            msnap.policy_rev,
            mcred_rev,
        )
        .unwrap();
    assert_debug_no_sentinel("KeyReadApprovalToken", &gk_token);
    let mut gk_prep = ctrl
        .commit_get_key(conn, &target, grant_id, gk_token.read_id, mcred_rev)
        .unwrap();
    let mut ext_reveal = RevealBuffer::<MAX_API_KEY_LEN>::new();
    ctrl.handoff_get_key(&target, &mut gk_prep, &mut ext_reveal)
        .unwrap();
    drop(gk_prep);
    assert_secret_matches(
        "external view",
        ext_reveal.as_bytes(),
        SENTINEL_LEASED.as_bytes(),
    );
    ext_reveal.clear();
    assert!(ext_reveal.is_empty());

    let audits = ctrl.drain_key_read_audit_events().unwrap();
    assert_eq!(audits.len(), 1);
    assert_debug_no_sentinel("KeyReadAuditEvents", &audits);

    // Subscription watermark is purely monotonic non-secret changeSeq.
    let seq = subscription
        .wait_change(Duration::from_millis(50))
        .unwrap()
        .expect("changeSeq advanced");
    assert!(seq > 0);
    drop(subscription);

    // Clearing local slot and stopping runtime leave no leaked sentinel in final snapshots.
    local_admin.clear_local(local_rev).unwrap();
    assert_debug_no_sentinel("Post-clear SlotSnapshot", &local_admin.snapshot().unwrap());
    persistence
        .mark_clean_exit(&runtime, ShutdownDeadline::from_millis(2_000))
        .unwrap();

    // Restart a fresh host runtime and verify StartupRecoveryReport contains zero secrets.
    let mut b2 = NexusBuilder::new(ApplicationId::new("g4-sentinel-host").unwrap());
    let p2 = b2
        .register_profile(
            ProfileId::new("main").unwrap(),
            DisplayLabel::new("Main Profile").unwrap(),
        )
        .unwrap();
    b2.register_restored_local_setting(
        &p2,
        local_reg.setting_id,
        local_reg.slot_id,
        LocalSettingSpec {
            label: DisplayLabel::new("Local Sentinel Setting").unwrap(),
            slot_label: Some(SlotLabel::new("local-sentinel").unwrap()),
            binding: binding_local,
            access_policy: SlotAccessPolicy::private(),
            initial_models: vec![],
        },
    )
    .unwrap();
    let rt2 = b2.start_local().unwrap().runtime;
    let recovery = persistence.recover_on_startup(&rt2).unwrap();
    assert_debug_no_sentinel("StartupRecoveryReport", &recovery);
    rt2.stop(ShutdownDeadline::from_millis(2_000)).unwrap();
}
